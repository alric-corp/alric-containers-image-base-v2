"""Conditional destination lock, immutable plan and independent bucket/repository read-back."""
from contextlib import contextmanager
from datetime import datetime, timedelta
import json
import re
import uuid
from types import SimpleNamespace

from distroless_factory.adapters.destination import check_records_bucket, gates_passed
from distroless_factory.adapters.s3_receipts import _Call, StorageError
from distroless_factory.lifecycle.hom_promotion import PromotionHold, require
from identity import canonical_hash

LOCK = 'v2/HOM/state/promotion-lock.json'
PLANS = 'v2/HOM/evidence/copy-plans/'


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()


def aws_code(exc):
    return getattr(exc, 'response', {}).get('Error', {}).get('Code')


def optional(call, absent, **params):
    try:
        return call(**params)
    except Exception as exc:
        if aws_code(exc) == absent:
            return None
        raise


class Journal:
    def __init__(self, client, transport, *, bucket, account):
        self.client = client
        self.transport = transport
        self.scope = {'Bucket': bucket, 'ExpectedBucketOwner': account}

    def plan(self, op):
        key = PLANS + str(op) + '.json'
        call = _Call('copy_plan', self.transport)
        versions = call.enumerate(key)
        require(len(versions) <= 1 and all(v.key == key and not v.is_delete_marker
                                           and v.version_id not in ('null', '') for v in versions),
                'copy plan has ambiguous S3 history')
        if not versions:
            return None
        version, = versions
        return self.transport.get_version(key, version.version_id)

    def bind(self, op, body):
        key = PLANS + str(op) + '.json'
        before = self.plan(op)
        if before is None:
            try:
                self.transport.put_if_absent(key, body)
            except StorageError as exc:
                if (exc.status, exc.code) != (412, 'PreconditionFailed'):
                    raise
        require(self.plan(op) == body, 'immutable copy plan conflicts')

    def _lock(self):
        answer = optional(self.client.get_object, 'NoSuchKey', Key=LOCK, **self.scope)
        if answer is None:
            return None, None
        with answer['Body'] as stream:
            record = json.loads(stream.read())
        require(set(record) == {'state', 'nonce'} and record['state'] in ('active', 'idle')
                and re.fullmatch('[0-9a-f]{32}', record['nonce']), 'invalid destination lock')
        etag = answer.get('ETag')
        require(isinstance(etag, str) and len(etag) > 2, 'missing lock ETag')
        return record, etag

    @contextmanager
    def exclusive(self):
        record, etag = self._lock()
        require(record is None or record['state'] == 'idle', 'HOM destination lock is held')
        nonce = uuid.uuid4().hex
        active = {'state': 'active', 'nonce': nonce}
        condition = {'IfNoneMatch': '*'} if record is None else {'IfMatch': etag}
        self.client.put_object(Key=LOCK, Body=canonical(active), **self.scope, **condition)
        observed, etag = self._lock()
        require(observed == active, 'could not confirm lock acquisition')
        # No expiry or takeover: a delayed ECR write cannot be fenced by an S3 lease.
        # On an ambiguous transport error or process loss, retain the lock for reconciliation.
        def release():
            self.client.put_object(Key=LOCK, Body=canonical({'state': 'idle', 'nonce': nonce}),
                                   IfMatch=etag, **self.scope)
        try:
            yield
        except PromotionHold:
            release()
            raise
        else:
            release()


def _document(response, name):
    return json.loads(response[name]) if response else None


def foundation_preflight(config, foundation, s3, ecr, artifacts, now):
    """Compare observations with the separately reviewed #41 receipt (never dispatch input)."""
    require(foundation['account'] == config.account and foundation['region'] == config.region
            and foundation['bucket'] == config.records.bucket and foundation['role_arn'] == config.role_arn
            and foundation['repository_prefix'] == config.registry.repository_prefix
            and tuple(foundation['policy_deny_sids']['HOM']) == config.records.policy_deny_sids,
            'HOM foundation differs from CL-09 configuration')
    require(foundation['lock_key'] == LOCK and foundation['plans_prefix'] == PLANS,
            'HOM coordination keys have not been ratified')
    scope = {'Bucket': config.records.bucket, 'ExpectedBucketOwner': config.account}
    require(s3.head_bucket(**scope).get('BucketRegion') == config.region, 'wrong bucket region')
    versioning = s3.get_bucket_versioning(**scope).get('Status')
    require(versioning == 'Enabled', 'bucket versioning is not active')
    enabled = datetime.fromisoformat(foundation['versioning_enabled_at'])
    require(enabled.utcoffset() is not None and now - enabled >= timedelta(minutes=15),
            'versioning activation interval is unproven')
    from retention import LEDGER_PREFIX, ecr_rules, s3_rules
    profile = foundation.get('retention_profile')
    require(profile in (None, 'D59-v1'), 'unknown HOM retention profile')
    if profile:
        require(foundation.get('retention_ledger_prefix') == LEDGER_PREFIX,
                'HOM retention ledger namespace differs from reviewed foundation')
    lifecycle = optional(s3.get_bucket_lifecycle_configuration, 'NoSuchLifecycleConfiguration', **scope)
    rules = lifecycle['Rules'] if lifecycle else None
    require((rules is None and profile is None)
            or (profile == 'D59-v1' and sorted(rules or [], key=lambda rule: rule['ID'])
                == sorted(s3_rules(), key=lambda rule: rule['ID'])), 'unapproved HOM S3 lifecycle selectors')
    lock = optional(s3.get_object_lock_configuration, 'ObjectLockConfigurationNotFoundError', **scope)
    require(lock is None, 'HOM Object Lock must be disabled')
    policy_bytes = s3.get_bucket_policy(**scope)['Policy']
    observation = SimpleNamespace(versioning_status=lambda: versioning, policy_document=lambda: policy_bytes)
    require(gates_passed(check_records_bucket(observation, config.records.policy_deny_sids)) is True,
            'bucket create-once protection did not pass CL-09')
    policy = json.loads(policy_bytes)
    encryption = s3.get_bucket_encryption(**scope)['ServerSideEncryptionConfiguration']
    if profile:
        require(encryption == {'Rules': [{'ApplyServerSideEncryptionByDefault': {'SSEAlgorithm': 'AES256'}}]},
                'retention profile requires SSE-S3 encryption')
    observed = {'policy': policy, 'lifecycle': rules,
                'object_lock': lock['ObjectLockConfiguration'] if lock else None,
                'encryption': encryption}
    require(isinstance(policy, dict) and bool(policy.get('Statement'))
            and {k: canonical_hash(v) for k, v in observed.items()} == foundation['s3_control_hashes'],
            'bucket controls differ from reviewed create-once/retention contract')
    for artifact in artifacts:
        name = config.registry.repository_prefix + artifact
        args = {'registryId': config.account, 'repositoryName': name}
        arn = f'arn:aws:ecr:{config.region}:{config.account}:repository/{name}'
        require(foundation['repository_arns'].get(artifact) == arn, 'repository is outside approved inventory')
        repos = ecr.describe_repositories(registryId=config.account, repositoryNames=[name])['repositories']
        require(len(repos) == 1 and repos[0]['repositoryArn'] == arn and repos[0]['registryId'] == config.account
                and repos[0]['repositoryName'] == name, 'repository owner, region or name differs')
        lifecycle = optional(ecr.get_lifecycle_policy, 'LifecyclePolicyNotFoundException', **args)
        controls = {'encryption': repos[0]['encryptionConfiguration'],
                    'lifecycle': _document(lifecycle, 'lifecyclePolicyText')}
        require(controls['lifecycle'] == (ecr_rules() if profile else None),
                'unapproved image-base ECR lifecycle selector')
        if profile:
            require(controls['encryption'] == {'encryptionType': 'AES256'}
                    and repos[0].get('imageTagMutability') == 'IMMUTABLE_WITH_EXCLUSION'
                    and repos[0].get('imageTagMutabilityExclusionFilters') ==
                    [{'filterType': 'WILDCARD', 'filter': 'stable'}],
                    'HOM retention requires immutable tags and AES256')
        require(canonical_hash(controls) == foundation['repository_control_hashes'][artifact],
                'repository encryption or lifecycle differs from approved inventory')
