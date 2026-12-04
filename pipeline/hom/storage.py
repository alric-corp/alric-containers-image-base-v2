"""Conditional destination lock, immutable plan and independent bucket/repository read-back."""
from contextlib import contextmanager, nullcontext
from contextvars import ContextVar
from datetime import datetime, timedelta
from base64 import b64encode
from hashlib import sha256
import json
import re
import uuid
from types import SimpleNamespace
from urllib.parse import urlsplit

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


class RecoveryWrites:
    """Guard the signed request for every actual recovery write, including SDK resends."""

    def __init__(self, session, authorized):
        self.authorized = authorized
        self.release_proof = ContextVar('recovery_release_proof', default=None)
        # Register before constructing any direct client or adapter transport.
        for event in ('before-send.s3.PutObject', 'before-send.s3.PutObjectTagging', 'before-send.ecr.PutImage'):
            session.events.register(event, self.before_send)

    def before_send(self, request, event_name, **kwargs):
        proof = self.release_proof.get()
        if (proof is not None and event_name == 'before-send.s3.PutObject'
                and urlsplit(request.url).path.endswith('/' + LOCK)
                and (request.headers.get('If-Match'), request.headers.get('x-amz-checksum-sha256')) == proof):
            return
        require(self.authorized() is True, 'HOM recovery authorization changed before send')

    @contextmanager
    def releasing(self, etag, nonce):
        # Narrow exception for clearing this executor's lock by CAS after admission
        # has closed. Never used for acquiring or taking over an active lock.
        body = canonical({'state': 'idle', 'nonce': nonce})
        checksum = b64encode(sha256(body).digest())
        token = self.release_proof.set((etag.encode('ascii'), checksum))
        try:
            yield {'ChecksumSHA256': checksum.decode('ascii')}
        finally:
            self.release_proof.reset(token)


class Journal:
    def __init__(self, client, transport, *, bucket, account, recovery_writes=None):
        self.recovery_writes = recovery_writes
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
        recovery = set(record) == {'state', 'nonce', 'recovery', 'execution'}
        require((set(record) == {'state', 'nonce'} or
                 (recovery and record['state'] == 'active'
                  and re.fullmatch(r'op-recover-r[1-9][0-9]*-a[1-9][0-9]*', record['recovery'])
                  and re.fullmatch(r'r[1-9][0-9]*-a[1-9][0-9]*', record['execution'])))
                and record['state'] in ('active', 'idle')
                and re.fullmatch('[0-9a-f]{32}', record['nonce']), 'invalid destination lock')
        etag = answer.get('ETag')
        require(isinstance(etag, str) and len(etag) > 2, 'missing lock ETag')
        return record, etag

    @contextmanager
    def exclusive(self, *, recovery=None, execution=None, terminated=None, before_acquire=lambda: None):
        record, etag = self._lock()
        owner = {}
        if recovery is not None or execution is not None:
            require(isinstance(recovery, str) and isinstance(execution, str) and re.fullmatch(r'r[1-9][0-9]*-a[1-9][0-9]*', execution)
                    and re.fullmatch(r'op-recover-r[1-9][0-9]*-a[1-9][0-9]*', recovery),
                    'invalid HOM recovery lock owner')
            owner = {'recovery': recovery, 'execution': execution}
        if record is not None and record['state'] == 'active':
            require(owner and record.get('recovery') == recovery and record['execution'] != execution
                    and terminated is not None and terminated(record['execution']) is True,
                    'HOM destination lock is held')
        nonce = uuid.uuid4().hex
        active = {'state': 'active', 'nonce': nonce, **owner}
        condition = {'IfNoneMatch': '*'} if record is None else {'IfMatch': etag}
        before_acquire()
        self.client.put_object(Key=LOCK, Body=canonical(active), **self.scope, **condition)
        observed, etag = self._lock()
        require(observed == active, 'could not confirm lock acquisition')
        # A retry requires independent proof of termination and quiescence of the prior writer.
        # On an ambiguous transport error or process loss, retain the lock for reconciliation.
        def release():
            proof = self.recovery_writes.releasing(etag, nonce) if self.recovery_writes else nullcontext({})
            with proof as checksum:
                self.client.put_object(Key=LOCK, Body=canonical({'state': 'idle', 'nonce': nonce}),
                                       IfMatch=etag, **self.scope, **checksum)
        try:
            yield
        except PromotionHold:
            release()
            raise
        else:
            release()


def _document(response, name):
    return json.loads(response[name]) if response else None


def check_ledger_denies(policy, bucket, prefix):
    """Accept the explicit unconditional scope and exact conditions emitted by the HOM root."""
    target = f'arn:aws:s3:::{bucket}/{prefix}'
    actions = {}
    for statement in policy['Statement']:
        if (statement.get('Effect') != 'Deny' or statement.get('Principal') != '*'
                or set(statement) - {'Sid', 'Effect', 'Principal', 'Action', 'Resource', 'Condition'}):
            continue
        resources = statement.get('Resource', [])
        if isinstance(resources, str):
            resources = [resources]
        if not any(resource.endswith('*') and target.startswith(resource[:-1]) for resource in resources):
            continue
        denied = statement.get('Action', [])
        condition = canonical(statement.get('Condition', {}))
        actions.setdefault(condition, set()).update([denied] if isinstance(denied, str) else denied)
    missing = {'Null': {'s3:if-none-match': 'true'}}
    other = {'Null': {'s3:if-none-match': 'false'}, 'StringNotEquals': {'s3:if-none-match': '*'}}
    require(all('s3:PutObject' in actions.get(canonical(test), ()) for test in (missing, other))
            and {'s3:DeleteObject', 's3:DeleteObjectVersion'} <= actions.get(canonical({}), set()),
            'bucket controls do not protect the HOM retention ledger against overwrite and deletion')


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
    from retention import LEDGER_PREFIX, R3_PROFILE, ecr_rules, s3_rules
    profile = foundation.get('retention_profile')
    require(profile in (None, 'D59-v1', R3_PROFILE), 'unknown HOM retention profile')
    if profile:
        require(foundation.get('retention_ledger_prefix') == LEDGER_PREFIX,
                'HOM retention ledger namespace differs from reviewed foundation')
    lifecycle = optional(s3.get_bucket_lifecycle_configuration, 'NoSuchLifecycleConfiguration', **scope)
    rules = lifecycle['Rules'] if lifecycle else None
    if profile == R3_PROFILE:
        require(isinstance(rules, list) and all(isinstance(rule, dict) and isinstance(rule.get('ID'), str)
                for rule in rules) and canonical(sorted(rules, key=lambda rule: rule['ID'])) == canonical(s3_rules()),
                'unapproved HOM S3 lifecycle selectors')
    else:
        require(rules is None, 'unapproved HOM S3 lifecycle selectors')
    lock = optional(s3.get_object_lock_configuration, 'ObjectLockConfigurationNotFoundError', **scope)
    require(lock is None, 'HOM Object Lock must be disabled')
    policy_bytes = s3.get_bucket_policy(**scope)['Policy']
    observation = SimpleNamespace(versioning_status=lambda: versioning, policy_document=lambda: policy_bytes)
    require(gates_passed(check_records_bucket(observation, config.records.policy_deny_sids)) is True,
            'bucket create-once protection did not pass CL-09')
    policy = json.loads(policy_bytes)
    check_ledger_denies(policy, config.records.bucket, LEDGER_PREFIX)
    encryption = s3.get_bucket_encryption(**scope)['ServerSideEncryptionConfiguration']
    rules_aes = encryption.get('Rules', [])
    require(len(rules_aes) == 1
            and rules_aes[0].get('ApplyServerSideEncryptionByDefault') == {'SSEAlgorithm': 'AES256'}
            and rules_aes[0].get('BlockedEncryptionTypes') == {'EncryptionType': ['SSE-C']}
            and rules_aes[0].get('BucketKeyEnabled', False) is False,
            'HOM requires SSE-S3 encryption with SSE-C blocked and S3 Bucket Keys disabled')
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
        require(controls['encryption'] == {'encryptionType': 'AES256'}, 'HOM requires ECR AES256')
        if profile:
            require(repos[0].get('imageTagMutability') == 'IMMUTABLE_WITH_EXCLUSION'
                    and repos[0].get('imageTagMutabilityExclusionFilters') ==
                    [{'filterType': 'WILDCARD', 'filter': 'stable'}],
                    'HOM retention requires immutable tags and AES256')
        require(canonical_hash(controls) == foundation['repository_control_hashes'][artifact],
                'repository encryption or lifecycle differs from approved inventory')
