"""A synthetic DEV account behind ``botocore.stub.Stubber``, with no network and no real credential.

``World`` says what each read answers. ``attach`` puts a ``Stubber`` on every client of the tool and
feeds it just in time: a handler on ``provide-client-params`` (after the tool's guard, before the
Stubber's own handlers) computes the answer from the world and queues it with ``add_response`` or
``add_client_error``, with the call's parameters as the expected parameters. The Stubber validates
every answer against the service model of the pinned botocore, so the shapes are the real ones.
A connection-level failure is raised from that handler as the botocore exception itself.

Every answer carries ``PLANTED`` markers where a real one would carry request IDs, ``RoleId``,
``UserId`` and documents, so the tests can prove none of them reaches a file.
"""

import copy
import datetime
import json
import os
import pathlib
import tempfile
import urllib.parse
from unittest import mock

import botocore
import botocore.exceptions
from botocore.stub import Stubber

from tools.aws_dev_inventory import (ABSENT_REPOSITORY, ACCOUNT, BASE_TAGS, CONFORMANCE_BUCKET,
                                     CONFORMANCE_REPOSITORY, CONFORMANCE_UNVERSIONED_BUCKET,
                                     IMAGE_BASE_PREFIX, OIDC_PROVIDER_ARN, OPERATOR_ROLE, RECORDS_BUCKET, REGION,
                                     STATE_BUCKET, V2_BUCKETS)
from tools.aws_dev_inventory.session import Clients, Guard, open_session

ROOT = pathlib.Path(__file__).resolve().parents[3]
PLANTED = 'PLANTED-7f3a9c'
CREDENTIALS = ('AKIDSYNTHETICEXAMPLE', 'synthetic-secret-key', 'synthetic-session-token')
CALLER = f'arn:aws:iam::{ACCOUNT}:user/owner-synthetic'
WHEN = datetime.datetime(2026, 11, 5, 3, 0, 0, tzinfo=datetime.timezone.utc)


def make_checkout(base, name='checkout'):
    """A clean Git checkout (one commit) that holds a copy of the tool: what the supported recipe runs from."""
    import shutil
    import subprocess
    root = pathlib.Path(base) / name
    shutil.copytree(ROOT / 'tools' / 'aws_dev_inventory', root / 'tools' / 'aws_dev_inventory',
                    ignore=shutil.ignore_patterns('__pycache__', 'tests'))
    env = {'PATH': os.environ.get('PATH', '/usr/bin:/bin'), 'HOME': str(base), 'GIT_CONFIG_NOSYSTEM': '1'}
    for command in (['init', '-q'], ['add', 'tools'],
                    ['-c', 'user.name=t', '-c', 'user.email=t@example.invalid', 'commit', '-q', '-m', 'c']):
        subprocess.run(['git', '-C', str(root), *command], check=True, capture_output=True, env=env)
    return root


def fixture(relative):
    return json.loads((ROOT / relative).read_text(encoding='utf-8'))


def artifacts():
    return fixture('infra/catalog/artifacts.json')


def repositories():
    return [IMAGE_BASE_PREFIX + a for a in artifacts()] + [CONFORMANCE_REPOSITORY]


def _synthetic_rows():
    """The parameters of each row of the synthetic requirements table, account and region filled in.

    No document of the single role is versioned (CL-10 §4.6 and §4.7): the trust of the synthetic
    world is built from these rows, and the B1 inline takes its RecordsWrite resources from them;
    neither is read from a file.
    """
    def fill(value):
        if isinstance(value, str):
            return value.replace('{account}', ACCOUNT).replace('{region}', REGION)
        if isinstance(value, list):
            return [fill(item) for item in value]
        if isinstance(value, dict):
            return {key: fill(item) for key, item in value.items()}
        return value
    table = json.loads(SYNTHETIC_TABLE.read_text(encoding='utf-8'))
    return {row['id']: fill(row.get('params', {})) for row in table['rows']}


def b1_trust():
    """The trust of the single role, built from the trust rows of the synthetic table.

    One statement (T-R1-statement) with the action of T-R1, the federated principal of T-R2 and the
    conditions of T-R5 (audience T-R3, subject T-R4). Single values are written as text, the shape
    the owner wrote, and the Sid is the one the read-backs of 2026-11-07 and 2026-11-09 saw. The
    SHA-256 of its ``json.dumps(sort_keys=True, separators=(',', ':'))`` is the trust hash those
    read-backs published (``f8deca0f…``, #20 comment 6731211911).
    """
    rows = _synthetic_rows()
    (action,) = rows['T-R1']['actions']
    (provider,) = rows['T-R2']['values']
    conditions = {operator: {key: value for key, (value,) in body.items()}
                  for operator, body in rows['T-R5']['conditions'].items()}
    return {'Version': '2012-10-17', 'Statement': [{
        'Sid': 'GitHubActionsV2Branches', 'Effect': 'Allow', 'Principal': {rows['T-R2']['type']: provider},
        'Action': action, 'Condition': conditions}]}


B1_SIDS = ('RecordsBucket', 'RecordsRead', 'RecordsWrite', 'ImageBaseRepositories')


def b1_inline():
    """The inline the B1 applied on 2026-11-04: the four production statements it had.

    They are the statements of ``full_inline()`` with the Sids of ``B1_SIDS``, with RecordsWrite
    restricted to the three P-3 rows the amendment of 2026-11-04 gave (receipts, evidence, state):
    the B1 had no releases/, approvals/, layers, X-1 nor test class (``test_inventory``). Its SHA-256
    in the §4.10 canonical form is the historical one (``e1d7beea…``, #20 comment 6670863031).
    """
    rows = _synthetic_rows()
    b1_write = [rows[row]['resource'] for row in ('P-3-receipts', 'P-3-evidence', 'P-3-state')]
    statements = [s for s in full_inline()['Statement'] if s['Sid'] in B1_SIDS]
    for statement in statements:
        if statement['Sid'] == 'RecordsWrite':
            statement['Resource'] = [r for r in statement['Resource'] if r in b1_write]
    return {'Version': '2012-10-17', 'Statement': statements}


def full_inline(test_prefix='distroless-v2-ki11-test-'):
    """A synthetic inline with every class of the synthetic table (for the table tests).

    One statement per line of the CL-10 tables at fbf5c01 (§4.7 P-1 to P-4 and X-1, §4.8 TS-1 to
    TE-3), with the Sid, the actions and the resources of the line, in the order of the read-back of
    2026-11-09 (#20 comment 6731211911). With the default test prefix, the SHA-256 of its
    ``json.dumps(sort_keys=True, separators=(',', ':'))`` is the inline hash that read-back published
    (``0eaa5dbc…``). The real rows of the tool come in a KI-09 delta of their own.
    """
    s3, ecr = 'arn:aws:s3:::', f'arn:aws:ecr:us-east-1:{ACCOUNT}:repository/'
    records = s3 + RECORDS_BUCKET
    bucket_reads = ['s3:GetBucketPolicy', 's3:GetBucketVersioning', 's3:ListBucket', 's3:ListBucketVersions']
    image_reads = ['ecr:BatchGetImage', 'ecr:DescribeImages', 'ecr:DescribeRepositories']

    def statement(sid, actions, resources):
        return {'Sid': sid, 'Effect': 'Allow', 'Action': actions, 'Resource': resources}
    return {'Version': '2012-10-17', 'Statement': [
        statement('RecordsBucket', bucket_reads, [records]),
        statement('RecordsRead', ['s3:GetObject', 's3:GetObjectVersion'], [records + '/v2/*']),
        statement('RecordsWrite', ['s3:PutObject'], [records + f'/v2/DEV/{space}/*' for space in
                                                    ('receipts', 'evidence', 'state', 'releases', 'approvals')]),
        statement('ImageBaseRepositories', image_reads + ['ecr:PutImage'], [ecr + 'image-base-*']),
        statement('ImageBasePublishLayers', ['ecr:BatchCheckLayerAvailability', 'ecr:CompleteLayerUpload',
                                             'ecr:InitiateLayerUpload', 'ecr:UploadLayerPart'], [ecr + 'image-base-*']),
        statement('SignVerifyReadLayers', ['ecr:GetDownloadUrlForLayer'], [ecr + 'image-base-*']),
        statement('SignVerifyAuthToken', ['ecr:GetAuthorizationToken'], ['*']),
        statement('ConformanceTestBuckets', bucket_reads, [s3 + CONFORMANCE_BUCKET, s3 + CONFORMANCE_UNVERSIONED_BUCKET]),
        statement('ConformanceTestObjects',
                  ['s3:DeleteObject', 's3:DeleteObjectVersion', 's3:GetObject', 's3:GetObjectVersion', 's3:PutObject'],
                  [s3 + CONFORMANCE_BUCKET + '/runs/*', s3 + CONFORMANCE_UNVERSIONED_BUCKET + '/runs/*']),
        statement('Ki10ConformanceRead', image_reads, [ecr + CONFORMANCE_REPOSITORY, ecr + ABSENT_REPOSITORY]),
        statement('Ki10ConformanceWrite', ['ecr:BatchCheckLayerAvailability', 'ecr:BatchDeleteImage',
                                           'ecr:CompleteLayerUpload', 'ecr:InitiateLayerUpload', 'ecr:PutImage',
                                           'ecr:UploadLayerPart'], [ecr + CONFORMANCE_REPOSITORY]),
        statement('Ki11TestRepositories', ['ecr:BatchCheckLayerAvailability', 'ecr:BatchDeleteImage', 'ecr:BatchGetImage',
                                           'ecr:CompleteLayerUpload', 'ecr:CreateRepository', 'ecr:DeleteRepository',
                                           'ecr:DescribeImages', 'ecr:DescribeRepositories', 'ecr:InitiateLayerUpload',
                                           'ecr:PutImage', 'ecr:UploadLayerPart'], [ecr + test_prefix + '*']),
    ]}


def encode(document):
    return urllib.parse.quote(json.dumps(document))


class Answer(Exception):
    """Raised by a world rule to answer with an error code (a ClientError) instead of a response."""

    def __init__(self, code, status=400):
        super().__init__(code)
        self.code = code
        self.status = status


def role_record(name, trust, *, path='/', max_session=3600, boundary=False):
    role = {'Path': path, 'RoleName': name, 'RoleId': f'AROA{PLANTED}', 'Arn': f'arn:aws:iam::{ACCOUNT}:role{path}{name}',
            'CreateDate': WHEN, 'AssumeRolePolicyDocument': encode(trust), 'MaxSessionDuration': max_session}
    if boundary:
        role['PermissionsBoundary'] = {'PermissionsBoundaryType': 'Policy',
                                       'PermissionsBoundaryArn': f'arn:aws:iam::{ACCOUNT}:policy/boundary'}
    return role


class World:
    """The state of the synthetic account. Tests change it, also between the two rounds."""

    def __init__(self, applied=False):
        self.account = ACCOUNT
        self.caller_arn = CALLER
        self.calls = []
        self.identity_calls = 0
        self.round_hooks = {}
        self.faults = []        # (client, operation, predicate, list of Answer or exception), consumed in order
        self.page_size = 2
        self.v1_alive = set()
        self.third_party = set()
        self.roles = {OPERATOR_ROLE: {'trust': b1_trust(), 'inline': {OPERATOR_ROLE: b1_inline()}, 'attached': [],
                                      'path': '/', 'max_session': 3600, 'boundary': False}}
        self.extra_listed_roles = {}  # name -> trust (roles only in ListRoles, e.g. other GitHub roles)
        self.policies = set()
        self.oidc_audiences = ['sts.amazonaws.com']
        self.oidc_present = True
        self.replication_rules = []
        self.pull_through = []
        self.templates = []
        self.registry_policy = None
        self.account_pab = {'BlockPublicAcls': True, 'IgnorePublicAcls': True, 'BlockPublicPolicy': True,
                            'RestrictPublicBuckets': True}
        self.trails = [{'Name': 'management', 'TrailARN': f'arn:aws:cloudtrail:us-east-1:{ACCOUNT}:trail/management',
                        'HomeRegion': 'us-east-1', 'IsMultiRegionTrail': True}]
        self.event_data_stores = [{'EventDataStoreArn': f'arn:aws:cloudtrail:us-east-1:{ACCOUNT}:eventdatastore/eds-{n}',
                                   'Name': f'eds-{n}'} for n in range(3)]
        self.glue_present = False
        self.athena_present = False
        self.buckets = {}
        self.repositories = {}
        self.state_versions = []
        if applied:
            self.apply()

    # The foundation as CL-10 §3 describes it, after the apply.
    def apply(self):
        roots = {STATE_BUCKET: 'infra/bootstrap'}
        purpose = {STATE_BUCKET: 'terraform-state', RECORDS_BUCKET: 'records', CONFORMANCE_BUCKET: 'conformance',
                   CONFORMANCE_UNVERSIONED_BUCKET: 'conformance-unversioned'}
        policy = {STATE_BUCKET: 'infra/bootstrap/tests/expected/state-bucket-policy.json',
                  RECORDS_BUCKET: 'infra/dev/tests/expected/records-bucket-policy.json',
                  CONFORMANCE_BUCKET: 'infra/dev/tests/expected/conformance-bucket-policy.json',
                  CONFORMANCE_UNVERSIONED_BUCKET: 'infra/dev/tests/expected/conformance-unversioned-bucket-policy.json'}
        rule_a = {'ID': 'expire-after-1-day', 'Status': 'Enabled', 'Filter': {}, 'Expiration': {'Days': 1},
                  'NoncurrentVersionExpiration': {'NoncurrentDays': 1},
                  'AbortIncompleteMultipartUpload': {'DaysAfterInitiation': 1}}
        rule_b = {'ID': 'remove-expired-delete-markers', 'Status': 'Enabled', 'Filter': {},
                  'Expiration': {'ExpiredObjectDeleteMarker': True}}
        rule_a2 = {k: v for k, v in rule_a.items() if k != 'NoncurrentVersionExpiration'}
        lifecycle = {STATE_BUCKET: None, RECORDS_BUCKET: None, CONFORMANCE_BUCKET: [rule_a, rule_b],
                     CONFORMANCE_UNVERSIONED_BUCKET: [rule_a2]}
        for bucket in V2_BUCKETS:
            self.buckets[bucket] = {
                'region': 'us-east-1',
                'versioning': {} if bucket == CONFORMANCE_UNVERSIONED_BUCKET else {'Status': 'Enabled'},
                'ownership': [{'ObjectOwnership': 'BucketOwnerEnforced'}],
                'pab': dict(self.account_pab),
                'encryption': [{'ApplyServerSideEncryptionByDefault': {'SSEAlgorithm': 'AES256'}, 'BucketKeyEnabled': False,
                                'BlockedEncryptionTypes': {'EncryptionType': ['SSE-C']}}],
                'policy': json.dumps(fixture(policy[bucket])),
                'lifecycle': copy.deepcopy(lifecycle[bucket]),
                'object_lock': None,
                'tags': dict(BASE_TAGS, Root=roots.get(bucket, 'infra/dev'), Purpose=purpose[bucket]),
            }
        image_base = (ROOT / 'infra/dev/policies/ecr-lifecycle-image-base.json').read_text(encoding='utf-8')
        conformance = (ROOT / 'infra/dev/policies/ecr-lifecycle-conformance.json').read_text(encoding='utf-8')
        for name in repositories():
            tags = dict(BASE_TAGS, Root='infra/dev')
            if name == CONFORMANCE_REPOSITORY:
                tags['Purpose'] = 'conformance'
            else:
                tags.update(Purpose='image-base', Artifact=name[len(IMAGE_BASE_PREFIX):])
            self.repositories[name] = {
                'imageTagMutability': 'IMMUTABLE_WITH_EXCLUSION',
                'imageTagMutabilityExclusionFilters': [{'filterType': 'WILDCARD', 'filter': 'stable'}],
                'imageScanningConfiguration': {'scanOnPush': True},
                'encryptionConfiguration': {'encryptionType': 'AES256'},
                'lifecycle': conformance if name == CONFORMANCE_REPOSITORY else image_base,
                'policy': None, 'tags': tags,
            }
        self.state_versions = [
            {'Key': 'bootstrap/terraform.tfstate', 'IsLatest': True, 'VersionId': f'v-{PLANTED}-1'},
            {'Key': 'bootstrap/terraform.tfstate', 'IsLatest': False, 'VersionId': 'v-0'},
            {'Key': 'dev/terraform.tfstate', 'IsLatest': True, 'VersionId': 'v-2'},
        ]
        return self

    # ------------------------------------------------------------------------------------------
    def fault(self, client, operation, *outcomes, when=lambda params: True):
        self.faults.append([client, operation, when, list(outcomes)])

    def _fault_for(self, client, operation, params):
        for entry in self.faults:
            if entry[0] == client and entry[1] == operation and entry[2](params) and entry[3]:
                return entry[3].pop(0)
        return None

    def respond(self, client, operation, params):
        self.calls.append((client, operation, copy.deepcopy(params)))
        if operation == 'GetCallerIdentity':
            self.identity_calls += 1
            hook = self.round_hooks.get(self.identity_calls)
            if hook is not None:
                hook(self)
        fault = self._fault_for(client, operation, params)
        if isinstance(fault, BaseException):
            raise fault
        if fault is not None:
            return fault
        return getattr(self, f'_{client.replace("-", "_")}_{operation}')(params)

    # STS -------------------------------------------------------------------------------------
    def _sts_GetCallerIdentity(self, params):
        return {'UserId': f'AIDA{PLANTED}', 'Account': self.account, 'Arn': self.caller_arn}

    # S3 --------------------------------------------------------------------------------------
    def _bucket(self, params):
        bucket = self.buckets.get(params['Bucket'])
        if bucket is None:
            raise Answer('NoSuchBucket', 404)
        return bucket

    def _s3_HeadBucket(self, params):
        name = params['Bucket']
        if name in self.third_party:
            raise Answer('403', 403)
        if name in self.buckets or name in self.v1_alive:
            return {'BucketRegion': 'us-east-1'}
        raise Answer('404', 404)

    _s3_us_east_2_HeadBucket = _s3_HeadBucket

    def _s3_ListBuckets(self, params):
        names = sorted(set(self.buckets) | self.v1_alive) + ['unrelated-bucket']
        return {'Buckets': [{'Name': n, 'CreationDate': WHEN} for n in names],
                'Owner': {'ID': f'owner-{PLANTED}', 'DisplayName': 'owner'}}

    def _s3_GetBucketVersioning(self, params):
        return dict(self._bucket(params)['versioning'])

    def _s3_GetBucketOwnershipControls(self, params):
        return {'OwnershipControls': {'Rules': self._bucket(params)['ownership']}}

    def _s3_GetPublicAccessBlock(self, params):
        return {'PublicAccessBlockConfiguration': self._bucket(params)['pab']}

    def _s3_GetBucketEncryption(self, params):
        return {'ServerSideEncryptionConfiguration': {'Rules': self._bucket(params)['encryption']}}

    def _s3_GetBucketPolicy(self, params):
        policy = self._bucket(params)['policy']
        if policy is None:
            raise Answer('NoSuchBucketPolicy', 404)
        return {'Policy': policy}

    def _s3_GetBucketLifecycleConfiguration(self, params):
        rules = self._bucket(params)['lifecycle']
        if rules is None:
            raise Answer('NoSuchLifecycleConfiguration', 404)
        return {'Rules': rules}

    def _s3_GetObjectLockConfiguration(self, params):
        lock = self._bucket(params)['object_lock']
        if lock is None:
            raise Answer('ObjectLockConfigurationNotFoundError', 404)
        return {'ObjectLockConfiguration': lock}

    def _s3_GetBucketTagging(self, params):
        return {'TagSet': [{'Key': k, 'Value': v} for k, v in self._bucket(params)['tags'].items()]}

    def _s3_ListObjectVersions(self, params):
        self._bucket(params)
        versions = [dict(v, ETag='"etag"', Size=10, LastModified=WHEN, Owner={'ID': f'owner-{PLANTED}'})
                    for v in self.state_versions]
        return {'Versions': versions, 'DeleteMarkers': [], 'IsTruncated': False, 'Name': params['Bucket']}

    # S3 Control ------------------------------------------------------------------------------
    def _s3control_GetPublicAccessBlock(self, params):
        if self.account_pab is None:
            raise Answer('NoSuchPublicAccessBlockConfiguration', 404)
        return {'PublicAccessBlockConfiguration': self.account_pab}

    # ECR -------------------------------------------------------------------------------------
    def _repo(self, name):
        repo = self.repositories.get(name) or {
            'imageTagMutability': 'MUTABLE', 'imageTagMutabilityExclusionFilters': [],
            'imageScanningConfiguration': {'scanOnPush': False}, 'encryptionConfiguration': {'encryptionType': 'AES256'}}
        record = {'repositoryArn': f'arn:aws:ecr:us-east-1:{ACCOUNT}:repository/{name}', 'registryId': ACCOUNT,
                  'repositoryName': name, 'repositoryUri': f'{ACCOUNT}.dkr.ecr.us-east-1.amazonaws.com/{name}',
                  'createdAt': WHEN, 'imageTagMutability': repo['imageTagMutability'],
                  'imageScanningConfiguration': repo['imageScanningConfiguration'],
                  'encryptionConfiguration': repo['encryptionConfiguration']}
        if repo['imageTagMutabilityExclusionFilters']:
            record['imageTagMutabilityExclusionFilters'] = repo['imageTagMutabilityExclusionFilters']
        return record

    def _page(self, items, token):
        start = int(token[len('page-'):]) if token else 0
        page = items[start:start + self.page_size]
        following = start + self.page_size
        return page, (f'page-{following:04d}' if following < len(items) else None)

    def _ecr_DescribeRepositories(self, params):
        names = params.get('repositoryNames')
        if names:
            if any(name not in self.repositories for name in names):
                raise Answer('RepositoryNotFoundException', 400)
            return {'repositories': [self._repo(n) for n in names]}
        page, following = self._page(sorted(self.repositories) + ['unrelated-repository'], params.get('nextToken'))
        response = {'repositories': [self._repo(n) for n in page]}
        if following:
            response['nextToken'] = following
        return response

    def _ecr_GetRegistryScanningConfiguration(self, params):
        return {'registryId': ACCOUNT, 'scanningConfiguration': {'scanType': 'BASIC', 'rules': []}}

    def _ecr_GetRegistryPolicy(self, params):
        if self.registry_policy is None:
            raise Answer('RegistryPolicyNotFoundException', 400)
        return {'registryId': ACCOUNT, 'policyText': self.registry_policy}

    def _ecr_DescribeRegistry(self, params):
        return {'registryId': ACCOUNT, 'replicationConfiguration': {'rules': self.replication_rules}}

    def _ecr_DescribePullThroughCacheRules(self, params):
        return {'pullThroughCacheRules': self.pull_through}

    def _ecr_DescribeRepositoryCreationTemplates(self, params):
        return {'registryId': ACCOUNT, 'repositoryCreationTemplates': self.templates}

    def _ecr_GetLifecyclePolicy(self, params):
        repo = self.repositories.get(params['repositoryName'])
        if repo is None:
            raise Answer('RepositoryNotFoundException', 400)
        if repo['lifecycle'] is None:
            raise Answer('LifecyclePolicyNotFoundException', 400)
        return {'registryId': ACCOUNT, 'repositoryName': params['repositoryName'],
                'lifecyclePolicyText': repo['lifecycle'], 'lastEvaluatedAt': WHEN}

    def _ecr_GetRepositoryPolicy(self, params):
        repo = self.repositories.get(params['repositoryName'])
        if repo is None:
            raise Answer('RepositoryNotFoundException', 400)
        if repo['policy'] is None:
            raise Answer('RepositoryPolicyNotFoundException', 400)
        return {'registryId': ACCOUNT, 'repositoryName': params['repositoryName'], 'policyText': repo['policy']}

    def _ecr_ListTagsForResource(self, params):
        name = params['resourceArn'].rsplit('/', 1)[-1]
        repo = self.repositories.get(name)
        if repo is None:
            raise Answer('RepositoryNotFoundException', 400)
        return {'tags': [{'Key': k, 'Value': v} for k, v in repo['tags'].items()]}

    # IAM -------------------------------------------------------------------------------------
    def _role(self, name):
        role = self.roles.get(name)
        if role is None:
            raise Answer('NoSuchEntity', 404)
        return role

    def _iam_GetRole(self, params):
        name = params['RoleName']
        if name in self.extra_listed_roles:
            return {'Role': role_record(name, self.extra_listed_roles[name])}
        role = self._role(name)
        return {'Role': role_record(name, role['trust'], path=role['path'], max_session=role['max_session'],
                                    boundary=role['boundary'])}

    def _iam_ListRolePolicies(self, params):
        if params['RoleName'] in self.extra_listed_roles:
            return {'PolicyNames': [], 'IsTruncated': False}
        return {'PolicyNames': sorted(self._role(params['RoleName'])['inline']), 'IsTruncated': False}

    def _iam_GetRolePolicy(self, params):
        role = self._role(params['RoleName'])
        if params['PolicyName'] not in role['inline']:
            raise Answer('NoSuchEntity', 404)
        return {'RoleName': params['RoleName'], 'PolicyName': params['PolicyName'],
                'PolicyDocument': encode(role['inline'][params['PolicyName']])}

    def _iam_ListAttachedRolePolicies(self, params):
        if params['RoleName'] in self.extra_listed_roles:
            return {'AttachedPolicies': [], 'IsTruncated': False}
        return {'AttachedPolicies': self._role(params['RoleName'])['attached'], 'IsTruncated': False}

    def _iam_GetPolicy(self, params):
        if params['PolicyArn'] not in self.policies:
            raise Answer('NoSuchEntity', 404)
        return {'Policy': {'PolicyName': 'p', 'Arn': params['PolicyArn'], 'PolicyId': f'ANPA{PLANTED}'}}

    def _iam_ListRoles(self, params):
        records = [role_record(n, r['trust'], path=r['path'], max_session=r['max_session'])
                   for n, r in sorted(self.roles.items())]
        records += [role_record(n, t) for n, t in sorted(self.extra_listed_roles.items())]
        records.append(role_record('unrelated-service-role',
                                   {'Version': '2012-10-17', 'Statement': [{'Effect': 'Allow', 'Action': 'sts:AssumeRole',
                                                                             'Principal': {'Service': 'ec2.amazonaws.com'}}]}))
        page, following = self._page(records, params.get('Marker'))
        response = {'Roles': page, 'IsTruncated': following is not None}
        if following is not None:
            response['Marker'] = following
        return response

    def _iam_ListOpenIDConnectProviders(self, params):
        return {'OpenIDConnectProviderList': [{'Arn': OIDC_PROVIDER_ARN}] if self.oidc_present else []}

    def _iam_GetOpenIDConnectProvider(self, params):
        if not self.oidc_present:
            raise Answer('NoSuchEntity', 404)
        return {'Url': 'token.actions.githubusercontent.com', 'ClientIDList': self.oidc_audiences,
                'ThumbprintList': ['a' * 40], 'CreateDate': WHEN}

    def _iam_GetUser(self, params):
        return {'User': {'Path': '/', 'UserName': params['UserName'], 'UserId': f'AIDA{PLANTED}',
                         'Arn': f'arn:aws:iam::{ACCOUNT}:user/{params["UserName"]}', 'CreateDate': WHEN}}

    def _iam_ListAttachedUserPolicies(self, params):
        return {'AttachedPolicies': [], 'IsTruncated': False}

    def _iam_ListUserPolicies(self, params):
        return {'PolicyNames': [], 'IsTruncated': False}

    # CloudTrail, Glue, Athena ----------------------------------------------------------------
    def _cloudtrail_DescribeTrails(self, params):
        return {'trailList': self.trails}

    def _cloudtrail_ListEventDataStores(self, params):
        page, following = self._page(self.event_data_stores, params.get('NextToken'))
        response = {'EventDataStores': page}
        if following:
            response['NextToken'] = following
        return response

    def _cloudtrail_GetEventSelectors(self, params):
        return {'TrailARN': params['TrailName'],
                'EventSelectors': [{'ReadWriteType': 'All', 'IncludeManagementEvents': True}]}

    def _glue_GetDatabase(self, params):
        if not self.glue_present:
            raise Answer('EntityNotFoundException', 400)
        return {'Database': {'Name': params['Name']}}

    def _athena_GetWorkGroup(self, params):
        if not self.athena_present:
            raise Answer('InvalidRequestException', 400)
        return {'WorkGroup': {'Name': params['WorkGroup']}}


def install(client, key, world):
    """A Stubber on ``client``, fed just in time from ``world`` (after the tool's guard)."""
    stubber = Stubber(client)

    def feed(event_name, params, model, **_):
        try:
            response = world.respond(key, model.name, params)
        except KeyError:
            return  # a required parameter is missing: botocore's own validation answers
        except Answer as answer:
            stubber.add_client_error(botocore.xform_name(model.name), service_error_code=answer.code,
                                     service_message='synthetic', http_status_code=answer.status,
                                     expected_params=params, response_meta={'RequestId': f'REQ-{PLANTED}'})
            return
        response = dict(response, ResponseMetadata={'RequestId': f'REQ-{PLANTED}', 'HTTPStatusCode': 200})
        stubber.add_response(botocore.xform_name(model.name), response, expected_params=params)

    client.meta.events.register('provide-client-params', feed)
    stubber.activate()
    return stubber


def attach(clients, world, keys=None):
    """A Stubber on each client of ``clients``. Returns {key: stubber}."""
    from tools.aws_dev_inventory.session import CLIENTS
    return {key: install(clients.get(key), key, world) for key in (keys or CLIENTS)}


class _SessionWithWorld:
    """A boto3 session whose every new client gets the world's Stubber (used through ``main``)."""

    def __init__(self, session, world):
        self._session = session
        self._world = world

    def client(self, service, region_name=None, config=None):
        client = self._session.client(service, region_name=region_name, config=config)
        key = ('s3-us-east-2' if region_name == 'us-east-2' else 's3') if service == 's3' else service
        install(client, key, self._world)
        return client


class Sandbox:
    """Explicit synthetic credentials, empty config files, and no process environment."""

    def __init__(self, test):
        directory = tempfile.TemporaryDirectory()
        test.addCleanup(directory.cleanup)
        self.dir = pathlib.Path(directory.name)
        (self.dir / 'config').write_text('')
        (self.dir / 'credentials').write_text('')
        patcher = mock.patch.dict(os.environ, {}, clear=True)
        patcher.start()
        test.addCleanup(patcher.stop)

    def files(self):
        return (self.dir / 'config', self.dir / 'credentials')

    def clients(self, allowed, world):
        guard = Guard(allowed)
        session = open_session(guard, credentials=CREDENTIALS, files=self.files())
        clients = Clients(session, guard)
        attach(clients, world)
        return clients, guard

    def session_factory(self, world, captured=None):
        def factory(guard, profile):
            if captured is not None:
                captured['guard'] = guard
                captured['profile'] = profile
            return _SessionWithWorld(open_session(guard, credentials=CREDENTIALS, files=self.files()), world)
        return factory


class Clock:
    """A deterministic UTC clock: one tick per call."""

    def __init__(self):
        self.ticks = 0

    def __call__(self):
        self.ticks += 1
        minutes, seconds = divmod(self.ticks, 60)
        return f'2026-11-05T04:{minutes:02d}:{seconds:02d}.000000Z'


SYNTHETIC_TABLE = pathlib.Path(__file__).resolve().parent / 'data' / 'synthetic_requirements.json'


def run_phase(test, phase, world, *, synthetic=False, **options):
    """One phase against ``world``; returns (outcome, {line id: LineResult}, guard)."""
    from tools.aws_dev_inventory import phases, requirements
    from tools.aws_dev_inventory.reading import Executor
    sandbox = Sandbox(test)
    clients, guard = sandbox.clients(phases.ALLOWED[phase], world)
    table, _ = requirements.load(SYNTHETIC_TABLE if synthetic else requirements.TABLE_PATH)
    clock = Clock()
    outcome = phases.run(phase, Executor(clients, clock), phases.Options(expected_arn=options.pop('expected_arn', CALLER),
                                                                         **options),
                         table, phases.RepositoryFiles(ROOT), clock)
    return outcome, {line.id: line for line in outcome.lines}, guard
