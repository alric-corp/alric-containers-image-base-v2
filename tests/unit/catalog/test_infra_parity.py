"""Offline parity of infra/ with the catalog and with CL-10 (CO-06, PY-01 to PY-29).

Standard library and the package only. The module reads files under infra/ and the
requirement tables of the single role in CL-10 sections 4.7 and 4.8; it never runs
Terraform, opens a connection, reads a credential, uses the current date or skips a
test. Every expected bucket policy and lifecycle document below is a literal
transcription of CL-10 sections 4 and 10, independent of the fixture files and of the
HCL locals they check. No document of the single role exists in the repository: its
requirements are the CL-10 table, transcribed below as REQUIREMENT_TABLE and checked
against the contract text and against the rules of CL-10 sections 4.7 to 4.9. Each test
name starts with its PY identifier; tests without one are additions.
"""
import copy
import hashlib
import importlib.util
import io
import json
import re
import shutil
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from distroless_factory.catalog.units import canonical_units, catalog_artifacts
from distroless_factory.lifecycle.identity import BuildTag, OperationId
from distroless_factory.lifecycle.model import Environment, EvidenceKind

ROOT = Path(__file__).resolve().parents[3]
INFRA = ROOT / 'infra'
CL10 = ROOT / 'docs' / 'engineering' / 'contrato-ambiente-aws-cl-10.md'
DEV_EXPECTED = INFRA / 'dev' / 'tests' / 'expected'
WORKING_DIRECTORIES = frozenset({'.terraform', '__pycache__'})

# The legacy corporate role name may not be written in the public tree, so the guard compares
# SHA-256 digests of the folded token with every window of the folded text.
# shortcut: exact-length windows over lowercase text, enough for names; use a token index if the list grows.
LEGACY_NAME_DIGESTS = (
    (5, 'bf5a35ba6c611a151e1fb85ed3e71908d9ce303d83848b662228dcad8e4c46f6'),
    (38, 'e6cdf83fa5adc93b5f38b2674213a2d56fe688868604f0f98ae777855e1d518f'),
    (38, '8c300d1ef7377738b95a09ba0b41cafc8d2be32a12fc42f1220352457a72808a'),
)


def legacy_name_in(text, digests=LEGACY_NAME_DIGESTS):
    folded = text.lower()
    return any(
        hashlib.sha256(folded[start:start + length].encode('utf-8')).hexdigest() == digest
        for length, digest in digests
        for start in range(len(folded) - length + 1)
    )

ACCOUNT = '712107929769'
STATE_ARN = 'arn:aws:s3:::712107929769-distroless-v2-tfstate'
RECORDS_ARN = 'arn:aws:s3:::712107929769-distroless-v2-records-dev'
CONFORMANCE_ARN = 'arn:aws:s3:::712107929769-distroless-v2-conformance-dev'
UNVERSIONED_ARN = 'arn:aws:s3:::712107929769-distroless-v2-conformance-unversioned-dev'
REPOSITORY_ARN = 'arn:aws:ecr:us-east-1:712107929769:repository/'
PROVIDER = 'registry.terraform.io/hashicorp/aws'


def _unique_keys(pairs):
    keys = [key for key, _ in pairs]
    if len(keys) != len(set(keys)):
        raise ValueError(f'duplicated JSON key among {keys}')
    return dict(pairs)


def load_json(path):
    return json.loads(Path(path).read_text(encoding='utf-8'), object_pairs_hook=_unique_keys)


def infra_files(suffix=''):
    """Files of the deliverable under infra/, without Terraform or Python working directories."""
    for path in sorted(INFRA.rglob('*')):
        if path.is_file() and not WORKING_DIRECTORIES & set(path.relative_to(INFRA).parts) \
                and path.name.endswith(suffix):
            yield path


def iam_matches(pattern, value):
    """IAM resource matching: '*' spans any sequence, including '/', and '?' one character (F3)."""
    regex = ''.join('.*' if char == '*' else '.' if char == '?' else re.escape(char) for char in pattern)
    return re.fullmatch(regex, value, re.DOTALL) is not None


def covered(patterns, value):
    return any(iam_matches(pattern, value) for pattern in patterns)


def ecr_tag_matches(pattern, tag):
    """ECR tagPatternList matching: '*' matches zero or more characters."""
    return re.fullmatch(''.join('.*' if char == '*' else re.escape(char) for char in pattern), tag) is not None


def hcl_code(text):
    """HCL text without comments; string literals are kept as they are."""
    code, index = [], 0
    while index < len(text):
        char = text[index]
        if char == '"':
            end = index + 1
            while end < len(text) and text[end] != '"':
                end += 2 if text[end] == '\\' else 1
            code.append(text[index:end + 1])
            index = end + 1
        elif char == '#' or text.startswith('//', index):
            end = text.find('\n', index)
            index = len(text) if end < 0 else end
        elif text.startswith('/*', index):
            end = text.find('*/', index + 2)
            index = len(text) if end < 0 else end + 2
        else:
            code.append(char)
            index += 1
    return ''.join(code)


def top_level_blocks(code):
    """(header, body) of each top-level block of comment-free HCL code."""
    blocks, depth, header_start, body_start, index = [], 0, 0, 0, 0
    while index < len(code):
        char = code[index]
        if char == '"':
            end = index + 1
            while end < len(code) and code[end] != '"':
                end += 2 if code[end] == '\\' else 1
            index = end + 1
            continue
        if char == '{':
            if depth == 0:
                header, body_start = code[header_start:index].strip(), index + 1
            depth += 1
        elif char == '}':
            depth -= 1
            if depth == 0:
                blocks.append((header, code[body_start:index]))
                header_start = index + 1
        index += 1
    return blocks


def object_arns(bucket_arn, keys, run=None):
    prefix = f'{bucket_arn}/runs/{run}/' if run else f'{bucket_arn}/'
    return [prefix + key for key in keys]


def statement(document, sid):
    matches = [item for item in document['Statement'] if item.get('Sid') == sid]
    if len(matches) != 1:
        raise AssertionError(f'{sid} appears {len(matches)} time(s)')
    return matches[0]


# Logical keys of the integrated adapters (CL-06 receipts and evidence, CL-07 states).
OPERATIONS = (OperationId.parse('op-promote-r200-a1'), OperationId.parse('op-recover-r18765432101-a12'))


def receipt_keys(environment):
    return [f'v2/{environment.value}/receipts/{unit.unit_id}/{operation}.json'
            for unit in canonical_units() for operation in OPERATIONS]


def evidence_keys(environment):
    return [f'v2/{environment.value}/evidence/{unit.unit_id}/{operation}/{kind.value}.json'
            for unit in canonical_units() for operation in OPERATIONS for kind in EvidenceKind]


def state_keys(environment):
    return [f'v2/{environment.value}/state/{artifact}.json' for artifact in catalog_artifacts()]


def record_keys(environment):
    return receipt_keys(environment) + evidence_keys(environment)


ALL_RECORD_KEYS = [key for environment in Environment for key in record_keys(environment)]
ALL_STATE_KEYS = [key for environment in Environment for key in state_keys(environment)]
RUNS = ('w20261024t1200z-kiro', 'ki08/r1-a1')


# --- Literal transcription of CL-10 sections 4.2 to 4.8 -------------------------------

def _deny(sid, actions, resources, condition=None):
    item = {'Sid': sid, 'Effect': 'Deny', 'Principal': '*', 'Action': actions, 'Resource': resources}
    if condition is not None:
        item['Condition'] = condition
    return item


def _tls(arn):
    return _deny('DenyInsecureTransport', ['s3:*'], [arn, arn + '/*'], {'Bool': {'aws:SecureTransport': 'false'}})


WITHOUT_HEADER = {'Null': {'s3:if-none-match': 'true'}}
OTHER_VALUE = {'Null': {'s3:if-none-match': 'false'}, 'StringNotEquals': {'s3:if-none-match': '*'}}

STATE_BUCKET_POLICY = {'Version': '2012-10-17', 'Statement': [
    _tls(STATE_ARN),
    _deny('DenyVersioningChange', ['s3:PutBucketVersioning'], [STATE_ARN]),
    _deny('DenyLifecycleConfiguration', ['s3:PutLifecycleConfiguration'], [STATE_ARN]),
]}

# The create-once Deny statements cover every immutable record space: receipts, evidence and,
# since CL-12 (recorte DEV), releases and approvals. States (v2/*/state/*) stay mutable and are
# deliberately absent. The write grant of the single role over the same spaces is row P-3 of
# the CL-10 requirement table (REQUIREMENT_TABLE below), not a document of this root.
RECORD_WRITE_RESOURCES = [RECORDS_ARN + '/v2/*/receipts/*', RECORDS_ARN + '/v2/*/evidence/*',
                          RECORDS_ARN + '/v2/*/releases/*', RECORDS_ARN + '/v2/*/approvals/*']
RECORDS_BUCKET_POLICY = {'Version': '2012-10-17', 'Statement': [
    _tls(RECORDS_ARN),
    _deny('DenyUnconditionalRecordWrite', ['s3:PutObject'], RECORD_WRITE_RESOURCES, WITHOUT_HEADER),
    _deny('DenyRecordWriteWithOtherCondition', ['s3:PutObject'], RECORD_WRITE_RESOURCES, OTHER_VALUE),
    _deny('DenyRecordDeletion', ['s3:DeleteObject', 's3:DeleteObjectVersion'], [RECORDS_ARN + '/v2/*']),
    _deny('DenyVersioningChange', ['s3:PutBucketVersioning'], [RECORDS_ARN]),
    _deny('DenyLifecycleConfiguration', ['s3:PutLifecycleConfiguration'], [RECORDS_ARN]),
]}


def _conformance_bucket_policy(arn):
    protected = [arn + '/runs/*/v2/*/receipts/*', arn + '/runs/*/v2/*/evidence/*']
    return {'Version': '2012-10-17', 'Statement': [
        _tls(arn),
        _deny('DenyUnconditionalRecordWrite', ['s3:PutObject'], protected, WITHOUT_HEADER),
        _deny('DenyRecordWriteWithOtherCondition', ['s3:PutObject'], protected, OTHER_VALUE),
        _deny('DenyVersioningChange', ['s3:PutBucketVersioning'], [arn]),
    ]}


HOM_RECORDS_ARN = 'arn:aws:s3:::248908662184-distroless-v2-records-hom'
HOM_CONFORMANCE_ARN = 'arn:aws:s3:::248908662184-distroless-v2-conformance-hom'
HOM_UNVERSIONED_ARN = 'arn:aws:s3:::248908662184-distroless-v2-conformance-unversioned-hom'
HOM_LOCK_ARN = HOM_RECORDS_ARN + '/v2/HOM/state/promotion-lock.json'
HOM_RECORD_WRITE_RESOURCES = [
    HOM_RECORDS_ARN + '/v2/HOM/receipts/*',
    HOM_RECORDS_ARN + '/v2/HOM/evidence/*',
    HOM_RECORDS_ARN + '/v2/HOM/releases/*',
    HOM_RECORDS_ARN + '/v2/HOM/approvals/*',
    HOM_RECORDS_ARN + '/v2/HOM/evidence/copy-plans/*',
]
HOM_RECORDS_BUCKET_POLICY = {'Version': '2012-10-17', 'Statement': [
    _tls(HOM_RECORDS_ARN),
    _deny('DenyUnconditionalRecordWrite', ['s3:PutObject'], HOM_RECORD_WRITE_RESOURCES, WITHOUT_HEADER),
    _deny('DenyRecordWriteWithOtherCondition', ['s3:PutObject'], HOM_RECORD_WRITE_RESOURCES, OTHER_VALUE),
    _deny('DenyUnconditionalPromotionLockWrite', ['s3:PutObject'], [HOM_LOCK_ARN], {
        'Null': {'s3:if-none-match': 'true', 's3:if-match': 'true'},
    }),
    _deny('DenyPromotionLockWriteWithOtherCondition', ['s3:PutObject'], [HOM_LOCK_ARN], OTHER_VALUE),
    _deny('DenyRecordDeletion', ['s3:DeleteObject', 's3:DeleteObjectVersion'], [HOM_RECORDS_ARN + '/v2/*']),
    _deny('DenyVersioningChange', ['s3:PutBucketVersioning'], [HOM_RECORDS_ARN]),
    _deny('DenyLifecycleConfiguration', ['s3:PutLifecycleConfiguration'], [HOM_RECORDS_ARN]),
]}


def _hom_conformance_bucket_policy(arn):
    protected = [arn + '/runs/*/v2/HOM/receipts/*', arn + '/runs/*/v2/HOM/evidence/*']
    return {'Version': '2012-10-17', 'Statement': [
        _tls(arn),
        _deny('DenyUnconditionalRecordWrite', ['s3:PutObject'], protected, WITHOUT_HEADER),
        _deny('DenyRecordWriteWithOtherCondition', ['s3:PutObject'], protected, OTHER_VALUE),
        _deny('DenyVersioningChange', ['s3:PutBucketVersioning'], [arn]),
    ]}


BUCKET_POLICIES = {
    INFRA / 'bootstrap' / 'tests' / 'expected' / 'state-bucket-policy.json': STATE_BUCKET_POLICY,
    INFRA / 'bootstrap-hom' / 'tests' / 'expected' / 'state-bucket-policy.json': {
        'Version': '2012-10-17',
        'Statement': [
            _tls('arn:aws:s3:::248908662184-distroless-v2-tfstate'),
            _deny('DenyVersioningChange', ['s3:PutBucketVersioning'],
                  ['arn:aws:s3:::248908662184-distroless-v2-tfstate']),
            _deny('DenyLifecycleConfiguration', ['s3:PutLifecycleConfiguration'],
                  ['arn:aws:s3:::248908662184-distroless-v2-tfstate']),
        ],
    },
    DEV_EXPECTED / 'records-bucket-policy.json': RECORDS_BUCKET_POLICY,
    DEV_EXPECTED / 'conformance-bucket-policy.json': _conformance_bucket_policy(CONFORMANCE_ARN),
    DEV_EXPECTED / 'conformance-unversioned-bucket-policy.json': _conformance_bucket_policy(UNVERSIONED_ARN),
    INFRA / 'hom' / 'tests' / 'expected' / 'records-bucket-policy.json': HOM_RECORDS_BUCKET_POLICY,
    INFRA / 'hom' / 'tests' / 'expected' / 'conformance-bucket-policy.json':
        _hom_conformance_bucket_policy(HOM_CONFORMANCE_ARN),
    INFRA / 'hom' / 'tests' / 'expected' / 'conformance-unversioned-bucket-policy.json':
        _hom_conformance_bucket_policy(HOM_UNVERSIONED_ARN),
}

# --- Literal transcription of the requirement table of CL-10 sections 4.7 and 4.8 ----------
# One row per class and Sid: (class, Sid, resource patterns, exact actions). The Sids are the
# twelve of the owner's read-back of 2026-11-09 (#20, comment 6731211911); Ki10ConformanceRead
# serves two classes (TE-1 and TE-2) with the same three reads. X-1 is the named exception to
# RG-3: the only row on '*', because ecr:GetAuthorizationToken has no resource type.

BUCKET_READS = ('s3:GetBucketPolicy', 's3:GetBucketVersioning', 's3:ListBucket', 's3:ListBucketVersions')
OBJECT_READS = ('s3:GetObject', 's3:GetObjectVersion')
ECR_READS = ('ecr:BatchGetImage', 'ecr:DescribeImages', 'ecr:DescribeRepositories')
LAYER_UPLOAD = ('ecr:BatchCheckLayerAvailability', 'ecr:CompleteLayerUpload', 'ecr:InitiateLayerUpload',
                'ecr:UploadLayerPart')
IMAGE_BASE = REPOSITORY_ARN + 'image-base-*'
CONFORMANCE_REPOSITORY = REPOSITORY_ARN + 'distroless-v2-conformance'
ABSENT_REPOSITORY = REPOSITORY_ARN + 'distroless-v2-conformance-absent'
TEST_PREFIX = 'distroless-v2-ki11-test-'
RECORD_SPACES = ('receipts', 'evidence', 'state', 'releases', 'approvals')
READBACK_SIDS = frozenset({
    'RecordsBucket', 'RecordsRead', 'RecordsWrite', 'ImageBaseRepositories', 'ImageBasePublishLayers',
    'SignVerifyReadLayers', 'SignVerifyAuthToken', 'ConformanceTestBuckets', 'ConformanceTestObjects',
    'Ki10ConformanceRead', 'Ki10ConformanceWrite', 'Ki11TestRepositories'})

REQUIREMENT_TABLE = (
    ('P-1', 'RecordsBucket', (RECORDS_ARN,), BUCKET_READS + ('s3:GetLifecycleConfiguration',)),
    ('P-2', 'RecordsRead', (RECORDS_ARN + '/v2/*',), OBJECT_READS),
    ('P-3', 'RecordsWrite', tuple(f'{RECORDS_ARN}/v2/DEV/{space}/*' for space in RECORD_SPACES), ('s3:PutObject',)),
    ('P-4', 'ImageBaseRepositories', (IMAGE_BASE,), ECR_READS + ('ecr:PutImage',)),
    ('P-4', 'ImageBasePublishLayers', (IMAGE_BASE,), LAYER_UPLOAD),
    ('P-4', 'SignVerifyReadLayers', (IMAGE_BASE,), ('ecr:GetDownloadUrlForLayer',)),
    ('X-1', 'SignVerifyAuthToken', ('*',), ('ecr:GetAuthorizationToken',)),
    ('TS-1', 'ConformanceTestBuckets', (CONFORMANCE_ARN, UNVERSIONED_ARN), BUCKET_READS),
    ('TS-2', 'ConformanceTestObjects', (CONFORMANCE_ARN + '/runs/*', UNVERSIONED_ARN + '/runs/*'),
     ('s3:DeleteObject', 's3:DeleteObjectVersion') + OBJECT_READS + ('s3:PutObject',)),
    ('TE-1', 'Ki10ConformanceRead', (CONFORMANCE_REPOSITORY,), ECR_READS),
    ('TE-1', 'Ki10ConformanceWrite', (CONFORMANCE_REPOSITORY,),
     ('ecr:BatchCheckLayerAvailability', 'ecr:BatchDeleteImage', 'ecr:CompleteLayerUpload',
      'ecr:InitiateLayerUpload', 'ecr:PutImage', 'ecr:UploadLayerPart')),
    ('TE-2', 'Ki10ConformanceRead', (ABSENT_REPOSITORY,), ECR_READS),
    ('TE-3', 'Ki11TestRepositories', (REPOSITORY_ARN + TEST_PREFIX + '*',),
     ('ecr:BatchCheckLayerAvailability', 'ecr:BatchDeleteImage', 'ecr:BatchGetImage', 'ecr:CompleteLayerUpload',
      'ecr:CreateRepository', 'ecr:DeleteRepository', 'ecr:DescribeImages', 'ecr:DescribeRepositories',
      'ecr:InitiateLayerUpload', 'ecr:PutImage', 'ecr:UploadLayerPart')),
)

CLASS_ID = re.compile(r'(P|X|TS|TE)-[0-9]+')
BACKTICKED = re.compile(r'`([^`]+)`')
IAM_ACTION = re.compile(r'[a-z0-9-]+:[A-Za-z0-9*?]+')


def requirement_rows(text):
    """(class, Sid, resources, actions) of each class row of CL-10 sections 4.7 and 4.8.

    A row is a Markdown table line whose first cell is a class identifier (P-n, X-n,
    TS-n, TE-n); its six cells are ID, Sid, resource, actions, consumers and source. The
    resources are the backticked ARNs (or the literal '*') of the third cell and the
    actions the backticked IAM action names of the fourth; both are returned sorted.
    """
    section = text[text.index('\n### 4.7 '):text.index('\n### 4.9 ')]
    rows = []
    for line in section.splitlines():
        if not line.startswith('| '):
            continue
        cells = [cell.strip() for cell in line.strip().strip('|').split('|')]
        if not CLASS_ID.fullmatch(cells[0]):
            continue
        if len(cells) != 6:
            raise ValueError(f'row {cells[0]} has {len(cells)} cells, not 6')
        (sid,) = BACKTICKED.findall(cells[1])
        resources = tuple(sorted(token for token in BACKTICKED.findall(cells[2])
                                 if token == '*' or token.startswith('arn:')))
        actions = tuple(sorted(token for token in BACKTICKED.findall(cells[3]) if IAM_ACTION.fullmatch(token)))
        rows.append((cells[0], sid, resources, actions))
    return rows


def normalized(table):
    return [(cls, sid, tuple(sorted(resources)), tuple(sorted(actions))) for cls, sid, resources, actions in table]


def release_keys(environment):
    """Release and approval keys of the CL-12 recorte DEV layout (s3_releases.py)."""
    return [f'v2/{environment.value}/{space}/1424800881-178685987/{release}.json'
            for space in ('releases', 'approvals') for release in ('r42346308351-a1', 'r1-a12')]


DESTRUCTIVE_CLASSES = {'s3:DeleteObject': {'TS-2'}, 's3:DeleteObjectVersion': {'TS-2'},
                       'ecr:BatchDeleteImage': {'TE-1', 'TE-3'}, 'ecr:DeleteRepository': {'TE-3'}}
PRODUCTION_FORBIDDEN = ('ecr:BatchDeleteImage', 'ecr:DeleteRepository', 'ecr:CreateRepository',
                        'ecr:UpdateImageStorageClass', 'ecr:PutImageTagMutability', 'ecr:PutLifecyclePolicy')
WITHHELD = ('ecr:SetRepositoryPolicy', 'ecr:UpdateImageStorageClass')
S3_CONFIGURATION_WRITE = re.compile(r's3:(Put|Delete)(Bucket|Lifecycle|Encryption|AccountPublicAccess|Replication)')
CATALOG_REPOSITORIES = [f'image-base-{artifact}' for artifact in catalog_artifacts()]
V2_BUCKET_ARNS = (RECORDS_ARN, CONFORMANCE_ARN, UNVERSIONED_ARN)
OUTSIDE_IMAGE_BASE = ('distroless-v2-conformance', 'distroless-v2-conformance-absent', TEST_PREFIX + 'r1',
                      'imagebase-go1-26', 'base-image-go1-26')


def requirement_problems(table):
    """Each rule of CL-10 sections 4.7 to 4.9 that the requirement table breaks (tags)."""
    problems = []
    # The token of X-1 has no resource type: its reach is the X-1 rule below, not an ARN.
    grants = [(cls, resource, action) for cls, _, resources, actions in table
              for resource in resources for action in actions
              if (resource, action) != ('*', 'ecr:GetAuthorizationToken')]

    def reaches(resource, action, arn):
        """The grant of ``action`` on ``resource`` covers ``arn`` (same service, IAM matching)."""
        return action.split(':')[0] == arn.split(':')[2] and iam_matches(resource, arn)

    def granted(action, arn, classes=None):
        return any(grant == action and (classes is None or cls in classes) and reaches(resource, grant, arn)
                   for cls, resource, grant in grants)

    sids = {}
    for cls, sid, resources, actions in table:
        sids.setdefault(sid, set()).add(tuple(sorted(actions)))
        for action in actions:
            if not re.fullmatch(r'(s3|ecr):[A-Za-z]+', action):
                problems.append('PR-7' if not action.startswith(('s3:', 'ecr:')) else 'RG-3 action wildcard')
        if '*' in resources and (cls != 'X-1' or tuple(resources) != ('*',)
                                 or tuple(actions) != ('ecr:GetAuthorizationToken',)):
            problems.append('RG-3 resource star')
        if 'ecr:GetAuthorizationToken' in actions and tuple(resources) != ('*',):
            problems.append('X-1 token outside the exception')
        for resource in resources:
            if resource != '*' and not resource.startswith(REPOSITORY_ARN) and not any(
                    resource == bucket or resource.startswith(bucket + '/') for bucket in V2_BUCKET_ARNS):
                problems.append('RG-4')
    if any(len(action_sets) > 1 for action_sets in sids.values()):
        problems.append('one Sid with two action sets')
    if set(sids) != READBACK_SIDS:
        problems.append('Sids differ from the read-back')
    if any(reaches(resource, action, STATE_ARN + key) for _, resource, action in grants
           for key in ('', '/dev/terraform.tfstate', '/bootstrap/terraform.tfstate')):
        problems.append('PR-1')
    for key in record_keys(Environment.DEV) + state_keys(Environment.DEV) + release_keys(Environment.DEV):
        if not granted('s3:PutObject', f'{RECORDS_ARN}/{key}'):
            problems.append('P-3 misses a DEV record space')
            break
    refused = record_keys(Environment.HOM) + state_keys(Environment.HOM) + release_keys(Environment.HOM) + [
        'v2/DEV/other/x.json', 'state/go1-26.json', 'releases/r1-a1/manifest.json', 'v2/DEV/receipts',
        'v2/dev/receipts/go1-26/op-promote-r200-a1.json', 'go1-26.json', 'v2/DEV/releasesx/r1.json']
    if any(granted('s3:PutObject', f'{RECORDS_ARN}/{key}') for key in refused):
        problems.append('PR-2 put outside the DEV spaces')
    if any(granted(action, f'{RECORDS_ARN}/{key}') for action in ('s3:DeleteObject', 's3:DeleteObjectVersion')
           for key in ALL_RECORD_KEYS + ALL_STATE_KEYS + release_keys(Environment.DEV)):
        problems.append('PR-2 delete')
    if any(S3_CONFIGURATION_WRITE.match(action) for _, _, action in grants):
        problems.append('PR-3')
    for name in CATALOG_REPOSITORIES + ['image-base-ruby3-4', 'image-base-team/go1-27']:
        if any(granted(action, REPOSITORY_ARN + name) for action in PRODUCTION_FORBIDDEN):
            problems.append('PR-4')
            break
        if not all(granted(action, REPOSITORY_ARN + name, {'P-4'})
                   for action in ECR_READS + ('ecr:PutImage', 'ecr:GetDownloadUrlForLayer') + LAYER_UPLOAD):
            problems.append('P-4 misses an image-base repository')
            break
    if any(cls == 'P-4' and reaches(resource, action, REPOSITORY_ARN + name)
           for cls, resource, action in grants for name in OUTSIDE_IMAGE_BASE):
        problems.append('P-4 reaches a repository outside image-base-*')
    if any(reaches(resource, action, ABSENT_REPOSITORY) and action not in ECR_READS for _, resource, action in grants):
        problems.append('PR-5')
    for bucket in (CONFORMANCE_ARN, UNVERSIONED_ARN):
        if any(granted(action, bucket + '/outside.json') for action in OBJECT_READS + (
                's3:PutObject', 's3:DeleteObject', 's3:DeleteObjectVersion')):
            problems.append('PR-6')
            break
    for cls, resource, action in grants:
        if action in DESTRUCTIVE_CLASSES and cls not in DESTRUCTIVE_CLASSES[action]:
            problems.append('PR-8')
            break
    if any(action in WITHHELD for _, _, action in grants):
        problems.append('PR-11')
    test_patterns = [resource for cls, _, resources, _ in table if cls == 'TE-3' for resource in resources]
    for pattern in test_patterns:
        prefix = pattern[len(REPOSITORY_ARN):-1] if pattern.startswith(REPOSITORY_ARN) and pattern.endswith('*') else ''
        if not prefix or '*' in prefix or '?' in prefix:
            problems.append('PT-1')
            continue
        if 'image-base-'.startswith(prefix) or prefix.startswith('image-base-'):
            problems.append('PT-2')
        if 'distroless-v2-conformance'.startswith(prefix):
            problems.append('PT-3')
        if 'distroless-v2-conformance-absent'.startswith(prefix):
            problems.append('PT-4')
    return problems


# --- Literal transcription of CL-10 sections 10.4 and 10.5 ----------------------------

STABLE_PROTECTION_RULE = {
    'rulePriority': 1,
    'description': 'Protect the image tagged stable; this rule never expires anything',
    'selection': {'tagStatus': 'tagged', 'tagPatternList': ['stable'],
                  'countType': 'imageCountMoreThan', 'countNumber': 999999},
    'action': {'type': 'expire'},
}
BUILD_RETENTION_RULE = {
    'rulePriority': 2,
    'description': 'Keep the 100 most recent build-tagged images; counted in builds, never in days',
    'selection': {'tagStatus': 'tagged', 'tagPatternList': ['*-*-r*-a*'],
                  'countType': 'imageCountMoreThan', 'countNumber': 100},
    'action': {'type': 'expire'},
}
IMAGE_BASE_LIFECYCLE = {'rules': [STABLE_PROTECTION_RULE, BUILD_RETENTION_RULE]}
HOM_IMAGE_BASE_LIFECYCLE = {'rules': [{
    'rulePriority': 1,
    'description': 'HOM permanently retired manifests',
    'selection': {
        'tagStatus': 'tagged',
        'tagPrefixList': ['factory-hom-retire-'],
        'countType': 'sinceImagePushed',
        'countUnit': 'days',
        'countNumber': 1,
    },
    'action': {'type': 'expire'},
}]}
CONFORMANCE_LIFECYCLE = {'rules': [{
    'rulePriority': 1,
    'description': 'Disposable test images: expire every image one day after push',
    'selection': {'tagStatus': 'any', 'countType': 'sinceImagePushed', 'countUnit': 'days', 'countNumber': 1},
    'action': {'type': 'expire'},
}]}

ROOT_VERSIONS_TF = '''terraform {
  required_version = ">= 1.11.0, < 2.0.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "6.70.0"
    }
  }
}
'''
MODULE_VERSIONS_TF = '''# The roots pin the provider exactly (6.70.0); a module only names its source.
terraform {
  required_version = ">= 1.11.0, < 2.0.0"

  required_providers {
    aws = {
      source = "hashicorp/aws"
    }
  }
}
'''
PROVIDERS_TF = '''# Credentials come only from the environment of the owner's shell (AWS_PROFILE set
# to the owner's named profile); no profile, key or role appears in code.
provider "aws" {
  region              = "us-east-1"
  allowed_account_ids = ["712107929769"]
}
'''


def backend_tf(key, comment=''):
    return comment + f'''terraform {{
  backend "s3" {{
    bucket              = "712107929769-distroless-v2-tfstate"
    key                 = "{key}"
    region              = "us-east-1"
    use_lockfile        = true
    encrypt             = true
    allowed_account_ids = ["712107929769"]
  }}
}}
'''


BOOTSTRAP_BACKEND_COMMENT = ('# First apply: local state through an uncommitted backend_override.tf (CL-10\n'
                             '# section 8). Afterwards the state lives in the bucket that this root creates.\n')
LOCK_HASHES = ('h1:HCr4MYgxlkFBOAeWKOoktNNzZaQX8ZZY4YTxmL/1V/Y=', 'h1:L+05gOXA+kdYTtayIw0WxdaTp3JryZCMZpfrJVhoJA0=')
V1_IDENTIFIERS = (
    '1360616627', 'alric-containers-image-base-tfstate', 'image-base-releases', 'distroless-sbom-analytics',
    'alric-distroless-sbom', 'alric-image-base-factory',
    'alric-github-repo', 'github-actions-pipeline', 'AlricDev', 'factory-distroless-v1',
)
ECR_NAME = re.compile(r'[a-z0-9]+((\.|_|__|-+)[a-z0-9]+)*(/[a-z0-9]+((\.|_|__|-+)[a-z0-9]+)*)*')


class CatalogParityTests(unittest.TestCase):
    def test_py01_artifacts_file_lists_the_catalog_in_order(self):
        self.assertEqual(load_json(INFRA / 'catalog' / 'artifacts.json'), list(catalog_artifacts()))

    def test_py02_artifacts_file_is_the_canonical_rendering(self):
        text = (INFRA / 'catalog' / 'artifacts.json').read_text(encoding='ascii')
        self.assertEqual(text, json.dumps(list(catalog_artifacts()), indent=2) + '\n')

    def test_py03_every_json_file_is_canonical_without_repeated_keys(self):
        paths = list(infra_files('.json'))
        self.assertTrue(paths)
        for path in paths:
            with self.subTest(path=str(path.relative_to(INFRA))):
                text = path.read_text(encoding='utf-8')
                self.assertTrue(text.isascii())
                self.assertEqual(text, json.dumps(load_json(path), indent=2) + '\n')

    def test_py04_repository_names_follow_the_ecr_rules(self):
        names = [f'image-base-{artifact}' for artifact in load_json(INFRA / 'catalog' / 'artifacts.json')]
        names.append('distroless-v2-conformance')
        self.assertEqual(len(names), 25)
        for name in names:
            with self.subTest(name=name):
                self.assertTrue(2 <= len(name) <= 256)
                self.assertIsNotNone(ECR_NAME.fullmatch(name))

    def test_py05_planned_addresses_are_sorted_and_cover_every_artifact(self):
        dev = (DEV_EXPECTED / 'plan-addresses.txt').read_text(encoding='ascii')
        bootstrap = (INFRA / 'bootstrap' / 'tests' / 'expected' / 'plan-addresses.txt').read_text(encoding='ascii')
        bootstrap_hom = (INFRA / 'bootstrap-hom' / 'tests' / 'expected' / 'plan-addresses.txt').read_text(
            encoding='ascii')
        hom = (INFRA / 'hom' / 'tests' / 'expected' / 'plan-addresses.txt').read_text(encoding='ascii')
        initial = (INFRA / 'hom' / 'tests' / 'expected' / 'foundation-plan-addresses.txt').read_text(encoding='ascii')
        for text, count in ((dev, 69), (bootstrap, 6), (bootstrap_hom, 6), (hom, 69), (initial, 45)):
            lines = text.splitlines()
            self.assertTrue(text.endswith('\n'))
            self.assertEqual(len(lines), count)
            self.assertEqual(lines, sorted(set(lines)))
        ecr = [line for line in dev.splitlines() if line.startswith('module.image_base_repository[')]
        expected = sorted(f'module.image_base_repository["{artifact}"].{resource}'
                          for artifact in catalog_artifacts()
                          for resource in ('aws_ecr_lifecycle_policy.this[0]', 'aws_ecr_repository.this'))
        self.assertEqual(ecr, expected)
        self.assertNotIn('module.operator_role', dev)
        hom_ecr = [line for line in hom.splitlines() if line.startswith('module.image_base_repository[')]
        self.assertEqual(hom_ecr, sorted(
            f'module.image_base_repository["{artifact}"].{resource}'
            for artifact in catalog_artifacts()
            for resource in ('aws_ecr_lifecycle_policy.this[0]', 'aws_ecr_repository.this')
        ))
        deferred = {f'module.image_base_repository["{artifact}"].aws_ecr_lifecycle_policy.this[0]'
                    for artifact in catalog_artifacts()}
        self.assertEqual(initial.splitlines(), [line for line in hom.splitlines() if line not in deferred])


class OfflineTestHygieneTests(unittest.TestCase):
    def test_py06_every_terraform_test_is_a_mocked_plan(self):
        paths = list(infra_files('.tftest.hcl'))
        self.assertEqual(len(paths), 8)
        for path in paths:
            with self.subTest(path=str(path.relative_to(INFRA))):
                code = hcl_code(path.read_text(encoding='ascii'))
                blocks = top_level_blocks(code)
                self.assertEqual(blocks[0][0], 'mock_provider "aws"')
                self.assertIsNone(re.search(r'\bprovider\s+"[^"]*"\s*\{', code))
                self.assertIsNone(re.search(r'\bcommand\s*=\s*apply\b', code))
                runs = [body for header, body in blocks if header.startswith('run ')]
                self.assertTrue(runs)
                for body in runs:
                    self.assertEqual(re.findall(r'\bcommand\s*=\s*(\w+)', body), ['plan'])

    def test_py07_no_credential_or_role_assumption_in_terraform_code(self):
        words = re.compile(r'\b(profile|access_key|secret_key|token|shared_credentials_files|shared_config_files'
                           r'|skip_credentials_validation|skip_requesting_account_id)\b')
        blocks = re.compile(r'\b(assume_role|assume_role_with_web_identity)\s*\{')
        paths = list(infra_files('.tf')) + list(infra_files('.tftest.hcl'))
        self.assertEqual(len(paths), 40)
        for path in paths:
            with self.subTest(path=str(path.relative_to(INFRA))):
                code = hcl_code(path.read_text(encoding='ascii'))
                self.assertIsNone(words.search(code))
                self.assertIsNone(blocks.search(code))

    def test_py08_versions_and_locks_pin_terraform_and_the_provider(self):
        for root in ('bootstrap', 'bootstrap-hom', 'dev', 'hom'):
            with self.subTest(root=root):
                self.assertEqual((INFRA / root / 'versions.tf').read_text(encoding='ascii'), ROOT_VERSIONS_TF)
                lock = (INFRA / root / '.terraform.lock.hcl').read_text(encoding='ascii')
                self.assertEqual(lock.count('provider "registry.terraform.io/hashicorp/aws"'), 1)
                self.assertIn('  version     = "6.70.0"\n', lock)
                self.assertIn('  constraints = "6.70.0"\n', lock)
                for value in LOCK_HASHES:
                    self.assertIn(f'"{value}"', lock)
                self.assertEqual(len(re.findall(r'"zh:[0-9a-f]{64}"', lock)), 16)

    def test_hom_fixes_sse_s3_and_has_no_kms_or_object_lock_enablement_path(self):
        root_files = [path for path in infra_files('.tf')
                      if path.relative_to(INFRA).parts[0] == 'hom']
        root_code = '\n'.join(path.read_text(encoding='ascii') for path in root_files)
        self.assertNotRegex(root_code, r'\b(?:resource|data)\s+"aws_(?:iam|kms)_')
        self.assertNotRegex(root_code, r'\bkms:[A-Za-z0-9*?]+')
        self.assertNotIn('ecr_encryption_decision', root_code)
        self.assertNotIn('ecr_kms_key_id', root_code)
        self.assertNotIn('object_lock_decision', root_code)
        self.assertNotIn('NO_EXPIRATION', root_code)
        self.assertNotIn('image_base_lifecycle_decision', root_code)
        self.assertIn('self.account_id == local.account_id', root_code)
        self.assertIn('module.retention_readiness.records_lifecycle_profile == "NONE"', root_code)
        self.assertIn('module.retention_readiness.image_base_lifecycle_policy == null', root_code)
        self.assertRegex(root_code, r'records_retention_ready\s*= false')
        self.assertRegex(root_code, r'image_base_lifecycle_ready\s*= false')
        self.assertFalse((INFRA / 'hom' / 'variables.tf').exists())
        self.assertEqual(root_code.count('object_lock_enabled = false'), 3)
        self.assertNotIn('object_lock_enabled = true', root_code)
        self.assertIn('encryption_type  = "AES256"', root_code)
        self.assertIn('kms_key_id       = null', root_code)
        self.assertEqual(load_json(INFRA / 'hom' / 'policies' / 'ecr-lifecycle-image-base.json'),
                         HOM_IMAGE_BASE_LIFECYCLE)
        self.assertRegex(root_code, r'records_lifecycle_profile\s*= "NONE"')
        readiness_module = hcl_code(
            (INFRA / 'modules' / 'hom-retention-readiness' / 'main.tf').read_text(encoding='ascii')
        )
        self.assertIn('!var.records_retention_ready && var.records_lifecycle_profile == "NONE"', readiness_module)
        self.assertIn('!var.image_base_lifecycle_ready && var.image_base_lifecycle_policy == null', readiness_module)
        bucket_module = (INFRA / 'modules' / 's3-bucket' / 'main.tf').read_text(encoding='ascii')
        self.assertIn('sse_algorithm = "AES256"', bucket_module)
        self.assertIn('blocked_encryption_types = ["SSE-C"]', bucket_module)
        policy_text = (INFRA / 'hom' / 'locals.tf').read_text(encoding='ascii')
        self.assertNotIn('s3:x-amz-server-side-encryption', policy_text)
        ecr_module = hcl_code((INFRA / 'modules' / 'ecr-repository' / 'main.tf').read_text(encoding='ascii'))
        self.assertIn('encryption_type = var.encryption_type', ecr_module)
        self.assertIn('var.encryption_type == "KMS" ? var.kms_key_id : null', ecr_module)

    def test_verify_plan_roots_are_complete_and_have_hom_policy_fixtures(self):
        verifier = (INFRA / 'tools' / 'verify_plan.py').read_text(encoding='ascii')
        self.assertIn("ROOTS = ('bootstrap', 'bootstrap-hom', 'dev', 'hom')", verifier)
        self.assertIn("'no_kms_resources_or_permissions'", verifier)
        self.assertEqual(len(contract_addresses('hom')), 45)
        self.assertEqual(len(contract_addresses('bootstrap-hom')), 6)

    def test_providers_backends_and_module_versions_are_the_contract_text(self):
        for root in ('bootstrap', 'dev'):
            self.assertEqual((INFRA / root / 'providers.tf').read_text(encoding='ascii'), PROVIDERS_TF)
        for root in ('bootstrap-hom', 'hom'):
            provider = (INFRA / root / 'providers.tf').read_text(encoding='ascii')
            self.assertIn('region              = "sa-east-1"', provider)
            self.assertIn('allowed_account_ids = ["248908662184"]', provider)
        self.assertEqual((INFRA / 'bootstrap' / 'backend.tf').read_text(encoding='ascii'),
                         backend_tf('bootstrap/terraform.tfstate', BOOTSTRAP_BACKEND_COMMENT))
        hom_bootstrap = (INFRA / 'bootstrap-hom' / 'backend.tf').read_text(encoding='ascii')
        self.assertIn('bucket              = "248908662184-distroless-v2-tfstate"', hom_bootstrap)
        self.assertIn('key                 = "bootstrap-hom/terraform.tfstate"', hom_bootstrap)
        self.assertIn('region              = "sa-east-1"', hom_bootstrap)
        self.assertEqual((INFRA / 'dev' / 'backend.tf').read_text(encoding='ascii'), backend_tf('dev/terraform.tfstate'))
        hom_provider = (INFRA / 'hom' / 'providers.tf').read_text(encoding='ascii')
        self.assertIn('sa-east-1', hom_provider)
        self.assertIn('248908662184', hom_provider)
        self.assertIn('hom/terraform.tfstate', (INFRA / 'hom' / 'backend.tf').read_text(encoding='ascii'))
        for module in ('s3-bucket', 'ecr-repository'):
            self.assertEqual((INFRA / 'modules' / module / 'versions.tf').read_text(encoding='ascii'),
                             MODULE_VERSIONS_TF)

    def test_py09_buckets_and_repositories_are_protected_from_destroy(self):
        for module in ('s3-bucket', 'ecr-repository'):
            with self.subTest(module=module):
                code = hcl_code((INFRA / 'modules' / module / 'main.tf').read_text(encoding='ascii'))
                self.assertEqual(len(re.findall(r'\bprevent_destroy\s*=\s*true\b', code)), 1)
                self.assertEqual(len(re.findall(r'\bprevent_destroy\s*=\s*false\b', code)), 0)

    def test_py10_infra_gitignore_keeps_working_files_out(self):
        lines = (INFRA / '.gitignore').read_text(encoding='ascii').splitlines()
        for pattern in ('.terraform/', '*.tfstate', '*.tfstate.*', '*.tfplan', '*.tfplan.json', '*_override.tf',
                        '*_override.tf.json', '*.tfvars', '*.tfvars.json'):
            self.assertIn(pattern, lines)
        self.assertNotIn('.terraform.lock.hcl', lines)

    def test_py11_no_v1_identifier_anywhere_in_infra(self):
        paths = list(infra_files())
        self.assertTrue(paths)
        for required in ('hom/.terraform.lock.hcl', 'bootstrap-hom/.terraform.lock.hcl',
                         'hom/tests/expected/records-bucket-policy.json',
                         'bootstrap-hom/tests/expected/state-bucket-policy.json'):
            self.assertIn(INFRA / required, paths)
        for path in paths:
            content = path.read_bytes()
            for identifier in V1_IDENTIFIERS:
                with self.subTest(path=str(path.relative_to(INFRA)), identifier=identifier):
                    self.assertNotIn(identifier.encode('ascii'), content)
            with self.subTest(path=str(path.relative_to(INFRA)), identifier='legacy role name'):
                self.assertFalse(legacy_name_in(content.decode('utf-8', 'replace')))

    def test_roots_declare_only_the_contract_blocks(self):
        bootstrap = hcl_code((INFRA / 'bootstrap' / 'main.tf').read_text(encoding='ascii'))
        bootstrap_hom = hcl_code((INFRA / 'bootstrap-hom' / 'main.tf').read_text(encoding='ascii'))
        dev = hcl_code((INFRA / 'dev' / 'main.tf').read_text(encoding='ascii'))
        hom = hcl_code((INFRA / 'hom' / 'main.tf').read_text(encoding='ascii'))
        declaration = re.compile(r'^(resource|data|module|import)\s+"([^"]+)"(?:\s+"([^"]+)")?', re.MULTILINE)
        self.assertEqual(declaration.findall(bootstrap),
                         [('data', 'aws_caller_identity', 'current'), ('module', 'state_bucket', '')])
        self.assertEqual(declaration.findall(bootstrap_hom),
                         [('data', 'aws_caller_identity', 'current'), ('module', 'state_bucket', '')])
        self.assertEqual(declaration.findall(dev), [
            ('data', 'aws_caller_identity', 'current'), ('module', 'records_bucket', ''),
            ('module', 'conformance_bucket', ''), ('module', 'conformance_unversioned_bucket', ''),
            ('module', 'image_base_repository', ''), ('module', 'conformance_repository', ''),
        ])
        self.assertEqual(declaration.findall(hom), [
            ('data', 'aws_caller_identity', 'current'), ('module', 'retention_readiness', ''),
            ('module', 'records_bucket', ''),
            ('resource', 'aws_s3_bucket_lifecycle_configuration', 'mature_historical_records'),
            ('module', 'conformance_bucket', ''), ('module', 'conformance_unversioned_bucket', ''),
            ('module', 'image_base_repository', ''), ('module', 'conformance_repository', ''),
        ])
        for path in infra_files('.tf'):
            code = hcl_code(path.read_text(encoding='ascii'))
            with self.subTest(path=str(path.relative_to(INFRA))):
                self.assertNotIn('default_tags', code)
                self.assertNotIn('aws_iam_policy_document', code)
                self.assertIsNone(re.search(r'\b(force_destroy|force_delete)\s*=\s*true\b', code))
                move_blocks = re.findall(r'^\s*moved\s*\{([^}]*)\}', code, re.MULTILINE)
                if path == INFRA / 'modules' / 'ecr-repository' / 'main.tf':
                    self.assertEqual(len(move_blocks), 1)
                    self.assertIn('from = aws_ecr_lifecycle_policy.this', move_blocks[0])
                    self.assertIn('to   = aws_ecr_lifecycle_policy.this[0]', move_blocks[0])
                    code = re.sub(r'^\s*moved\s*\{[^}]*\}', '', code, count=1, flags=re.MULTILINE)
                self.assertIsNone(re.search(r'^\s*(import|moved)\s*\{', code, re.MULTILINE))
                self.assertIsNone(re.search(r'aws_iam_role_policy_attachment"|\bmanaged_policy_arns\b|\binline_policy\s*\{',
                                            code))
        hom_root_code = '\n'.join(path.read_text(encoding='ascii') for path in infra_files('.tf')
                                  if path.relative_to(INFRA).parts[0] == 'hom')
        bucket = [body for header, body in top_level_blocks(
            hcl_code((INFRA / 'modules' / 's3-bucket' / 'main.tf').read_text(encoding='ascii')))
            if header == 'resource "aws_s3_bucket" "this"']
        self.assertEqual(len(bucket), 1)
        arguments = re.findall(r'^\s*([a-z_]+)\s*(?:=|\{)', bucket[0], re.MULTILINE)
        self.assertEqual(arguments, ['bucket', 'force_destroy', 'object_lock_enabled', 'tags', 'lifecycle',
                                     'prevent_destroy'])


class PolicyDocumentTests(unittest.TestCase):
    def test_py12_bucket_policies_only_deny_and_start_with_tls(self):
        for path, expected in BUCKET_POLICIES.items():
            with self.subTest(path=str(path.relative_to(INFRA))):
                document = load_json(path)
                self.assertEqual(document, expected)
                self.assertEqual(document['Version'], '2012-10-17')
                self.assertTrue(all(item['Effect'] == 'Deny' and item['Principal'] == '*'
                                    for item in document['Statement']))
                first = document['Statement'][0]
                self.assertEqual(first['Sid'], 'DenyInsecureTransport')
                self.assertEqual(first['Condition'], {'Bool': {'aws:SecureTransport': 'false'}})

    def test_py13_conditional_write_denies_cover_records_and_spare_states(self):
        for name, arn, runs, hom in (('records-bucket-policy.json', RECORDS_ARN, (None,), False),
                                     ('conformance-bucket-policy.json', CONFORMANCE_ARN, RUNS, False),
                                     ('conformance-unversioned-bucket-policy.json', UNVERSIONED_ARN, RUNS, False),
                                     ('records-bucket-policy.json', HOM_RECORDS_ARN, (None,), True),
                                     ('conformance-bucket-policy.json', HOM_CONFORMANCE_ARN, ('run-1',), True),
                                     ('conformance-unversioned-bucket-policy.json', HOM_UNVERSIONED_ARN, ('run-1',), True)):
            folder = 'hom' if arn.startswith('arn:aws:s3:::248908662184-') else 'dev'
            fixture = (INFRA / folder / 'tests' / 'expected' / name
                       if folder == 'hom' else DEV_EXPECTED / name)
            document = load_json(fixture)
            absent = statement(document, 'DenyUnconditionalRecordWrite')
            other = statement(document, 'DenyRecordWriteWithOtherCondition')
            for item in (absent, other):
                self.assertEqual(item['Action'], ['s3:PutObject'])
            self.assertEqual(absent['Condition'], {'Null': {'s3:if-none-match': 'true'}})
            self.assertEqual(other['Condition'], {'Null': {'s3:if-none-match': 'false'},
                                                  'StringNotEquals': {'s3:if-none-match': '*'}})
            self.assertEqual(absent['Resource'], other['Resource'])
            records = record_keys(Environment.HOM) if hom else ALL_RECORD_KEYS
            states = state_keys(Environment.HOM) if hom else ALL_STATE_KEYS
            for run in runs:
                with self.subTest(policy=name, run=run):
                    for key in object_arns(arn, records, run):
                        self.assertTrue(covered(absent['Resource'], key), key)
                    for key in object_arns(arn, states, run):
                        self.assertFalse(covered(absent['Resource'], key), key)

    def test_hom_promotion_lock_requires_cas_and_keeps_state_mutable(self):
        document = load_json(INFRA / 'hom' / 'tests' / 'expected' / 'records-bucket-policy.json')
        unconditional = statement(document, 'DenyUnconditionalPromotionLockWrite')
        other = statement(document, 'DenyPromotionLockWriteWithOtherCondition')
        for item in (unconditional, other):
            self.assertEqual(item['Action'], ['s3:PutObject'])
            self.assertEqual(item['Resource'], [HOM_LOCK_ARN])
        self.assertEqual(unconditional['Condition'], {
            'Null': {'s3:if-none-match': 'true', 's3:if-match': 'true'},
        })
        self.assertEqual(other['Condition'], OTHER_VALUE)
        self.assertTrue(covered(unconditional['Resource'], HOM_LOCK_ARN))
        self.assertFalse(covered(unconditional['Resource'], HOM_RECORDS_ARN + '/v2/HOM/state/go1-25.json'))
        create_once = statement(document, 'DenyUnconditionalRecordWrite')
        self.assertFalse(covered(create_once['Resource'], HOM_LOCK_ARN))

    def test_py14_deletion_lifecycle_and_versioning_denies(self):
        records = load_json(DEV_EXPECTED / 'records-bucket-policy.json')
        deletion = statement(records, 'DenyRecordDeletion')
        self.assertEqual(deletion['Action'], ['s3:DeleteObject', 's3:DeleteObjectVersion'])
        self.assertEqual(deletion['Resource'], [RECORDS_ARN + '/v2/*'])
        for key in object_arns(RECORDS_ARN, ALL_RECORD_KEYS + ALL_STATE_KEYS):
            self.assertTrue(covered(deletion['Resource'], key), key)
        hom_records = load_json(INFRA / 'hom' / 'tests' / 'expected' / 'records-bucket-policy.json')
        hom_deletion = statement(hom_records, 'DenyRecordDeletion')
        self.assertEqual(hom_deletion['Resource'], [HOM_RECORDS_ARN + '/v2/*'])
        self.assertTrue(covered(hom_deletion['Resource'], HOM_RECORDS_ARN + '/v2/DEV/state/x'))
        state = load_json(INFRA / 'bootstrap' / 'tests' / 'expected' / 'state-bucket-policy.json')
        for document, arn in ((state, STATE_ARN), (records, RECORDS_ARN)):
            lifecycle = statement(document, 'DenyLifecycleConfiguration')
            self.assertEqual((lifecycle['Action'], lifecycle['Resource']), (['s3:PutLifecycleConfiguration'], [arn]))
        for path, arn in ((INFRA / 'bootstrap' / 'tests' / 'expected' / 'state-bucket-policy.json', STATE_ARN),
                          (DEV_EXPECTED / 'records-bucket-policy.json', RECORDS_ARN),
                          (DEV_EXPECTED / 'conformance-bucket-policy.json', CONFORMANCE_ARN),
                          (DEV_EXPECTED / 'conformance-unversioned-bucket-policy.json', UNVERSIONED_ARN)):
            versioning = statement(load_json(path), 'DenyVersioningChange')
            self.assertEqual((versioning['Action'], versioning['Resource']), (['s3:PutBucketVersioning'], [arn]))

    def test_cl10_bucket_policy_blocks_are_the_fixtures(self):
        # The JSON block of each bucket in CL-10 sections 4.2 to 4.4 is the fixture it names.
        # Before session F the section 4.3 block lacked releases/ and approvals/ (applied 2026-11-07).
        text = CL10.read_text(encoding='utf-8')
        section = text[text.index('\n### 4.2 '):text.index('\n### 4.5 ')]
        blocks = re.findall(r'Fixture(?: do bucket [a-z ]+)?: `([^`]+)`\.\s*\n\s*\n```json\n(.*?)```', section, re.S)
        self.assertEqual([name for name, _ in blocks], [
            'infra/bootstrap/tests/expected/state-bucket-policy.json', 'infra/dev/tests/expected/records-bucket-policy.json',
            'infra/dev/tests/expected/conformance-bucket-policy.json',
            'infra/dev/tests/expected/conformance-unversioned-bucket-policy.json'])
        for name, block in blocks:
            with self.subTest(fixture=name):
                self.assertEqual(json.loads(block), load_json(ROOT / name))


def role_leftovers(infra, digests=LEGACY_NAME_DIGESTS):
    """Every document or piece of code of a role under an infra/ tree (CL-10 sections 4.6 and 6)."""
    found = []
    for path in sorted(infra.rglob('*')):
        relative = path.relative_to(infra)
        if not path.is_file() or WORKING_DIRECTORIES & set(relative.parts):
            continue
        name = relative.as_posix()
        if name.startswith('modules/iam-role/') or name == 'dev/variables.tf':
            found.append(f'{name}: role scaffolding')
        if path.suffix == '.json':
            document = load_json(path)
            statements = document.get('Statement', []) if isinstance(document, dict) else []
            for item in statements if isinstance(statements, list) else [statements]:
                actions = item.get('Action', [])
                actions = [actions] if isinstance(actions, str) else actions
                if item.get('Effect') != 'Deny' or isinstance(item.get('Principal'), dict) \
                        or any(action.startswith('sts:') for action in actions):
                    found.append(f'{name}: role document')
                    break
        if path.name.endswith(('.tf', '.tftest.hcl')):
            code = hcl_code(path.read_text(encoding='ascii'))
            for word in ('aws_iam_', 'operator_role', 'output "roles"'):
                if word in code:
                    found.append(f'{name}: {word}')
            if legacy_name_in(code, digests):
                found.append(f'{name}: legacy role name')
    return found


def declared_outputs(root):
    names = []
    for path in sorted(root.glob('*.tf')):
        names += re.findall(r'^output\s+"([^"]+)"', hcl_code(path.read_text(encoding='ascii')), re.MULTILINE)
    return sorted(names)


class RoleRequirementTests(unittest.TestCase):
    """The single role without JSON: no role in infra/, and the CL-10 requirement table."""

    def infra_copy(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        copy_root = Path(directory.name) / 'infra'
        shutil.copytree(INFRA, copy_root, ignore=shutil.ignore_patterns(*WORKING_DIRECTORIES))
        return copy_root

    def test_py26_no_role_document_or_role_code_in_infra(self):
        self.assertEqual(role_leftovers(INFRA), [])
        trust = {'Version': '2012-10-17', 'Statement': [{
            'Sid': 'Back', 'Effect': 'Allow', 'Action': 'sts:AssumeRoleWithWebIdentity',
            'Principal': {'Federated': f'arn:aws:iam::{ACCOUNT}:oidc-provider/token.actions.githubusercontent.com'}}]}
        permissions = {'Version': '2012-10-17', 'Statement': [{
            'Sid': 'Back', 'Effect': 'Allow', 'Action': ['s3:GetObject'], 'Resource': [RECORDS_ARN + '/v2/*']}]}
        mutants = {
            'trust fixture back': ('dev/tests/expected/operator-trust-policy.json',
                                   json.dumps(trust, indent=2) + '\n', 'role document'),
            'permission fixture back': ('dev/tests/expected/operator-permission-policy.json',
                                        json.dumps(permissions, indent=2) + '\n', 'role document'),
            'iam-role module back': ('modules/iam-role/main.tf', 'resource "aws_iam_role" "this" {}\n',
                                     'role scaffolding'),
            'variables back': ('dev/variables.tf', '# no variable\n', 'role scaffolding'),
            'roles output back': ('dev/outputs_roles.tf', 'output "roles" {\n  value = {}\n}\n', 'output "roles"'),
            'operator local back': ('dev/locals_role.tf', 'locals {\n  operator_role_name = "x"\n}\n',
                                    'operator_role'),
        }
        for name, (relative, content, expected) in mutants.items():
            with self.subTest(mutant=name):
                copy_root = self.infra_copy()
                (copy_root / relative).parent.mkdir(parents=True, exist_ok=True)
                (copy_root / relative).write_text(content, encoding='ascii')
                self.assertTrue(any(expected in item for item in role_leftovers(copy_root)), role_leftovers(copy_root))
        # The legacy name itself cannot be written here: the mutant carries a synthetic token whose
        # digest is passed to the same detector that the real digests feed.
        sample = ((18, hashlib.sha256(b'sample-legacy-role').hexdigest()),)
        copy_root = self.infra_copy()
        (copy_root / 'dev' / 'data_role.tf').write_text('locals {\n  name = "Sample-Legacy-Role"\n}\n', encoding='ascii')
        self.assertIn('dev/data_role.tf: legacy role name', role_leftovers(copy_root, sample))
        self.assertNotIn('dev/data_role.tf: legacy role name', role_leftovers(copy_root))

    def test_py27_root_outputs_are_the_contract_outputs(self):
        expected_hom = [
            'account', 'buckets', 'lock_key', 'plans_prefix', 'policy_deny_sids',
            'records_bucket_arn', 'region', 'repositories', 'repository_arns', 'repository_prefix',
        ]
        for root, expected in (
            ('bootstrap', ['state_bucket']),
            ('bootstrap-hom', ['state_bucket']),
            ('dev', ['buckets', 'repositories']),
            ('hom', expected_hom),
        ):
            with self.subTest(root=root):
                self.assertEqual(declared_outputs(INFRA / root), expected)
                self.assertEqual(VERIFIER.CONTRACT_OUTPUTS[root], tuple(expected))
        copy_root = self.infra_copy()
        with (copy_root / 'dev' / 'outputs.tf').open('a', encoding='ascii') as handle:
            handle.write('\noutput "roles" {\n  value = { operator = "x" }\n}\n')
        self.assertEqual(declared_outputs(copy_root / 'dev'), ['buckets', 'repositories', 'roles'])

    def test_py28_requirement_table_of_cl10_is_the_transcription(self):
        text = CL10.read_text(encoding='utf-8')
        rows = requirement_rows(text)
        self.assertEqual(rows, normalized(REQUIREMENT_TABLE))
        self.assertEqual({sid for _, sid, _, _ in rows}, READBACK_SIDS)
        self.assertEqual(len(rows), 13)
        p1 = ('| `s3:GetBucketPolicy`, `s3:GetBucketVersioning`, `s3:GetLifecycleConfiguration`, '
              '`s3:ListBucket`, `s3:ListBucketVersions` | promoção')
        mutants = {
            'records lifecycle read missing': (p1, p1.replace('`s3:GetLifecycleConfiguration`, ', '')),
            'one more action': (p1, p1.replace('`s3:ListBucketVersions`', '`s3:ListBucketVersions`, `s3:GetObjectTagging`')),
            'renamed Sid': ('| P-4 | `SignVerifyReadLayers` |', '| P-4 | `SignVerifyLayers` |'),
            'token on a repository': ('| X-1 | `SignVerifyAuthToken` | `*` |',
                                      f'| X-1 | `SignVerifyAuthToken` | `{IMAGE_BASE}` |'),
            'whole DEV space': (f'`{RECORDS_ARN}/v2/DEV/approvals/*` |', f'`{RECORDS_ARN}/v2/DEV/*` |'),
        }
        for name, (old, new) in mutants.items():
            with self.subTest(mutant=name):
                self.assertEqual(text.count(old), 1, old)
                self.assertNotEqual(requirement_rows(text.replace(old, new)), normalized(REQUIREMENT_TABLE))
        with self.subTest(mutant='row removed'):
            line = next(line for line in text.splitlines() if line.startswith('| TE-2 |'))
            self.assertNotEqual(requirement_rows(text.replace(line + '\n', '')), normalized(REQUIREMENT_TABLE))
        with self.subTest(mutant='a column less'):
            line = next(line for line in text.splitlines() if line.startswith('| TE-2 |'))
            with self.assertRaises(ValueError):
                requirement_rows(text.replace(line, line.rsplit('|', 2)[0] + '|'))

    def test_py29_requirement_table_keeps_the_contract_rules(self):
        self.assertEqual(requirement_problems(REQUIREMENT_TABLE), [])

        def row(table, cls, sid=None):
            return next(index for index, item in enumerate(table) if item[0] == cls and (sid is None or item[1] == sid))

        def change(cls, sid=None, resources=None, actions=None, add=()):
            def mutate(table):
                index = row(table, cls, sid)
                old_cls, old_sid, old_resources, old_actions = table[index]
                table[index] = (old_cls, old_sid, resources if resources is not None else old_resources,
                                (actions if actions is not None else old_actions) + tuple(add))
            return mutate

        def extra(cls, sid, resources, actions):
            return lambda table: table.append((cls, sid, resources, actions))

        def rename(cls, sid, new):
            def mutate(table):
                index = row(table, cls, sid)
                table[index] = (table[index][0], new) + table[index][2:]
            return mutate

        state_object = STATE_ARN + '/dev/terraform.tfstate'
        mutants = {
            'action wildcard': (change('P-2', add=('s3:Get*',)), 'RG-3 action wildcard'),
            'star on a class': (change('P-4', 'ImageBaseRepositories', resources=(IMAGE_BASE, '*')), 'RG-3 resource star'),
            'exception widened': (change('X-1', add=('ecr:DescribeRepositories',)), 'RG-3 resource star'),
            'token on a repository': (change('X-1', resources=(IMAGE_BASE,)), 'X-1 token outside the exception'),
            'token in another statement': (change('P-4', 'SignVerifyReadLayers', add=('ecr:GetAuthorizationToken',)),
                                           'X-1 token outside the exception'),
            'HOM repository': (change('P-4', 'ImageBaseRepositories',
                                      resources=('arn:aws:ecr:sa-east-1:248908662184:repository/image-base-*',)), 'RG-4'),
            'state bucket': (extra('P-2', 'RecordsRead', (state_object,), OBJECT_READS), 'PR-1'),
            'P-3 without approvals': (change('P-3', resources=tuple(
                f'{RECORDS_ARN}/v2/DEV/{space}/*' for space in RECORD_SPACES[:-1])), 'P-3 misses a DEV record space'),
            'P-3 on the whole DEV space': (change('P-3', resources=(RECORDS_ARN + '/v2/DEV/*',)),
                                           'PR-2 put outside the DEV spaces'),
            'P-3 on HOM': (change('P-3', resources=tuple(
                f'{RECORDS_ARN}/v2/*/{space}/*' for space in RECORD_SPACES)), 'PR-2 put outside the DEV spaces'),
            'delete on records': (change('P-3', add=('s3:DeleteObject',)), 'PR-2 delete'),
            'destructive in production': (change('P-3', add=('s3:DeleteObjectVersion',)), 'PR-8'),
            'bucket policy write': (change('P-1', add=('s3:PutBucketPolicy',)), 'PR-3'),
            'iam action': (extra('X-1', 'SignVerifyAuthToken', ('*',), ('iam:PassRole',)), 'PR-7'),
            'create on image-base': (change('P-4', 'ImageBaseRepositories', add=('ecr:CreateRepository',)), 'PR-4'),
            'P-4 narrowed to go1-26': (change('P-4', 'SignVerifyReadLayers', resources=(
                REPOSITORY_ARN + 'image-base-go1-26', REPOSITORY_ARN + 'image-base-go1-26-dev')),
                'P-4 misses an image-base repository'),
            'P-4 on every repository': (change('P-4', 'ImageBaseRepositories', resources=(REPOSITORY_ARN + '*',)),
                                        'P-4 reaches a repository outside image-base-*'),
            'write on the absent name': (change('TE-2', add=('ecr:PutImage',)), 'PR-5'),
            'object outside runs': (change('TS-2', resources=(CONFORMANCE_ARN + '/*', UNVERSIONED_ARN + '/runs/*')),
                                    'PR-6'),
            'repository deletion on conformance': (change('TE-1', 'Ki10ConformanceWrite', add=('ecr:DeleteRepository',)),
                                                   'PR-8'),
            'withheld action': (change('TE-3', add=('ecr:SetRepositoryPolicy',)), 'PR-11'),
            'test prefix image-': (change('TE-3', resources=(REPOSITORY_ARN + 'image-*',)), 'PT-2'),
            'test prefix image-base-x': (change('TE-3', resources=(REPOSITORY_ARN + 'image-base-x*',)), 'PT-2'),
            'test prefix conformance': (change('TE-3', resources=(REPOSITORY_ARN + 'distroless-v2-conformance*',)),
                                        'PT-3'),
            'test prefix conformance-': (change('TE-3', resources=(REPOSITORY_ARN + 'distroless-v2-conformance-*',)),
                                         'PT-4'),
            'test prefix with a middle wildcard': (change('TE-3', resources=(REPOSITORY_ARN + 'ki*11-*',)), 'PT-1'),
            'Sid renamed': (rename('TE-3', 'Ki11TestRepositories', 'Ki11Test'), 'Sids differ from the read-back'),
            'shared Sid diverges': (change('TE-2', add=('ecr:ListImages',)), 'one Sid with two action sets'),
        }
        for name, (mutate, expected) in mutants.items():
            with self.subTest(mutant=name):
                table = list(REQUIREMENT_TABLE)
                mutate(table)
                self.assertIn(expected, requirement_problems(table))
        prefixes = {'distroless-v2-conformance-t-': [], TEST_PREFIX: []}
        for prefix, expected in prefixes.items():
            with self.subTest(prefix=prefix):
                table = list(REQUIREMENT_TABLE)
                change('TE-3', resources=(REPOSITORY_ARN + prefix + '*',))(table)
                self.assertEqual([item for item in requirement_problems(table) if item.startswith('PT-')], expected)


class EcrLifecycleTests(unittest.TestCase):
    def test_py19_lifecycles_follow_the_documented_ecr_rules(self):
        for name in ('ecr-lifecycle-image-base.json', 'ecr-lifecycle-conformance.json'):
            rules = load_json(INFRA / 'dev' / 'policies' / name)['rules']
            with self.subTest(policy=name):
                priorities = [rule['rulePriority'] for rule in rules]
                self.assertEqual(priorities, sorted(set(priorities)))
                for rule in rules:
                    selection = rule['selection']
                    self.assertEqual(rule['action'], {'type': 'expire'})
                    self.assertIs(type(selection['countNumber']), int)
                    self.assertGreater(selection['countNumber'], 0)
                    if selection['tagStatus'] == 'tagged':
                        self.assertEqual(('tagPatternList' in selection) + ('tagPrefixList' in selection), 1)
                    for pattern in selection.get('tagPatternList', []):
                        self.assertLessEqual(pattern.count('*'), 4)
                    self.assertEqual('countUnit' in selection, selection['countType'] == 'sinceImagePushed')
                    if selection['tagStatus'] == 'any':
                        self.assertEqual(rule['rulePriority'], max(priorities))

    def test_py20_image_base_protects_stable_and_counts_builds(self):
        document = load_json(INFRA / 'dev' / 'policies' / 'ecr-lifecycle-image-base.json')
        self.assertEqual(document, IMAGE_BASE_LIFECYCLE)
        self.assertEqual(document['rules'][0], STABLE_PROTECTION_RULE)
        retention = document['rules'][1]['selection']
        self.assertEqual((retention['tagStatus'], retention['countType']), ('tagged', 'imageCountMoreThan'))
        self.assertNotIn('countUnit', retention)

    def test_py21_build_retention_pattern_matches_only_build_tags(self):
        (pattern,) = load_json(INFRA / 'dev' / 'policies' / 'ecr-lifecycle-image-base.json')['rules'][1]['selection'][
            'tagPatternList']
        for text in ('231026-1405-r18765432101-a1', '010126-0000-r1-a12', '311299-2359-r42-a3'):
            tag = str(BuildTag.parse(text))
            self.assertTrue(ecr_tag_matches(pattern, tag), tag)
        digest = 'sha256-' + '0123456789abcdef' * 4
        for tag in ('stable', digest, digest + '.sig', digest + '.att', 'latest'):
            self.assertFalse(ecr_tag_matches(pattern, tag), tag)

    def test_py22_conformance_repository_expires_everything_after_a_day(self):
        document = load_json(INFRA / 'dev' / 'policies' / 'ecr-lifecycle-conformance.json')
        self.assertEqual(document, CONFORMANCE_LIFECYCLE)
        (rule,) = document['rules']
        self.assertEqual(rule['selection'], {'tagStatus': 'any', 'countType': 'sinceImagePushed',
                                             'countUnit': 'days', 'countNumber': 1})

    def test_hom_image_base_lifecycle_expires_only_explicitly_retired_manifests(self):
        addresses = contract_addresses('hom')
        self.assertEqual(len([item for item in addresses if item.startswith('module.image_base_repository[')]),
                         len(catalog_artifacts()))
        self.assertIn('module.conformance_repository.aws_ecr_lifecycle_policy.this[0]', addresses)
        self.assertNotIn('module.records_bucket.aws_s3_bucket_lifecycle_configuration.this[0]', addresses)
        main = (INFRA / 'hom' / 'main.tf').read_text(encoding='ascii')
        self.assertRegex(main, r'records_lifecycle_profile\s*= "NONE"')
        self.assertRegex(main, r'image_base_lifecycle_policy\s*= null')
        self.assertRegex(main, r'image_base_lifecycle_ready\s*= false')
        document = load_json(INFRA / 'hom' / 'policies' / 'ecr-lifecycle-image-base.json')
        self.assertEqual(document, HOM_IMAGE_BASE_LIFECYCLE)
        selection = document['rules'][0]['selection']
        self.assertEqual(selection['tagPrefixList'], ['factory-hom-retire-'])
        self.assertEqual((selection['countType'], selection['countUnit'], selection['countNumber']),
                         ('sinceImagePushed', 'days', 1))
        self.assertNotIn('countNumber=3', main + json.dumps(document))
        bucket_module = (INFRA / 'modules' / 's3-bucket' / 'main.tf').read_text(encoding='ascii')
        self.assertNotIn('factory-hom-retire', bucket_module)

    def test_hom_historical_lifecycle_has_no_delete_marker_or_unfiltered_rule(self):
        main = hcl_code((INFRA / 'hom' / 'main.tf').read_text(encoding='ascii'))
        records_bucket = main.split('module "records_bucket" {', 1)[1].split('\n}', 1)[0]
        self.assertRegex(records_bucket, r'(?m)^\s*lifecycle_profile\s*=\s*"NONE"\s*$')
        declaration = 'resource "aws_s3_bucket_lifecycle_configuration" "mature_historical_records" {'
        self.assertEqual(main.count(declaration), 1)
        block = main.split(declaration, 1)[1].split('\n}', 1)[0]
        self.assertNotIn('expired_object_delete_marker', block)
        self.assertNotRegex(block, r'filter\s*\{\s*\}')
        self.assertIn('module.retention_readiness.records_lifecycle_profile == "D59-R3-v1" ? 1 : 0', block)
        self.assertRegex(block, r'bucket\s*=\s*module\.records_bucket\.name')
        self.assertIn('toset(["approvals", "evidence", "receipts"])', block)
        self.assertIn('"hom-r3-mature-${rule.value}"', block)
        self.assertRegex(block, r'status\s*=\s*"Enabled"')
        self.assertRegex(block, r'filter\s*\{\s*and\s*\{\s*prefix\s*=\s*"v2/HOM/\$\{rule\.value\}/"'
                                r'\s*tags\s*=\s*\{\s*factory-hom-retire\s*=\s*"r3-mature-v1"\s*\}\s*\}\s*\}')
        self.assertRegex(block, r'\bexpiration\s*\{\s*days\s*=\s*1\s*\}')
        self.assertRegex(block, r'\bnoncurrent_version_expiration\s*\{\s*noncurrent_days\s*=\s*1\s*\}')
        self.assertNotRegex(block, r'(?m)^\s*(transition|noncurrent_version_transition|abort_incomplete_multipart_upload)\s*\{')

    def test_shared_ecr_module_makes_lifecycle_optional_without_changing_dev_calls(self):
        code = hcl_code((INFRA / 'modules' / 'ecr-repository' / 'main.tf').read_text(encoding='ascii'))
        self.assertRegex(code, r'count\s*=\s*var\.lifecycle_policy\s*==\s*null\s*\?\s*0\s*:\s*1')
        self.assertIn('lifecycle_policy = file("${path.module}/policies/ecr-lifecycle-image-base.json")',
                      (INFRA / 'dev' / 'main.tf').read_text(encoding='ascii'))
        moved = (INFRA / 'modules' / 'ecr-repository' / 'main.tf').read_text(encoding='ascii')
        self.assertIn('from = aws_ecr_lifecycle_policy.this', moved)
        self.assertIn('to   = aws_ecr_lifecycle_policy.this[0]', moved)


def _load_verifier():
    spec = importlib.util.spec_from_file_location('infra_tools_verify_plan', INFRA / 'tools' / 'verify_plan.py')
    module = importlib.util.module_from_spec(spec)
    writes_bytecode = sys.dont_write_bytecode
    sys.dont_write_bytecode = True  # never leave a cache under infra/
    try:
        spec.loader.exec_module(module)
    finally:
        sys.dont_write_bytecode = writes_bytecode
    return module


VERIFIER = _load_verifier()
RECORDS_POLICY = 'module.records_bucket.aws_s3_bucket_policy.this'
POLICY_FILES = {
    ('bootstrap', 'module.state_bucket.aws_s3_bucket_policy.this'):
        INFRA / 'bootstrap' / 'tests' / 'expected' / 'state-bucket-policy.json',
    ('bootstrap-hom', 'module.state_bucket.aws_s3_bucket_policy.this'):
        INFRA / 'bootstrap-hom' / 'tests' / 'expected' / 'state-bucket-policy.json',
    ('dev', RECORDS_POLICY): DEV_EXPECTED / 'records-bucket-policy.json',
    ('dev', 'module.conformance_bucket.aws_s3_bucket_policy.this'): DEV_EXPECTED / 'conformance-bucket-policy.json',
    ('dev', 'module.conformance_unversioned_bucket.aws_s3_bucket_policy.this'):
        DEV_EXPECTED / 'conformance-unversioned-bucket-policy.json',
    ('dev', 'module.conformance_repository.aws_ecr_lifecycle_policy.this[0]'):
        INFRA / 'dev' / 'policies' / 'ecr-lifecycle-conformance.json',
    ('hom', RECORDS_POLICY): INFRA / 'hom' / 'tests' / 'expected' / 'records-bucket-policy.json',
    ('hom', 'module.conformance_bucket.aws_s3_bucket_policy.this'):
        INFRA / 'hom' / 'tests' / 'expected' / 'conformance-bucket-policy.json',
    ('hom', 'module.conformance_unversioned_bucket.aws_s3_bucket_policy.this'):
        INFRA / 'hom' / 'tests' / 'expected' / 'conformance-unversioned-bucket-policy.json',
    ('hom', 'module.conformance_repository.aws_ecr_lifecycle_policy.this[0]'):
        INFRA / 'hom' / 'policies' / 'ecr-lifecycle-conformance.json',
}
for artifact in catalog_artifacts():
    POLICY_FILES[(
        'hom', f'module.image_base_repository["{artifact}"].aws_ecr_lifecycle_policy.this[0]'
    )] = INFRA / 'hom' / 'policies' / 'ecr-lifecycle-image-base.json'


def contract_addresses(root):
    name = 'foundation-plan-addresses.txt' if root == 'hom' else 'plan-addresses.txt'
    return (INFRA / root / 'tests' / 'expected' / name).read_text(encoding='ascii').splitlines()


def planned_after(root, address):
    if root == 'hom':
        if address == 'module.conformance_repository.aws_ecr_lifecycle_policy.this[0]':
            return {'policy': POLICY_FILES[(root, address)].read_text(encoding='ascii'),
                    'repository': 'distroless-v2-conformance'}
        for module, arn in (('conformance_bucket', HOM_CONFORMANCE_ARN),
                            ('conformance_unversioned_bucket', HOM_UNVERSIONED_ARN)):
            if address == f'module.{module}.aws_s3_bucket_lifecycle_configuration.this[0]':
                return {'bucket': arn.removeprefix('arn:aws:s3:::')}
    if (root, address) in POLICY_FILES:
        return {'policy': POLICY_FILES[(root, address)].read_text(encoding='ascii')}
    if address.endswith('.aws_ecr_lifecycle_policy.this[0]'):
        return {'policy': (INFRA / root / 'policies' / 'ecr-lifecycle-image-base.json').read_text(encoding='ascii')}
    if address.endswith('.aws_ecr_repository.this'):
        return {
            'image_tag_mutability': 'IMMUTABLE_WITH_EXCLUSION',
            'image_tag_mutability_exclusion_filter': [{'filter': 'stable', 'filter_type': 'WILDCARD'}],
            'encryption_configuration': [{'encryption_type': 'AES256', 'kms_key': None}],
            'image_scanning_configuration': [{'scan_on_push': True}],
            'force_delete': False,
        }
    return {'tags': {'Environment': 'HOM' if root in ('hom', 'bootstrap-hom') else 'DEV'}}


CONTRACT_OUTPUTS = {
    'bootstrap': ('state_bucket',),
    'bootstrap-hom': ('state_bucket',),
    'dev': ('buckets', 'repositories'),
    'hom': (
        'account', 'buckets', 'lock_key', 'plans_prefix', 'policy_deny_sids',
        'records_bucket_arn', 'region', 'repositories', 'repository_arns', 'repository_prefix',
    ),
}


def synthetic_plan(root, existing=(), outputs_held=None, extra_outputs=None):
    """A plan JSON assembled from the contract files: create, resumed or stable.

    The root outputs are created when the plan creates everything and are otherwise held
    by the prior state and unchanged, unless ``outputs_held`` says which outputs the prior
    state holds. ``extra_outputs`` maps an output name to its planned actions.
    """
    changes = []
    for address in contract_addresses(root):
        module, kind, _ = address.rsplit('.', 2)
        changes.append({'address': address, 'module_address': module, 'mode': 'managed', 'type': kind,
                        'name': 'this', 'provider_name': PROVIDER,
                        'change': {'actions': ['no-op'] if address in existing else ['create'],
                                   'before': None, 'after': planned_after(root, address)}})
    held = list(CONTRACT_OUTPUTS[root] if existing else ()) if outputs_held is None else list(outputs_held)
    outputs = {name: {'actions': ['no-op'] if name in held else ['create'], 'before': None, 'after': None,
                      'after_unknown': False} for name in CONTRACT_OUTPUTS[root]}
    for name, actions in (extra_outputs or {}).items():
        outputs[name] = {'actions': actions, 'before': None, 'after': None, 'after_unknown': False}
        if actions != ['create']:
            held.append(name)
    plan = {'format_version': '1.2', 'terraform_version': '1.15.8', 'resource_changes': changes,
            'output_changes': outputs,
            'applyable': any(change['change']['actions'] != ['no-op'] for change in changes)
            or any(change['actions'] != ['no-op'] for change in outputs.values()),
            'complete': True, 'errored': False}
    if existing or held:
        plan['prior_state'] = {'format_version': '1.0', 'terraform_version': '1.15.8', 'values': {
            'outputs': {name: {'sensitive': False, 'value': {}, 'type': ['object', {}]} for name in held},
            'root_module': {
                'resources': [{'address': 'data.aws_caller_identity.current', 'mode': 'data'}],
                'child_modules': [{'address': address.rsplit('.', 2)[0],
                                   'resources': [{'address': address, 'mode': 'managed'}]} for address in existing]}}}
    return plan


def change_of(plan, address):
    (change,) = [item for item in plan['resource_changes'] if item['address'] == address]
    return change


def failed_checks(report):
    return [check['check'] for check in report['checks'] if check['result'] == 'FAIL']


class PlanVerifierTests(unittest.TestCase):
    def assertPasses(self, root, plan):
        report = VERIFIER.verify(root, plan)
        self.assertEqual(failed_checks(report), [])
        self.assertEqual(report['result'], 'PASS')
        return report

    def test_hom_plan_rejects_a_records_lifecycle_with_gates_pending(self):
        plan = synthetic_plan('hom')
        kind = 'aws_s3_bucket_lifecycle_configuration.this[0]'
        source = change_of(plan, f'module.conformance_bucket.{kind}')
        retired_selector = copy.deepcopy(source)
        retired_selector['module_address'] = 'module.records_bucket'
        retired_selector['address'] = f'module.records_bucket.{kind}'
        plan['resource_changes'].append(retired_selector)
        report = VERIFIER.verify('hom', plan)
        self.assertIn('address_set', failed_checks(report))
        self.assertEqual(report['result'], 'FAIL')

    def test_initial_hom_refuses_an_image_base_lifecycle(self):
        plan = synthetic_plan('hom')
        policy = copy.deepcopy(change_of(plan, 'module.conformance_repository.aws_ecr_lifecycle_policy.this[0]'))
        policy['module_address'] = 'module.image_base_repository["go1-25"]'
        policy['address'] = policy['module_address'] + '.aws_ecr_lifecycle_policy.this[0]'
        policy['change']['after']['repository'] = 'image-base-go1-25'
        plan['resource_changes'].append(policy)
        self.assertIn('address_set', failed_checks(VERIFIER.verify('hom', plan)))

    def test_initial_hom_confines_disposable_lifecycles_to_conformance(self):
        suffix = 'aws_s3_bucket_lifecycle_configuration.this[0]'
        for address, field, wrong in (
            (f'module.conformance_bucket.{suffix}', 'bucket', HOM_RECORDS_ARN.removeprefix('arn:aws:s3:::')),
            (f'module.conformance_unversioned_bucket.{suffix}', 'bucket', None),
            ('module.conformance_repository.aws_ecr_lifecycle_policy.this[0]', 'repository', 'image-base-go1-25'),
            ('module.records_bucket.aws_s3_bucket.this', 'lifecycle_rule', [{'enabled': True}]),
        ):
            with self.subTest(address=address):
                plan = synthetic_plan('hom')
                change_of(plan, address)['change']['after'][field] = wrong
                self.assertIn('conformance_lifecycle_targets', failed_checks(VERIFIER.verify('hom', plan)))

    def test_py23_contract_plans_pass_new_resumed_and_stable(self):
        # After amendment 632c82b the DEV root has 53 managed addresses (the four
        # module.conformance_role.* were removed) and 20 policy checks (the conformance
        # role inline policy was removed). The dev-only trust check became no_iam_resources.
        # The two Python -dev repositories (#122) add 4 addresses and 2 lifecycle policies: 57 and 22.
        # D11 adds six repositories and their lifecycle policies to each data root.
        for root, count in (('bootstrap', 6), ('bootstrap-hom', 6), ('dev', 69), ('hom', 45)):
            addresses = contract_addresses(root)
            for form, existing in (('new', ()), ('resumed', addresses[: count // 2]), ('stable', addresses)):
                with self.subTest(root=root, form=form):
                    plan = synthetic_plan(root, existing)
                    if form == 'resumed':
                        plan['resource_changes'].append({
                            'address': 'data.aws_caller_identity.current', 'mode': 'data', 'type': 'aws_caller_identity',
                            'name': 'current', 'provider_name': PROVIDER, 'change': {'actions': ['read']}})
                    self.assertIs(plan['applyable'], form != 'stable')
                    report = self.assertPasses(root, plan)
                    self.assertEqual(report['root'], root)
                    checks = [check['check'] for check in report['checks']]
                    self.assertEqual(sum(check.startswith('action ') for check in checks), count)
                    expected_policies = {
                        'bootstrap': 1,
                        'bootstrap-hom': 1,
                        'dev': 28,
                        'hom': 4,
                    }[root]
                    self.assertEqual(sum(check.startswith('policy ') for check in checks), expected_policies)
                    self.assertEqual(sum(check == 'no_iam_resources' for check in checks), 1)
                    self.assertEqual(sum(check == 'no_kms_resources_or_permissions' for check in checks),
                                     int(root == 'hom'))
                    self.assertEqual(sum(check.startswith('output ') for check in checks), len(CONTRACT_OUTPUTS[root]))
                    self.assertIn('output_set', checks)
        with self.subTest(root='dev', form='reconciled: the former roles output is deleted'):
            # The first DEV plan after session F: every address no-op (53 then, 57 now), roles deleted, applyable true.
            plan = synthetic_plan('dev', contract_addresses('dev'), extra_outputs={'roles': ['delete']})
            self.assertTrue(plan['applyable'])
            self.assertTrue(all(change['change']['actions'] == ['no-op'] for change in plan['resource_changes']))
            report = self.assertPasses('dev', plan)
            self.assertIn('output roles', [check['check'] for check in report['checks']])

    def test_py24_each_deviation_fails_its_check(self):
        dev = contract_addresses('dev')

        def actions(address, value, existing=()):
            def mutate(plan):
                change_of(plan, address)['change']['actions'] = value
            return mutate, existing

        def top(key, value):
            def mutate(plan):
                plan[key] = value
            return mutate, ()

        def extra(address):
            def mutate(plan):
                plan['resource_changes'].append(copy.deepcopy(change_of(plan, RECORDS_POLICY)) | {'address': address})
            return mutate, ()

        def field(address, key, value, inner=False):
            def mutate(plan):
                (change_of(plan, address)['change'] if inner else change_of(plan, address))[key] = value
            return mutate, ()

        def foreign_prior(plan):
            plan['prior_state']['values']['root_module']['child_modules'].append(
                {'address': 'module.legacy', 'resources': [{'address': 'module.legacy.aws_s3_bucket.this',
                                                            'mode': 'managed'}]})

        def drop(plan):
            plan['resource_changes'].remove(change_of(plan, 'module.records_bucket.aws_s3_bucket.this'))

        def altered_policy(plan):
            policy = json.loads(change_of(plan, RECORDS_POLICY)['change']['after']['policy'])
            policy['Statement'][3]['Action'] = ['s3:DeleteObject']
            change_of(plan, RECORDS_POLICY)['change']['after']['policy'] = json.dumps(policy)

        def extra_condition(plan):
            policy = json.loads(change_of(plan, RECORDS_POLICY)['change']['after']['policy'])
            policy['Statement'][0]['Condition']['StringEquals'] = {'aws:PrincipalAccount': ACCOUNT}
            change_of(plan, RECORDS_POLICY)['change']['after']['policy'] = json.dumps(policy)

        def other_data_source(plan):
            plan['resource_changes'].append({'address': 'data.aws_iam_role.operator', 'mode': 'data',
                                             'provider_name': PROVIDER, 'change': {'actions': ['read']}})

        def lifecycle_field(field, value):
            conformance = 'module.conformance_repository.aws_ecr_lifecycle_policy.this[0]'

            def mutate(plan):
                after = change_of(plan, conformance)['change']['after']
                document = json.loads(after['policy'])
                rule = document['rules'][0]
                if field == 'countNumber':
                    rule['selection']['countNumber'] = value
                else:
                    rule[field] = value
                after['policy'] = json.dumps(document)
            return mutate, ()

        address = 'module.records_bucket.aws_s3_bucket.this'
        cases = {
            'update': (actions(address, ['update']), 'action '),
            'no-op without prior state': (actions(address, ['no-op']), 'action '),
            'create over prior state': (actions(address, ['create'], (address,)), 'action '),
            'foreign prior state': ((foreign_prior, (address,)), 'prior_state_within_contract'),
            'replacement delete-create': (actions(address, ['delete', 'create']), 'action '),
            'replacement create-delete': (actions(address, ['create', 'delete']), 'action '),
            'delete': (actions(address, ['delete']), 'action '),
            'extra address': (extra('module.records_bucket_copy.aws_s3_bucket_policy.this'), 'address_set'),
            'missing address': ((drop, ()), 'address_set'),
            'other provider': (field(address, 'provider_name', 'registry.terraform.io/hashicorp/awscc'), 'action '),
            'import': (field(address, 'importing', {'id': '712107929769-distroless-v2-records-dev'}, inner=True),
                       'action '),
            'moved': (field(address, 'previous_address', 'module.records.aws_s3_bucket.this'), 'action '),
            'errored plan': (top('errored', True), 'plan_is_complete'),
            'incomplete plan': (top('complete', False), 'plan_is_complete'),
            'changes with applyable false': (top('applyable', False), 'applyable_matches_changes'),
            'terraform 1.10.5': (top('terraform_version', '1.10.5'), 'terraform_version'),
            'terraform 1.10.99': (top('terraform_version', '1.10.99'), 'terraform_version'),
            'terraform 2.0.0': (top('terraform_version', '2.0.0'), 'terraform_version'),
            # P2-01: a prerelease of the stable floor is not stable. Well-formed build
            # metadata (1.11.0+ent) is a stable release and is covered by the positive
            # controls in test_co06f_version_rejects_prereleases_but_keeps_stable_controls.
            'terraform 1.11.0-alpha1': (top('terraform_version', '1.11.0-alpha1'), 'terraform_version'),
            # P2-02: a JSON boolean never counts as the number the contract fixes.
            'rulePriority true': (lifecycle_field('rulePriority', True),
                                  'policy module.conformance_repository.aws_ecr_lifecycle_policy.this[0]'),
            'countNumber true': (lifecycle_field('countNumber', True),
                                 'policy module.conformance_repository.aws_ecr_lifecycle_policy.this[0]'),
            'format version 2.0': (top('format_version', '2.0'), 'format_version'),
            'drift': (top('resource_drift', [{'address': address}]), 'no_resource_drift'),
            'altered managed policy': ((altered_policy, ()), 'policy '),
            'extra policy condition': ((extra_condition, ()), 'policy '),
            # A reappearing conformance role, or any other aws_iam_* in the DEV plan, is
            # refused: the operator role is external and single (amendment 632c82b).
            'managed operator role': (extra('module.operator_role.aws_iam_role.this'), 'no_iam_resources'),
            'conformance role back in the plan':
                (extra('module.conformance_role.aws_iam_role.this'), 'no_iam_resources'),
            'data source other than the account guard': ((other_data_source, ()), 'data_source '),
        }
        stable = tuple(dev)

        def outputs(extra=None, held=None, mutate=None, existing=stable):
            def build():
                plan = synthetic_plan('dev', existing, outputs_held=held, extra_outputs=extra)
                if mutate:
                    mutate(plan)
                return plan
            return build

        def set_actions(name, actions):
            def mutate(plan):
                plan['output_changes'][name]['actions'] = actions
            return mutate

        def drop_output(name):
            def mutate(plan):
                del plan['output_changes'][name]
            return mutate

        output_cases = {
            'roles kept': (outputs({'roles': ['no-op']}), 'output roles'),
            'roles created': (outputs({'roles': ['create']}), 'output roles'),
            'roles updated': (outputs({'roles': ['update']}), 'output roles'),
            'roles deleted but absent from the state': (outputs({'roles': ['delete']}, mutate=lambda plan: plan[
                'prior_state']['values']['outputs'].pop('roles')), 'output roles'),
            'contract output deleted': (outputs(mutate=set_actions('buckets', ['delete'])), 'output_set'),
            'contract output updated': (outputs(mutate=set_actions('repositories', ['update'])), 'output repositories'),
            'contract output missing': (outputs(mutate=drop_output('buckets')), 'output_set'),
            'contract output created over the state': (outputs(mutate=set_actions('buckets', ['create'])),
                                                       'output buckets'),
            'contract output unchanged without state': (outputs(held=(), existing=(),
                                                                mutate=set_actions('buckets', ['no-op'])),
                                                        'output buckets'),
            'output change with applyable false': (outputs({'roles': ['delete']}, mutate=lambda plan: plan.update(
                applyable=False)), 'applyable_matches_changes'),
            'malformed output_changes': (outputs(mutate=lambda plan: plan.update(output_changes=['buckets'])),
                                         'plan_structure'),
        }
        for name, (build, check) in output_cases.items():
            with self.subTest(name):
                report = VERIFIER.verify('dev', build())
                self.assertEqual(report['result'], 'FAIL')
                self.assertTrue(any(failed.startswith(check) for failed in failed_checks(report)),
                                failed_checks(report))
        for name, ((mutate, existing), check) in cases.items():
            with self.subTest(name):
                plan = synthetic_plan('dev', existing)
                mutate(plan)
                report = VERIFIER.verify('dev', plan)
                self.assertEqual(report['result'], 'FAIL')
                self.assertTrue(any(failed.startswith(check) for failed in failed_checks(report)),
                                failed_checks(report))
        with self.subTest('stable plan with applyable true'):
            plan = synthetic_plan('dev', dev)
            plan['applyable'] = True
            self.assertIn('applyable_matches_changes', failed_checks(VERIFIER.verify('dev', plan)))
        with self.subTest('bootstrap output other than the contract'):
            plan = synthetic_plan('bootstrap', extra_outputs={'roles': ['create']})
            self.assertIn('output roles', failed_checks(VERIFIER.verify('bootstrap', plan)))
        with self.subTest('bootstrap policy altered'):
            plan = synthetic_plan('bootstrap')
            target = change_of(plan, 'module.state_bucket.aws_s3_bucket_policy.this')['change']['after']
            target['policy'] = target['policy'].replace('s3:PutLifecycleConfiguration', 's3:PutBucketLifecycle')
            self.assertIn('policy module.state_bucket.aws_s3_bucket_policy.this',
                          failed_checks(VERIFIER.verify('bootstrap', plan)))
        with self.subTest('unknown root'):
            self.assertEqual(VERIFIER.verify('unknown', synthetic_plan('dev'))['result'], 'FAIL')

    def test_hom_verifier_rejects_iam_kms_and_policy_mutations(self):
        plan = synthetic_plan('hom')
        plan['resource_changes'].append({
            'address': 'module.extra.aws_kms_grant.this',
            'module_address': 'module.extra',
            'mode': 'managed',
            'type': 'aws_kms_grant',
            'name': 'this',
            'provider_name': PROVIDER,
            'change': {'actions': ['create'], 'before': None, 'after': {}},
        })
        failed = failed_checks(VERIFIER.verify('hom', plan))
        self.assertIn('no_kms_resources_or_permissions', failed)
        self.assertIn('address_set', failed)

        plan = synthetic_plan('hom')
        change_of(plan, RECORDS_POLICY)['change']['after']['policy'] += ' kms:Decrypt'
        failed = failed_checks(VERIFIER.verify('hom', plan))
        self.assertIn('no_kms_resources_or_permissions', failed)
        self.assertIn(f'policy {RECORDS_POLICY}', failed)

        plan = synthetic_plan('hom')
        plan['resource_changes'].append({
            'address': 'module.extra.aws_iam_role.this',
            'module_address': 'module.extra',
            'mode': 'managed',
            'type': 'aws_iam_role',
            'name': 'this',
            'provider_name': PROVIDER,
            'change': {'actions': ['create'], 'before': None, 'after': {}},
        })
        self.assertIn('no_iam_resources', failed_checks(VERIFIER.verify('hom', plan)))

    def test_ecr_plan_rejects_security_configuration_mutations(self):
        address = 'module.image_base_repository["go1-25"].aws_ecr_repository.this'
        mutations = (
            ('KMS encryption', lambda after: after['encryption_configuration'][0].update(encryption_type='KMS')),
            ('KMS key', lambda after: after['encryption_configuration'][0].update(
                kms_key='arn:aws:kms:sa-east-1:248908662184:key/example')),
            ('mutable tags', lambda after: after.update(image_tag_mutability='MUTABLE')),
            ('stable tag excluded incorrectly', lambda after: after.update(image_tag_mutability_exclusion_filter=[])),
            ('scan disabled', lambda after: after['image_scanning_configuration'][0].update(scan_on_push=False)),
            ('force delete enabled', lambda after: after.update(force_delete=True)),
        )
        for name, mutate in mutations:
            with self.subTest(name=name):
                plan = synthetic_plan('hom')
                mutate(change_of(plan, address)['change']['after'])
                failed = failed_checks(VERIFIER.verify('hom', plan))
                self.assertIn(f'ecr_repository {address}', failed)

    def test_hom_ecr_accepts_empty_kms_key_only_on_unchanged_aes256_readback(self):
        address = 'module.image_base_repository["go1-25"].aws_ecr_repository.this'
        check = f'ecr_repository {address}'
        observed = [{'encryption_type': 'AES256', 'kms_key': ''}]

        plan = synthetic_plan('hom', tuple(contract_addresses('hom')))
        change = change_of(plan, address)['change']
        change['before'] = {**change['after'], 'encryption_configuration': observed}
        change['after']['encryption_configuration'] = observed
        self.assertPasses('hom', plan)

        for unknown in (True, {'encryption_configuration': [{'kms_key': True}]}):
            with self.subTest(unknown=unknown):
                change['after_unknown'] = unknown
                self.assertIn(check, failed_checks(VERIFIER.verify('hom', plan)))
        del change['after_unknown']

        for unexpected in (None, 'arn:aws:kms:sa-east-1:248908662184:key/example'):
            with self.subTest(before_key=unexpected):
                change['before']['encryption_configuration'] = [{'encryption_type': 'AES256', 'kms_key': unexpected}]
                self.assertIn(check, failed_checks(VERIFIER.verify('hom', plan)))

        creation = synthetic_plan('hom')
        change_of(creation, address)['change']['after']['encryption_configuration'] = observed
        self.assertIn(check, failed_checks(VERIFIER.verify('hom', creation)))

    def test_ecr_lifecycle_policy_state_move_is_the_only_admitted_address_move(self):
        address = 'module.conformance_repository.aws_ecr_lifecycle_policy.this[0]'
        old_address = address.removesuffix('[0]')
        plan = synthetic_plan('dev', tuple(contract_addresses('dev')))
        resource = next(
            resource
            for resource in plan['prior_state']['values']['root_module']['child_modules']
            if any(item.get('address') == address for item in resource.get('resources', []))
        )
        prior_resource = next(item for item in resource['resources'] if item['address'] == address)
        prior_resource['address'] = old_address
        change_of(plan, address)['previous_address'] = old_address
        self.assertPasses('dev', plan)

        prior_resource['address'] = address
        change_of(plan, address)['previous_address'] = 'module.other.aws_ecr_lifecycle_policy.this'
        self.assertIn(f'action {address}', failed_checks(VERIFIER.verify('dev', plan)))

    def test_py24_command_line_fails_on_unreadable_or_duplicated_json(self):
        with tempfile.TemporaryDirectory() as directory:
            valid = Path(directory) / 'valid.json'
            valid.write_text(json.dumps(synthetic_plan('bootstrap')), encoding='ascii')
            duplicated = Path(directory) / 'duplicated.json'
            duplicated.write_text('{"format_version": "1.2", "format_version": "1.2"}', encoding='ascii')
            unreadable = Path(directory) / 'unreadable.json'
            unreadable.write_text('{"format_version": ', encoding='ascii')
            for arguments, status in ((['--root', 'bootstrap', '--plan-json', str(valid)], 0),
                                      (['--root', 'bootstrap', '--plan-json', str(duplicated)], 1),
                                      (['--root', 'bootstrap', '--plan-json', str(unreadable)], 1),
                                      (['--root', 'bootstrap', '--plan-json', str(Path(directory) / 'absent.json')], 1),
                                      (['--root', 'hom', '--plan-json', str(valid)], 1),
                                      (['--plan-json', str(valid)], 1)):
                with self.subTest(arguments=arguments):
                    output = io.StringIO()
                    with redirect_stdout(output):
                        self.assertEqual(VERIFIER.main(arguments), status)
                    document = json.loads(output.getvalue())
                    self.assertEqual(set(document), {'root', 'plan_json', 'result', 'checks'})
                    self.assertEqual(document['result'], 'PASS' if status == 0 else 'FAIL')

    def test_py25_iam_equivalent_policies_pass(self):
        # Scalar-vs-one-item-list and value order do not matter for the iam comparison
        # form (CL-10 section 4.1). The conformance trust that once also exercised this
        # was removed with amendment 632c82b; the records bucket policy still proves it.
        plan = synthetic_plan('dev', contract_addresses('dev'))
        after = change_of(plan, RECORDS_POLICY)['change']['after']
        policy = json.loads(after['policy'])
        for item in policy['Statement']:
            if len(item['Action']) == 1:
                item['Action'] = item['Action'][0]
            item['Action'] = item['Action'] if isinstance(item['Action'], str) else item['Action'][::-1]
            item['Resource'] = item['Resource'][::-1]
        policy['Statement'].reverse()
        after['policy'] = json.dumps(policy)
        self.assertPasses('dev', plan)

    def test_co06f_version_accepts_build_metadata_rejects_prereleases(self):
        """P2-01 / build-metadata regression: stable releases in range pass; a prerelease
        or an out-of-range version fails; build metadata is neutral.

        Counterexamples from the CO-06 directed reviews (parecers 214ffbd and 4e9f9df):
        the original check read only the numeric prefix, so ``1.11.0-alpha1`` passed as
        ``1.11.0``. The first fix over-corrected with ``fullmatch`` on ``X.Y.Z`` and then
        rejected valid build metadata such as ``1.11.0+ent``/``1.15.8+build.42``. The
        contract CL-10 §6.9 is ``>=1.11.0,<2.0.0`` and HashiCorp go-version does not use
        build metadata for precedence, so metadata is a stable release and must pass;
        a prerelease (with or without metadata) and out-of-range versions must fail.
        """
        for version in ('1.11.0', '1.11.1', '1.15.8', '1.99.99', '1.11.0+ent', '1.15.8+build.42'):
            with self.subTest(stable=version):
                plan = synthetic_plan('dev')
                plan['terraform_version'] = version
                self.assertPasses('dev', plan)
        rejected = ('1.10.99', '2.0.0', '1.11.0-alpha1', '1.15.8-rc1', '1.11.0-alpha1+ent',
                    '2.0.0+ent', '1.10.99+ent', '1.11.0+', '1.11.0garbage', '1.11')
        for version in rejected:
            with self.subTest(rejected=version):
                plan = synthetic_plan('dev')
                plan['terraform_version'] = version
                report = VERIFIER.verify('dev', plan)
                self.assertEqual(report['result'], 'FAIL')
                self.assertIn('terraform_version', failed_checks(report))

    def test_co06f_json_lifecycle_distinguishes_booleans_from_numbers(self):
        """P2-02: a JSON boolean is not the number the contract fixes.

        Counterexample from the CO-06 directed review (parecer 214ffbd): the json-kind
        lifecycle comparison used ``==``, and Python makes ``True == 1``/``False == 0``,
        so ``rulePriority`` or ``countNumber`` of ``true`` passed as ``1``. The number
        ``1`` must still pass; the boolean ``true`` and ``false``, the string ``"1"``,
        and a different number must fail. The valid fixture is never modified.
        """
        conformance = 'module.conformance_repository.aws_ecr_lifecycle_policy.this[0]'

        def planned_with(field, value):
            plan = synthetic_plan('dev')
            after = change_of(plan, conformance)['change']['after']
            document = json.loads(after['policy'])
            rule = document['rules'][0]
            if field == 'countNumber':
                rule['selection']['countNumber'] = value
            else:
                rule[field] = value
            after['policy'] = json.dumps(document)
            return plan

        self.assertPasses('dev', planned_with('rulePriority', 1))
        self.assertPasses('dev', planned_with('countNumber', 1))
        for field, value in (('rulePriority', True), ('rulePriority', False), ('rulePriority', '1'),
                             ('rulePriority', 2), ('countNumber', True), ('countNumber', False),
                             ('countNumber', '1')):
            with self.subTest(field=field, value=value):
                report = VERIFIER.verify('dev', planned_with(field, value))
                self.assertEqual(report['result'], 'FAIL')
                self.assertIn(f'policy {conformance}', failed_checks(report))

    def test_co06f_json_equal_is_type_strict_on_booleans(self):
        """The helper that backs the json-kind comparison honours JSON scalar types."""
        equal = VERIFIER._json_equal
        self.assertTrue(equal({'a': [1, {'b': 2}]}, {'a': [1, {'b': 2}]}))
        self.assertTrue(equal(1, 1.0))
        self.assertFalse(equal(True, 1))
        self.assertFalse(equal(1, True))
        self.assertFalse(equal(False, 0))
        self.assertFalse(equal({'p': True}, {'p': 1}))
        self.assertFalse(equal([1], [True]))
        self.assertFalse(equal('1', 1))
        self.assertFalse(equal({'a': 1}, {'a': 1, 'b': 2}))


if __name__ == '__main__':
    unittest.main()


# --- #132: an update of the DEV repositories output that only adds the created repositories ---

NEW_ARTIFACTS = ('python3-13-dev', 'python3-14-dev')
# D11 (#211): the six artifacts of go1-27, nodejs26 and python3-15. Their plan creates only the
# repository and the lifecycle policy of each (D17: only new resources of these six repositories).
D11_ARTIFACTS = ('go1-27', 'go1-27-dev', 'nodejs26', 'nodejs26-dev', 'python3-15', 'python3-15-dev')


def artifacts_file():
    """The artifacts as infra/catalog/artifacts.json lists them.

    It has a name of its own: under the name ``catalog_artifacts`` it replaced, in this module, the
    function of the package imported at the top, and PY-01 and PY-02 compared the file with itself
    (D17, P2, on #211)."""
    return json.loads((INFRA / 'catalog' / 'artifacts.json').read_text(encoding='utf-8'))


def catalog_growth_plan(new=NEW_ARTIFACTS, extra_outputs=None):
    """The expected plan of #122 (P6 of 6775109423): the repository and lifecycle of each new
    artifact created, every other address no-op, roles deleted, and repositories updated from the
    value the prior state holds to the same value plus one entry per new artifact.

    ``extra_outputs`` replaces the roles deletion of #122: D11 comes after that apply, so its plan
    has no roles output (``{}``)."""
    created = {f'module.image_base_repository["{artifact}"].{resource}' for artifact in new
               for resource in ('aws_ecr_repository.this', 'aws_ecr_lifecycle_policy.this[0]')}
    plan = synthetic_plan('dev', [address for address in contract_addresses('dev') if address not in created],
                          extra_outputs={'roles': ['delete']} if extra_outputs is None else extra_outputs)
    artifacts = artifacts_file()
    before = {'image_base': {a: f'image-base-{a}' for a in artifacts if a not in new},
              'conformance': 'distroless-v2-conformance'}
    after = {'image_base': {a: f'image-base-{a}' for a in artifacts}, 'conformance': 'distroless-v2-conformance'}
    plan['output_changes']['repositories'] = {'actions': ['update'], 'before': before, 'after': after,
                                              'after_unknown': False, 'before_sensitive': False,
                                              'after_sensitive': False}
    plan['prior_state']['values']['outputs']['repositories']['value'] = copy.deepcopy(before)
    plan['applyable'] = True
    return plan


class OutputUpdateTests(unittest.TestCase):
    """#132 (CL-10 §6.9): the only update of a contract output that passes is the DEV
    ``repositories`` output gaining one entry per image-base repository the same plan creates.
    Every resource check is as before: a change to an existing resource still fails."""

    def assertOnlyRepositoriesFails(self, plan, reason):
        report = VERIFIER.verify('dev', plan)
        self.assertEqual(report['result'], 'FAIL')
        self.assertEqual(failed_checks(report), ['output repositories'])
        detail = next(check['detail'] for check in report['checks'] if check['check'] == 'output repositories')
        self.assertIn(reason, detail)

    def test_the_expected_plan_of_122_passes(self):
        report = VERIFIER.verify('dev', catalog_growth_plan())
        self.assertEqual(failed_checks(report), [])
        self.assertEqual(report['result'], 'PASS')
        detail = next(check['detail'] for check in report['checks'] if check['check'] == 'output repositories')
        self.assertIn("['python3-13-dev', 'python3-14-dev'] added", detail)

    def test_the_expected_plan_of_d11_passes(self):
        # D17 (#211): twelve creations, the repository and the lifecycle policy of each of the six
        # repositories, every other address no-op, and the repositories output gaining six entries.
        plan = catalog_growth_plan(D11_ARTIFACTS, extra_outputs={})
        created = sorted(change['address'] for change in plan['resource_changes']
                         if change['change']['actions'] == ['create'])
        self.assertEqual(created, sorted(f'module.image_base_repository["{artifact}"].{resource}'
                                         for artifact in D11_ARTIFACTS
                                         for resource in ('aws_ecr_lifecycle_policy.this[0]', 'aws_ecr_repository.this')))
        self.assertEqual({tuple(change['change']['actions']) for change in plan['resource_changes']
                          if change['address'] not in created}, {('no-op',)})
        self.assertEqual({name for name, change in plan['output_changes'].items() if change['actions'] != ['no-op']},
                         {'repositories'})
        report = VERIFIER.verify('dev', plan)
        self.assertEqual((failed_checks(report), report['result']), ([], 'PASS'))
        detail = next(check['detail'] for check in report['checks'] if check['check'] == 'output repositories')
        self.assertIn(f'{list(D11_ARTIFACTS)} added', detail)

    def test_the_d11_plan_fails_with_any_change_beyond_the_six_repositories(self):
        for address in ('module.image_base_repository["go1-26"].aws_ecr_repository.this',
                        'module.image_base_repository["python3-14-dev"].aws_ecr_lifecycle_policy.this[0]'):
            for actions in (['update'], ['delete'], ['delete', 'create']):
                with self.subTest(address=address, actions=actions):
                    plan = catalog_growth_plan(D11_ARTIFACTS, extra_outputs={})
                    change_of(plan, address)['change']['actions'] = actions
                    self.assertEqual(VERIFIER.verify('dev', plan)['result'], 'FAIL')
        # One of the six missing from the plan is not the D11 plan either.
        partial = catalog_growth_plan(D11_ARTIFACTS[:-1], extra_outputs={})
        self.assertNotEqual(
            sorted(change['address'] for change in partial['resource_changes'] if change['change']['actions'] == ['create']),
            sorted(change['address'] for change in catalog_growth_plan(D11_ARTIFACTS, extra_outputs={})['resource_changes']
                   if change['change']['actions'] == ['create']))

    def test_one_new_artifact_passes_too(self):
        self.assertEqual(failed_checks(VERIFIER.verify('dev', catalog_growth_plan(('python3-14-dev',)))), [])

    def test_each_other_change_of_the_value_fails_on_its_own(self):
        def changed(mutate):
            plan = catalog_growth_plan()
            mutate(plan['output_changes']['repositories'], plan)
            return plan

        def drop(change, plan):
            del change['after']['image_base']['go1-26']

        def rename(change, plan):
            change['after']['image_base']['go1-26'] = 'image-base-go1-26-v2'

        def replace_entry(change, plan):
            del change['after']['image_base']['go1-26']
            change['after']['image_base']['go1-26-x'] = 'image-base-go1-26-x'

        def extra_entry(change, plan):
            change['after']['image_base']['ghost'] = 'image-base-ghost'

        def missing_entry(change, plan):
            del change['after']['image_base']['python3-14-dev']

        def wrong_name(change, plan):
            change['after']['image_base']['python3-14-dev'] = 'other-name'

        def conformance(change, plan):
            change['after']['conformance'] = 'other-conformance'

        def new_key(change, plan):
            change['after']['roles'] = {}

        def unknown(change, plan):
            change['after_unknown'] = {'image_base': {'python3-14-dev': True}}

        def sensitive_after(change, plan):
            change['after_sensitive'] = True

        def sensitive_before(change, plan):
            change['before_sensitive'] = {'image_base': {'go1-26': True}}

        def sensitive_state(change, plan):
            plan['prior_state']['values']['outputs']['repositories']['sensitive'] = True

        def other_before(change, plan):
            change['before']['image_base']['go1-26'] = 'image-base-elsewhere'
            change['after']['image_base']['go1-26'] = 'image-base-elsewhere'

        def nothing_added(change, plan):
            change['after'] = copy.deepcopy(change['before'])

        def not_an_object(change, plan):
            change['after'] = ['image-base-go1-26']

        cases = {'an entry deleted': (drop, 'entries removed'), 'an entry renamed': (rename, 'entries changed'),
                 'an entry replaced': (replace_entry, 'entries removed'),
                 'an entry without a created repository': (extra_entry, 'but the plan creates'),
                 'a created repository without its entry': (missing_entry, 'but the plan creates'),
                 'a new entry with another name': (wrong_name, 'not named image-base-<artifact>'),
                 'conformance changed': (conformance, 'conformance changed'),
                 'a new key beside image_base and conformance': (new_key, 'is not {image_base'),
                 'a new value partly unknown': (unknown, 'unknown'),
                 'a sensitive new value': (sensitive_after, 'sensitive'),
                 'a sensitive old value': (sensitive_before, 'sensitive'),
                 'a sensitive output in the state': (sensitive_state, 'non-sensitive'),
                 'before not the value of the state': (other_before, 'before is not the value'),
                 'nothing added': (nothing_added, 'no entry added'),
                 'a value that is not an object': (not_an_object, 'is not {image_base')}
        for name, (mutate, reason) in cases.items():
            with self.subTest(name):
                self.assertOnlyRepositoriesFails(changed(mutate), reason)

    def test_only_a_created_repository_counts_and_only_for_the_repositories_output(self):
        # A replaced repository is not a creation: its entry does not justify the update.
        plan = catalog_growth_plan()
        change_of(plan, 'module.image_base_repository["python3-14-dev"].aws_ecr_repository.this')['change'][
            'actions'] = ['delete', 'create']
        self.assertIn('output repositories', failed_checks(VERIFIER.verify('dev', plan)))
        # A created lifecycle policy without its repository being created is not a creation either.
        plan = catalog_growth_plan()
        change_of(plan, 'module.image_base_repository["python3-14-dev"].aws_ecr_repository.this')['change'][
            'actions'] = ['no-op']
        self.assertIn('output repositories', failed_checks(VERIFIER.verify('dev', plan)))
        # The same additive shape on another contract output is still an update that fails.
        plan = catalog_growth_plan()
        shaped = copy.deepcopy(plan['output_changes']['repositories'])
        plan['output_changes']['buckets'] = shaped
        plan['prior_state']['values']['outputs']['buckets']['value'] = copy.deepcopy(shaped['before'])
        self.assertIn('output buckets', failed_checks(VERIFIER.verify('dev', plan)))

    def test_the_rule_reaches_no_other_output_and_no_resource(self):
        plan = catalog_growth_plan()
        plan['output_changes']['buckets']['actions'] = ['update']
        self.assertIn('output buckets', failed_checks(VERIFIER.verify('dev', plan)))
        plan = synthetic_plan('bootstrap', contract_addresses('bootstrap'))
        plan['output_changes']['state_bucket'].update(actions=['update'], before={}, after={})
        plan['applyable'] = True
        self.assertIn('output state_bucket', failed_checks(VERIFIER.verify('bootstrap', plan)))
        # An update of an existing resource still fails its action check (no loosening of resources).
        plan = catalog_growth_plan()
        change_of(plan, 'module.records_bucket.aws_s3_bucket.this')['change']['actions'] = ['update']
        self.assertEqual(failed_checks(VERIFIER.verify('dev', plan)), ['action module.records_bucket.aws_s3_bucket.this'])
        plan = catalog_growth_plan()
        change_of(plan, 'module.image_base_repository["go1-26"].aws_ecr_repository.this')['change']['actions'] = [
            'delete', 'create']
        self.assertIn('action module.image_base_repository["go1-26"].aws_ecr_repository.this',
                      failed_checks(VERIFIER.verify('dev', plan)))

    def test_an_update_is_never_admitted_without_the_output_in_the_state_or_with_another_action(self):
        # A new output (not in the prior state) must be created; a removed contract output fails the set.
        plan = catalog_growth_plan()
        del plan['prior_state']['values']['outputs']['repositories']
        self.assertIn('output repositories', failed_checks(VERIFIER.verify('dev', plan)))
        plan = catalog_growth_plan()
        plan['output_changes']['repositories']['actions'] = ['delete']
        self.assertTrue({'output repositories', 'output_set'} <= set(failed_checks(VERIFIER.verify('dev', plan))))
        plan = catalog_growth_plan()
        plan['output_changes']['repositories']['actions'] = ['delete', 'create']
        self.assertIn('output repositories', failed_checks(VERIFIER.verify('dev', plan)))
        plan = catalog_growth_plan()
        plan['output_changes']['ghost'] = {'actions': ['create'], 'before': None, 'after': {}, 'after_unknown': False}
        self.assertTrue({'output ghost', 'output_set'} <= set(failed_checks(VERIFIER.verify('dev', plan))))
