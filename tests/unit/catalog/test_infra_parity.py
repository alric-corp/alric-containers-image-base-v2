"""Offline parity of infra/ with the catalog and with CL-10 (CO-06, PY-01 to PY-25).

Standard library and the package only. The module reads files under infra/; it never
runs Terraform, opens a connection, reads a credential, uses the current date or skips
a test. Every expected policy and lifecycle document below is a literal transcription
of CL-10 sections 4 and 10, independent of the fixture files and of the HCL locals they
check. Each test name starts with its PY identifier; tests without one are additions.
"""
import copy
import importlib.util
import io
import json
import re
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from distroless_factory.catalog.units import canonical_units, catalog_artifacts
from distroless_factory.lifecycle.identity import BuildTag, OperationId
from distroless_factory.lifecycle.model import Environment, EvidenceKind

INFRA = Path(__file__).resolve().parents[3] / 'infra'
DEV_EXPECTED = INFRA / 'dev' / 'tests' / 'expected'
WORKING_DIRECTORIES = frozenset({'.terraform', '__pycache__'})

ACCOUNT = '712107929769'
STATE_ARN = 'arn:aws:s3:::712107929769-distroless-v2-tfstate'
RECORDS_ARN = 'arn:aws:s3:::712107929769-distroless-v2-records-dev'
CONFORMANCE_ARN = 'arn:aws:s3:::712107929769-distroless-v2-conformance-dev'
UNVERSIONED_ARN = 'arn:aws:s3:::712107929769-distroless-v2-conformance-unversioned-dev'
REPOSITORY_ARN = 'arn:aws:ecr:us-east-1:712107929769:repository/'
OPERATOR_ARN = 'arn:aws:iam::712107929769:role/itau-github-repo-factory-distroless-v2'
OIDC_PROVIDER = 'arn:aws:iam::712107929769:oidc-provider/token.actions.githubusercontent.com'
OPERATOR_SUBJECT = 'repo:alric-corp@178685987/alric-containers-image-base-v2@1424800881:ref:refs/heads/*'
TEST_PRINCIPALS = ['arn:aws:iam::712107929769:user/test-kiro-agent']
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

RECORDS_BUCKET_POLICY = {'Version': '2012-10-17', 'Statement': [
    _tls(RECORDS_ARN),
    _deny('DenyUnconditionalRecordWrite', ['s3:PutObject'],
          [RECORDS_ARN + '/v2/*/receipts/*', RECORDS_ARN + '/v2/*/evidence/*'], WITHOUT_HEADER),
    _deny('DenyRecordWriteWithOtherCondition', ['s3:PutObject'],
          [RECORDS_ARN + '/v2/*/receipts/*', RECORDS_ARN + '/v2/*/evidence/*'], OTHER_VALUE),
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


BUCKET_POLICIES = {
    INFRA / 'bootstrap' / 'tests' / 'expected' / 'state-bucket-policy.json': STATE_BUCKET_POLICY,
    DEV_EXPECTED / 'records-bucket-policy.json': RECORDS_BUCKET_POLICY,
    DEV_EXPECTED / 'conformance-bucket-policy.json': _conformance_bucket_policy(CONFORMANCE_ARN),
    DEV_EXPECTED / 'conformance-unversioned-bucket-policy.json': _conformance_bucket_policy(UNVERSIONED_ARN),
}

CONFORMANCE_TRUST_POLICY = {'Version': '2012-10-17', 'Statement': [{
    'Sid': 'AssumeByNamedPrincipalsWithSessionName',
    'Effect': 'Allow',
    'Principal': {'AWS': ['arn:aws:iam::712107929769:user/test-kiro-agent']},
    'Action': ['sts:AssumeRole'],
    'Condition': {'StringLike': {'sts:RoleSessionName': ['kiro-*']}},
}]}

OPERATOR_TRUST_POLICY = {'Version': '2012-10-17', 'Statement': [{
    'Sid': 'GitHubActionsV2Branches',
    'Effect': 'Allow',
    'Principal': {'Federated': 'arn:aws:iam::712107929769:oidc-provider/token.actions.githubusercontent.com'},
    'Action': 'sts:AssumeRoleWithWebIdentity',
    'Condition': {
        'StringEquals': {'token.actions.githubusercontent.com:aud': 'sts.amazonaws.com'},
        'StringLike': {'token.actions.githubusercontent.com:sub':
                       'repo:alric-corp@178685987/alric-containers-image-base-v2@1424800881:ref:refs/heads/*'},
    },
}]}

OPERATOR_PERMISSION_POLICY = {'Version': '2012-10-17', 'Statement': [
    {'Sid': 'RecordsBucket', 'Effect': 'Allow',
     'Action': ['s3:GetBucketPolicy', 's3:GetBucketVersioning', 's3:ListBucket', 's3:ListBucketVersions'],
     'Resource': ['arn:aws:s3:::712107929769-distroless-v2-records-dev']},
    {'Sid': 'RecordsRead', 'Effect': 'Allow', 'Action': ['s3:GetObject', 's3:GetObjectVersion'],
     'Resource': ['arn:aws:s3:::712107929769-distroless-v2-records-dev/v2/*']},
    {'Sid': 'RecordsWrite', 'Effect': 'Allow', 'Action': ['s3:PutObject'],
     'Resource': ['arn:aws:s3:::712107929769-distroless-v2-records-dev/v2/DEV/receipts/*',
                  'arn:aws:s3:::712107929769-distroless-v2-records-dev/v2/DEV/evidence/*',
                  'arn:aws:s3:::712107929769-distroless-v2-records-dev/v2/DEV/state/*']},
    {'Sid': 'ImageBaseRepositories', 'Effect': 'Allow',
     'Action': ['ecr:BatchGetImage', 'ecr:DescribeImages', 'ecr:DescribeRepositories', 'ecr:PutImage'],
     'Resource': ['arn:aws:ecr:us-east-1:712107929769:repository/image-base-*']},
]}

CONFORMANCE_PERMISSION_POLICY = {'Version': '2012-10-17', 'Statement': [
    {'Sid': 'ConformanceBuckets', 'Effect': 'Allow',
     'Action': ['s3:GetBucketPolicy', 's3:GetBucketVersioning', 's3:ListBucket', 's3:ListBucketVersions'],
     'Resource': ['arn:aws:s3:::712107929769-distroless-v2-conformance-dev',
                  'arn:aws:s3:::712107929769-distroless-v2-conformance-unversioned-dev']},
    {'Sid': 'ConformanceObjects', 'Effect': 'Allow',
     'Action': ['s3:DeleteObject', 's3:DeleteObjectVersion', 's3:GetObject', 's3:GetObjectVersion', 's3:PutObject'],
     'Resource': ['arn:aws:s3:::712107929769-distroless-v2-conformance-dev/runs/*',
                  'arn:aws:s3:::712107929769-distroless-v2-conformance-unversioned-dev/runs/*']},
    {'Sid': 'ConformanceRepository', 'Effect': 'Allow',
     'Action': ['ecr:BatchCheckLayerAvailability', 'ecr:BatchDeleteImage', 'ecr:BatchGetImage',
                'ecr:CompleteLayerUpload', 'ecr:DescribeImages', 'ecr:DescribeRepositories',
                'ecr:InitiateLayerUpload', 'ecr:PutImage', 'ecr:UploadLayerPart'],
     'Resource': ['arn:aws:ecr:us-east-1:712107929769:repository/distroless-v2-conformance']},
    {'Sid': 'AbsentConformanceRepositoryRead', 'Effect': 'Allow',
     'Action': ['ecr:BatchGetImage', 'ecr:DescribeImages', 'ecr:DescribeRepositories'],
     'Resource': ['arn:aws:ecr:us-east-1:712107929769:repository/distroless-v2-conformance-absent']},
]}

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
    'alric-distroless-sbom', 'itau-github-repo-factory-distroless-v1', 'alric-image-base-factory',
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
        self.assertEqual(len(paths), 11)
        for path in paths:
            with self.subTest(path=str(path.relative_to(INFRA))):
                text = path.read_text(encoding='utf-8')
                self.assertTrue(text.isascii())
                self.assertEqual(text, json.dumps(load_json(path), indent=2) + '\n')

    def test_py04_repository_names_follow_the_ecr_rules(self):
        names = [f'image-base-{artifact}' for artifact in load_json(INFRA / 'catalog' / 'artifacts.json')]
        names.append('distroless-v2-conformance')
        self.assertEqual(len(names), 17)
        for name in names:
            with self.subTest(name=name):
                self.assertTrue(2 <= len(name) <= 256)
                self.assertIsNotNone(ECR_NAME.fullmatch(name))

    def test_py05_planned_addresses_are_sorted_and_cover_every_artifact(self):
        dev = (DEV_EXPECTED / 'plan-addresses.txt').read_text(encoding='ascii')
        bootstrap = (INFRA / 'bootstrap' / 'tests' / 'expected' / 'plan-addresses.txt').read_text(encoding='ascii')
        for text, count in ((dev, 57), (bootstrap, 6)):
            lines = text.splitlines()
            self.assertTrue(text.endswith('\n'))
            self.assertEqual(len(lines), count)
            self.assertEqual(lines, sorted(set(lines)))
        ecr = [line for line in dev.splitlines() if line.startswith('module.image_base_repository[')]
        expected = sorted(f'module.image_base_repository["{artifact}"].{resource}'
                          for artifact in catalog_artifacts()
                          for resource in ('aws_ecr_lifecycle_policy.this', 'aws_ecr_repository.this'))
        self.assertEqual(ecr, expected)
        self.assertNotIn('module.operator_role', dev)


class OfflineTestHygieneTests(unittest.TestCase):
    def test_py06_every_terraform_test_is_a_mocked_plan(self):
        paths = list(infra_files('.tftest.hcl'))
        self.assertEqual(len(paths), 5)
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
        self.assertEqual(len(paths), 29)
        for path in paths:
            with self.subTest(path=str(path.relative_to(INFRA))):
                code = hcl_code(path.read_text(encoding='ascii'))
                self.assertIsNone(words.search(code))
                self.assertIsNone(blocks.search(code))

    def test_py08_versions_and_locks_pin_terraform_and_the_provider(self):
        for root in ('bootstrap', 'dev'):
            with self.subTest(root=root):
                self.assertEqual((INFRA / root / 'versions.tf').read_text(encoding='ascii'), ROOT_VERSIONS_TF)
                lock = (INFRA / root / '.terraform.lock.hcl').read_text(encoding='ascii')
                self.assertEqual(lock.count('provider "registry.terraform.io/hashicorp/aws"'), 1)
                self.assertIn('  version     = "6.70.0"\n', lock)
                self.assertIn('  constraints = "6.70.0"\n', lock)
                for value in LOCK_HASHES:
                    self.assertIn(f'"{value}"', lock)
                self.assertEqual(len(re.findall(r'"zh:[0-9a-f]{64}"', lock)), 16)

    def test_providers_backends_and_module_versions_are_the_contract_text(self):
        for root in ('bootstrap', 'dev'):
            self.assertEqual((INFRA / root / 'providers.tf').read_text(encoding='ascii'), PROVIDERS_TF)
        self.assertEqual((INFRA / 'bootstrap' / 'backend.tf').read_text(encoding='ascii'),
                         backend_tf('bootstrap/terraform.tfstate', BOOTSTRAP_BACKEND_COMMENT))
        self.assertEqual((INFRA / 'dev' / 'backend.tf').read_text(encoding='ascii'), backend_tf('dev/terraform.tfstate'))
        for module in ('s3-bucket', 'ecr-repository', 'iam-role'):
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
        self.assertEqual(len(paths), 47)
        for path in paths:
            content = path.read_bytes()
            for identifier in V1_IDENTIFIERS:
                with self.subTest(path=str(path.relative_to(INFRA)), identifier=identifier):
                    self.assertNotIn(identifier.encode('ascii'), content)

    def test_roots_declare_only_the_contract_blocks(self):
        bootstrap = hcl_code((INFRA / 'bootstrap' / 'main.tf').read_text(encoding='ascii'))
        dev = hcl_code((INFRA / 'dev' / 'main.tf').read_text(encoding='ascii'))
        declaration = re.compile(r'^(resource|data|module|import)\s+"([^"]+)"(?:\s+"([^"]+)")?', re.MULTILINE)
        self.assertEqual(declaration.findall(bootstrap),
                         [('data', 'aws_caller_identity', 'current'), ('module', 'state_bucket', '')])
        self.assertEqual(declaration.findall(dev), [
            ('data', 'aws_caller_identity', 'current'), ('module', 'records_bucket', ''),
            ('module', 'conformance_bucket', ''), ('module', 'conformance_unversioned_bucket', ''),
            ('module', 'image_base_repository', ''), ('module', 'conformance_repository', ''),
            ('module', 'conformance_role', ''),
        ])
        for path in infra_files('.tf'):
            code = hcl_code(path.read_text(encoding='ascii'))
            with self.subTest(path=str(path.relative_to(INFRA))):
                self.assertNotIn('default_tags', code)
                self.assertNotIn('aws_iam_policy_document', code)
                self.assertIsNone(re.search(r'\b(force_destroy|force_delete)\s*=\s*true\b', code))
                self.assertIsNone(re.search(r'^\s*(import|moved)\s*\{', code, re.MULTILINE))
                self.assertIsNone(re.search(r'aws_iam_role_policy_attachment"|\bmanaged_policy_arns\b|\binline_policy\s*\{',
                                            code))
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
        for name, arn, runs in (('records-bucket-policy.json', RECORDS_ARN, (None,)),
                                ('conformance-bucket-policy.json', CONFORMANCE_ARN, RUNS),
                                ('conformance-unversioned-bucket-policy.json', UNVERSIONED_ARN, RUNS)):
            document = load_json(DEV_EXPECTED / name)
            absent = statement(document, 'DenyUnconditionalRecordWrite')
            other = statement(document, 'DenyRecordWriteWithOtherCondition')
            for item in (absent, other):
                self.assertEqual(item['Action'], ['s3:PutObject'])
            self.assertEqual(absent['Condition'], {'Null': {'s3:if-none-match': 'true'}})
            self.assertEqual(other['Condition'], {'Null': {'s3:if-none-match': 'false'},
                                                  'StringNotEquals': {'s3:if-none-match': '*'}})
            self.assertEqual(absent['Resource'], other['Resource'])
            for run in runs:
                with self.subTest(policy=name, run=run):
                    for key in object_arns(arn, ALL_RECORD_KEYS, run):
                        self.assertTrue(covered(absent['Resource'], key), key)
                    for key in object_arns(arn, ALL_STATE_KEYS, run):
                        self.assertFalse(covered(absent['Resource'], key), key)

    def test_py14_deletion_lifecycle_and_versioning_denies(self):
        records = load_json(DEV_EXPECTED / 'records-bucket-policy.json')
        deletion = statement(records, 'DenyRecordDeletion')
        self.assertEqual(deletion['Action'], ['s3:DeleteObject', 's3:DeleteObjectVersion'])
        self.assertEqual(deletion['Resource'], [RECORDS_ARN + '/v2/*'])
        for key in object_arns(RECORDS_ARN, ALL_RECORD_KEYS + ALL_STATE_KEYS):
            self.assertTrue(covered(deletion['Resource'], key), key)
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

    def test_py15_inline_policies_grant_exactly_the_contract_actions(self):
        operator = load_json(DEV_EXPECTED / 'operator-permission-policy.json')
        conformance = load_json(DEV_EXPECTED / 'conformance-permission-policy.json')
        self.assertEqual(operator, OPERATOR_PERMISSION_POLICY)
        self.assertEqual(conformance, CONFORMANCE_PERMISSION_POLICY)
        for document in (operator, conformance):
            for item in document['Statement']:
                self.assertEqual(item['Effect'], 'Allow')
                self.assertNotIn('Principal', item)
                self.assertNotIn('NotAction', item)
                self.assertNotIn('ecr:ListImageReferrers', item['Action'])
                self.assertFalse(any('*' in action for action in item['Action']))
        operator_actions = [action for item in operator['Statement'] for action in item['Action']]
        self.assertEqual(sorted(action for action in operator_actions if action.startswith('ecr:')),
                         ['ecr:BatchGetImage', 'ecr:DescribeImages', 'ecr:DescribeRepositories', 'ecr:PutImage'])
        self.assertFalse([action for action in operator_actions
                          if 'Delete' in action or action.split(':')[0] in ('iam', 'sts', 'kms')
                          or action == 'ecr:GetAuthorizationToken'])
        self.assertEqual([item['Sid'] for item in operator['Statement'] if 's3:PutObject' in item['Action']],
                         ['RecordsWrite'])
        self.assertEqual(statement(operator, 'RecordsWrite')['Resource'], [
            RECORDS_ARN + '/v2/DEV/receipts/*', RECORDS_ARN + '/v2/DEV/evidence/*', RECORDS_ARN + '/v2/DEV/state/*'])
        self.assertEqual(statement(operator, 'RecordsRead')['Resource'], [RECORDS_ARN + '/v2/*'])
        self.assertEqual([item['Sid'] for item in conformance['Statement']], [
            'ConformanceBuckets', 'ConformanceObjects', 'ConformanceRepository', 'AbsentConformanceRepositoryRead'])
        existing = statement(conformance, 'ConformanceRepository')
        self.assertEqual(existing['Resource'], [REPOSITORY_ARN + 'distroless-v2-conformance'])
        self.assertEqual(len(existing['Action']), 9)
        absent = statement(conformance, 'AbsentConformanceRepositoryRead')
        self.assertEqual(absent, {'Sid': 'AbsentConformanceRepositoryRead', 'Effect': 'Allow',
                                  'Action': ['ecr:BatchGetImage', 'ecr:DescribeImages', 'ecr:DescribeRepositories'],
                                  'Resource': [REPOSITORY_ARN + 'distroless-v2-conformance-absent']})
        conformance_actions = {action for item in conformance['Statement'] for action in item['Action']}
        for refused in ('ecr:GetAuthorizationToken', 'ecr:GetDownloadUrlForLayer', 'ecr:ListImages',
                        'ecr:StartLifecyclePolicyPreview', 'ecr:GetLifecyclePolicyPreview',
                        'ecr:UpdateImageStorageClass'):
            self.assertNotIn(refused, conformance_actions)
        absent_arn = REPOSITORY_ARN + 'distroless-v2-conformance-absent'
        self.assertEqual([item['Sid'] for item in conformance['Statement'] if covered(item['Resource'], absent_arn)],
                         ['AbsentConformanceRepositoryRead'])

    def test_py16_operator_writes_only_the_dev_record_spaces(self):
        operator = load_json(DEV_EXPECTED / 'operator-permission-policy.json')
        write = statement(operator, 'RecordsWrite')['Resource']
        read = statement(operator, 'RecordsRead')['Resource']
        dev_keys = record_keys(Environment.DEV) + state_keys(Environment.DEV)
        for key in object_arns(RECORDS_ARN, dev_keys):
            self.assertTrue(covered(write, key), key)
        refused = record_keys(Environment.HOM) + state_keys(Environment.HOM) + [
            'v2/DEV/other/x.json', 'state/go1-26.json', 'releases/r1-a1/manifest.json', 'v2/DEV/receipts',
            'v2/dev/receipts/go1-26/op-promote-r200-a1.json', 'go1-26.json']
        for key in object_arns(RECORDS_ARN, refused):
            self.assertFalse(covered(write, key), key)
        for key in object_arns(RECORDS_ARN, ALL_RECORD_KEYS + ALL_STATE_KEYS):
            self.assertTrue(covered(read, key), key)

    def test_py17_operator_repositories_are_the_image_base_prefix(self):
        images = statement(load_json(DEV_EXPECTED / 'operator-permission-policy.json'), 'ImageBaseRepositories')
        self.assertEqual(images['Resource'], ['arn:aws:ecr:us-east-1:712107929769:repository/image-base-*'])
        self.assertEqual(images['Action'],
                         ['ecr:BatchGetImage', 'ecr:DescribeImages', 'ecr:DescribeRepositories', 'ecr:PutImage'])
        names = [f'image-base-{artifact}' for artifact in catalog_artifacts()]
        names += ['image-base-ruby3-4', 'image-base-ruby3-4-dev', 'image-base-team/go1-27']
        for name in names:
            self.assertTrue(covered(images['Resource'], REPOSITORY_ARN + name), name)
        for arn in (REPOSITORY_ARN + 'distroless-v2-conformance', REPOSITORY_ARN + 'distroless-v2-conformance-absent',
                    REPOSITORY_ARN + 'imagebase-go1-26', REPOSITORY_ARN + 'base-image-go1-26',
                    'arn:aws:ecr:us-east-1:248908662184:repository/image-base-go1-26',
                    'arn:aws:ecr:sa-east-1:712107929769:repository/image-base-go1-26'):
            self.assertFalse(covered(images['Resource'], arn), arn)

    def test_py18_trusts_are_exact(self):
        conformance = load_json(DEV_EXPECTED / 'conformance-trust-policy.json')
        self.assertEqual(conformance, CONFORMANCE_TRUST_POLICY)
        (assume,) = conformance['Statement']
        self.assertEqual(assume['Action'], ['sts:AssumeRole'])
        self.assertEqual(assume['Condition'], {'StringLike': {'sts:RoleSessionName': ['kiro-*']}})
        principals = assume['Principal']['AWS']
        self.assertEqual(principals, sorted(principals))
        for arn in principals:
            self.assertRegex(arn, r'^arn:aws:iam::712107929769:(user|role)/[A-Za-z0-9_+=,.@/-]+$')
            self.assertNotIn('/aws-reserved/', arn)
            self.assertFalse(arn.startswith('arn:aws:iam::712107929769:role/distroless-v2-'))
            self.assertNotEqual(arn, OPERATOR_ARN)
        operator = load_json(DEV_EXPECTED / 'operator-trust-policy.json')
        self.assertEqual(operator, OPERATOR_TRUST_POLICY)
        (federated,) = operator['Statement']
        self.assertEqual(set(federated), {'Sid', 'Effect', 'Principal', 'Action', 'Condition'})
        self.assertEqual(federated['Principal'], {'Federated': OIDC_PROVIDER})
        self.assertEqual(federated['Action'], 'sts:AssumeRoleWithWebIdentity')
        self.assertEqual(set(federated['Condition']), {'StringEquals', 'StringLike'})
        self.assertEqual(federated['Condition']['StringEquals'],
                         {'token.actions.githubusercontent.com:aud': 'sts.amazonaws.com'})
        self.assertEqual(federated['Condition']['StringLike'], {'token.actions.githubusercontent.com:sub': OPERATOR_SUBJECT})
        subject = federated['Condition']['StringLike']['token.actions.githubusercontent.com:sub']
        self.assertEqual(subject.count('*'), 1)
        self.assertTrue(subject.endswith(':ref:refs/heads/*'))
        self.assertNotIn('?', subject)
        self.assertFalse(any(name.endswith('IfExists') or name.startswith(('ForAnyValue:', 'ForAllValues:'))
                             for name in federated['Condition']))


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
TRUST = 'module.conformance_role.aws_iam_role.this'
RECORDS_POLICY = 'module.records_bucket.aws_s3_bucket_policy.this'
POLICY_FILES = {
    'module.state_bucket.aws_s3_bucket_policy.this': INFRA / 'bootstrap' / 'tests' / 'expected' / 'state-bucket-policy.json',
    RECORDS_POLICY: DEV_EXPECTED / 'records-bucket-policy.json',
    'module.conformance_bucket.aws_s3_bucket_policy.this': DEV_EXPECTED / 'conformance-bucket-policy.json',
    'module.conformance_unversioned_bucket.aws_s3_bucket_policy.this':
        DEV_EXPECTED / 'conformance-unversioned-bucket-policy.json',
    'module.conformance_role.aws_iam_role_policy.this': DEV_EXPECTED / 'conformance-permission-policy.json',
    'module.conformance_repository.aws_ecr_lifecycle_policy.this':
        INFRA / 'dev' / 'policies' / 'ecr-lifecycle-conformance.json',
}


def contract_addresses(root):
    return (INFRA / root / 'tests' / 'expected' / 'plan-addresses.txt').read_text(encoding='ascii').splitlines()


def planned_after(address, principals):
    if address in POLICY_FILES:
        return {'policy': POLICY_FILES[address].read_text(encoding='ascii')}
    if address.endswith('.aws_ecr_lifecycle_policy.this'):
        return {'policy': (INFRA / 'dev' / 'policies' / 'ecr-lifecycle-image-base.json').read_text(encoding='ascii')}
    if address == TRUST:
        trust = load_json(DEV_EXPECTED / 'conformance-trust-policy.json')
        trust['Statement'][0]['Principal'] = {'AWS': sorted(principals)}
        return {'assume_role_policy': json.dumps(trust)}
    return {'tags': {'Environment': 'DEV'}}


def synthetic_plan(root, existing=(), principals=TEST_PRINCIPALS):
    """A plan JSON assembled from the contract files: create, resumed or stable."""
    changes = []
    for address in contract_addresses(root):
        module, kind, _ = address.rsplit('.', 2)
        changes.append({'address': address, 'module_address': module, 'mode': 'managed', 'type': kind,
                        'name': 'this', 'provider_name': PROVIDER,
                        'change': {'actions': ['no-op'] if address in existing else ['create'],
                                   'before': None, 'after': planned_after(address, principals)}})
    plan = {'format_version': '1.2', 'terraform_version': '1.15.8', 'resource_changes': changes,
            'applyable': any(change['change']['actions'] != ['no-op'] for change in changes),
            'complete': True, 'errored': False}
    if root == 'dev':
        plan['variables'] = {'trusted_principal_arns': {'value': {'conformance': list(principals)}}}
    if existing:
        plan['prior_state'] = {'format_version': '1.0', 'terraform_version': '1.15.8', 'values': {'root_module': {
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

    def test_py23_contract_plans_pass_new_resumed_and_stable(self):
        for root, count in (('bootstrap', 6), ('dev', 57)):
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
                    self.assertEqual(sum(check.startswith('policy ') for check in checks), 1 if root == 'bootstrap' else 21)
                    self.assertEqual(sum(check.startswith('trust ') for check in checks), int(root == 'dev'))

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

        def extra_principal(plan):
            trust = json.loads(change_of(plan, TRUST)['change']['after']['assume_role_policy'])
            trust['Statement'][0]['Principal']['AWS'].append('arn:aws:iam::712107929769:user/test-other-agent')
            change_of(plan, TRUST)['change']['after']['assume_role_policy'] = json.dumps(trust)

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
            conformance = 'module.conformance_repository.aws_ecr_lifecycle_policy.this'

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
                                  'policy module.conformance_repository.aws_ecr_lifecycle_policy.this'),
            'countNumber true': (lifecycle_field('countNumber', True),
                                 'policy module.conformance_repository.aws_ecr_lifecycle_policy.this'),
            'format version 2.0': (top('format_version', '2.0'), 'format_version'),
            'drift': (top('resource_drift', [{'address': address}]), 'no_resource_drift'),
            'extra conformance principal in trust': ((extra_principal, ()), 'trust '),
            'altered managed policy': ((altered_policy, ()), 'policy '),
            'extra policy condition': ((extra_condition, ()), 'policy '),
            'managed operator role': (extra('module.operator_role.aws_iam_role.this'), 'address_set'),
            'data source other than the account guard': ((other_data_source, ()), 'data_source '),
        }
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
        with self.subTest('bootstrap policy altered'):
            plan = synthetic_plan('bootstrap')
            target = change_of(plan, 'module.state_bucket.aws_s3_bucket_policy.this')['change']['after']
            target['policy'] = target['policy'].replace('s3:PutLifecycleConfiguration', 's3:PutBucketLifecycle')
            self.assertIn('policy module.state_bucket.aws_s3_bucket_policy.this',
                          failed_checks(VERIFIER.verify('bootstrap', plan)))
        with self.subTest('unknown root'):
            self.assertEqual(VERIFIER.verify('hom', synthetic_plan('dev'))['result'], 'FAIL')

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
        trust_after = change_of(plan, TRUST)['change']['after']
        trust = json.loads(trust_after['assume_role_policy'])
        trust['Statement'][0]['Principal']['AWS'] = trust['Statement'][0]['Principal']['AWS'][0]
        trust['Statement'][0]['Action'] = 'sts:AssumeRole'
        trust['Statement'][0]['Condition']['StringLike']['sts:RoleSessionName'] = 'kiro-*'
        trust_after['assume_role_policy'] = json.dumps(trust)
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
        conformance = 'module.conformance_repository.aws_ecr_lifecycle_policy.this'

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
