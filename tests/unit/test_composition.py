"""CL-09 §2.4, §3, §4 and §5: configuration, composition order, the AWS-mode refusal and the preflight.

The composition runs over a stand-in ``AwsDrivers`` (no session, network or credential) and
injected backends built on the use-case fakes; the policies are the repository's own,
read by the CL-08 provider. What runs in a fresh interpreter (``-I -B``) proves which
modules an import loads; it does not see an import inside a function, which the boundary
rule of CL-09 §2.3 covers. Nothing here proves STS, S3, ECR or IAM (CL-09 §11.4).
"""
import functools
import hashlib
import io
import json
import os
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import boto3
import botocore.exceptions
import botocore.stub

import distroless_factory
from distroless_factory import composition
from distroless_factory.adapters.destination import CheckResult, DestinationCheck
from distroless_factory.adapters.s3_receipts import ResponseLost, StorageError
from distroless_factory.cli import main
from distroless_factory.composition import (
    BackendParts, Command, ConfigurationError, Invocation, PreflightRefused, PreflightResult, compose,
    judge_identity, load_configuration, parse_configuration,
)
from distroless_factory.adapters.policy_codec import PolicyConfigurationError
from distroless_factory.drivers import s3, sts
from distroless_factory.lifecycle.identity import OperationId, ProducerIdentity
from distroless_factory.lifecycle.model import Environment
from distroless_factory.lifecycle.usecases import LifecyclePorts, ReconcileMode
from tests.reference_s3.model import FakeBucket
from tests.unit.adapters.model_transport import ModelTransport
from tests.unit.adapters.test_destination import Scripted
from tests.unit.composition_fakes import CALLER_ARN, DEV_BYTES, REGISTRY_PASSED, ROOT, wall_clock
from tests.unit.drivers import test_sts as sts_tests
from tests.unit.lifecycle.usecase_fakes import NOW, World, release

BASE = DEV_BYTES.decode('utf-8')
LOCAL = BASE.replace('"../../../policies"', '"../policies"')
OP = OperationId.parse('op-promote-r200-a1')
DEV, HOM = Environment.DEV, Environment.HOM
V2 = ProducerIdentity('alric-corp/alric-containers-image-base-v2', 1424800881, 178685987)
CL10_POLICY = (ROOT / 'infra' / 'dev' / 'tests' / 'expected' / 'records-bucket-policy.json').read_text()
ANSWER = {'Account': '712107929769', 'Arn': CALLER_ARN, 'UserId': 'AROAEXAMPLE:github-r200-a1',
          'ResponseMetadata': {'RequestId': 'request-id-never-in-the-report', 'HTTPStatusCode': 200}}
HOM_SECTION = '''
[environments.HOM]
account = "248908662184"
region = "sa-east-1"
profile = "hom-operator"
role_arn = "arn:aws:iam::248908662184:role/hom-operator"
policies_dir = "../policies"
clock = "system"

[environments.HOM.records]
bucket = "248908662184-distroless-v2-records-hom"
base_prefix = ""
policy_deny_sids = ["DenyInsecureTransport"]

[environments.HOM.registry]
repository_prefix = "image-base-"
'''
# CL-09 §3.4, verbatim.
EXAMPLE = '''# Factory Distroless V2: operational configuration (CL-09, schema_version 1).
schema_version = 1

[environments.DEV]
account = "712107929769"
region = "us-east-1"
profile = "itau-github-repo-factory-distroless-v2"
role_arn = "arn:aws:iam::712107929769:role/itau-github-repo-factory-distroless-v2"
policies_dir = "../alric-containers-image-base-v2/policies"
clock = "system"
authorized_window = "dev-2026102401"

[environments.DEV.records]
bucket = "712107929769-distroless-v2-records-dev"
base_prefix = ""
policy_deny_sids = ["DenyInsecureTransport", "DenyUnconditionalRecordWrite",
                    "DenyRecordWriteWithOtherCondition", "DenyRecordDeletion",
                    "DenyVersioningChange", "DenyLifecycleConfiguration"]

[environments.DEV.registry]
repository_prefix = "image-base-"
'''


def variant(old, new, text=LOCAL):
    if old not in text:
        raise AssertionError(f'{old!r} is not in the configuration text')
    return text.replace(old, new, 1)


class FakeSession:
    """What open_session returns; its secrets must never reach the report."""

    aws_access_key_id = 'AKIASTANDINSECRETKEY'
    aws_secret_access_key = 'stand-in-secret-access-key'
    aws_session_token = 'stand-in-session-token'


class FakeAws:
    """AwsDrivers without any network; records every call in order."""

    def __init__(self, answer=ANSWER, *, error=None, versioning='Enabled', policy=CL10_POLICY):
        self.answer, self.error = answer, error
        self.calls = []
        self.session = FakeSession()
        self.model = ModelTransport(FakeBucket(page_size=1))
        self.bucket = Scripted(versioning=versioning, document=policy)

    def open_session(self, profile, region):
        self.calls.append(('open_session', profile, region))
        return self.session

    def caller_identity(self, session, region):
        self.calls.append(('caller_identity', session, region))
        if self.error is not None:
            raise self.error
        return self.answer

    def records_transport(self, session, configuration):
        self.calls.append(('records_transport', session))
        return self.model

    def bucket_configuration(self, session, configuration):
        self.calls.append(('bucket_configuration', session))
        return self.bucket

    def ecr_transport(self, session, configuration):
        self.calls.append(('ecr_transport', session))
        return FakeEcrTransport(configuration.region)


class FakeEcrTransport:
    """A RegistryTransport stand-in: carries a region (checked at destination construction).

    Its operations are not exercised by compose assembly (only the default registry's lazy check
    and the index read call them); the default-backend tests assert construction and preflight.
    """

    def __init__(self, region):
        self.region = region

    def describe_tag(self, registry_id, repository, tag):  # pragma: no cover - not called at assembly
        raise AssertionError('describe_tag is not called during composition')

    def get_manifest(self, registry_id, repository, digest, accepted_media_types):  # pragma: no cover
        raise AssertionError('get_manifest is not called during composition')

    def put_image(self, registry_id, repository, manifest, media_type, tag, digest):  # pragma: no cover
        raise AssertionError('put_image is not called during composition')

    def describe_repository(self, registry_id, repository):  # pragma: no cover - not called at assembly
        raise AssertionError('describe_repository is not called during composition')


def backends(world, registry_checks=(lambda: REGISTRY_PASSED,)):
    return {'releases': lambda session, configuration: BackendParts(world.ports.releases),
            'registry': lambda session, configuration: BackendParts(world.ports.registry, registry_checks),
            'verifier': lambda session, configuration: BackendParts(world.ports.verifier)}


class Workspace:
    """A configuration file and a copy of the repository policies in a temporary directory."""

    def __init__(self, test, text=LOCAL, name='factory.toml'):
        directory = tempfile.TemporaryDirectory()
        test.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        shutil.copytree(ROOT / 'policies', self.root / 'policies')
        (self.root / 'conf').mkdir()
        self.config = self.root / 'conf' / name
        self.write(text)

    def write(self, data):
        self.config.write_bytes(data.encode('utf-8') if isinstance(data, str) else data)
        return str(self.config)


def invocation(config, command=Command.PLAN, *, environment=DEV, window=None, mode=None, release_text=None):
    return Invocation(command, str(config), environment, OP, release=release_text, mode=mode, window=window)


class ExampleTests(unittest.TestCase):
    def test_the_section_3_4_example_and_the_fixture_are_valid(self):
        example = parse_configuration(EXAMPLE).environments
        fixture = parse_configuration(BASE).environments
        self.assertEqual(len(example), 1)
        self.assertEqual(example[0].environment, DEV)
        self.assertEqual(example[0].policies_dir, '../alric-containers-image-base-v2/policies')
        self.assertEqual(fixture[0].policies_dir, '../../../policies')
        self.assertEqual(example[0].__class__(**{**example[0].__dict__, 'policies_dir': fixture[0].policies_dir}),
                         fixture[0])
        self.assertEqual(EXAMPLE.replace('../alric-containers-image-base-v2/policies', '../../../policies'), BASE)

    def test_the_fixture_points_at_the_repository_policies(self):
        root = os.path.normpath(os.path.join(ROOT / 'tests' / 'fixtures' / 'config', '../../../policies'))
        self.assertEqual(Path(root), ROOT / 'policies')

    def test_the_six_deny_sids_are_the_cl10_records_policy_and_pass_the_judgement(self):
        sids = parse_configuration(BASE).environments[0].records.policy_deny_sids
        statements = json.loads(CL10_POLICY)['Statement']
        self.assertEqual(sids, tuple(item['Sid'] for item in statements if item['Effect'] == 'Deny'))
        from distroless_factory.adapters.destination import check_records_bucket
        self.assertEqual(check_records_bucket(Scripted(document=CL10_POLICY), sids)[1].result, CheckResult.PASSED)

    def test_toml_1_1_constructs_are_accepted_or_refused_never_read_otherwise(self):
        text = variant('[environments.DEV.records]', 'registry = { repository_prefix = "image-base-", }\n\n'
                       '[environments.DEV.records]', BASE.replace(
                           '\n[environments.DEV.registry]\nrepository_prefix = "image-base-"\n', ''))
        if sys.version_info >= (3, 15):
            self.assertEqual(parse_configuration(text), parse_configuration(BASE))
        else:
            with self.assertRaisesRegex(ConfigurationError, r'^configuration: invalid TOML: '):
                parse_configuration(text)


class ReadTests(unittest.TestCase):
    """§3.1: one read of at most 65 536 bytes; every refusal names the file."""

    def refused(self, workspace, data):
        path = workspace.write(data)
        with self.assertRaises(ConfigurationError) as caught:
            load_configuration(path)
        self.assertTrue(caught.exception.detail.startswith(f'configuration: {path}: '), caught.exception.detail)
        return caught.exception

    def test_each_read_refusal_names_the_file(self):
        workspace = Workspace(self)
        cases = {
            'invalid UTF-8': LOCAL.encode() + b'# \xff\n',
            'BOM': b'\xef\xbb\xbf' + LOCAL.encode(),
            'invalid TOML': LOCAL + 'clock = \n',
            'repeated key': LOCAL.replace('clock = "system"', 'clock = "system"\nclock = "system"'),
            'repeated table': LOCAL + '\n[environments.DEV.registry]\nrepository_prefix = "image-base-"\n',
        }
        for name, data in cases.items():
            with self.subTest(case=name):
                error = self.refused(workspace, data)
                self.assertEqual(error.config_sha256, hashlib.sha256(
                    data if isinstance(data, bytes) else data.encode()).hexdigest())
                self.assertNotIn(LOCAL[:40], error.detail)   # never the document itself

    def test_the_size_limit_is_65536_bytes(self):
        workspace = Workspace(self)
        padded = LOCAL + '#' * (65_536 - len(LOCAL.encode()) - 1) + '\n'
        self.assertEqual(len(padded.encode()), 65_536)
        configuration, digest = load_configuration(workspace.write(padded))
        self.assertEqual(digest, hashlib.sha256(padded.encode()).hexdigest())
        error = self.refused(workspace, padded + '\n')
        self.assertIn('more than 65536 bytes', error.detail)
        self.assertIsNone(error.config_sha256)

    def test_missing_directory_and_fifo_are_refused_without_blocking(self):
        workspace = Workspace(self)
        for path in (workspace.root / 'absent.toml', workspace.root / 'conf'):
            with self.subTest(path=path.name), self.assertRaises(ConfigurationError) as caught:
                load_configuration(str(path))
            self.assertTrue(caught.exception.detail.startswith(f'configuration: {path}: '))
        fifo = workspace.root / 'fifo.toml'
        os.mkfifo(fifo)
        with self.assertRaisesRegex(ConfigurationError, 'not a regular file'):
            load_configuration(str(fifo))

    def test_the_file_is_read_once(self):
        workspace = Workspace(self)
        with mock.patch('distroless_factory.composition.os.read', wraps=os.read) as read:
            load_configuration(str(workspace.config))
        self.assertLessEqual(read.call_count, 2)    # one read and the end-of-file read


class SchemaTests(unittest.TestCase):
    """§3.2: every key, in table order; the first violation refuses, with the dotted path."""

    def assert_refused(self, text, path):
        with self.assertRaises(ConfigurationError) as caught:
            parse_configuration(text)
        self.assertTrue(caught.exception.detail.startswith(f'configuration: {path}: '), caught.exception.detail)

    def test_refusals_with_the_dotted_path(self):
        D = 'environments.DEV'
        cases = (
            ('schema_version = 1', 'schema_version = 2', 'schema_version'),
            ('schema_version = 1', 'schema_version = true', 'schema_version'),
            ('schema_version = 1', 'schema_version = "1"', 'schema_version'),
            ('schema_version = 1', 'schema_version = 1\nowner = "x"', 'owner'),
            ('[environments.DEV]', '[environments.PROD]\nx = 1\n[environments.DEV]', 'environments.PROD'),
            ('account = "712107929769"', 'account = "71210792976"', f'{D}.account'),
            ('account = "712107929769"', 'account = 712107929769', f'{D}.account'),
            ('account = "712107929769"', 'account = "248908662184"', f'{D}.account'),
            ('account = "712107929769"', 'owner = "x"\naccount = "712107929769"', f'{D}.owner'),
            ('region = "us-east-1"', 'region = "sa-east-1"', f'{D}.region'),
            ('region = "us-east-1"', 'region = "US-EAST-1"', f'{D}.region'),
            ('region = "us-east-1"', 'region = "us-east-2"', f'{D}.region'),
            ('profile = "itau-github-repo-factory-distroless-v2"', 'profile = "default"', f'{D}.profile'),
            ('profile = "itau-github-repo-factory-distroless-v2"', 'profile = "Default"', f'{D}.profile'),
            ('profile = "itau-github-repo-factory-distroless-v2"', 'profile = "DEFAULT"', f'{D}.profile'),
            ('profile = "itau-github-repo-factory-distroless-v2"', 'profile = "-x"', f'{D}.profile'),
            ('profile = "itau-github-repo-factory-distroless-v2"', f'profile = "{"p" * 129}"', f'{D}.profile'),
            ('profile = "itau-github-repo-factory-distroless-v2"\n', '', f'{D}.profile'),
            ('role/itau-github-repo-factory-distroless-v2"', 'role/path/operator"', f'{D}.role_arn'),
            ('arn:aws:iam::712107929769:role', 'arn:aws:iam::248908662184:role', f'{D}.role_arn'),
            ('policies_dir = "../policies"', 'policies_dir = ""', f'{D}.policies_dir'),
            ('policies_dir = "../policies"', 'policies_dir = "../pol\\u0000icies"', f'{D}.policies_dir'),
            ('clock = "system"', 'clock = "wall"', f'{D}.clock'),
            ('clock = "system"', 'clock = "fixed"', f'{D}.fixed_now'),
            ('clock = "system"', 'clock = "fixed"\nfixed_now = 2026-10-19T12:00:00', f'{D}.fixed_now'),
            ('clock = "system"', 'clock = "fixed"\nfixed_now = 2026-10-19', f'{D}.fixed_now'),
            ('clock = "system"', 'clock = "fixed"\nfixed_now = "2026-10-19T12:00:00Z"', f'{D}.fixed_now'),
            ('clock = "system"', 'clock = "system"\nfixed_now = 2026-10-19T12:00:00Z', f'{D}.fixed_now'),
            ('authorized_window = "dev-2026102401"', 'authorized_window = "X"', f'{D}.authorized_window'),
            ('authorized_window = "dev-2026102401"', 'authorized_window = "ab"', f'{D}.authorized_window'),
            ('bucket = "712107929769-distroless-v2-records-dev"', 'bucket = "ab"', f'{D}.records.bucket'),
            ('bucket = "712107929769-distroless-v2-records-dev"', 'bucket = "a--b"', f'{D}.records.bucket'),
            ('bucket = "712107929769-distroless-v2-records-dev"', 'bucket = "Records"', f'{D}.records.bucket'),
            ('bucket = "712107929769-distroless-v2-records-dev"', 'bucket = "records-"', f'{D}.records.bucket'),
            ('bucket = "712107929769-distroless-v2-records-dev"', f'bucket = "{"b" * 64}"', f'{D}.records.bucket'),
            ('bucket = "712107929769-distroless-v2-records-dev"', 'bucket = "a.b.c"', f'{D}.records.bucket'),
            ('base_prefix = ""', 'base_prefix = ""\nregion = "x"', f'{D}.records.region'),
            ('base_prefix = ""', 'base_prefix = "v2/"', f'{D}.records.base_prefix'),
            ('base_prefix = ""', 'base_prefix = "a/b/c/d/e/"', f'{D}.records.base_prefix'),
            ('base_prefix = ""', 'base_prefix = "_tenant/"', f'{D}.records.base_prefix'),
            ('base_prefix = ""', 'base_prefix = "tenant"', f'{D}.records.base_prefix'),
            ('base_prefix = ""', 'base_prefix = "/tenant/"', f'{D}.records.base_prefix'),
            ('base_prefix = ""', 'base_prefix = "./"', f'{D}.records.base_prefix'),
            ('base_prefix = ""', 'base_prefix = "../"', f'{D}.records.base_prefix'),
            ('base_prefix = ""', 'base_prefix = "a//"', f'{D}.records.base_prefix'),
            ('base_prefix = ""', f'base_prefix = "{"p" * 64}/"', f'{D}.records.base_prefix'),
            ('base_prefix = ""', 'base_prefix = 0', f'{D}.records.base_prefix'),
            ('policy_deny_sids = [', 'policy_deny_sids = [] \nx = [', f'{D}.records.x'),
            ('policy_deny_sids = ["DenyInsecureTransport", ', 'policy_deny_sids = ["Deny-Insecure", ',
             f'{D}.records.policy_deny_sids[0]'),
            ('policy_deny_sids = ["DenyInsecureTransport", ', 'policy_deny_sids = ["DenyRecordDeletion", ',
             f'{D}.records.policy_deny_sids'),
            ('policy_deny_sids = ["DenyInsecureTransport", ', 'policy_deny_sids = [7, ',
             f'{D}.records.policy_deny_sids[0]'),
            ('repository_prefix = "image-base-"', 'repository_prefix = "image-base2-"',
             f'{D}.registry.repository_prefix'),
            ('repository_prefix = "image-base-"', 'repository_prefix = ""', f'{D}.registry.repository_prefix'),
            ('repository_prefix = "image-base-"', 'repository_prefix = "image-base-"\nx = 1', f'{D}.registry.x'),
        )
        for old, new, path in cases:
            with self.subTest(new=new[:60]):
                self.assert_refused(variant(old, new), path)

    def test_list_size_and_type_edges_of_the_sids(self):
        D = 'environments.DEV.records.policy_deny_sids'
        start = LOCAL.index('policy_deny_sids = [')
        end = LOCAL.index(']', start) + 1
        for value, valid in (('[]', False), ('["S1"]', True), (str([f'S{i}' for i in range(32)]).replace("'", '"'), True),
                             (str([f'S{i}' for i in range(33)]).replace("'", '"'), False), ('"S1"', False),
                             (f'["{"S" * 128}"]', True), (f'["{"S" * 129}"]', False)):
            text = LOCAL[:start] + f'policy_deny_sids = {value}' + LOCAL[end:]
            with self.subTest(value=value[:30]):
                if valid:
                    parse_configuration(text)
                else:
                    with self.assertRaises(ConfigurationError) as caught:
                        parse_configuration(text)
                    self.assertTrue(caught.exception.detail.startswith(f'configuration: {D}'))

    def test_missing_tables_and_environments(self):
        self.assert_refused('schema_version = 1\n', 'environments')
        self.assert_refused('schema_version = 1\n[environments]\n', 'environments')
        self.assert_refused('[environments]\n', 'schema_version')
        without_records = LOCAL[:LOCAL.index('[environments.DEV.records]')] + LOCAL[LOCAL.index(
            '[environments.DEV.registry]'):]
        self.assert_refused(without_records, 'environments.DEV.records')
        without_registry = LOCAL[:LOCAL.index('[environments.DEV.registry]')]
        self.assert_refused(without_registry, 'environments.DEV.registry')

    def test_accepted_values(self):
        fixed = parse_configuration(variant('clock = "system"', 'clock = "fixed"\nfixed_now = 2026-10-19T09:00:00-03:00'))
        moment = fixed.environments[0].fixed_now
        self.assertEqual(moment, NOW)
        self.assertIs(moment.tzinfo, __import__('datetime').timezone.utc)
        for prefix in ('tenant/', 'a/b/c/d/', 'A1._-/', f'{"p" * 63}/', 'v3/', 'x/v2/'):
            with self.subTest(prefix=prefix):
                parse_configuration(variant('base_prefix = ""', f'base_prefix = "{prefix}"'))
        self.assertIsNone(parse_configuration(variant('authorized_window = "dev-2026102401"\n', '')).environments[0]
                          .authorized_window)
        both = parse_configuration(LOCAL + HOM_SECTION).environments
        self.assertEqual([item.environment for item in both], [DEV, HOM])
        only_hom = parse_configuration('schema_version = 1\n' + HOM_SECTION).environments
        self.assertEqual([item.environment for item in only_hom], [HOM])

    def test_hom_section_rules(self):
        H = 'environments.HOM'
        self.assert_refused(LOCAL + HOM_SECTION.replace('"248908662184"', '"712107929769"', 1), f'{H}.account')
        self.assert_refused(LOCAL + HOM_SECTION.replace('"sa-east-1"', '"us-east-1"'), f'{H}.region')
        self.assert_refused(LOCAL + HOM_SECTION.replace('repository_prefix = "image-base-"',
                                                        'repository_prefix = "Image-"'), f'{H}.registry.repository_prefix')
        accepted = parse_configuration(LOCAL + HOM_SECTION.replace('repository_prefix = "image-base-"',
                                                                   'repository_prefix = "hom/image-base-"'))
        self.assertEqual(accepted.environments[1].registry.repository_prefix, 'hom/image-base-')

    def test_the_base_prefix_rule_is_the_s3_driver_rule(self):
        corpus = ('', 'a/', 'a/b/', 'a/b/c/d/', 'a/b/c/d/e/', 'v2/', 'V2/', 'x/v2/', '_a/', '-a/', '.a/', 'a.b/',
                  'a', 'a/b', '/a/', 'a//', '//', '/', './', '../', 'a/./', f'{"p" * 63}/', f'{"p" * 64}/',
                  'é/', 'a b/', 'a~/', 'A_b-c.d/')
        for prefix in corpus:
            with self.subTest(prefix=prefix):
                self.assertEqual(bool(composition.base_prefix_problems(prefix)),
                                 bool(s3._base_prefix_problems(prefix)))

    def test_only_text_is_parsed(self):
        with self.assertRaises(TypeError):
            parse_configuration(BASE.encode())


class CompositionOrderTests(unittest.TestCase):
    """§3.3 and §4.2: what refuses before any backend, network or port."""

    def compose(self, workspace, aws=None, **kwargs):
        return compose(invocation(workspace.config, **kwargs), aws=aws, backends=backends(World()))

    def refused(self, workspace, path, **kwargs):
        aws = FakeAws()
        with self.assertRaises(ConfigurationError) as caught:
            compose(invocation(workspace.config, **kwargs), aws=aws, backends=backends(World()))
        self.assertTrue(caught.exception.detail.startswith(f'configuration: {path}'), caught.exception.detail)
        self.assertEqual(aws.calls, [])
        return caught.exception

    def test_command_restrictions_of_section_3_3(self):
        D = 'environments.DEV'
        workspace = Workspace(self)
        error = self.refused(workspace, f'{D}.authorized_window', command=Command.PROMOTE, window='dev-other-window')
        self.assertEqual(error.configuration.environment, DEV)
        self.refused(workspace, f'{D}.authorized_window', command=Command.RECONCILE, mode=ReconcileMode.REPAIR,
                     window='dev-other-window')
        self.refused(workspace, f'{D}.authorized_window', window='dev-other-window')
        self.refused(workspace, f'{D}.authorized_window', command=Command.RECONCILE, mode=ReconcileMode.INSPECT,
                     window='dev-other-window')
        workspace.write(variant('clock = "system"', 'clock = "fixed"\nfixed_now = 2026-10-19T12:00:00Z'))
        self.refused(workspace, f'{D}.clock', command=Command.PROMOTE, window='dev-2026102401')
        self.refused(workspace, f'{D}.clock', command=Command.RECONCILE, mode=ReconcileMode.REPAIR,
                     window='dev-2026102401')
        workspace.write(variant('base_prefix = ""', 'base_prefix = "tenant/"'))
        self.refused(workspace, f'{D}.records.base_prefix', command=Command.PROMOTE, window='dev-2026102401')
        self.refused(workspace, f'{D}.records.base_prefix', command=Command.RECONCILE, mode=ReconcileMode.REPAIR,
                     window='dev-2026102401')
        workspace.write(variant('authorized_window = "dev-2026102401"\n', ''))
        self.refused(workspace, f'{D}.authorized_window', command=Command.PROMOTE, window='dev-2026102401')
        self.refused(workspace, f'{D}.authorized_window', window='dev-2026102401')

    def test_configuration_refusals_make_no_aws_call(self):
        workspace = Workspace(self, variant('repository_prefix = "image-base-"', 'repository_prefix = "image-base2-"'))
        self.refused(workspace, 'environments.DEV.registry.repository_prefix')
        workspace.write(b'\xef\xbb\xbf' + LOCAL.encode())
        self.refused(workspace, str(workspace.config))
        self.refused(type('W', (), {'config': workspace.root / 'absent.toml'})(), str(workspace.root / 'absent.toml'))

    def test_reads_accept_a_fixed_clock_a_prefix_and_no_window(self):
        workspace = Workspace(self, variant('base_prefix = ""', 'base_prefix = "tenant/"', variant(
            'clock = "system"', 'clock = "fixed"\nfixed_now = 2026-10-19T12:00:00Z')))
        for kwargs in ({}, {'window': 'dev-2026102401'}, {'command': Command.RECONCILE, 'mode': ReconcileMode.INSPECT}):
            with self.subTest(**{key: str(value) for key, value in kwargs.items()}):
                result = self.compose(workspace, FakeAws(), **kwargs)
                self.assertEqual(result.configuration.clock, 'fixed')

    def test_environment_absent_is_refused_without_configuration(self):
        workspace = Workspace(self, 'schema_version = 1\n' + HOM_SECTION)
        error = self.refused(workspace, 'environments.DEV')
        self.assertIsNone(error.configuration)
        self.assertEqual(error.config_sha256, hashlib.sha256(workspace.config.read_bytes()).hexdigest())

    def test_the_default_compose_builds_all_three_backends_and_an_explicit_none_still_refuses(self):
        # All three backends have a default now (releases CL-12, registry CL-13, verifier CL-14):
        # the default compose no longer refuses at step 4 and reaches the preflight. An explicit
        # ``{'registry': None}`` is still honoured as "no registry backend" and refuses at step 4,
        # before any AWS call; an unknown backend name is a ValueError.
        workspace = Workspace(self)
        aws = FakeAws()
        composition = compose(invocation(workspace.config), aws=aws)
        self.assertIsNotNone(composition.ports.registry)
        self.assertIsNotNone(composition.ports.verifier)
        self.assertIn(('ecr_transport', aws.session), aws.calls)       # the default registry/verifier built
        partial = {'registry': None}
        refusing = FakeAws()
        with self.assertRaisesRegex(ConfigurationError, r'no backend for registry \(CL-13\)$'):
            compose(invocation(workspace.config), aws=refusing, backends=partial)
        self.assertEqual(refusing.calls, [])                           # refused at step 4, before any AWS
        with self.assertRaises(ValueError):
            compose(invocation(workspace.config), aws=FakeAws(), backends={'ledger': None})

    def test_invalid_policies_refuse_before_any_sts_call_without_the_cause(self):
        workspace = Workspace(self)
        (workspace.root / 'policies' / 'producers.json').write_text('{"policy": "producers"}')
        aws = FakeAws()
        with self.assertRaises(ConfigurationError) as caught:
            compose(invocation(workspace.config), aws=aws, backends=backends(World()))
        detail = caught.exception.detail
        self.assertTrue(detail.startswith('configuration: environments.DEV.policies_dir: producers.json'), detail)
        self.assertNotIn(str(workspace.root), detail)
        self.assertEqual(aws.calls, [])
        (workspace.root / 'policies' / 'producers.json').unlink()
        with self.assertRaises(ConfigurationError) as caught:
            compose(invocation(workspace.config), aws=aws, backends=backends(World()))
        self.assertNotIn(str(workspace.root), caught.exception.detail)
        self.assertEqual(aws.calls, [])

    def test_policies_dir_is_resolved_against_the_configuration_directory(self):
        workspace = Workspace(self)
        elsewhere = tempfile.TemporaryDirectory()
        self.addCleanup(elsewhere.cleanup)
        roots = []
        from distroless_factory.drivers import policy_files
        real = policy_files.PolicyDirectory

        def recording(root):
            roots.append(root)
            return real(root)
        previous = os.getcwd()
        os.chdir(elsewhere.name)
        self.addCleanup(os.chdir, previous)
        with mock.patch.object(policy_files, 'PolicyDirectory', recording):
            result = compose(invocation(os.path.relpath(workspace.config)), aws=FakeAws(), backends=backends(World()))
        self.assertEqual(roots, [str(workspace.root / 'policies')])
        self.assertTrue(os.path.isabs(roots[0]))
        expected = sorted((name, hashlib.sha256((workspace.root / 'policies' / name).read_bytes()).hexdigest())
                          for name in ('producers.json', 'promotion/DEV.json', 'promotion/HOM.json', 'quarantine.json'))
        self.assertEqual([(item.path, item.sha256) for item in result.policies], expected)

    def test_preflight_comes_after_the_policies_and_assembly_after_the_match(self):
        workspace = Workspace(self)
        aws = FakeAws()
        result = compose(invocation(workspace.config), aws=aws, backends=backends(World()))
        self.assertEqual([call[0] for call in aws.calls],
                         ['open_session', 'caller_identity', 'records_transport', 'bucket_configuration'])
        self.assertEqual(aws.calls[0], ('open_session', 'itau-github-repo-factory-distroless-v2', 'us-east-1'))
        self.assertEqual(aws.calls[1], ('caller_identity', aws.session, 'us-east-1'))
        self.assertIsInstance(result.ports, LifecyclePorts)
        self.assertIs(result.ports.states._transport, result.ports.receipts._transport)
        self.assertEqual(aws.bucket.calls, [])              # the checks run only when the CLI asks

    def test_the_default_releases_backend_shares_the_transport_and_binds_the_environment(self):
        # CL-12 recorte DEV: with registry and verifier supplied but no releases backend, compose
        # builds the default S3ReleaseRecords over the same records transport as states/receipts,
        # bound to the invocation's environment, and contributes no destination check.
        from distroless_factory.adapters.s3_releases import S3ReleaseRecords
        workspace = Workspace(self)
        world = World()
        only_other = {name: factory for name, factory in backends(world).items() if name != 'releases'}
        result = compose(invocation(workspace.config), aws=FakeAws(), backends=only_other)
        releases = result.ports.releases
        self.assertIsInstance(releases, S3ReleaseRecords)
        self.assertIs(releases._transport, result.ports.states._transport)
        self.assertIs(releases.environment, DEV)

    def test_an_explicit_none_releases_backend_still_refuses_the_aws_mode(self):
        # A caller that explicitly passes releases=None opts out of the default and the AWS mode
        # refuses on it again (the default only fills an omitted key).
        workspace = Workspace(self)
        partial = dict(backends(World()), releases=None)
        with self.assertRaisesRegex(ConfigurationError, r'no backend for releases \(CL-12\)$'):
            compose(invocation(workspace.config), aws=FakeAws(), backends=partial)

    def test_a_port_that_violates_its_type_or_a_bad_backend_is_a_defect(self):
        workspace = Workspace(self)
        world = World()
        for name, built in (('registry', lambda s, c: BackendParts(object())), ('verifier', lambda s, c: object())):
            with self.subTest(backend=name), self.assertRaises(TypeError):
                compose(invocation(workspace.config), aws=FakeAws(), backends=dict(backends(world), **{name: built}))

    def test_invocation_writes(self):
        cases = ((Command.PLAN, None, False), (Command.PROMOTE, None, True),
                 (Command.RECONCILE, ReconcileMode.INSPECT, False), (Command.RECONCILE, ReconcileMode.REPAIR, True))
        for command, mode, writes in cases:
            self.assertIs(Invocation(command, 'c', DEV, OP, mode=mode).writes, writes)


HOM_TEXT = 'schema_version = 1\n' + HOM_SECTION
HOM_ANSWER = dict(ANSWER, Account='248908662184',
                  Arn='arn:aws:sts::248908662184:assumed-role/hom-operator/github-r200-a1')
HOM_POLICY = json.dumps({'Statement': [{'Sid': 'DenyInsecureTransport', 'Effect': 'Deny'}]})


class RegistryContributionTests(unittest.TestCase):
    """§6.2 on injected backends, with the owner decision of 2026-11-04 on #17 (CO07-D-F02): the
    registry backend contributes at most one check, registry-repositories, and exactly one in
    DEV (CL-13 §13.1); it runs right after the two bucket checks, before the other backends'."""

    def composed(self, checks=(lambda: REGISTRY_PASSED,), environment=DEV, table=None):
        workspace = Workspace(self, LOCAL if environment is DEV else HOM_TEXT)
        aws = FakeAws() if environment is DEV else FakeAws(HOM_ANSWER, policy=HOM_POLICY)
        result = compose(invocation(workspace.config, environment=environment), aws=aws,
                         backends=table or backends(World(), checks))
        return result, aws

    def destination(self, checks, environment_text=LOCAL, environment=DEV):
        return self.composed(checks, environment)[0].destination()

    def recorded(self, order, name, check=None, error=None):
        def run():
            order.append(name)
            if error is not None:
                raise error
            return check or DestinationCheck(name, CheckResult.PASSED, 'read:Test', 'seen')
        return run

    def test_the_global_checks_run_in_order(self):
        order = []
        world = World()
        table = backends(world, (self.recorded(order, 'registry-repositories', REGISTRY_PASSED),))
        table['releases'] = lambda s, c: BackendParts(world.ports.releases, (
            self.recorded(order, 'releases-extra'), self.recorded(order, 'releases-second')))
        table['verifier'] = lambda s, c: BackendParts(world.ports.verifier, (self.recorded(order, 'verifier-extra'),))
        result, aws = self.composed(table=table)
        found = result.destination()
        expected = ['records-bucket-versioning', 'records-bucket-policy', 'registry-repositories', 'releases-extra',
                    'releases-second', 'verifier-extra']
        self.assertEqual([item.check for item in found], expected)
        self.assertEqual(aws.bucket.calls + order, ['versioning_status', 'policy_document'] + expected[2:])
        self.assertEqual([item.result for item in found], [CheckResult.PASSED] * 6)

    def test_a_raising_additional_check_runs_after_registry_repositories(self):
        # The reviewer's check-order case with the exception (CO07-D-F02).
        order = []
        world = World()
        table = backends(world, (self.recorded(order, 'registry-repositories', REGISTRY_PASSED),))
        table['releases'] = lambda s, c: BackendParts(world.ports.releases, (
            self.recorded(order, 'releases-extra', error=RuntimeError('synthetic releases extra failure')),))
        result, _ = self.composed(table=table)
        with self.assertRaisesRegex(RuntimeError, 'synthetic releases extra failure'):
            result.destination()
        self.assertEqual(order, ['registry-repositories', 'releases-extra'])

    def test_a_dev_registry_backend_without_the_check_is_refused(self):
        # No check: refused at the assembly, before any check runs. Another name: refused once
        # it ran, before the checks of the other backends.
        result = None
        with self.assertRaisesRegex(ConfigurationError, 'contributes no registry-repositories check in DEV'):
            result = self.composed(())
        self.assertIsNone(result)
        order = []
        other = DestinationCheck('registry-other', CheckResult.PASSED, 'ecr:Describe', 'seen')
        world = World()
        table = backends(world, (self.recorded(order, 'registry-other', other),))
        table['releases'] = lambda s, c: BackendParts(world.ports.releases, (self.recorded(order, 'releases-extra'),))
        composed, aws = self.composed(table=table)
        with self.assertRaisesRegex(ConfigurationError,
                                    "the registry backend check is 'registry-other', not registry-repositories"):
            composed.destination()
        self.assertEqual(aws.bucket.calls + order, ['versioning_status', 'policy_document', 'registry-other'])

    def test_more_than_one_registry_check_is_refused_at_the_assembly(self):
        for environment in (DEV, HOM):
            for count in (2, 3):
                with self.subTest(environment=environment.value, checks=count):
                    order = []
                    checks = tuple(self.recorded(order, f'registry-{index}', REGISTRY_PASSED) for index in range(count))
                    workspace = Workspace(self, LOCAL if environment is DEV else HOM_TEXT)
                    aws = FakeAws() if environment is DEV else FakeAws(HOM_ANSWER, policy=HOM_POLICY)
                    with self.assertRaises(ConfigurationError) as caught:
                        compose(invocation(workspace.config, environment=environment), aws=aws,
                                backends=backends(World(), checks))
                    self.assertEqual(caught.exception.detail, f'configuration: the registry backend contributes '
                                                              f'{count} checks; at most one, registry-repositories')
                    self.assertEqual(caught.exception.config_sha256,
                                     hashlib.sha256(workspace.config.read_bytes()).hexdigest())
                    self.assertEqual(caught.exception.configuration.environment, environment)
                    self.assertEqual((order, aws.bucket.calls), ([], []))

    def test_a_registry_check_of_another_name_is_refused_in_every_environment(self):
        other = DestinationCheck('registry-other', CheckResult.PASSED, 'ecr:Describe', 'seen')
        for environment in (DEV, HOM):
            with self.subTest(environment=environment.value):
                result, _ = self.composed((lambda: other,), environment)
                with self.assertRaisesRegex(ConfigurationError, "check is 'registry-other', not registry-repositories"):
                    result.destination()
        result, _ = self.composed((lambda: REGISTRY_PASSED,), HOM)
        self.assertEqual([item.check for item in result.destination()],
                         ['records-bucket-versioning', 'records-bucket-policy', 'registry-repositories'])

    def test_hom_does_not_require_it(self):
        text = 'schema_version = 1\n' + HOM_SECTION
        answer = dict(ANSWER, Account='248908662184',
                      Arn='arn:aws:sts::248908662184:assumed-role/hom-operator/github-r200-a1')
        workspace = Workspace(self, text)
        aws = FakeAws(answer, policy=json.dumps({'Statement': [{'Sid': 'DenyInsecureTransport', 'Effect': 'Deny'}]}))
        result = compose(invocation(workspace.config, environment=HOM), aws=aws, backends=backends(World(), ()))
        self.assertEqual(len(result.destination()), 2)


    def test_a_check_that_returns_something_else_is_a_defect(self):
        with self.assertRaises(TypeError):
            self.destination((lambda: 'PASSED',))


class PolicyCauseTests(unittest.TestCase):
    """Owner reading 4 of 2026-11-04: the CL-08 error is the explicit cause (§4.2, step 5), never rendered."""

    def test_the_policy_error_is_the_explicit_cause_and_never_rendered(self):
        workspace = Workspace(self)
        (workspace.root / 'policies' / 'producers.json').write_text('{"policy": "producers"}')
        aws = FakeAws()
        with self.assertRaises(ConfigurationError) as caught:
            compose(invocation(workspace.config), aws=aws, backends=backends(World()))
        cause = caught.exception.__cause__
        self.assertIsInstance(cause, PolicyConfigurationError)
        self.assertTrue(caught.exception.__suppress_context__)        # raise ... from: the cause, explicitly
        self.assertEqual(caught.exception.detail,
                         f'configuration: environments.DEV.policies_dir: {cause.name}'
                         f'{"#" + cause.field if cause.field else ""}: {cause.code}: {cause.detail}')
        self.assertNotIn(str(workspace.root), caught.exception.detail)
        self.assertEqual(aws.calls, [])
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(['plan', '--config', str(workspace.config), '--env', 'DEV', '--op-id', str(OP)],
                        compose=functools.partial(compose, aws=FakeAws(), backends=backends(World())),
                        wall_clock=wall_clock())
        report = json.loads(out.getvalue())
        self.assertEqual((code, report['error']['kind'], report['error']['detail']),
                         (2, 'CONFIGURATION', caught.exception.detail))
        # The configuration path is the invocation's own argument; the policies directory, where
        # the CL-08 error points, never appears.
        self.assertNotIn(str(workspace.root / 'policies'), out.getvalue() + err.getvalue())
        self.assertNotIn('Traceback', err.getvalue())

    def test_the_other_refusals_keep_no_cause(self):
        workspace = Workspace(self, variant('repository_prefix = "image-base-"', 'repository_prefix = "image-base2-"'))
        with self.assertRaises(ConfigurationError) as caught:
            compose(invocation(workspace.config), aws=FakeAws(), backends=backends(World()))
        self.assertIsNone(caught.exception.__cause__)

class PreflightTests(unittest.TestCase):
    """§5.2, every row; the judgement is pure and the composition stops before any port."""

    def setUp(self):
        self.configuration = parse_configuration(BASE).environments[0]

    def judge(self, **changes):
        answer = {key: value for key, value in dict(ANSWER, **changes).items() if value is not ...}
        return judge_identity(answer, self.configuration)

    def test_match(self):
        found = self.judge()
        self.assertEqual((found.result, found.observed.arn, found.operator), (PreflightResult.MATCH, CALLER_ARN,
                                                                              'github-r200-a1'))
        self.assertEqual((found.expected_account, found.expected_role_arn),
                         ('712107929769', self.configuration.role_arn))

    def test_mismatch_rows(self):
        role = 'itau-github-repo-factory-distroless-v2'
        for arn, account in ((f'arn:aws:sts::248908662184:assumed-role/{role}/s1', '712107929769'),
                             (CALLER_ARN, '248908662184'),
                             (f'arn:aws:sts::248908662184:assumed-role/{role}/s1', '248908662184'),
                             ('arn:aws:sts::712107929769:assumed-role/other-role/github-r200-a1', '712107929769'),
                             (f'arn:aws:sts::712107929769:assumed-role/{role}x/s1', '712107929769'),
                             ('arn:aws:iam::712107929769:root', '712107929769'),
                             ('arn:aws:iam::712107929769:user/operator', '712107929769'),
                             ('arn:aws:iam::712107929769:user/path/operator', '712107929769'),
                             ('arn:aws:sts::712107929769:federated-user/operator', '712107929769')):
            with self.subTest(arn=arn, account=account):
                found = self.judge(Arn=arn, Account=account)
                self.assertEqual(found.result, PreflightResult.MISMATCH)
                self.assertEqual(found.observed.arn, arn)
                self.assertTrue(found.detail)

    def test_not_concluded_rows(self):
        role = 'itau-github-repo-factory-distroless-v2'
        for changes in ({'Arn': ...}, {'Account': ...}, {'UserId': ...}, {'Account': 712107929769},
                        {'Arn': None}, {'UserId': ['x']}):
            with self.subTest(changes=changes):
                found = self.judge(**changes)
                self.assertEqual((found.result, found.observed), (PreflightResult.NOT_CONCLUDED, None))
        for arn in (CALLER_ARN + '\n', f'arn:aws:sts::712107929769:assumed-role/{role}', 'arn:aws-cn:sts::x',
                    f'arn:aws:sts::712107929769:assumed-role/{role}/s', 'arn:aws:iam::712107929769:root/',
                    'arn:aws:iam::712107929769:role/' + role, ''):
            with self.subTest(arn=arn):
                found = self.judge(Arn=arn)
                self.assertEqual(found.result, PreflightResult.NOT_CONCLUDED)
                self.assertEqual(found.observed.arn, arn)
        for answer in (None, [], 'arn', (('Account', '7'),)):
            with self.subTest(answer=answer):
                self.assertEqual(judge_identity(answer, self.configuration).result, PreflightResult.NOT_CONCLUDED)

    def compose_refused(self, aws):
        workspace = Workspace(self)
        with self.assertRaises(PreflightRefused) as caught:
            compose(invocation(workspace.config), aws=aws, backends=backends(World()))
        self.assertEqual([call[0] for call in aws.calls], ['open_session', 'caller_identity'])
        return caught.exception, workspace

    def test_refusal_carries_what_the_report_needs_and_builds_no_port(self):
        aws = FakeAws(dict(ANSWER, Arn='arn:aws:sts::712107929769:assumed-role/other-role/s1'))
        error, workspace = self.compose_refused(aws)
        self.assertEqual(error.preflight.result, PreflightResult.MISMATCH)
        self.assertEqual(error.config_sha256, hashlib.sha256(workspace.config.read_bytes()).hexdigest())
        self.assertEqual(error.configuration.environment, DEV)
        self.assertEqual([item.path for item in error.policies],
                         ['producers.json', 'promotion/DEV.json', 'promotion/HOM.json', 'quarantine.json'])

    def test_store_answers_and_lost_responses_do_not_conclude(self):
        for failure in (StorageError(403, 'ExpiredToken', 'expired'), StorageError(500, 'InternalFailure'),
                        ResponseLost('caller_identity: GetCallerIdentity: ReadTimeoutError')):
            with self.subTest(failure=repr(failure)):
                error, _ = self.compose_refused(FakeAws(error=failure))
                self.assertEqual((error.preflight.result, error.preflight.observed),
                                 (PreflightResult.NOT_CONCLUDED, None))
                self.assertIn(type(failure).__name__, error.preflight.detail)

    def test_credential_and_other_errors_propagate(self):
        workspace = Workspace(self)
        for failure in (botocore.exceptions.NoCredentialsError(), botocore.exceptions.CredentialRetrievalError(
                provider='assume-role', error_msg='x'), botocore.exceptions.ParamValidationError(report='x'),
                        botocore.exceptions.ClientError({'Error': {'Code': 'AccessDenied'}}, 'AssumeRoleWithWebIdentity'),
                        TypeError('x')):
            with self.subTest(failure=type(failure).__name__), self.assertRaises(type(failure)):
                compose(invocation(workspace.config), aws=FakeAws(error=failure), backends=backends(World()))

    def test_a_missing_profile_is_a_configuration_error(self):
        class NoProfile(FakeAws):
            def open_session(self, profile, region):
                self.calls.append(('open_session', profile, region))
                raise sts.ProfileNotConfigured(f'the profile {profile!r} is not in the AWS configuration')
        workspace = Workspace(self)
        aws = NoProfile()
        with self.assertRaisesRegex(ConfigurationError, r'^configuration: environments\.DEV\.profile: the profile'):
            compose(invocation(workspace.config), aws=aws, backends=backends(World()))
        self.assertEqual([call[0] for call in aws.calls], ['open_session'])

    def test_mismatch_through_a_real_sts_client_under_the_stubber(self):
        class Stubbed(FakeAws):
            def caller_identity(self, session, region):
                self.calls.append(('caller_identity', session, region))
                client = boto3.session.Session(aws_access_key_id='AKIAIOSFODNN7EXAMPLE',
                                               aws_secret_access_key='wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY',
                                               region_name=region).client('sts', config=sts.client_config(region))
                with botocore.stub.Stubber(client) as stub:
                    stub.add_response('get_caller_identity', {
                        'Account': '712107929769', 'UserId': 'AROAOTHER:s1',
                        'Arn': 'arn:aws:sts::712107929769:assumed-role/another-role/s1'}, {})
                    return client.get_caller_identity()
        with mock.patch.dict(os.environ, {'AWS_CONFIG_FILE': os.devnull, 'AWS_SHARED_CREDENTIALS_FILE': os.devnull},
                             clear=True):
            error, _ = self.compose_refused(Stubbed())
        self.assertEqual(error.preflight.result, PreflightResult.MISMATCH)
        self.assertEqual(error.preflight.observed.arn, 'arn:aws:sts::712107929769:assumed-role/another-role/s1')


class CommandLineCompositionTests(unittest.TestCase):
    """The real compose behind main(): refusals with a report, no secret, and plan end to end."""

    def run_main(self, argv, compose_function):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(argv, compose=compose_function, wall_clock=wall_clock())
        return code, json.loads(out.getvalue()), err.getvalue()

    def test_profile_not_configured_exits_2(self):
        class NoProfile(FakeAws):
            def open_session(self, profile, region):
                raise sts.ProfileNotConfigured('the profile is not in the AWS configuration')
        workspace = Workspace(self)
        code, report, _ = self.run_main(['plan', '--config', str(workspace.config), '--env', 'DEV', '--op-id', str(OP)],
                                        functools.partial(compose, aws=NoProfile(), backends=backends(World())))
        self.assertEqual((code, report['outcome'], report['error']['kind']), (2, 'INVALID_INVOCATION', 'CONFIGURATION'))
        self.assertIsNotNone(report['configuration'])

    def test_no_credential_or_response_metadata_reaches_the_report(self):
        workspace = Workspace(self)
        world = World()
        world.publish(release(producer=V2))
        aws = FakeAws()
        code, report, err = self.run_main(['plan', '--config', str(workspace.config), '--env', 'DEV', '--op-id',
                                           str(OP)], functools.partial(compose, aws=aws, backends=backends(world)))
        text = json.dumps(report) + err
        for secret in (FakeSession.aws_access_key_id, FakeSession.aws_secret_access_key,
                       FakeSession.aws_session_token, 'request-id-never-in-the-report', 'ResponseMetadata'):
            self.assertNotIn(secret, text)
        self.assertEqual(report['provenance']['caller_arn'], CALLER_ARN)

    def test_plan_end_to_end_over_a_real_composition(self):
        # The configuration lives in a temporary directory; policies_dir points, relatively,
        # at the repository's own policies/, which the CL-08 provider reads.
        workspace = Workspace(self)
        relative = os.path.relpath(ROOT / 'policies', workspace.config.parent)
        workspace.write(variant('policies_dir = "../policies"', f'policies_dir = "{relative}"', variant(
            'clock = "system"', 'clock = "fixed"\nfixed_now = 2026-10-19T12:00:00Z')))
        shutil.rmtree(workspace.root / 'policies')
        world = World()
        candidate = world.publish(release(producer=V2))
        aws = FakeAws()
        code, report, err = self.run_main(
            ['plan', '--config', str(workspace.config), '--env', 'DEV', '--op-id', str(OP)],
            functools.partial(compose, aws=aws, backends=backends(world)))
        self.assertEqual(code, 0, err)
        self.assertEqual((report['plan']['status'], report['gates']['passed']), ('EXECUTABLE', True))
        self.assertEqual(report['plan']['release']['ref']['producer']['repository_id'], 1424800881)
        self.assertEqual(report['plan']['now'], '2026-10-19T12:00:00.000000Z')
        self.assertEqual(report['configuration']['clock'], 'fixed')
        self.assertEqual([item['check'] for item in report['gates']['checks']],
                         ['records-bucket-versioning', 'records-bucket-policy', 'registry-repositories'])
        policies = {item['path']: item['sha256'] for item in report['provenance']['policies']}
        self.assertEqual(policies, {name: hashlib.sha256((ROOT / 'policies' / name).read_bytes()).hexdigest()
                                    for name in ('producers.json', 'promotion/DEV.json', 'promotion/HOM.json',
                                                 'quarantine.json')})
        self.assertEqual(report['provenance']['config_sha256'],
                         hashlib.sha256(workspace.config.read_bytes()).hexdigest())
        self.assertEqual(aws.bucket.calls, ['versioning_status', 'policy_document'])
        self.assertEqual(aws.model.bucket.list_object_versions('v2/').versions, ())   # a plan writes nothing
        self.assertEqual(candidate.ref.producer, V2)


class LateRegistryRefusalTests(unittest.TestCase):
    """Owner reading 3 of 2026-11-04: the exit 2 of the late registry refusal guarantees that
    nothing was written, not that nothing was read. The number of registry checks is refused at
    the assembly, before any read; a check of another name only once it ran, after the plan."""

    def run_main(self, argv, compose_function):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(argv, compose=compose_function, wall_clock=wall_clock())
        return code, json.loads(out.getvalue()), err.getvalue()

    def argv(self, command, workspace):
        base = ['--config', str(workspace.config), '--env', 'DEV']
        return {'plan': ['plan', *base, '--op-id', str(OP)],
                'promote': ['promote', *base, '--op-id', str(OP), '--window', 'dev-2026102401'],
                'repair': ['reconcile', *base, '--op-id', 'op-promote-r201-a1', '--mode', 'repair',
                           '--window', 'dev-2026102401']}[command]

    def case(self, command, checks):
        workspace = Workspace(self)
        world = World()
        world.publish(release(producer=V2))
        aws = FakeAws()
        code, report, err = self.run_main(self.argv(command, workspace),
                                          functools.partial(compose, aws=aws, backends=backends(world, checks)))
        model_writes = aws.model.bucket.list_object_versions('v2/').versions
        return code, report, err, world, aws, model_writes

    def test_a_check_of_another_name_is_refused_after_the_plan_reads_with_nothing_written(self):
        other = DestinationCheck('registry-other', CheckResult.PASSED, 'ecr:Describe', 'seen')
        for command in ('plan', 'promote'):
            with self.subTest(command=command):
                code, report, err, world, aws, model_writes = self.case(command, (lambda: other,))
                self.assertEqual((code, report['error']['kind']), (2, 'CONFIGURATION'), err)
                self.assertIn("check is 'registry-other'", report['error']['detail'])
                self.assertEqual((report['preflight']['result'], report['plan']['status'], report['gates']),
                                 ('MATCH', 'EXECUTABLE', None))
                self.assertIn('ReleaseRecords.release', world.names())            # the plan read the model
                self.assertIn('ImageRegistry.read_stable', world.names())
                self.assertEqual(aws.bucket.calls, ['versioning_status', 'policy_document'])
                self.assertEqual((world.writes(), model_writes), ([], ()))         # and wrote nothing
        code, report, err, world, aws, model_writes = self.case('repair', (lambda: other,))
        self.assertEqual((code, report['error']['kind'], world.names(), world.writes(), model_writes),
                         (2, 'CONFIGURATION', [], [], ()))

    def test_a_number_of_registry_checks_refused_at_the_assembly_reads_nothing(self):
        for checks in ((), (lambda: REGISTRY_PASSED, lambda: REGISTRY_PASSED)):
            for command in ('plan', 'promote', 'repair'):
                with self.subTest(checks=len(checks), command=command):
                    code, report, err, world, aws, model_writes = self.case(command, checks)
                    self.assertEqual((code, report['error']['kind']), (2, 'CONFIGURATION'), err)
                    self.assertEqual((report['plan'], report['gates'], report['preflight']), (None, None, None))
                    self.assertIsNotNone(report['configuration'])
                    self.assertEqual((world.names(), aws.bucket.calls, world.writes(), model_writes),
                                     ([], [], [], ()))


class PreflightEnvelopeCommandLineTests(sts_tests.HermeticTestCase):
    """The reviewer's STS cases and the owner readings of 2026-11-04 through main() over the real
    compose and the real driver: an answer that does not interpret is a preflight NOT_CONCLUDED,
    exit 2, without a traceback, a port or a write."""

    def invoke(self, command, body):
        responder = sts_tests.Responder(body)
        session = self.session(responder=responder)

        class Aws(FakeAws):
            def open_session(self, profile, region):
                self.calls.append(('open_session', profile, region))
                return session

            def caller_identity(self, session, region):
                self.calls.append(('caller_identity', session, region))
                return sts.caller_identity(session, region)
        aws = Aws()
        workspace = Workspace(self)
        world = World()
        world.publish(release(producer=V2))
        argv = ['--config', str(workspace.config), '--env', 'DEV', '--op-id', str(OP)]
        argv = [command, *argv] + (['--window', 'dev-2026102401'] if command == 'promote' else [])
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(argv, compose=functools.partial(compose, aws=aws, backends=backends(world)),
                        wall_clock=wall_clock())
        return code, json.loads(out.getvalue()), err.getvalue(), aws, world, responder

    def test_an_identity_answer_that_does_not_interpret_is_not_concluded(self):
        bodies = {case: body for case, (body, _) in sts_tests.UNINTERPRETABLE_IDENTITIES.items()}
        bodies['an empty body'] = b''
        bodies['a result without its members'] = (f'<GetCallerIdentityResponse xmlns="{sts_tests._NS}">'
                                                  f'<GetCallerIdentityResult/></GetCallerIdentityResponse>').encode()
        for case, body in bodies.items():
            for command in ('plan', 'promote'):
                with self.subTest(case=case, command=command):
                    code, report, err, aws, world, responder = self.invoke(command, body)
                    self.assertEqual((code, report['error']['kind'], report['preflight']['result']),
                                     (2, 'PREFLIGHT', 'NOT_CONCLUDED'), err)
                    self.assertNotIn('Traceback', err)
                    self.assertIsNone(report['preflight']['observed'])
                    self.assertEqual([call[0] for call in aws.calls], ['open_session', 'caller_identity'])
                    self.assertEqual((world.names(), world.writes(), len(responder.sends)), ([], [], 1))

    def test_the_documented_envelope_matches(self):
        for case, body in sts_tests.INTERPRETABLE_IDENTITIES.items():
            with self.subTest(case=case):
                code, report, err, aws, world, _ = self.invoke('plan', body)
                self.assertEqual((code, report['preflight']['result'], report['plan']['status']),
                                 (0, 'MATCH', 'EXECUTABLE'), err)
                self.assertEqual(world.writes(), [])

    def test_the_reviewers_binding_cases(self):
        # CO07-D-F03, the reviewer's probe_sts_binding: on 7c71ece the second case was a MATCH, exit 0
        # and three write_stable. An ambiguous result is now NOT_CONCLUDED before any port, in both
        # orders; the STS result alone with another identity stays the MISMATCH it was.
        cases = {
            'the STS result with another identity alone':
                (sts_tests.wrapped(sts_tests.DIVERGENT_RESULT), 'MISMATCH', '999988887777'),
            'another namespace with the configured identity before it':
                (sts_tests.wrapped(sts_tests.foreign(sts_tests.RESULT) + sts_tests.DIVERGENT_RESULT),
                 'NOT_CONCLUDED', None),
            'it before another namespace with the configured identity':
                (sts_tests.wrapped(sts_tests.DIVERGENT_RESULT + sts_tests.foreign(sts_tests.RESULT)),
                 'NOT_CONCLUDED', None),
        }
        for case, (body, result, account) in cases.items():
            for command in ('plan', 'promote'):
                with self.subTest(case=case, command=command):
                    code, report, err, aws, world, responder = self.invoke(command, body)
                    self.assertEqual((code, report['error']['kind'], report['preflight']['result']),
                                     (2, 'PREFLIGHT', result), err)
                    self.assertNotIn('Traceback', err)
                    observed = report['preflight']['observed']
                    self.assertEqual(None if observed is None else observed['account'], account)
                    self.assertEqual([call[0] for call in aws.calls], ['open_session', 'caller_identity'])
                    self.assertEqual((world.names(), world.writes(), len(responder.sends)), ([], [], 1))

    def test_the_documented_envelope_promotes(self):
        # The positive control of the cases above: the same promote with the documented answer
        # assembles the ports and writes.
        code, report, err, aws, world, _ = self.invoke('promote', sts_tests.IDENTITY)
        self.assertEqual((code, report['preflight']['result'], report['error']), (0, 'MATCH', None), err)
        self.assertEqual(world.names().count('ImageRegistry.write_stable'), 3)


def fresh_interpreter(code):
    """Run ``code`` in a new ``-I -B`` interpreter that sees only this installation of the package."""
    package_parent = str(Path(distroless_factory.__file__).resolve().parents[1])
    prelude = f'import sys; sys.path.insert(0, {package_parent!r})\n'
    result = subprocess.run([sys.executable, '-I', '-B', '-c', prelude + code], capture_output=True, text=True,
                            cwd=tempfile.gettempdir(), timeout=120)
    if result.returncode:
        raise AssertionError(result.stderr)
    return json.loads(result.stdout.strip().splitlines()[-1])


class FreshInterpreterTests(unittest.TestCase):
    def test_importing_the_command_line_and_the_composition_loads_no_aws_package(self):
        found = fresh_interpreter(
            'import json\nimport distroless_factory.cli, distroless_factory.composition\n'
            'print(json.dumps(sorted(name for name in sys.modules if name.split(".")[0] in '
            '("boto3", "botocore", "urllib3") or name.startswith("distroless_factory.drivers"))))')
        self.assertEqual(found, [])

    def test_a_step_4_backend_refusal_runs_without_any_aws_package_or_driver(self):
        # All three backends have a default now, so the default plan reaches the preflight (step 6,
        # which imports the drivers). An explicit {'registry': None} forces the step-4 refusal, and
        # that refusal still imports no AWS package or driver. Driven through compose (main cannot
        # pass backends).
        code = f'''import json
from distroless_factory.composition import Command, ConfigurationError, Invocation, compose
from distroless_factory.lifecycle.identity import OperationId
from distroless_factory.lifecycle.model import Environment
OP = OperationId.parse('op-promote-r200-a1')
try:
    compose(Invocation(Command.PLAN, {str(ROOT / 'tests' / 'fixtures' / 'config' / 'dev.toml')!r},
                       Environment.DEV, OP), backends={{'registry': None}})
    raise SystemExit('expected a refusal')
except ConfigurationError as error:
    loaded = sorted(name for name in sys.modules if name.split(".")[0] in ("boto3", "botocore", "urllib3")
                    or name.startswith("distroless_factory.drivers"))
    print(json.dumps([error.detail, loaded]))
'''
        detail, loaded = fresh_interpreter(code)
        self.assertEqual(detail, 'configuration: AWS mode cannot be composed yet: no backend for registry (CL-13)')
        self.assertEqual(loaded, [])

    def test_refusals_of_steps_1_to_4_import_no_driver(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        bad = Path(directory.name) / 'bad.toml'
        bad.write_text(variant('clock = "system"', 'clock = "wall"', BASE))
        hom_only = Path(directory.name) / 'hom.toml'
        hom_only.write_text('schema_version = 1\n' + HOM_SECTION)
        dev = str(ROOT / 'tests' / 'fixtures' / 'config' / 'dev.toml')
        code = f'''import json
from distroless_factory.composition import Command, ConfigurationError, Invocation, compose
from distroless_factory.lifecycle.identity import OperationId
from distroless_factory.lifecycle.model import Environment
OP = OperationId.parse('op-promote-r200-a1')
results = []
for config, command, window in (({str(Path(directory.name) / 'absent.toml')!r}, Command.PLAN, None),
                                ({str(bad)!r}, Command.PLAN, None), ({str(hom_only)!r}, Command.PLAN, None),
                                ({dev!r}, Command.PROMOTE, 'dev-other-window')):
    try:
        compose(Invocation(command, config, Environment.DEV, OP, window=window))
    except ConfigurationError as error:
        results.append([error.detail.split(':')[1].strip(), sorted(name for name in sys.modules
                        if name.startswith('distroless_factory.drivers') or name.split('.')[0] == 'botocore')])
print(json.dumps(results))
'''
        found = fresh_interpreter(code)
        # The four cases refuse in steps 1-3 (absent file, bad clock, missing DEV env, wrong window);
        # the former fifth case (a valid DEV plan) no longer refuses at step 4, since the backends
        # have defaults now, and is covered by the step-4 {'registry': None} test above.
        self.assertEqual(len(found), 4)
        for _, loaded in found:
            self.assertEqual(loaded, [])


class OptionBWiringTests(unittest.TestCase):
    """_option_b_confinement_and_layout and _platform_view: on only with the pre-fetched layouts."""

    _INDEX_MT = 'application/vnd.oci.image.index.v1+json'
    _MANIFEST_MT = 'application/vnd.oci.image.manifest.v1+json'

    def _prefetched_layout(self, root, artifact, digest_hex, arches=('amd64', 'arm64')):
        """A synthetic multi-arch layout in the shape prefetch_candidate.py writes.

        Returns (layout path, {arch: manifest_digest}); each per-arch manifest carries its arch so
        the two have distinct digests (the trust resolver finds a subject by its manifest digest).
        """
        layout = Path(root) / artifact / f'sha256:{digest_hex}'
        blobs = layout / 'blobs' / 'sha256'
        blobs.mkdir(parents=True)
        manifests, manifest_digests = [], {}
        for arch in arches:
            man = json.dumps({'schemaVersion': 2, 'mediaType': self._MANIFEST_MT,
                              'config': {'digest': 'sha256:' + 'c' * 64}, 'layers': [], 'architecture': arch},
                             sort_keys=True).encode()
            man_hex = hashlib.sha256(man).hexdigest()
            (blobs / man_hex).write_bytes(man)
            manifests.append({'mediaType': self._MANIFEST_MT, 'digest': f'sha256:{man_hex}',
                              'platform': {'os': 'linux', 'architecture': arch}})
            manifest_digests[arch] = f'sha256:{man_hex}'
        index = json.dumps({'schemaVersion': 2, 'mediaType': self._INDEX_MT, 'manifests': manifests}).encode()
        (blobs / digest_hex).write_bytes(index)
        (layout / 'index.json').write_text(json.dumps({'schemaVersion': 2, 'mediaType': self._INDEX_MT,
            'manifests': [{'mediaType': self._INDEX_MT, 'digest': f'sha256:{digest_hex}',
                           'annotations': {'kind': 'dev.cosignproject.cosign/image'}}]}))
        return layout, manifest_digests

    def test_without_the_layout_directory_nothing_is_wired(self):
        # Every alternative other than option B: remote scan, remote cosign verify, fail-closed.
        with mock.patch.object(composition, 'VERIFIER_LAYOUT_DIRECTORY', '/nonexistent/factory-v2/layouts'):
            confinement, scan, trust, root = composition._option_b_confinement_and_layout()
        self.assertEqual((confinement, scan, trust, root), (None, None, None, None))

    def test_the_scan_resolver_returns_a_colon_free_single_platform_view(self):
        hexd = 'a' * 64
        with tempfile.TemporaryDirectory() as root:
            self._prefetched_layout(root, 'image-base-go1-26', hexd)
            with mock.patch.object(composition, 'VERIFIER_LAYOUT_DIRECTORY', root):
                confinement, scan, trust, trusted_root = composition._option_b_confinement_and_layout()
                self.assertIsNotNone(confinement)
                self.assertTrue(hasattr(confinement, 'wrap') and hasattr(confinement, 'proven'))
                self.assertEqual(trusted_root, composition.VERIFIER_TRUSTED_ROOT)
                view = scan(None, 'image-base-go1-26', f'sha256:{hexd}', 'linux/amd64')
                self.assertIsNotNone(view)
                self.assertNotIn(':', view)   # Trivy cuts an --input path at the first ':'
                index = json.loads((Path(view) / 'index.json').read_text())
                self.assertEqual(len(index['manifests']), 1)
                self.assertEqual(index['manifests'][0]['platform']['architecture'], 'amd64')
                self.assertTrue((Path(view) / 'oci-layout').exists())
                self.assertTrue(os.path.islink(str(Path(view) / 'blobs')))

    def test_each_platform_gets_its_own_scan_view(self):
        hexd = 'b' * 64
        with tempfile.TemporaryDirectory() as root:
            self._prefetched_layout(root, 'image-base-go1-26', hexd)
            with mock.patch.object(composition, 'VERIFIER_LAYOUT_DIRECTORY', root):
                _, scan, _, _ = composition._option_b_confinement_and_layout()
                amd = scan(None, 'image-base-go1-26', f'sha256:{hexd}', 'linux/amd64')
                arm = scan(None, 'image-base-go1-26', f'sha256:{hexd}', 'linux/arm64')
                self.assertNotEqual(amd, arm)
                self.assertEqual(json.loads((Path(amd) / 'index.json').read_text())
                                 ['manifests'][0]['platform']['architecture'], 'amd64')
                self.assertEqual(json.loads((Path(arm) / 'index.json').read_text())
                                 ['manifests'][0]['platform']['architecture'], 'arm64')

    def test_the_trust_resolver_targets_the_index_and_each_manifest_subject(self):
        hexd = 'a' * 64
        with tempfile.TemporaryDirectory() as root:
            _, manifest_digests = self._prefetched_layout(root, 'image-base-go1-26', hexd)
            with mock.patch.object(composition, 'VERIFIER_LAYOUT_DIRECTORY', root):
                _, _, trust, _ = composition._option_b_confinement_and_layout()
                kind = 'dev.cosignproject.cosign/image'
                # The index digest resolves to a view whose cosign target IS the index digest.
                index_view = trust(None, 'image-base-go1-26', f'sha256:{hexd}')
                self.assertIsNotNone(index_view)
                self.assertNotIn(':', index_view)
                entry = json.loads((Path(index_view) / 'index.json').read_text())['manifests'][0]
                self.assertEqual(entry['digest'], f'sha256:{hexd}')
                self.assertEqual(entry['annotations']['kind'], kind)
                self.assertTrue(os.path.islink(str(Path(index_view) / 'blobs')))
                # Each per-arch manifest digest resolves to its own view, targeting that manifest.
                views = set()
                for arch, manifest_digest in manifest_digests.items():
                    view = trust(None, 'image-base-go1-26', manifest_digest)
                    self.assertIsNotNone(view, arch)
                    views.add(view)
                    entry = json.loads((Path(view) / 'index.json').read_text())['manifests'][0]
                    self.assertEqual(entry['digest'], manifest_digest)
                    self.assertEqual(entry['annotations']['kind'], kind)
                self.assertEqual(len(views), len(manifest_digests))   # distinct view per subject

    def test_the_trust_resolver_fails_closed_for_an_unknown_subject(self):
        hexd = 'c' * 64
        with tempfile.TemporaryDirectory() as root:
            self._prefetched_layout(root, 'image-base-go1-26', hexd)
            with mock.patch.object(composition, 'VERIFIER_LAYOUT_DIRECTORY', root):
                _, _, trust, _ = composition._option_b_confinement_and_layout()
                self.assertIsNone(trust(None, 'image-base-go1-26', 'sha256:' + 'f' * 64))
                self.assertIsNone(trust(None, 'image-base-missing', f'sha256:{hexd}'))

    def test_a_missing_candidate_or_platform_resolves_to_none(self):
        hexd = 'c' * 64
        with tempfile.TemporaryDirectory() as root:
            self._prefetched_layout(root, 'image-base-go1-26', hexd, arches=('amd64',))
            with mock.patch.object(composition, 'VERIFIER_LAYOUT_DIRECTORY', root):
                _, scan, _, _ = composition._option_b_confinement_and_layout()
                # Not pre-fetched: None (fail-closed).
                self.assertIsNone(scan(None, 'image-base-go1-26', 'sha256:' + 'f' * 64, 'linux/amd64'))
                # Pre-fetched but the platform is absent from the index: None.
                self.assertIsNone(scan(None, 'image-base-go1-26', f'sha256:{hexd}', 'linux/arm64'))

    def test_platform_view_refuses_a_symlinked_metadata_file(self):
        hexd = 'd' * 64
        with tempfile.TemporaryDirectory() as root:
            layout, _ = self._prefetched_layout(root, 'image-base-go1-26', hexd)
            # Replace index.json with a symlink: the view builder must refuse it (returns None).
            target = layout / 'real-index.json'
            (layout / 'index.json').rename(target)
            (layout / 'index.json').symlink_to(target)
            dest = Path(root) / 'view'
            self.assertIsNone(composition._platform_view(str(layout), 'linux/amd64', str(dest)))

    def test_subject_view_refuses_a_symlinked_subject_blob(self):
        hexd = 'e' * 64
        with tempfile.TemporaryDirectory() as root:
            layout, _ = self._prefetched_layout(root, 'image-base-go1-26', hexd)
            # Symlink the index subject blob: the subject-view builder must refuse it.
            blob = layout / 'blobs' / 'sha256' / hexd
            real = layout / 'blobs' / 'sha256' / 'real-index-blob'
            blob.rename(real)
            blob.symlink_to(real)
            self.assertIsNone(composition._subject_view(str(layout), f'sha256:{hexd}', str(Path(root) / 'v')))


if __name__ == '__main__':
    unittest.main()
