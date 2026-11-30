"""Offline tests for the real port and the command line of pipeline/scripts/s3_records_preflight.py (#237).

The pure decision is covered by test_s3_records_preflight.py. Here: the translation of the client's
errors into the port's exceptions, ``ExpectedBucketOwner`` on every read, the guard of operations, the
reading of the configuration and of the foundation record, and ``main`` (exit status and report), all
over stand-ins of the S3 client: no AWS, no network, no botocore (the guard's installer is exercised on
a stand-in module), no skips.

Run, without network, from the repository root:

    <python> -I -B -m unittest discover -s build_tests -t build_tests -v
"""
import importlib.util
import io
import json
import sys
import tempfile
import types
import unittest
from unittest import mock
from contextlib import redirect_stdout
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
_SCRIPT = ROOT / 'pipeline' / 'scripts' / 's3_records_preflight.py'
_spec = importlib.util.spec_from_file_location('s3_records_preflight_port', _SCRIPT)
pf = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(pf)

ACCOUNT = '123456789012'
BUCKET = 'example-records-bucket'
PROFILE = 'factory-v2-dev-operator'
ARN = f'arn:aws:s3:::{BUCKET}'
RECORDS = [f'{ARN}/v2/*/{p}/*' for p in ('receipts', 'evidence', 'releases', 'approvals')]
NOW = datetime(2026, 11, 24, 12, 0, tzinfo=timezone.utc)
ENABLED = '2026-11-01T10:00:00Z'


def policy_text():
    statements = [
        {'Sid': 'a', 'Effect': 'Deny', 'Principal': '*', 'Action': ['s3:*'], 'Resource': [ARN, f'{ARN}/*'],
         'Condition': {'Bool': {'aws:SecureTransport': 'false'}}},
        {'Sid': 'b', 'Effect': 'Deny', 'Principal': '*', 'Action': ['s3:PutObject'], 'Resource': RECORDS,
         'Condition': {'Null': {'s3:if-none-match': 'true'}}},
        {'Sid': 'c', 'Effect': 'Deny', 'Principal': '*', 'Action': ['s3:PutObject'], 'Resource': RECORDS,
         'Condition': {'Null': {'s3:if-none-match': 'false'}, 'StringNotEquals': {'s3:if-none-match': '*'}}},
        {'Sid': 'd', 'Effect': 'Deny', 'Principal': '*', 'Action': ['s3:DeleteObject', 's3:DeleteObjectVersion'],
         'Resource': [f'{ARN}/v2/*']},
        {'Sid': 'e', 'Effect': 'Deny', 'Principal': '*', 'Action': ['s3:PutBucketVersioning'], 'Resource': [ARN]},
        {'Sid': 'f', 'Effect': 'Deny', 'Principal': '*', 'Action': ['s3:PutLifecycleConfiguration'], 'Resource': [ARN]},
    ]
    return json.dumps({'Version': '2012-10-17', 'Statement': statements})


class ClientError(Exception):
    """What botocore raises: the answer of the service is in ``response``."""

    def __init__(self, code, status):
        super().__init__('raw text that must never reach the output')
        self.response = {'Error': {'Code': code, 'Message': 'm'}, 'ResponseMetadata': {'HTTPStatusCode': status}}


class ReadTimeoutError(Exception):
    """Same name as botocore's: the port recognises a timeout by the type name, without importing it."""


class FakeClient:
    """Canned answers per method; each call is recorded with its keyword arguments."""

    def __init__(self, **over):
        self.answers = {'head_bucket': {'BucketRegion': 'us-east-1'}, 'get_bucket_versioning': {'Status': 'Enabled'},
                        'get_bucket_lifecycle_configuration': ClientError('NoSuchLifecycleConfiguration', 404),
                        'get_bucket_policy': {'Policy': policy_text()}}
        self.answers.update(over)
        self.calls = []

    def _call(self, name, params):
        self.calls.append((name, params))
        answer = self.answers[name]
        if isinstance(answer, BaseException):
            raise answer
        return answer

    def head_bucket(self, **params):
        return self._call('head_bucket', params)

    def get_bucket_versioning(self, **params):
        return self._call('get_bucket_versioning', params)

    def get_bucket_lifecycle_configuration(self, **params):
        return self._call('get_bucket_lifecycle_configuration', params)

    def get_bucket_policy(self, **params):
        return self._call('get_bucket_policy', params)


def port(**over):
    client = FakeClient(**over)
    return pf.S3Port(client, BUCKET, ACCOUNT), client


class PortTranslationTests(unittest.TestCase):
    def test_every_read_carries_the_bucket_and_the_expected_owner(self):
        p, client = port()
        p.head_bucket(); p.get_bucket_versioning(); p.get_bucket_lifecycle(); p.get_bucket_policy()
        self.assertEqual([name for name, _ in client.calls], [
            'head_bucket', 'get_bucket_versioning', 'get_bucket_lifecycle_configuration', 'get_bucket_policy'])
        for _, params in client.calls:
            self.assertEqual(params, {'Bucket': BUCKET, 'ExpectedBucketOwner': ACCOUNT})

    def test_the_answers_are_returned_in_the_shape_the_preflight_reads(self):
        p, _ = port(get_bucket_lifecycle_configuration={'Rules': [{'Status': 'Enabled'}]})
        self.assertEqual(p.head_bucket(), {'BucketRegion': 'us-east-1'})
        self.assertEqual(p.get_bucket_versioning(), {'Status': 'Enabled'})
        self.assertEqual(p.get_bucket_lifecycle(), {'Rules': [{'Status': 'Enabled'}]})
        self.assertEqual(p.get_bucket_policy(), policy_text())

    def test_the_region_header_is_the_fallback_of_head_bucket(self):
        p, _ = port(head_bucket={'ResponseMetadata': {'HTTPHeaders': {'x-amz-bucket-region': 'us-east-1'}}})
        self.assertEqual(p.head_bucket(), {'BucketRegion': 'us-east-1'})
        p, _ = port(head_bucket={})
        self.assertEqual(p.head_bucket(), {'BucketRegion': None})

    def test_no_such_lifecycle_and_no_such_policy_are_none_not_errors(self):
        p, _ = port(get_bucket_policy=ClientError('NoSuchBucketPolicy', 404))
        self.assertIsNone(p.get_bucket_lifecycle())
        self.assertIsNone(p.get_bucket_policy())

    def test_the_translation_of_each_error(self):
        table = [(ClientError('NoSuchBucket', 404), pf.BucketAbsent), (ClientError('404', 404), pf.BucketAbsent),
                 (ClientError('AccessDenied', 403), pf.ReadAccessDenied), (ClientError('Whatever', 403), pf.ReadAccessDenied),
                 (ClientError('403', 403), pf.ReadAccessDenied), (ClientError('ExpiredToken', 400), pf.ReadAccessDenied),
                 (ClientError('RequestTimeout', 400), pf.ReadTimeout), (ClientError('Whatever', 504), pf.ReadTimeout),
                 (ReadTimeoutError(), pf.ReadTimeout)]
        for error, expected in table:
            for method in ('head_bucket', 'get_bucket_versioning', 'get_bucket_lifecycle', 'get_bucket_policy'):
                with self.subTest(error=repr(error.response if hasattr(error, 'response') else error), method=method):
                    name = 'get_bucket_lifecycle_configuration' if method == 'get_bucket_lifecycle' else method
                    p, _ = port(**{name: error})
                    with self.assertRaises(expected):
                        getattr(p, method)()

    def test_an_error_that_is_not_understood_is_not_classified(self):
        unknown = ClientError('InternalError', 500)
        p, _ = port(get_bucket_versioning=unknown)
        with self.assertRaises(ClientError):
            p.get_bucket_versioning()
        # ... and the decision turns it into an INCONCLUSIVE hold, never a PASS.
        report = pf.run_preflight(p, pf.Target(BUCKET, 'us-east-1', 'DEV'), now=NOW,
                                  versioning_enabled_at=NOW - timedelta(days=1))
        self.assertEqual({c['check']: c['reason'] for c in report.checks}['versioning-enabled'], 'INCONCLUSIVE')

    def test_a_refusal_of_the_guard_passes_through_the_port(self):
        p, _ = port(get_bucket_versioning=pf.WriteRefused('x'))
        with self.assertRaises(pf.WriteRefused):
            p.get_bucket_versioning()

    def test_the_raw_text_of_an_error_never_reaches_the_report(self):
        p, _ = port(get_bucket_policy=ClientError('Weird', 418))
        report = pf.run_preflight(p, pf.Target(BUCKET, 'us-east-1', 'DEV'), now=NOW,
                                  versioning_enabled_at=NOW - timedelta(days=1))
        self.assertNotIn('raw text', json.dumps(report.evidence))

    def test_a_denied_lifecycle_read_is_a_hold_with_the_iam_action_named(self):
        # The G-6 mechanism: a role without s3:GetLifecycleConfiguration gets a 403 on GetBucketLifecycleConfiguration.
        p, _ = port(get_bucket_lifecycle_configuration=ClientError('AccessDenied', 403))
        report = pf.run_preflight(p, pf.Target(BUCKET, 'us-east-1', 'DEV'), now=NOW,
                                  versioning_enabled_at=NOW - timedelta(days=1))
        check = [c for c in report.checks if c['check'] == 'retention-no-expiration'][0]
        self.assertEqual((report.decision, check['reason'], check['action']),
                         (pf.HOLD, 'ACCESS_DENIED', 's3:GetLifecycleConfiguration'))


class GuardTests(unittest.TestCase):
    @staticmethod
    def model(service, operation):
        return types.SimpleNamespace(service_model=types.SimpleNamespace(service_name=service), name=operation)

    def test_the_reads_of_the_preflight_and_the_credential_exchange_pass(self):
        guard = pf.Guard()
        for service, operation in (('s3', 'HeadBucket'), ('s3', 'GetBucketVersioning'), ('s3', 'GetBucketLifecycleConfiguration'),
                                   ('s3', 'GetBucketPolicy'), ('sts', 'AssumeRoleWithWebIdentity')):
            guard.check(model=self.model(service, operation))
        self.assertEqual(len(guard.seen), 5)
        self.assertEqual(guard.refused, [])

    def test_anything_else_is_refused_before_it_is_sent(self):
        for service, operation in (('s3', 'PutObject'), ('s3', 'DeleteObject'), ('s3', 'PutBucketLifecycleConfiguration'),
                                   ('s3', 'PutBucketPolicy'), ('s3', 'PutBucketVersioning'), ('s3', 'GetObject'),
                                   ('s3', 'ListObjectVersions'), ('sts', 'GetCallerIdentity'), ('sts', 'AssumeRole'),
                                   ('ecr', 'DescribeImages'), ('iam', 'GetRole')):
            with self.subTest(operation=f'{service}:{operation}'):
                guard = pf.Guard()
                with self.assertRaises(pf.WriteRefused):
                    guard.check(model=self.model(service, operation))
                self.assertEqual(guard.refused, [(service, operation)])

    def test_a_call_whose_service_or_operation_cannot_be_read_is_refused(self):
        for model in (None, types.SimpleNamespace(), self.model(None, 'HeadBucket'), self.model('s3', None)):
            guard = pf.Guard()
            with self.assertRaises(pf.WriteRefused):
                guard.check(model=model)
            self.assertEqual(guard.refused, [('?', '?')])

    def test_the_read_operations_are_the_four_methods_of_the_port_and_nothing_else_of_s3(self):
        operation = {'head_bucket': 'HeadBucket', 'get_bucket_versioning': 'GetBucketVersioning',
                     'get_bucket_lifecycle': 'GetBucketLifecycleConfiguration', 'get_bucket_policy': 'GetBucketPolicy'}
        self.assertEqual(set(operation), set(pf.READ_ACTIONS))
        self.assertEqual(pf.READ_OPERATIONS['s3'], frozenset(operation.values()))
        self.assertEqual(pf.READ_OPERATIONS['sts'], frozenset({'AssumeRoleWithWebIdentity'}))
        self.assertEqual(set(pf.READ_OPERATIONS), {'s3', 'sts'})

    def test_install_wraps_create_client_for_every_client_of_the_process(self):
        created = []

        class Events:
            def __init__(self):
                self.registered = []

            def register_first(self, event, handler, unique_id=None):
                self.registered.append((event, handler, unique_id))

        class Session:
            def create_client(self, *args, **kwargs):
                client = types.SimpleNamespace(meta=types.SimpleNamespace(events=Events()))
                created.append(client)
                return client

        package, module = types.ModuleType('botocore'), types.ModuleType('botocore.session')
        module.Session = Session
        package.session = module
        saved = {name: sys.modules.get(name) for name in ('botocore', 'botocore.session')}
        sys.modules['botocore'], sys.modules['botocore.session'] = package, module
        try:
            guard = pf.Guard()
            pf.install(guard)
            client = Session().create_client('s3')
            self.assertIs(client, created[0])
            self.assertEqual(client.meta.events.registered, [('before-call', guard.check, 's3-records-preflight-guard')])
            del Session.create_client
            with self.assertRaises(RuntimeError):
                pf.install(pf.Guard())
        finally:
            for name, value in saved.items():
                if value is None:
                    sys.modules.pop(name, None)
                else:
                    sys.modules[name] = value


def write(directory, name, text):
    path = Path(directory) / name
    path.write_text(text, encoding='utf-8')
    return str(path)


CONFIG = f'''schema_version = 1

[environments.DEV]
account = "{ACCOUNT}"
region = "us-east-1"
profile = "{PROFILE}"
role_arn = "arn:aws:iam::{ACCOUNT}:role/example-role"
policies_dir = "policies"
clock = "system"
authorized_window = "w"

[environments.DEV.records]
bucket = "{BUCKET}"
base_prefix = ""

[environments.DEV.registry]
repository_prefix = "image-base-"
'''


class ConfigAndFoundationTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)

    def test_the_target_is_read_from_the_operational_configuration(self):
        self.assertEqual(pf.read_target(write(self.directory.name, 'c.toml', CONFIG), 'DEV'), (ACCOUNT, BUCKET, PROFILE))

    def test_a_configuration_out_of_form_is_refused(self):
        bad = {'account': CONFIG.replace(ACCOUNT, '12345', 1), 'bucket': CONFIG.replace(BUCKET, 'Bad_Bucket'),
               'double hyphen': CONFIG.replace(BUCKET, 'bad--bucket'), 'region': CONFIG.replace('us-east-1', 'eu-west-1'),
               'profile': CONFIG.replace(PROFILE, 'bad profile'), 'not toml': 'not = [toml', 'no records': CONFIG.replace('[environments.DEV.records]', '[environments.DEV.other]')}
        for label, text in bad.items():
            with self.subTest(label):
                self.assertIsNone(pf.read_target(write(self.directory.name, 'c.toml', text), 'DEV'))
        self.assertIsNone(pf.read_target(str(Path(self.directory.name) / 'missing.toml'), 'DEV'))
        self.assertIsNone(pf.read_target(write(self.directory.name, 'c.toml', CONFIG), 'HOM'))

    def test_the_foundation_instant_is_read_only_in_its_form(self):
        def foundation(**over):
            document = {'schema_version': 1, 'environment': 'DEV', 'versioning_enabled_at': ENABLED}
            document.update(over)
            return pf.read_foundation(write(self.directory.name, 'f.json', json.dumps(document)))
        self.assertEqual(foundation(), datetime(2026, 11, 1, 10, 0, tzinfo=timezone.utc))
        for label, over in {'null': {'versioning_enabled_at': None}, 'text': {'versioning_enabled_at': 'yesterday'},
                            'no Z': {'versioning_enabled_at': '2026-11-01T10:00:00'}, 'offset': {'versioning_enabled_at': '2026-11-01T10:00:00+00:00'},
                            'impossible': {'versioning_enabled_at': '2026-13-45T10:00:00Z'}, 'number': {'versioning_enabled_at': 5},
                            'schema': {'schema_version': 2}, 'environment': {'environment': 'HOM'}}.items():
            with self.subTest(label):
                self.assertIsNone(foundation(**over))
        self.assertIsNone(pf.read_foundation(write(self.directory.name, 'bad.json', '{not json')))
        self.assertIsNone(pf.read_foundation(write(self.directory.name, 'list.json', '[]')))
        self.assertIsNone(pf.read_foundation(str(Path(self.directory.name) / 'missing.json')))

    def test_the_committed_foundation_record_is_in_form_and_never_invented(self):
        path = ROOT / 'pipeline' / 's3-records-foundation-dev.json'
        document = json.loads(path.read_text(encoding='utf-8'))
        self.assertEqual((document['schema_version'], document['environment']), (1, 'DEV'))
        self.assertIn(set(document), ({'schema_version', 'environment', 'versioning_enabled_at', 'source'},))
        value = document['versioning_enabled_at']
        self.assertTrue(value is None or pf._INSTANT.fullmatch(value))
        text = path.read_text(encoding='utf-8')
        for literal in ('arn:aws', 'bucket-', '.amazonaws.com'):
            self.assertNotIn(literal, text)


class MainTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.config = write(self.directory.name, 'dev.toml', CONFIG)
        self.foundation = write(self.directory.name, 'foundation.json', json.dumps(
            {'schema_version': 1, 'environment': 'DEV', 'versioning_enabled_at': ENABLED}))
        self.out = str(Path(self.directory.name) / 'out')

    def run_main(self, client=None, foundation=None, config=None, extra=(), guard=None):
        argv = ['--config', config or self.config, '--foundation', foundation or self.foundation, '--out', self.out, *extra]
        printed = io.StringIO()
        with redirect_stdout(printed):
            rc = pf.main(argv, client=client or FakeClient(), now=NOW, guard=guard)
        return rc, printed.getvalue()

    def report(self):
        return json.loads((Path(self.out) / 's3-records-preflight.json').read_text(encoding='utf-8'))

    def checks(self):
        return {c['check']: c['reason'] for c in self.report()['checks']}

    def test_a_compliant_bucket_passes_and_the_report_is_written(self):
        rc, printed = self.run_main()
        self.assertEqual(rc, 0)
        report = self.report()
        self.assertEqual((report['decision'], report['holds'], report['environment'], report['checked_at']),
                         ('PASS', [], 'DEV', '2026-11-24T12:00:00Z'))
        self.assertEqual(len(report['evidence_sha256']), 64)
        self.assertEqual(sorted(self.checks()), ['bucket-identity', 'integrity-guards', 'retention-no-expiration',
                                                 'versioning-age-15min', 'versioning-enabled'])
        self.assertIn('PASS', printed)

    def test_the_output_and_the_log_carry_no_identifier(self):
        client = FakeClient(get_bucket_versioning=ClientError('AccessDenied', 403))
        for rc, printed in (self.run_main(), self.run_main(client=client)):
            text = (Path(self.out) / 's3-records-preflight.json').read_text(encoding='utf-8') + printed
            for literal in (ACCOUNT, BUCKET, PROFILE, 'arn:aws', 'raw text'):
                self.assertNotIn(literal, text)

    def test_each_non_compliant_state_is_hold_with_exit_one(self):
        cases = {'suspended': (FakeClient(get_bucket_versioning={'Status': 'Suspended'}), 'versioning-enabled', 'SUSPENDED'),
                 'never enabled': (FakeClient(get_bucket_versioning={}), 'versioning-enabled', 'NEVER_ENABLED'),
                 'versioning read denied': (FakeClient(get_bucket_versioning=ClientError('AccessDenied', 403)), 'versioning-enabled', 'ACCESS_DENIED'),
                 'lifecycle read denied': (FakeClient(get_bucket_lifecycle_configuration=ClientError('AccessDenied', 403)),
                                           'retention-no-expiration', 'ACCESS_DENIED'),
                 'expiration rule': (FakeClient(get_bucket_lifecycle_configuration={'Rules': [{'Status': 'Enabled', 'Expiration': {'Days': 90}}]}),
                                     'retention-no-expiration', 'EXPIRATION_RULE'),
                 'no policy': (FakeClient(get_bucket_policy=ClientError('NoSuchBucketPolicy', 404)), 'integrity-guards', 'GUARD_MISSING'),
                 'timeout': (FakeClient(get_bucket_policy=ReadTimeoutError()), 'integrity-guards', 'TIMEOUT')}
        for label, (client, check, reason) in cases.items():
            with self.subTest(label):
                rc, _ = self.run_main(client=client)
                self.assertEqual(rc, 1)
                self.assertEqual(self.report()['decision'], 'HOLD')
                self.assertEqual(self.checks()[check], reason)

    def test_an_absent_bucket_is_hold_and_nothing_else_is_read(self):
        client = FakeClient(head_bucket=ClientError('404', 404))
        rc, _ = self.run_main(client=client)
        self.assertEqual((rc, self.checks()), (1, {'bucket-identity': 'ABSENT'}))
        self.assertEqual([name for name, _ in client.calls], ['head_bucket'])

    def test_an_unknown_or_recent_versioning_instant_is_hold(self):
        none_yet = write(self.directory.name, 'none.json', json.dumps(
            {'schema_version': 1, 'environment': 'DEV', 'versioning_enabled_at': None}))
        for label, foundation, reason in (
                ('null', none_yet, 'INCONCLUSIVE'), ('missing', str(Path(self.directory.name) / 'missing.json'), 'INCONCLUSIVE'),
                ('recent', write(self.directory.name, 'recent.json', json.dumps(
                    {'schema_version': 1, 'environment': 'DEV', 'versioning_enabled_at': '2026-11-24T11:50:00Z'})), 'TOO_RECENT'),
                ('future', write(self.directory.name, 'future.json', json.dumps(
                    {'schema_version': 1, 'environment': 'DEV', 'versioning_enabled_at': '2026-11-24T12:30:00Z'})), 'TOO_RECENT')):
            with self.subTest(label):
                rc, _ = self.run_main(foundation=foundation)
                self.assertEqual((rc, self.checks()['versioning-age-15min']), (1, reason))

    def test_the_fifteen_minute_limit_is_exact(self):
        exact = write(self.directory.name, 'exact.json', json.dumps(
            {'schema_version': 1, 'environment': 'DEV', 'versioning_enabled_at': '2026-11-24T11:45:00Z'}))
        self.assertEqual(self.run_main(foundation=exact)[0], 0)

    def test_a_configuration_or_argument_out_of_form_exits_two_and_reads_nothing(self):
        client = FakeClient()
        bad = write(self.directory.name, 'bad.toml', CONFIG.replace(BUCKET, 'Bad_Bucket'))
        self.assertEqual(self.run_main(client=client, config=bad)[0], 2)
        self.assertEqual(self.run_main(client=client, extra=('--env', 'HOM'))[0], 2)
        # a configuration that does name a HOM environment is still not preflighted: the contract is DEV only
        both = write(self.directory.name, 'both.toml', CONFIG + CONFIG.replace('DEV', 'HOM').split('\n', 2)[2])
        self.assertEqual(pf.read_target(both, 'HOM'), (ACCOUNT, BUCKET, PROFILE))
        self.assertEqual(self.run_main(client=client, config=both, extra=('--env', 'HOM'))[0], 2)
        with redirect_stdout(io.StringIO()):
            self.assertEqual(pf.main(['--config', self.config], client=client, now=NOW), 2)
        self.assertEqual(client.calls, [])
        self.assertFalse((Path(self.out) / 's3-records-preflight.json').exists())

    def test_a_refusal_of_the_guard_exits_three_whatever_the_decision(self):
        guard = pf.Guard()

        class Offender(FakeClient):
            def get_bucket_versioning(self, **params):
                guard.check(model=GuardTests.model('s3', 'PutBucketVersioning'))

        rc, printed = self.run_main(client=Offender(), guard=guard)
        self.assertEqual(rc, 3)
        self.assertEqual(guard.refused, [('s3', 'PutBucketVersioning')])
        self.assertEqual(self.report()['decision'], 'HOLD')
        self.assertNotIn('raw', printed)

    def test_an_error_while_building_the_client_is_a_hold_not_a_crash(self):
        class Broken(Exception):
            pass

        def refuse(profile):
            raise Broken('secret-looking text')

        printed = io.StringIO()
        with mock.patch.object(pf, 'install', lambda guard: None), mock.patch.object(pf, '_boto3_client', refuse), \
                redirect_stdout(printed):
            rc = pf.main(['--config', self.config, '--foundation', self.foundation, '--out', self.out], now=NOW)
        self.assertEqual(rc, 1)
        self.assertIn('Broken', printed.getvalue())
        self.assertNotIn('secret-looking', printed.getvalue())
        self.assertFalse((Path(self.out) / 's3-records-preflight.json').exists())

    def test_an_identifier_that_remains_in_the_report_is_never_written(self):
        original = pf._report_text
        with mock.patch.object(pf, '_report_text', lambda report, now: original(report, now) + BUCKET):
            rc, _ = self.run_main()
        self.assertEqual(rc, 1)
        self.assertFalse((Path(self.out) / 's3-records-preflight.json').exists())


class PublishReceiptTests(unittest.TestCase):
    def setUp(self):
        spec = importlib.util.spec_from_file_location('publish_preflight', _SCRIPT.with_name('s3_records_publish_preflight.py'))
        self.publish = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.publish)
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.foundation = self.root / 'foundation.json'
        self.foundation.write_text(json.dumps({'schema_version': 1, 'environment': 'DEV', 'versioning_enabled_at': ENABLED}))
        self.env = {'GITHUB_REPOSITORY': 'example/repo', 'GITHUB_REF': self.publish.REF, 'GITHUB_SHA': 'a' * 40,
                    'GITHUB_WORKFLOW_SHA': 'a' * 40, 'GITHUB_RUN_ID': '123', 'GITHUB_RUN_ATTEMPT': '2',
                    'GITHUB_WORKFLOW_REF': f'example/repo/{self.publish.WORKFLOW}@{self.publish.REF}',
                    'FACTORY_V2_DEV_ACCOUNT': ACCOUNT, 'REGISTRY_ID': ACCOUNT, 'AWS_REGION': 'us-east-1',
                    'FACTORY_V2_DEV_RECORDS_BUCKET': BUCKET, 'UNIT_DIGESTS': 'nodejs22=sha256:' + 'c' * 64}

    def capture(self, client, folder, env=None, foundation=None):
        with redirect_stdout(io.StringIO()):
            return self.publish.capture(folder, foundation or self.foundation, env or self.env, client=client, now=NOW)

    def test_the_same_four_reads_release_only_this_run_attempt_and_destination(self):
        folder = self.root / 'pass'
        client = FakeClient()
        self.assertEqual(self.capture(client, folder), 0)
        self.assertEqual(len(client.calls), 4)
        for _, params in client.calls:
            self.assertEqual(params, {'Bucket': BUCKET, 'ExpectedBucketOwner': ACCOUNT})
        receipt = (folder / self.publish.RECEIPT).read_bytes()
        self.assertNotIn(ACCOUNT.encode(), receipt)
        self.assertNotIn(BUCKET.encode(), receipt)
        expected = self.publish.digest(receipt)
        self.assertEqual(self.publish.confirm(folder, expected, self.env), 0)
        for key, value in (('GITHUB_RUN_ATTEMPT', '3'), ('GITHUB_RUN_ID', '124'), ('GITHUB_REF', 'refs/heads/other'),
                           ('GITHUB_WORKFLOW_REF', 'other'), ('GITHUB_SHA', 'b' * 40), ('GITHUB_WORKFLOW_SHA', 'b' * 40),
                           ('REGISTRY_ID', '987654321012'), ('AWS_REGION', 'us-west-2'),
                           ('FACTORY_V2_DEV_RECORDS_BUCKET', 'another-bucket'), ('UNIT_DIGESTS', 'nodejs24=sha256:' + 'c' * 64)):
            with self.subTest(key=key):
                self.assertNotEqual(self.publish.confirm(folder, expected, {**self.env, key: value}), 0)
        self.assertNotEqual(self.publish.confirm(folder, '0' * 64, self.env), 0)
        (folder / self.publish.REPORT).write_text('{}')
        self.assertNotEqual(self.publish.confirm(folder, expected, self.env), 0)
        (folder / self.publish.RECEIPT).unlink()
        self.assertNotEqual(self.publish.confirm(folder, expected, self.env), 0)

    def test_inconclusive_and_denied_keep_a_hold_and_refuse_publication(self):
        unknown = self.root / 'foundation-unknown.json'
        unknown.write_text(json.dumps({'schema_version': 1, 'environment': 'DEV', 'versioning_enabled_at': None}))
        for name, foundation, client in (
                ('unknown-age', unknown, FakeClient()),
                ('lifecycle-denied', self.foundation, FakeClient(get_bucket_lifecycle_configuration=ClientError('AccessDenied', 403)))):
            with self.subTest(name=name):
                folder = self.root / name
                self.assertNotEqual(self.capture(client, folder, foundation=foundation), 0)
                raw = (folder / self.publish.RECEIPT).read_bytes()
                receipt = json.loads(raw)
                self.assertEqual(receipt['decision'], 'HOLD')
                self.assertEqual(receipt['evidence_sha256'], json.loads((folder / self.publish.REPORT).read_bytes())['evidence_sha256'])
                self.assertNotEqual(self.publish.confirm(folder, self.publish.digest(raw), self.env), 0)

    def test_a_different_account_stops_before_reading_the_bucket(self):
        client, folder = FakeClient(), self.root / 'wrong-account'
        self.assertNotEqual(self.capture(client, folder, env={**self.env, 'REGISTRY_ID': '987654321012'}), 0)
        self.assertEqual(client.calls, [])
        self.assertEqual(json.loads((folder / self.publish.RECEIPT).read_bytes())['decision'], 'HOLD')


if __name__ == '__main__':
    unittest.main()
