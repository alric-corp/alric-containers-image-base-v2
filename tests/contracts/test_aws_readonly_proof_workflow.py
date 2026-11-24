"""Prova A (#228): the hosted read-only proof of the single pipeline role, offline.

``.github/workflows/aws-readonly-proof.yml`` runs ``pipeline/scripts/aws_readonly_proof.py`` with the role
of DEV. These tests hold, without network, AWS, token or dispatch:

- the workflow: manual trigger only, no schedule, develop only, one job with ``id-token: write``, no
  secrets, no environment, actions pinned by full SHA, the OIDC client identical in code to the one of
  promote-dev.yml, no step that builds, signs, registers, approves, promotes or writes;
- the script, over injected stand-ins of the AWS clients: every probe recorded as ALLOWED, DENIED (with
  the effective error) or NOT_RUN; the identity checked before anything else is read; the reads of the
  bucket, of the versions of the window, of CloudTrail, of Config and of the registry; the report free of
  the account, the role, the bucket and every ARN; the exit status;
- the guard: refuses every operation outside the list of reads, and ListObjectVersions outside v2/DEV/.

What it does not cover: the hosted run (the role, its policy, the token service, the real answers of
AWS), and the guard installed in a real botocore (checked by hand against the pinned SDK, not here: the
suite also runs on a Python without botocore, with no skips). Standard library only.
"""
import ast
import importlib.util
import io
import json
import re
import tempfile
import textwrap
import unittest
from contextlib import redirect_stdout
from datetime import datetime, timezone
from pathlib import Path

from tests.contracts.test_promote_dev_workflow import OIDC_SOURCE, PINS, load

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / '.github' / 'workflows' / 'aws-readonly-proof.yml'
SCRIPT = ROOT / 'pipeline' / 'scripts' / 'aws_readonly_proof.py'
TEXT = WORKFLOW.read_text(encoding='utf-8')
DOC = load(TEXT)
JOB = DOC['jobs']['readonly-proof']
STEPS = JOB['steps']

ACCOUNT = '123456789012'
ROLE = 'distroless-v2-pipeline-role'
ROLE_ARN = f'arn:aws:iam::{ACCOUNT}:role/{ROLE}'
BUCKET = 'bucket-of-records-dev'
ENVIRON = {'FACTORY_V2_DEV_ACCOUNT': ACCOUNT, 'FACTORY_V2_DEV_OPERATOR_ROLE_ARN': ROLE_ARN,
           'FACTORY_V2_DEV_RECORDS_BUCKET': BUCKET}
PROOF_START, WINDOW_START, WINDOW_END = '2026-10-24T00:00:00Z', '2026-11-19T14:00:00Z', '2026-11-19T14:20:00Z'
NOW = datetime(2026, 11, 21, 12, 0, 0, tzinfo=timezone.utc)


def _load_module():
    spec = importlib.util.spec_from_file_location('aws_readonly_proof', SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


PROOF = _load_module()


def _step(name):
    found = [step for step in STEPS if step['name'] == name]
    if len(found) != 1:
        raise AssertionError(f'expected one step named {name!r}, found {len(found)}')
    return found[0]


def _code(source):
    tree = ast.parse(source)
    for node in ast.walk(tree):
        body = getattr(node, 'body', None)
        if isinstance(body, list) and body and isinstance(body[0], ast.Expr) \
                and isinstance(body[0].value, ast.Constant) and isinstance(body[0].value.value, str):
            node.body = body[1:] or [ast.Pass()]
    return ast.dump(tree)


class WorkflowTest(unittest.TestCase):
    def test_manual_trigger_only_and_no_schedule(self):
        self.assertEqual(list(DOC['on']), ['workflow_dispatch'])
        self.assertEqual(list(DOC['on']['workflow_dispatch']['inputs']),
                         ['sha', 'proof_start', 'window_start', 'window_end'])
        for name, spec in DOC['on']['workflow_dispatch']['inputs'].items():
            self.assertEqual(spec['required'], True, name)
        self.assertNotRegex(TEXT, r'(?m)^\s*(schedule|cron|workflow_run|workflow_call)\b')

    def test_no_config_input_is_invented(self):
        self.assertNotIn('config_sha256', DOC['on']['workflow_dispatch']['inputs'])
        self.assertNotIn('window', DOC['on']['workflow_dispatch']['inputs'])

    def test_permissions_environment_and_secrets(self):
        self.assertEqual(DOC['permissions'], {'contents': 'read'})
        self.assertEqual(JOB['permissions'], {'contents': 'read', 'id-token': 'write'})
        self.assertEqual(len(DOC['jobs']), 1)
        self.assertNotIn('environment', JOB)
        self.assertNotIn('secrets.', TEXT)
        self.assertNotIn('${{ secrets', TEXT)

    def test_own_group_never_cancelled(self):
        self.assertEqual(JOB['concurrency'], {'group': 'factory-v2-aws-readonly-proof', 'cancel-in-progress': False})

    def test_runs_only_from_develop_and_this_file(self):
        script = _step('Check the dispatch inputs')['run']
        self.assertIn('AUTHORIZED_REF: refs/heads/develop', TEXT)
        self.assertIn('AUTHORIZED_WORKFLOW: .github/workflows/aws-readonly-proof.yml', TEXT)
        self.assertIn('"$DISPATCH_SHA" = "$GITHUB_SHA"', script)
        self.assertIn('proof_start <= window_start <= window_end', script)

    def test_actions_are_pinned_by_full_sha(self):
        uses = re.findall(r'(?m)^\s*uses: (\S+)@(\S+)', TEXT)
        self.assertEqual({name for name, _ in uses}, set(PINS))
        for name, ref in uses:
            self.assertEqual(ref, PINS[name])

    def test_the_variables_reach_only_the_configuration_step(self):
        holders = [step['name'] for step in STEPS if 'vars.' in json.dumps(step)]
        self.assertEqual(holders, ['Check the configuration'])
        self.assertEqual(sorted(set(re.findall(r'vars\.(\w+)', TEXT))),
                         ['FACTORY_V2_DEV_ACCOUNT', 'FACTORY_V2_DEV_OPERATOR_ROLE_ARN', 'FACTORY_V2_DEV_RECORDS_BUCKET'])

    def test_oidc_client_is_the_one_of_promote_dev(self):
        script = _step('Prepare the web identity profile')['run']
        opener = 'cat > "$base/identity/oidc_token.py" <<\'PY\'\n'
        start = script.index(opener) + len(opener)
        embedded = textwrap.dedent(script[start:script.index('\nPY\n', start) + 1])
        self.assertEqual(_code(embedded), _code(OIDC_SOURCE))

    def test_one_aws_step_runs_the_script_and_nothing_writes(self):
        self.assertEqual([step['name'] for step in STEPS if 'aws_readonly_proof.py' in step.get('run', '')],
                         ['Run the read-only proof'])
        for word in ('put-', 'delete-', 'create-', 'cosign', 'docker ', 'terraform', 'distroless-factory',
                     'aws s3', 'aws ecr', 'git push', 'gh api', 'approve', 'promote'):
            self.assertNotIn(word, '\n'.join(step.get('run', '') for step in STEPS if step['name'] != 'Verdict'), word)
        self.assertIn('--require-hashes', _step('Install the pinned AWS SDK')['run'])
        self.assertIn('pipeline/requirements/aws-sdk.txt', _step('Install the pinned AWS SDK')['run'])

    def test_token_is_removed_on_every_exit_and_report_is_the_only_upload(self):
        run = _step('Run the read-only proof')['run']
        self.assertIn("trap 'rm -f -- \"$base/identity/oidc-token\"' EXIT", run)
        self.assertIn('AWS_SHARED_CREDENTIALS_FILE="$base/identity/no-credentials"', run)
        upload = _step('Upload the sanitized report (retention RD-09)')
        self.assertEqual(upload['if'], 'always()')
        self.assertTrue(upload['with']['path'].endswith('/aws-readonly-proof/report/'))
        self.assertEqual(upload['with']['retention-days'], 90)
        self.assertEqual(upload['with']['name'], 'factory-v2-aws-readonly-proof-r${{ github.run_id }}-a${{ github.run_attempt }}')

    def test_every_step_has_a_timeout_within_the_job(self):
        total = sum(step['timeout-minutes'] for step in STEPS)
        self.assertLessEqual(total, JOB['timeout-minutes'])

    def test_no_identifier_literal_in_the_workflow(self):
        self.assertNotRegex(TEXT, r'arn:aws:iam::[0-9]{12}')
        self.assertNotRegex(TEXT, r'(?<![0-9a-f])[0-9]{12}(?![0-9a-f])')


# --- stand-ins of the AWS clients -------------------------------------------------------------------

class Denied(Exception):
    def __init__(self, code='AccessDenied', status=403, message=None):
        super().__init__('raw text that must never reach the report')
        text = message or f'User: arn:aws:sts::{ACCOUNT}:assumed-role/{ROLE}/kiro-proof is not authorized to perform: x on resource: arn:aws:s3:::{BUCKET}'
        self.response = {'Error': {'Code': code, 'Message': text}, 'ResponseMetadata': {'HTTPStatusCode': status, 'RequestId': 'REQ123'}}


def _dt(text):
    return datetime.strptime(text, '%Y-%m-%dT%H:%M:%SZ').replace(tzinfo=timezone.utc)


class Recorder:
    """A client whose methods return canned answers, or raise, and are counted."""

    def __init__(self, answers):
        self.answers, self.calls = answers, []

    def __getattr__(self, name):
        def call(**params):
            self.calls.append((name, params))
            answer = self.answers[name]
            if isinstance(answer, Exception):
                raise answer
            return answer(params) if callable(answer) else answer
        return call


def _event(name, when, actor='AssumedRole', bucket=BUCKET, status=None, role=ROLE):
    body = {'eventTime': when, 'eventName': name, 'requestParameters': {'bucketName': bucket},
            'userIdentity': {'type': actor, 'arn': f'arn:aws:sts::{ACCOUNT}:assumed-role/{role}/s' if actor == 'AssumedRole' else f'arn:aws:iam::{ACCOUNT}:user/owner'},
            'sourceIPAddress': '203.0.113.9'}
    if status:
        body['requestParameters']['VersioningConfiguration'] = {'Status': status}
    return {'EventName': name, 'CloudTrailEvent': json.dumps(body)}


POLICY = {'Version': '2012-10-17', 'Statement': [
    {'Sid': 'DenyVersioningChange', 'Effect': 'Deny', 'Principal': '*', 'Action': 's3:PutBucketVersioning', 'Resource': f'arn:aws:s3:::{BUCKET}'},
    {'Sid': 'DenyInsecureTransport', 'Effect': 'Deny', 'Principal': '*', 'Action': 's3:*', 'Resource': '*'}]}


def clients(**overrides):
    versions = {'Versions': [
        {'Key': 'v2/DEV/states/a', 'VersionId': 'v-real-1', 'LastModified': _dt('2026-11-19T14:09:44Z')},
        {'Key': 'v2/DEV/receipts/b', 'VersionId': 'v-real-2', 'LastModified': _dt('2026-11-19T14:13:42Z')},
        {'Key': 'v2/DEV/old/c', 'VersionId': 'v-real-0', 'LastModified': _dt('2026-11-10T10:00:00Z')}], 'IsTruncated': False}
    answers = {
        'sts': {'get_caller_identity': {'Account': ACCOUNT, 'Arn': f'arn:aws:sts::{ACCOUNT}:assumed-role/{ROLE}/kiro-proof'}},
        's3': {'head_bucket': {'BucketRegion': 'us-east-1'}, 'get_bucket_versioning': {'Status': 'Enabled'},
               'get_bucket_lifecycle_configuration': {'Rules': [{'Status': 'Enabled', 'Filter': {}}]},
               'get_bucket_policy': {'Policy': json.dumps(POLICY)}, 'list_object_versions': versions},
        'cloudtrail': {'lookup_events': lambda params: {'Events': (
            [_event('PutBucketVersioning', '2026-11-07T15:00:00Z', status='Enabled')] if params['LookupAttributes'][0]['AttributeValue'] == 'PutBucketVersioning'
            else [_event('CreateBucket', '2026-11-07T14:59:00Z'), _event('CreateBucket', '2026-11-07T14:59:00Z', bucket='another-bucket')]
            if params['LookupAttributes'][0]['AttributeValue'] == 'CreateBucket' else [])}},
        'config': {'describe_configuration_recorders': {'ConfigurationRecorders': []},
                   'describe_configuration_recorder_status': {'ConfigurationRecordersStatus': []},
                   'get_resource_config_history': {'configurationItems': []}},
        'ecr': {'describe_repositories': {'repositories': [{'repositoryName': 'image-base-go1-26'}, {'repositoryName': 'other'}]},
                'describe_images': {'imageDetails': [{'imageDigest': 'sha256:' + 'a' * 64}]}},
    }
    for path, value in overrides.items():
        service, name = path.split('.')
        answers[service][name] = value
    return {service: Recorder(items) for service, items in answers.items()}


def run(**overrides):
    stand_ins = clients(**overrides)
    guard = PROOF.Guard()
    report, sanitizer = PROOF.build_report(stand_ins, {
        'account': ACCOUNT, 'role_arn': ROLE_ARN, 'bucket': BUCKET, 'proof_start': PROOF_START,
        'window_start': WINDOW_START, 'window_end': WINDOW_END, 'report_end': '2026-11-21T12:00:00Z'}, guard)
    return report, sanitizer, stand_ins


def probe(report, name):
    found = [item for item in report['probes'] if item['probe'] == name]
    assert len(found) == 1, name
    return found[0]


class ScriptTest(unittest.TestCase):
    def test_all_reads_allowed(self):
        report, _, _ = run()
        self.assertTrue(report['identity_matched'])
        self.assertEqual(report['summary'], {'ALLOWED': 14, 'DENIED': 0, 'ERROR': 0, 'NOT_RUN': 1})
        self.assertEqual(report['writes_attempted'], 0)
        self.assertEqual(probe(report, 'bucket-versioning')['facts'], {'status': 'Enabled', 'status_present': True, 'mfa_delete': None})
        self.assertEqual(probe(report, 'bucket-policy')['facts']['deny_put_bucket_versioning_wildcard_principal'], 1)
        self.assertEqual(probe(report, 'bucket-policy')['facts']['sids'], ['DenyInsecureTransport', 'DenyVersioningChange'])
        self.assertEqual(probe(report, 'bucket-lifecycle')['facts'], {'rules': 1, 'enabled_rules': 1, 'enabled_rules_with_expiration': 0})
        self.assertEqual(probe(report, 'config-bucket-history')['reason'], 'NO_RECORDER_RECORDING')
        self.assertEqual(probe(report, 'registry-repositories')['facts'], {'repositories': 1, 'names': ['image-base-go1-26']})
        self.assertEqual(probe(report, 'registry-stable:image-base-go1-26')['facts']['digests'], ['sha256:' + 'a' * 64])

    def test_versions_of_the_window(self):
        facts = probe(run()[0], 'object-versions')['facts']
        self.assertEqual((facts['versions'], facts['null_version_ids'], facts['listing_complete']), (3, 0, True))
        self.assertEqual({key: facts['window'][key] for key in ('objects', 'with_real_version_id', 'null_version_ids', 'first', 'last')},
                         {'objects': 2, 'with_real_version_id': 2, 'null_version_ids': 0,
                          'first': '2026-11-19T14:09:44Z', 'last': '2026-11-19T14:13:42Z'})

    def test_a_null_version_in_the_window_is_counted(self):
        versions = {'Versions': [{'Key': 'v2/DEV/x', 'VersionId': 'null', 'LastModified': _dt('2026-11-19T14:10:00Z')}], 'IsTruncated': False}
        facts = probe(run(**{'s3.list_object_versions': versions})[0], 'object-versions')['facts']
        self.assertEqual((facts['window']['objects'], facts['window']['with_real_version_id'], facts['window']['null_version_ids']), (1, 0, 1))

    def test_listing_follows_the_markers_and_reports_an_incomplete_listing(self):
        pages = [{'Versions': [{'Key': 'v2/DEV/a', 'VersionId': 'v1', 'LastModified': _dt('2026-11-19T14:10:00Z')}],
                  'IsTruncated': True, 'NextKeyMarker': 'v2/DEV/a', 'NextVersionIdMarker': 'v1'},
                 {'Versions': [{'Key': 'v2/DEV/b', 'VersionId': 'v2', 'LastModified': _dt('2026-11-19T14:11:00Z')}], 'IsTruncated': False}]
        stand_ins = clients(**{'s3.list_object_versions': lambda params: pages[1 if 'KeyMarker' in params else 0]})
        report, _ = PROOF.build_report(stand_ins, {'account': ACCOUNT, 'role_arn': ROLE_ARN, 'bucket': BUCKET, 'proof_start': PROOF_START,
                                                   'window_start': WINDOW_START, 'window_end': WINDOW_END, 'report_end': PROOF_START}, PROOF.Guard())
        self.assertEqual(probe(report, 'object-versions')['facts']['versions'], 2)
        calls = [params for name, params in stand_ins['s3'].calls if name == 'list_object_versions']
        self.assertEqual([params['Prefix'] for params in calls], ['v2/DEV/', 'v2/DEV/'])
        endless = {'Versions': [], 'IsTruncated': True, 'NextKeyMarker': 'k', 'NextVersionIdMarker': 'v'}
        self.assertFalse(probe(run(**{'s3.list_object_versions': endless})[0], 'object-versions')['facts']['listing_complete'])

    def test_denied_reads_are_results_with_the_effective_error(self):
        report, sanitizer, _ = run(**{'s3.get_bucket_lifecycle_configuration': Denied(), 'cloudtrail.lookup_events': Denied('AccessDeniedException', 400),
                                      'config.describe_configuration_recorders': Denied()})
        self.assertEqual(report['summary']['DENIED'], 6)
        self.assertEqual(report['summary']['ERROR'], 0)
        entry = probe(report, 'bucket-lifecycle')
        self.assertEqual(entry['outcome'], 'DENIED')
        self.assertEqual((entry['error']['code'], entry['error']['http_status'], entry['error']['request_id']), ('AccessDenied', 403, 'REQ123'))
        self.assertIn('is not authorized to perform', entry['error']['message'])
        self.assertIn('s3:GetBucketLifecycleConfiguration', report['denied'])
        self.assertEqual(probe(report, 'cloudtrail:CreateBucket')['outcome'], 'DENIED')
        self.assertEqual(probe(report, 'config-bucket-history')['reason'], 'THE_RECORDER_READS_WERE_NOT_ALLOWED')
        text = json.dumps(report)
        for literal in (ACCOUNT, ROLE, BUCKET, 'arn:aws', 'raw text that must never reach the report'):
            self.assertNotIn(literal, text)
        self.assertFalse(sanitizer.remains(text))

    def test_a_denial_is_recognised_by_the_code_and_by_the_status_each_alone(self):
        report, _, _ = run(**{'s3.get_bucket_versioning': Denied('AccessDenied', 400), 's3.get_bucket_policy': Denied('SomethingElse', 403)})
        self.assertEqual((probe(report, 'bucket-versioning')['outcome'], probe(report, 'bucket-policy')['outcome']), ('DENIED', 'DENIED'))

    def test_a_bare_role_name_in_an_error_message_is_replaced(self):
        message = f'role {ROLE} may not read the bucket {BUCKET} of account {ACCOUNT}'
        report, _, _ = run(**{'s3.get_bucket_policy': Denied(message=message)})
        text = probe(report, 'bucket-policy')['error']['message']
        self.assertEqual(text, 'role <ROLE> may not read the bucket <BUCKET> of account <ACCOUNT>')

    def test_the_window_includes_both_of_its_limits(self):
        versions = {'Versions': [{'Key': 'v2/DEV/a', 'VersionId': 'v1', 'LastModified': _dt(WINDOW_START)},
                                 {'Key': 'v2/DEV/b', 'VersionId': 'v2', 'LastModified': _dt(WINDOW_END)},
                                 {'Key': 'v2/DEV/c', 'VersionId': 'v3', 'LastModified': _dt('2026-11-19T13:59:59Z')},
                                 {'Key': 'v2/DEV/d', 'VersionId': 'v4', 'LastModified': _dt('2026-11-19T14:20:01Z')}], 'IsTruncated': False}
        facts = probe(run(**{'s3.list_object_versions': versions})[0], 'object-versions')['facts']
        self.assertEqual((facts['window']['objects'], facts['versions']), (2, 4))

    def test_a_missing_lifecycle_or_policy_is_allowed_and_absent(self):
        report, _, _ = run(**{'s3.get_bucket_lifecycle_configuration': Denied('NoSuchLifecycleConfiguration', 404)})
        entry = probe(report, 'bucket-lifecycle')
        self.assertEqual((entry['outcome'], entry['absent']), ('ALLOWED', True))

    def test_another_error_is_an_error_not_a_denial(self):
        report, _, _ = run(**{'s3.get_bucket_versioning': Denied('SlowDown', 503)})
        self.assertEqual(probe(report, 'bucket-versioning')['outcome'], 'ERROR')
        self.assertEqual(report['summary']['ERROR'], 1)

    def test_cloudtrail_events_are_filtered_by_bucket_and_classed(self):
        report, _, stand_ins = run()
        versioning = probe(report, 'cloudtrail:PutBucketVersioning')['facts']
        self.assertEqual(versioning['events_for_bucket'], 1)
        self.assertEqual(versioning['events'], [{'event_time': '2026-11-07T15:00:00Z', 'actor': 'PIPELINE_ROLE', 'error_code': None, 'versioning_status': 'Enabled'}])
        create = probe(report, 'cloudtrail:CreateBucket')['facts']
        self.assertEqual((create['events_seen'], create['events_for_bucket']), (2, 1))
        self.assertEqual(probe(report, 'cloudtrail:PutBucketPolicy')['facts']['events_for_bucket'], 0)
        names = [call[1]['LookupAttributes'][0]['AttributeValue'] for call in stand_ins['cloudtrail'].calls]
        self.assertEqual(names, ['CreateBucket', 'PutBucketVersioning', 'PutBucketPolicy', 'DeleteBucketPolicy'])
        self.assertNotIn('203.0.113.9', json.dumps(report))

    def test_another_actor_is_classed_by_type_only(self):
        report, _, _ = run(**{'cloudtrail.lookup_events': {'Events': [_event('PutBucketVersioning', '2026-11-07T15:00:00Z', actor='IAMUser', status='Suspended')]}})
        self.assertEqual(probe(report, 'cloudtrail:PutBucketVersioning')['facts']['events'][0]['actor'], 'IAMUser')
        self.assertEqual(probe(report, 'cloudtrail:PutBucketVersioning')['facts']['events'][0]['versioning_status'], 'Suspended')

    def test_config_history_is_read_only_when_a_recorder_records(self):
        item = {'configurationItemCaptureTime': _dt('2026-11-07T15:00:00Z'), 'configurationItemStatus': 'OK',
                'configuration': json.dumps({'versioningConfiguration': {'status': 'Enabled'}})}
        report, _, stand_ins = run(**{'config.describe_configuration_recorders': {'ConfigurationRecorders': [{'name': 'x'}]},
                                      'config.describe_configuration_recorder_status': {'ConfigurationRecordersStatus': [{'recording': True}]},
                                      'config.get_resource_config_history': {'configurationItems': [item]}})
        self.assertEqual(probe(report, 'config-bucket-history')['facts']['history'],
                         [{'capture_time': '2026-11-07T15:00:00Z', 'status': 'OK', 'versioning': 'Enabled'}])
        history = [params for name, params in stand_ins['config'].calls if name == 'get_resource_config_history'][0]
        self.assertEqual((history['resourceType'], history['chronologicalOrder']), ('AWS::S3::Bucket', 'Forward'))

    def test_a_wrong_identity_stops_before_any_other_read(self):
        other = {'Account': ACCOUNT, 'Arn': f'arn:aws:sts::{ACCOUNT}:assumed-role/another-role/s'}
        report, _, stand_ins = run(**{'sts.get_caller_identity': other})
        self.assertFalse(report['identity_matched'])
        self.assertEqual(len(report['probes']), 1)
        for service in ('s3', 'cloudtrail', 'config', 'ecr'):
            self.assertEqual(stand_ins[service].calls, [], service)

    def test_a_denied_identity_stops_too(self):
        report, _, stand_ins = run(**{'sts.get_caller_identity': Denied()})
        self.assertFalse(report['identity_matched'])
        self.assertEqual(stand_ins['s3'].calls, [])

    def test_every_call_names_the_expected_owner_and_only_reads_exist(self):
        _, _, stand_ins = run()
        for name, params in stand_ins['s3'].calls:
            self.assertEqual(params.get('ExpectedBucketOwner'), ACCOUNT, name)
        called = {(service, name) for service, client in stand_ins.items() for name, _ in client.calls}
        self.assertEqual(called, {('sts', 'get_caller_identity'), ('s3', 'head_bucket'), ('s3', 'get_bucket_versioning'),
                                  ('s3', 'get_bucket_lifecycle_configuration'), ('s3', 'get_bucket_policy'), ('s3', 'list_object_versions'),
                                  ('cloudtrail', 'lookup_events'), ('config', 'describe_configuration_recorders'),
                                  ('config', 'describe_configuration_recorder_status'), ('ecr', 'describe_repositories'),
                                  ('ecr', 'describe_images')})

    def test_a_guard_refusal_is_not_swallowed(self):
        stand_ins = clients(**{'s3.get_bucket_policy': PROOF.WriteRefused('s3 PutBucketPolicy')})
        with self.assertRaises(PROOF.WriteRefused):
            PROOF.build_report(stand_ins, {'account': ACCOUNT, 'role_arn': ROLE_ARN, 'bucket': BUCKET, 'proof_start': PROOF_START,
                                           'window_start': WINDOW_START, 'window_end': WINDOW_END, 'report_end': PROOF_START}, PROOF.Guard())


class MainTest(unittest.TestCase):
    def _main(self, args=None, environ=None, stand_ins=None, guard=None):
        out = tempfile.mkdtemp()
        argv = ['--out', out, '--profile', 'aws-readonly-proof', '--proof-start', PROOF_START,
                '--window-start', WINDOW_START, '--window-end', WINDOW_END] if args is None else args
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            rc = PROOF.main(argv, ENVIRON if environ is None else environ, clients=stand_ins or clients(), now=NOW, guard=guard)
        return rc, out, buffer.getvalue()

    def test_exit_0_writes_the_two_sanitized_files(self):
        rc, out, printed = self._main()
        self.assertEqual(rc, 0)
        self.assertEqual(sorted(p.name for p in Path(out).iterdir()), ['report.json', 'summary.md'])
        for name in ('report.json', 'summary.md'):
            text = (Path(out) / name).read_text(encoding='utf-8')
            for literal in (ACCOUNT, ROLE, BUCKET, 'arn:aws'):
                self.assertNotIn(literal, text, name)
        self.assertEqual(json.loads((Path(out) / 'report.json').read_text())['range']['report_end'], '2026-11-21T12:00:00Z')
        self.assertIn('| bucket-lifecycle |', printed)

    def test_denied_reads_still_exit_0(self):
        rc, out, _ = self._main(stand_ins=clients(**{'s3.get_bucket_lifecycle_configuration': Denied(), 'cloudtrail.lookup_events': Denied()}))
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads((Path(out) / 'report.json').read_text())['summary']['DENIED'], 5)

    def test_an_error_or_a_wrong_identity_exits_1_but_keeps_the_report(self):
        rc, out, _ = self._main(stand_ins=clients(**{'s3.get_bucket_policy': Denied('InternalError', 500)}))
        self.assertEqual(rc, 1)
        self.assertTrue((Path(out) / 'report.json').exists())
        rc, _, _ = self._main(stand_ins=clients(**{'sts.get_caller_identity': {'Account': ACCOUNT, 'Arn': 'arn:aws:iam::1:root'}}))
        self.assertEqual(rc, 1)

    def test_a_refusal_of_the_guard_exits_1_without_a_report(self):
        rc, out, printed = self._main(stand_ins=clients(**{'s3.get_bucket_policy': PROOF.WriteRefused('x')}))
        self.assertEqual(rc, 1)
        self.assertEqual(list(Path(out).iterdir()), [])
        self.assertNotIn(BUCKET, printed)

    def test_a_usage_error_exits_2(self):
        for args, environ in ((['--out', 'x'], None),
                              (None, {**ENVIRON, 'FACTORY_V2_DEV_ACCOUNT': '210987654321'}),
                              (None, {**ENVIRON, 'FACTORY_V2_DEV_RECORDS_BUCKET': 'Bad_Bucket'}),
                              (None, {})):
            self.assertEqual(self._main(args, environ)[0], 2)
        reversed_window = ['--out', 'x', '--profile', 'p', '--proof-start', PROOF_START, '--window-start', WINDOW_END, '--window-end', WINDOW_START]
        self.assertEqual(self._main(reversed_window)[0], 2)
        self.assertEqual(self._main(['--out', 'x', '--profile', 'p', '--proof-start', 'yesterday', '--window-start', WINDOW_START, '--window-end', WINDOW_END])[0], 2)

    def test_a_report_that_cannot_be_sanitized_is_not_written(self):
        sanitizer = PROOF.Sanitizer(ACCOUNT, ROLE_ARN, BUCKET)
        out = tempfile.mkdtemp()
        report = {'identity_matched': True, 'probes': [], 'summary': {'ALLOWED': 0, 'DENIED': 0, 'ERROR': 0, 'NOT_RUN': 0},
                  'lifecycle_read': PROOF.lifecycle_read([]), 'leak': BUCKET}
        self.assertFalse(PROOF.write_outputs(report, sanitizer, out))
        self.assertEqual(list(Path(out).iterdir()), [])

    def test_twelve_digits_inside_a_digest_are_not_an_account(self):
        sanitizer = PROOF.Sanitizer(ACCOUNT, ROLE_ARN, BUCKET)
        digest = 'a' * 10 + ACCOUNT + 'b' * 42
        self.assertEqual(sanitizer.clean(digest), digest)
        self.assertFalse(sanitizer.remains(digest))
        self.assertEqual(sanitizer.clean(f'x {ACCOUNT} y'), 'x <ACCOUNT> y')


class _Events:
    def __init__(self):
        self.first = []

    def register_first(self, event, handler, unique_id=None):
        self.first.append((event, handler, unique_id))


class _Client:
    def __init__(self):
        self.meta = type('Meta', (), {'events': _Events()})()


class _Model:
    def __init__(self, service, name):
        self.service_model = type('ServiceModel', (), {'service_name': service})()
        self.name = name


LIFECYCLE_IAM_MESSAGE = (f'User: arn:aws:sts::{ACCOUNT}:assumed-role/{ROLE}/kiro-proof is not authorized to perform: '
                         f's3:GetLifecycleConfiguration on resource: "arn:aws:s3:::{BUCKET}" because no identity-based policy '
                         f'allows the s3:GetLifecycleConfiguration action')


class LifecycleReadTest(unittest.TestCase):
    """G-6 of #234 (D59 section 2): the lifecycle read of the records bucket is stated unambiguously."""

    @staticmethod
    def lifecycle(report):
        return report['lifecycle_read']

    def test_allowed_and_it_returned_a_configuration(self):
        report, _, _ = run()
        self.assertEqual(self.lifecycle(report), {
            'api_operation': 's3:GetBucketLifecycleConfiguration', 'iam_action': 's3:GetLifecycleConfiguration',
            'verdict': 'ALLOWED_WITH_CONFIGURATION', 'error_code': None, 'denied_action': None})

    def test_an_empty_configuration_is_still_a_configuration(self):
        report, _, _ = run(**{'s3.get_bucket_lifecycle_configuration': {'Rules': []}})
        self.assertEqual(self.lifecycle(report)['verdict'], 'ALLOWED_WITH_CONFIGURATION')

    def test_allowed_and_the_bucket_has_no_configuration(self):
        report, _, _ = run(**{'s3.get_bucket_lifecycle_configuration': Denied('NoSuchLifecycleConfiguration', 404)})
        self.assertEqual(self.lifecycle(report), {
            'api_operation': 's3:GetBucketLifecycleConfiguration', 'iam_action': 's3:GetLifecycleConfiguration',
            'verdict': 'ALLOWED_NO_CONFIGURATION', 'error_code': 'NoSuchLifecycleConfiguration', 'denied_action': None})

    def test_denied_names_the_effective_error_and_the_iam_action(self):
        report, _, _ = run(**{'s3.get_bucket_lifecycle_configuration': Denied(message=LIFECYCLE_IAM_MESSAGE)})
        found = self.lifecycle(report)
        self.assertEqual((found['verdict'], found['error_code'], found['denied_action']),
                         ('DENIED', 'AccessDenied', 's3:GetLifecycleConfiguration'))
        # the message is sanitized, and the named action is the one the matrix has to grant
        message = probe(report, 'bucket-lifecycle')['error']['message']
        self.assertIn('no identity-based policy allows the s3:GetLifecycleConfiguration action', message)

    def test_denied_without_a_named_action_is_still_denied(self):
        for error in (Denied('AccessDenied', 403, message='Access Denied'), Denied('SomethingElse', 403), Denied('AccessDeniedException', 400)):
            report, _, _ = run(**{'s3.get_bucket_lifecycle_configuration': error})
            found = self.lifecycle(report)
            self.assertEqual((found['verdict'], found['denied_action']), ('DENIED', None))

    def test_the_named_action_is_read_only_in_the_closed_form(self):
        for message in ('is not authorized to perform: s3:' + 'A' * 70 + ' on x',
                        'not authorized to perform: ' + 'x' * 40 + ':y', 'is not authorized to perform: <script>'):
            report, _, _ = run(**{'s3.get_bucket_lifecycle_configuration': Denied(message=message)})
            self.assertIsNone(self.lifecycle(report)['denied_action'], message)

    def test_any_other_error_is_an_error_not_an_absence_nor_a_denial(self):
        for code, status in (('SlowDown', 503), ('InternalError', 500), ('NoSuchBucket', 404)):
            report, _, _ = run(**{'s3.get_bucket_lifecycle_configuration': Denied(code, status)})
            self.assertEqual(self.lifecycle(report)['verdict'], 'ERROR', code)

    def test_another_absence_code_is_not_an_absence_of_the_lifecycle(self):
        # NoSuchBucketPolicy and ImageNotFoundException make a probe ALLOWED and absent, but only
        # NoSuchLifecycleConfiguration is evidence that the lifecycle read was allowed.
        report, _, _ = run(**{'s3.get_bucket_lifecycle_configuration': Denied('NoSuchBucketPolicy', 404)})
        self.assertEqual((probe(report, 'bucket-lifecycle')['outcome'], self.lifecycle(report)['verdict']), ('ALLOWED', 'ERROR'))

    def test_without_a_matching_identity_the_read_was_not_run(self):
        report, _, stand_ins = run(**{'sts.get_caller_identity': {'Account': ACCOUNT, 'Arn': f'arn:aws:sts::{ACCOUNT}:assumed-role/other-role/s'}})
        self.assertFalse(report['identity_matched'])
        self.assertEqual(self.lifecycle(report), {
            'api_operation': 's3:GetBucketLifecycleConfiguration', 'iam_action': 's3:GetLifecycleConfiguration',
            'verdict': 'NOT_RUN', 'error_code': None, 'denied_action': None})
        self.assertEqual(stand_ins['s3'].calls, [])

    def test_the_three_answers_never_share_a_verdict(self):
        verdicts = {self.lifecycle(run(**{'s3.get_bucket_lifecycle_configuration': answer})[0])['verdict']
                    for answer in ({'Rules': [{'Status': 'Enabled'}]}, Denied('NoSuchLifecycleConfiguration', 404), Denied())}
        self.assertEqual(verdicts, {'ALLOWED_WITH_CONFIGURATION', 'ALLOWED_NO_CONFIGURATION', 'DENIED'})

    def test_the_summary_states_the_verdict_on_its_own_line(self):
        for answer, verdict in (({'Rules': []}, 'ALLOWED_WITH_CONFIGURATION'), (Denied('NoSuchLifecycleConfiguration', 404), 'ALLOWED_NO_CONFIGURATION'),
                                (Denied(message=LIFECYCLE_IAM_MESSAGE), 'DENIED')):
            report, _, _ = run(**{'s3.get_bucket_lifecycle_configuration': answer})
            lines = PROOF.summary_text(report).splitlines()
            self.assertIn(f'bucket lifecycle read (s3:GetLifecycleConfiguration): {verdict}', lines)

    def test_the_public_report_carries_no_account_role_bucket_or_arn(self):
        for answer in ({'Rules': []}, Denied('NoSuchLifecycleConfiguration', 404), Denied(message=LIFECYCLE_IAM_MESSAGE)):
            report, sanitizer, _ = run(**{'s3.get_bucket_lifecycle_configuration': answer})
            text = json.dumps(report) + PROOF.summary_text(report)
            for literal in (ACCOUNT, ROLE, BUCKET, 'arn:aws', 'kiro-proof'):
                self.assertNotIn(literal, text)
            self.assertFalse(sanitizer.remains(text))

    def test_a_denied_lifecycle_read_is_a_result_the_exit_status_stays_zero(self):
        stand_ins = clients(**{'s3.get_bucket_lifecycle_configuration': Denied(message=LIFECYCLE_IAM_MESSAGE)})
        out = tempfile.mkdtemp()
        printed = io.StringIO()
        with redirect_stdout(printed):
            rc = PROOF.main(['--out', out, '--profile', 'p', '--proof-start', PROOF_START, '--window-start', WINDOW_START,
                             '--window-end', WINDOW_END], environ=ENVIRON, clients=stand_ins, now=NOW)
        self.assertEqual(rc, 0)
        written = json.loads((Path(out) / 'report.json').read_text(encoding='utf-8'))
        self.assertEqual(written['lifecycle_read']['verdict'], 'DENIED')
        self.assertIn('bucket lifecycle read (s3:GetLifecycleConfiguration): DENIED', (Path(out) / 'summary.md').read_text(encoding='utf-8'))
        self.assertEqual(written['writes_attempted'], 0)
        self.assertEqual(written['guard']['refused'], [])
        self.assertIn('s3:GetBucketLifecycleConfiguration', written['denied'])

    def test_the_lifecycle_read_is_still_one_of_the_reads_of_the_closed_list(self):
        self.assertIn('GetBucketLifecycleConfiguration', PROOF.READ_OPERATIONS['s3'])
        self.assertEqual(PROOF.LIFECYCLE_IAM_ACTION, 's3:GetLifecycleConfiguration')


class GuardTest(unittest.TestCase):
    def test_every_read_of_the_list_passes_and_everything_else_is_refused(self):
        guard = PROOF.Guard()
        for service, names in PROOF.READ_OPERATIONS.items():
            for name in names:
                params = {'query_string': {'versions': '', 'prefix': 'v2/DEV/'}} if name == 'ListObjectVersions' else {}
                guard.check(model=_Model(service, name), params=params)
        for service, name in (('s3', 'PutObject'), ('s3', 'PutBucketVersioning'), ('s3', 'PutBucketPolicy'), ('s3', 'DeleteBucketPolicy'),
                              ('s3', 'GetObject'), ('s3', 'CreateBucket'), ('ecr', 'PutImage'), ('ecr', 'BatchDeleteImage'),
                              ('iam', 'PutRolePolicy'), ('cloudtrail', 'StopLogging'), ('config', 'PutConfigurationRecorder'),
                              ('sts', 'AssumeRole'), ('kms', 'Decrypt')):
            with self.assertRaises(PROOF.WriteRefused, msg=f'{service} {name}'):
                guard.check(model=_Model(service, name), params={})
        self.assertEqual(len(guard.refused), 13)

    def test_list_object_versions_only_under_the_prefix_of_dev(self):
        guard = PROOF.Guard()
        for query in ({'versions': '', 'prefix': 'v2/HOM/'}, {'versions': ''}, {'versions': '', 'prefix': ''}, 'versions&prefix=v2/DEV/', None):
            with self.assertRaises(PROOF.WriteRefused, msg=str(query)):
                guard.check(model=_Model('s3', 'ListObjectVersions'), params={'query_string': query})
        with self.assertRaises(PROOF.WriteRefused):
            guard.check(model=_Model('s3', 'ListObjectVersions'), params=None)

    def test_an_unreadable_call_is_refused(self):
        with self.assertRaises(PROOF.WriteRefused):
            PROOF.Guard().check(model=None, params={})

    def test_attach_puts_the_check_first(self):
        guard, client = PROOF.Guard(), _Client()
        self.assertIs(guard.attach(client), client)
        self.assertEqual(client.meta.events.first, [('before-call', guard.check, 'aws-readonly-proof-guard')])

    def test_the_guard_is_installed_before_the_clients_are_made(self):
        text = SCRIPT.read_text(encoding='utf-8')
        self.assertRegex(text, r'install\(guard\)\n\s+clients = boto3_clients\(args\.profile\)')
        self.assertNotRegex(text, r'(?m)^import boto3|^from boto3')

    def test_the_script_has_no_write_call_of_the_sdk(self):
        text = SCRIPT.read_text(encoding='utf-8')
        calls = set(re.findall(r'\.((?:put|delete|create|update|copy|upload|tag|untag|start|stop|attach|detach|batch_delete|batch_write)_\w+)\(', text))
        self.assertEqual(calls, set())
        self.assertEqual(sorted(set(re.findall(r'\b(?:s3|sts|cloudtrail|config|ecr)\.([a-z_]+)\b', text))),
                         ['describe_configuration_recorder_status', 'describe_configuration_recorders', 'describe_images',
                          'describe_repositories', 'get_bucket_lifecycle_configuration', 'get_bucket_policy', 'get_bucket_versioning',
                          'get_caller_identity', 'get_resource_config_history', 'head_bucket', 'list_object_versions', 'lookup_events'])


if __name__ == '__main__':
    unittest.main()
