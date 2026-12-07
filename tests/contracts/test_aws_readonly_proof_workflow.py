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
import subprocess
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
CONFIG_SECRETS = {'FACTORY_V2_DEV_ACCOUNT': 'DEV_CONFIG_ACCOUNT', 'FACTORY_V2_DEV_OPERATOR_ROLE_ARN': 'DEV_CONFIG_ROLE',
                  'FACTORY_V2_DEV_RECORDS_BUCKET': 'DEV_CONFIG_BUCKET'}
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

    def test_permissions_environment_and_config_secrets(self):
        self.assertEqual(DOC['permissions'], {'contents': 'read'})
        self.assertEqual(JOB['permissions'], {'contents': 'read', 'id-token': 'write'})
        self.assertEqual(len(DOC['jobs']), 1)
        self.assertNotIn('environment', JOB)
        holders = [step['name'] for step in STEPS if 'secrets.' in json.dumps(step)]
        self.assertEqual(holders, ['Check the configuration'])
        self.assertEqual(sorted(re.findall(r'\bsecrets\.(\w+)', TEXT)), sorted(list(CONFIG_SECRETS.values()) * 2))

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
        self.assertEqual(probe(report, 'registry-repositories')['facts'], {'repositories': 1, 'names': ['image-base-go1-26'], 'names_refused': 0})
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
        # closed fields only: the code and the status; no request id and no text of the AWS message (P1-1, P3-5)
        self.assertEqual((entry['error']['code'], entry['error']['http_status']), ('AccessDenied', 403))
        self.assertEqual(sorted(entry['error']), ['code', 'denied_action', 'denied_by', 'exception', 'http_status'])
        self.assertNotIn('REQ123', json.dumps(report))
        self.assertNotIn('is not authorized to perform', json.dumps(report))
        self.assertIn('s3:GetBucketLifecycleConfiguration', report['denied'])
        self.assertEqual(probe(report, 'cloudtrail:CreateBucket')['outcome'], 'DENIED')
        self.assertEqual(probe(report, 'config-bucket-history')['reason'], 'THE_RECORDER_READS_WERE_NOT_ALLOWED')
        text = json.dumps(report)
        for literal in (ACCOUNT, ROLE, BUCKET, 'arn:aws', 'raw text that must never reach the report'):
            self.assertNotIn(literal, text)
        self.assertFalse(sanitizer.remains(text))

    def test_a_denial_is_recognised_by_the_code_and_by_the_status_each_alone(self):
        # By the authorization code, whatever the status. A 403 whose code is not an authorization code is an
        # ERROR, not a denial (it may be a credential, a signature or a clock problem).
        report, _, _ = run(**{'s3.get_bucket_versioning': Denied('AccessDenied', 400), 's3.get_bucket_policy': Denied('SomethingElse', 403)})
        self.assertEqual((probe(report, 'bucket-versioning')['outcome'], probe(report, 'bucket-policy')['outcome']), ('DENIED', 'ERROR'))

    def test_a_bare_role_name_in_an_error_message_is_replaced(self):
        # The text of an AWS message is never published, masked or not: only closed fields remain.
        message = f'role {ROLE} may not read the bucket {BUCKET} of account {ACCOUNT}'
        report, _, _ = run(**{'s3.get_bucket_policy': Denied(message=message)})
        error = probe(report, 'bucket-policy')['error']
        self.assertNotIn('message', error)
        text = json.dumps(report)
        for literal in (ROLE, BUCKET, ACCOUNT, 'may not read'):
            self.assertNotIn(literal, text)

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
        # A denied read is a result: here a lifecycle denial whose cause the message names, and a denied CloudTrail read.
        rc, out, _ = self._main(stand_ins=clients(**{'s3.get_bucket_lifecycle_configuration': Denied(message=LIFECYCLE_IAM_MESSAGE),
                                                     'cloudtrail.lookup_events': Denied()}))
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
        # The account counts anywhere in a text, even inside a digest: a report with it is refused, not masked
        # (the chance that a real 64-hex digest holds a given 12 digits is about 2e-13).
        self.assertTrue(sanitizer.remains(digest))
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


class WorkflowPinsTest(unittest.TestCase):
    """P3-3 of the reviews: the lines that keep the proof isolated and honest are fixed by text, so that a mutant
    that drops one of them is killed here (the script is checked on the real botocore in the other test file)."""

    RUN = 'Run the read-only proof'
    TRAP = "trap 'rm -f -- \"$base/identity/oidc-token\"' EXIT"

    def test_the_run_step_is_isolated_and_the_interpreter_flags_are_fixed(self):
        run = _step(self.RUN)['run']
        self.assertIn('env -i PATH=/usr/bin:/bin HOME="$base/run" LANG=C.UTF-8 AWS_EC2_METADATA_DISABLED=true', run)
        self.assertIn('AWS_SHARED_CREDENTIALS_FILE="$base/identity/no-credentials"', run)
        self.assertIn('"$python_bin" -P -s "$GITHUB_WORKSPACE/pipeline/scripts/aws_readonly_proof.py"', run)
        env = run[run.index('env -i'):run.index('"$python_bin"')]
        self.assertEqual(sorted(re.findall(r'(?:^|\s)([A-Z_0-9]+)=', env)),
                         ['AWS_CONFIG_FILE', 'AWS_EC2_METADATA_DISABLED', 'AWS_SHARED_CREDENTIALS_FILE', 'FACTORY_V2_DEV_ACCOUNT',
                          'FACTORY_V2_DEV_OPERATOR_ROLE_ARN', 'FACTORY_V2_DEV_RECORDS_BUCKET', 'HOME', 'LANG', 'PATH'])

    def test_the_token_is_removed_by_a_trap_before_it_is_written_and_again_after_the_proof(self):
        run = _step(self.RUN)['run']
        trap = run.index(self.TRAP)
        fetch = run.index('python3 -I "$base/identity/oidc_token.py" "$base/identity/oidc-token"')
        proof = run.index('"$python_bin" -P -s')
        after = run.index('rm -f -- "$base/identity/oidc-token"\n', proof)
        self.assertLess(trap, fetch)
        self.assertLess(fetch, proof)
        self.assertLess(proof, after)
        self.assertLess(after, run.index('echo "$rc" > "$base/run/exit"'))

    def test_the_status_of_the_script_is_kept_and_not_masked(self):
        run = _step(self.RUN)['run']
        self.assertIn('--window-end "$DISPATCH_WINDOW_END" > "$base/run/stdout.txt" || rc=$?', run)
        self.assertIn('echo "$rc" > "$base/run/exit"', run)
        for forbidden in ('|| true', '|| :', 'set +e'):
            self.assertNotIn(forbidden, run)
        self.assertNotIn('continue-on-error', _step(self.RUN))
        self.assertNotIn('if', _step(self.RUN))

    def test_the_verdict_step_ends_with_the_exit_status_and_hides_nothing(self):
        step = _step('Verdict')
        run = step['run']
        self.assertNotIn('if', step)
        self.assertNotIn('continue-on-error', step)
        self.assertIn('rc="$(cat "$RUNNER_TEMP/aws-readonly-proof/run/exit")"', run)
        self.assertEqual(run.rstrip().splitlines()[-1].strip(), 'exit "$rc"')
        self.assertEqual(STEPS[-1]['name'], 'Verdict')
        for forbidden in ('|| true', '|| :', 'exit 0'):
            self.assertNotIn(forbidden, run)
        self.assertEqual(sorted(re.findall(r'(?m)^\s+([0-9*])\) ', run)), ['*', '0', '1', '2'])

    def test_only_the_masked_config_and_the_parity_result_reach_the_header(self):
        step = _step('Check the configuration')
        expected = {variable: '${{ secrets.' + secret + ' }}' for variable, secret in CONFIG_SECRETS.items()}
        comparisons = [f'secrets.{secret} == vars.{variable}' for variable, secret in CONFIG_SECRETS.items()]
        expected['DEV_CONFIG_MATCHES'] = '${{ ' + ' && '.join(comparisons) + ' }}'
        self.assertEqual(step['env'], expected)
        self.assertEqual(TEXT.count('vars.'), 3)
        self.assertNotIn('vars.', json.dumps(JOB['env']))
        self.assertNotIn('vars.', json.dumps([item for item in STEPS if item is not step]))

    def test_divergent_masked_inputs_stop_before_configuration_files_are_created(self):
        script = _step('Check the configuration')['run']
        with tempfile.TemporaryDirectory() as folder:
            env = dict(ENVIRON, DEV_CONFIG_MATCHES='false', RUNNER_TEMP=folder)
            refused = subprocess.run(['bash', '-euo', 'pipefail', '-c', script], env=env,
                                     capture_output=True, text=True)
            self.assertEqual(refused.returncode, 1)
            self.assertEqual(refused.stdout, '::error::the masked DEV config must match the admitted configuration\n')
            self.assertEqual(list(Path(folder).iterdir()), [])

            accepted = subprocess.run(['bash', '-euo', 'pipefail', '-c', script],
                                      env={**env, 'DEV_CONFIG_MATCHES': 'true'}, capture_output=True, text=True)
            self.assertEqual(accepted.returncode, 0)
            self.assertIn(f'::add-mask::{ROLE}\n', accepted.stdout)
            self.assertEqual((Path(folder) / 'aws-readonly-proof/config/bucket').read_text(), BUCKET)

    def test_the_sdk_is_the_hash_locked_one(self):
        run = _step('Install the pinned AWS SDK')['run']
        self.assertIn('--require-hashes --only-binary :all: --no-deps -r pipeline/requirements/aws-sdk.txt', run)
        self.assertIn('python -I -m pip check', run)


def _denied_message(action, tail):
    return (f'User: arn:aws:sts::{ACCOUNT}:assumed-role/{ROLE}/kiro-proof is not authorized to perform: {action} '
            f'on resource: "arn:aws:s3:::{BUCKET}" {tail}')


def named(kind, code=None, status=None, message=''):
    """An exception whose class is called ``kind`` (botocore's ReadTimeoutError and the like), with or without an answer."""
    error = type(kind, (Exception,), {})('raw text that must never reach the report')
    if code is not None or status is not None:
        error.response = {'Error': {'Code': code, 'Message': message}, 'ResponseMetadata': {'HTTPStatusCode': status, 'RequestId': 'REQ123'}}
    return error


def life(**over):
    report, _, _ = run(**over)
    return report['lifecycle_read']


class LifecycleReadTest(unittest.TestCase):
    """G-6 of #234 (D59 section 2): the lifecycle read of the records bucket is stated unambiguously."""

    @staticmethod
    def lifecycle(report):
        return report['lifecycle_read']

    def test_allowed_and_it_returned_a_configuration(self):
        report, _, _ = run()
        self.assertEqual(self.lifecycle(report), {
            'api_operation': 's3:GetBucketLifecycleConfiguration', 'iam_action': 's3:GetLifecycleConfiguration',
            'verdict': 'ALLOWED_WITH_CONFIGURATION', 'result_class': 'ALLOWED', 'authorizes': 'CLOSES_G6', 'reason': None,
            'error_code': None, 'denied_action': None, 'denied_by': None})

    def test_an_empty_configuration_is_still_a_configuration(self):
        report, _, _ = run(**{'s3.get_bucket_lifecycle_configuration': {'Rules': []}})
        self.assertEqual(self.lifecycle(report)['verdict'], 'ALLOWED_WITH_CONFIGURATION')

    def test_allowed_and_the_bucket_has_no_configuration(self):
        report, _, _ = run(**{'s3.get_bucket_lifecycle_configuration': Denied('NoSuchLifecycleConfiguration', 404)})
        self.assertEqual(self.lifecycle(report), {
            'api_operation': 's3:GetBucketLifecycleConfiguration', 'iam_action': 's3:GetLifecycleConfiguration',
            'verdict': 'ALLOWED_NO_CONFIGURATION', 'result_class': 'ALLOWED', 'authorizes': 'CLOSES_G6', 'reason': None,
            'error_code': 'NoSuchLifecycleConfiguration', 'denied_action': None, 'denied_by': None})

    def test_denied_names_the_effective_error_and_the_iam_action(self):
        report, _, _ = run(**{'s3.get_bucket_lifecycle_configuration': Denied(message=LIFECYCLE_IAM_MESSAGE)})
        found = self.lifecycle(report)
        self.assertEqual((found['verdict'], found['result_class'], found['reason'], found['error_code'], found['denied_action'],
                          found['denied_by'], found['authorizes']),
                         ('DENIED', 'DENIAL_OBSERVED', None, 'AccessDenied', 's3:GetLifecycleConfiguration', 'identity_policy_implicit',
                          'IAM_MINIMAL_ADJUSTMENT'))
        # the named action is the one the matrix has to grant; the text of the message is not published
        self.assertNotIn('message', probe(report, 'bucket-lifecycle')['error'])
        self.assertNotIn('no identity-based policy', json.dumps(report))

    def test_denied_without_a_named_action_is_still_denied(self):
        # An authorization code, the bucket reads allowed and no action named: with a cause the message names it is
        # DENIED; with a bare Access Denied it is the class "cause of the denial undetermined" (D60 section 6), which
        # authorizes no IAM change.
        for error in (Denied('AccessDenied', 403, message=LIFECYCLE_IAM_MESSAGE), Denied('AccessDeniedException', 400, message=LIFECYCLE_IAM_MESSAGE),
                      Denied('Forbidden', 403, message=LIFECYCLE_IAM_MESSAGE)):
            found = self.lifecycle(run(**{'s3.get_bucket_lifecycle_configuration': error})[0])
            self.assertEqual((found['verdict'], found['denied_by']), ('DENIED', 'identity_policy_implicit'))
        for error in (Denied('AccessDenied', 403, message='Access Denied'), Denied('AccessDeniedException', 400), Denied('Forbidden', 403)):
            found = self.lifecycle(run(**{'s3.get_bucket_lifecycle_configuration': error})[0])
            self.assertEqual((found['verdict'], found['result_class'], found['reason'], found['denied_action'], found['denied_by'], found['authorizes']),
                             ('DENIED_CAUSE_UNKNOWN', 'DENIAL_CAUSE_UNDETERMINED', 'DENIAL_CAUSE_NOT_IDENTIFIED', None, 'unknown', 'NO_IAM_CHANGE'))
        # A 403 whose code is not an authorization code is not a denial.
        found = self.lifecycle(run(**{'s3.get_bucket_lifecycle_configuration': Denied('SomethingElse', 403)})[0])
        self.assertEqual((found['verdict'], found['reason']), ('INVALID_CONFIGURATION', 'FORBIDDEN_OTHER_CODE'))

    def test_the_named_action_is_read_only_in_the_closed_form(self):
        for message in ('is not authorized to perform: s3:' + 'A' * 70 + ' on x',
                        'not authorized to perform: ' + 'x' * 40 + ':y', 'is not authorized to perform: <script>'):
            report, _, _ = run(**{'s3.get_bucket_lifecycle_configuration': Denied(message=message)})
            self.assertIsNone(self.lifecycle(report)['denied_action'], message)

    def test_any_other_error_is_an_error_not_an_absence_nor_a_denial(self):
        for code, status, verdict, reason in (('SlowDown', 503, 'TRANSIENT_ERROR', 'THROTTLING'), ('InternalError', 500, 'TRANSIENT_ERROR', 'SERVER_ERROR'),
                                              ('NoSuchBucket', 404, 'INVALID_CONFIGURATION', 'BUCKET_ABSENT')):
            found = self.lifecycle(run(**{'s3.get_bucket_lifecycle_configuration': Denied(code, status)})[0])
            self.assertEqual((found['verdict'], found['reason']), (verdict, reason), code)

    def test_another_absence_code_is_not_an_absence_of_the_lifecycle(self):
        # NoSuchBucketPolicy and ImageNotFoundException make a probe ALLOWED and absent, but only
        # NoSuchLifecycleConfiguration is evidence that the lifecycle read was allowed.
        report, _, _ = run(**{'s3.get_bucket_lifecycle_configuration': Denied('NoSuchBucketPolicy', 404)})
        self.assertEqual((probe(report, 'bucket-lifecycle')['outcome'], self.lifecycle(report)['verdict'], self.lifecycle(report)['reason']),
                         ('ALLOWED', 'TRANSIENT_ERROR', 'UNCLASSIFIED_ERROR'))

    def test_without_a_matching_identity_the_read_was_not_run(self):
        report, _, stand_ins = run(**{'sts.get_caller_identity': {'Account': ACCOUNT, 'Arn': f'arn:aws:sts::{ACCOUNT}:assumed-role/other-role/s'}})
        self.assertFalse(report['identity_matched'])
        self.assertEqual(self.lifecycle(report), {
            'api_operation': 's3:GetBucketLifecycleConfiguration', 'iam_action': 's3:GetLifecycleConfiguration',
            'verdict': 'IDENTITY_MISMATCH', 'result_class': 'IDENTITY_OR_ACCOUNT_MISMATCH', 'authorizes': 'FIX_CONFIGURATION_OR_IDENTITY',
            'reason': 'IDENTITY_NOT_MATCHED', 'error_code': None, 'denied_action': None, 'denied_by': None})
        self.assertEqual(stand_ins['s3'].calls, [])

    def test_the_three_answers_never_share_a_verdict(self):
        verdicts = {self.lifecycle(run(**{'s3.get_bucket_lifecycle_configuration': answer})[0])['verdict']
                    for answer in ({'Rules': [{'Status': 'Enabled'}]}, Denied('NoSuchLifecycleConfiguration', 404), Denied(message=LIFECYCLE_IAM_MESSAGE))}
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


class LifecycleClassesTest(unittest.TestCase):
    """Owner decision D60 section 6: six closed classes, a 403 is never read as the lack of the IAM action, and only
    a denial observed with the cause identity_policy authorizes the minimal IAM adjustment."""

    ODD = ('UnrecognizedClientException', 'InvalidAccessKeyId', 'SignatureDoesNotMatch', 'RequestTimeTooSkewed')

    def test_the_classes_and_what_each_authorizes_are_closed(self):
        self.assertEqual(PROOF.RESULT_CLASS, {
            'ALLOWED_WITH_CONFIGURATION': 'ALLOWED', 'ALLOWED_NO_CONFIGURATION': 'ALLOWED', 'DENIED': 'DENIAL_OBSERVED',
            'IDENTITY_MISMATCH': 'IDENTITY_OR_ACCOUNT_MISMATCH', 'DENIED_CAUSE_UNKNOWN': 'DENIAL_CAUSE_UNDETERMINED',
            'TRANSIENT_ERROR': 'TRANSIENT_ERROR', 'INVALID_CONFIGURATION': 'INVALID_CONFIGURATION'})
        self.assertEqual(PROOF.AUTHORIZES, {
            'ALLOWED': 'CLOSES_G6', 'DENIAL_OBSERVED': 'NO_IAM_CHANGE', 'IDENTITY_OR_ACCOUNT_MISMATCH': 'FIX_CONFIGURATION_OR_IDENTITY',
            'DENIAL_CAUSE_UNDETERMINED': 'INCONCLUSIVE', 'TRANSIENT_ERROR': 'INCONCLUSIVE', 'INVALID_CONFIGURATION': 'FIX_CONFIGURATION_OR_IDENTITY'})
        self.assertEqual(len(set(PROOF.RESULT_CLASS.values())), 6)

    # --- class 1: allowed
    def test_class_1_allowed_closes_g6_and_changes_no_iam(self):
        for answer, verdict in (({'Rules': [{'Status': 'Enabled'}]}, 'ALLOWED_WITH_CONFIGURATION'),
                                (Denied('NoSuchLifecycleConfiguration', 404), 'ALLOWED_NO_CONFIGURATION')):
            found = life(**{'s3.get_bucket_lifecycle_configuration': answer})
            self.assertEqual((found['verdict'], found['result_class'], found['authorizes'], found['reason'], found['denied_by']),
                             (verdict, 'ALLOWED', 'CLOSES_G6', None, None))

    # --- class 2: the denial observed, three facts together
    def test_class_2_needs_an_authorization_code(self):
        for code, status in (('AccessDenied', 403), ('AccessDeniedException', 400), ('UnauthorizedOperation', 403),
                             ('Forbidden', 403), ('403', 403), ('AuthorizationError', 403)):
            found = life(**{'s3.get_bucket_lifecycle_configuration': Denied(code, status, message=LIFECYCLE_IAM_MESSAGE)})
            self.assertEqual((found['verdict'], found['result_class']), ('DENIED', 'DENIAL_OBSERVED'), code)
        for code in self.ODD:
            self.assertNotEqual(life(**{'s3.get_bucket_lifecycle_configuration': Denied(code, 403)})['verdict'], 'DENIED', code)
        self.assertEqual(PROOF.DENIED_CODES, frozenset({'AccessDenied', 'AccessDeniedException', 'UnauthorizedOperation',
                                                        'Forbidden', '403', 'AuthorizationError'}))

    def test_class_2_needs_the_two_bucket_reads_allowed(self):
        for read, code in (('s3.head_bucket', '403'), ('s3.get_bucket_versioning', 'AccessDenied')):
            found = life(**{read: Denied(code, 403), 's3.get_bucket_lifecycle_configuration': Denied(message=LIFECYCLE_IAM_MESSAGE)})
            self.assertEqual((found['verdict'], found['reason']), ('DENIED_CAUSE_UNKNOWN', 'BUCKET_READS_NOT_ALLOWED'), read)
        # an error of either read is not an allowed read either
        found = life(**{'s3.get_bucket_versioning': Denied('SlowDown', 503), 's3.get_bucket_lifecycle_configuration': Denied()})
        self.assertEqual((found['verdict'], found['reason']), ('DENIED_CAUSE_UNKNOWN', 'BUCKET_READS_NOT_ALLOWED'))

    def test_class_2_needs_no_other_action_named(self):
        for action in ('s3:ListBucket', 's3:GetBucketVersioning', 's3:*', 'sts:AssumeRole'):
            found = life(**{'s3.get_bucket_lifecycle_configuration': Denied(
                message=_denied_message(action, 'because no identity-based policy allows the action'))})
            self.assertEqual((found['verdict'], found['reason'], found['denied_action'], found['denied_by'], found['authorizes']),
                             ('DENIED_CAUSE_UNKNOWN', 'OTHER_ACTION_DENIED', action, None, 'INCONCLUSIVE'), action)
        self.assertEqual(life(**{'s3.get_bucket_lifecycle_configuration': Denied(message=_denied_message(
            's3:GetLifecycleConfiguration', 'because no identity-based policy allows the action'))})['verdict'], 'DENIED')
        # no action named and no cause named: the cause is undetermined
        for message in ('Access Denied', ''):
            found = life(**{'s3.get_bucket_lifecycle_configuration': Denied(message=message)})
            self.assertEqual((found['verdict'], found['reason']), ('DENIED_CAUSE_UNKNOWN', 'DENIAL_CAUSE_NOT_IDENTIFIED'))

    def test_only_the_implicit_denial_of_the_identity_policy_authorizes_the_iam_adjustment(self):
        tails = {'identity_policy_implicit': 'because no identity-based policy allows the action',
                 'identity_policy_explicit_deny': 'with an explicit deny in an identity-based policy',
                 'resource_policy': 'with an explicit deny in a resource-based policy',
                 'scp': 'with an explicit deny in a service control policy', 'permissions_boundary': 'because no permissions boundary allows the action',
                 'session_policy': 'with an explicit deny in a session policy'}
        expected = {'identity_policy_implicit': 'IAM_MINIMAL_ADJUSTMENT', 'identity_policy_explicit_deny': 'IAM_DENY_REVIEW'}
        for cause, tail in tails.items():
            found = life(**{'s3.get_bucket_lifecycle_configuration': Denied(message=_denied_message('s3:GetLifecycleConfiguration', tail))})
            self.assertEqual((found['verdict'], found['denied_by']), ('DENIED', cause))
            self.assertEqual(found['authorizes'], expected.get(cause, 'NO_IAM_CHANGE'), cause)
        # a cause that the message does not name is the class "undetermined": nothing is authorized
        found = life(**{'s3.get_bucket_lifecycle_configuration': Denied(message=_denied_message('s3:GetLifecycleConfiguration', 'because of something else'))})
        self.assertEqual((found['verdict'], found['denied_by'], found['authorizes']), ('DENIED_CAUSE_UNKNOWN', 'unknown', 'NO_IAM_CHANGE'))

    # --- class 3: identity or account divergent
    def test_class_3_a_wrong_expected_owner_denies_every_read_of_the_bucket(self):
        # S3 answers a wrong ExpectedBucketOwner with 403 to all the reads of the bucket (HeadBucket has no body: code 403).
        found = life(**{'s3.head_bucket': Denied('403', 403), 's3.get_bucket_versioning': Denied(), 's3.get_bucket_lifecycle_configuration': Denied(),
                        's3.get_bucket_policy': Denied()})
        self.assertEqual((found['verdict'], found['result_class'], found['reason'], found['denied_by'], found['authorizes']),
                         ('IDENTITY_MISMATCH', 'IDENTITY_OR_ACCOUNT_MISMATCH', 'ALL_BUCKET_READS_DENIED', None, 'FIX_CONFIGURATION_OR_IDENTITY'))

    def test_class_3_the_identity_of_the_caller_is_not_the_expected_one(self):
        for answer in ({'Account': ACCOUNT, 'Arn': f'arn:aws:sts::{ACCOUNT}:assumed-role/other-role/s'},
                       {'Account': '210987654321', 'Arn': f'arn:aws:sts::210987654321:assumed-role/{ROLE}/s'},
                       {'Account': ACCOUNT, 'Arn': f'arn:aws:iam::{ACCOUNT}:user/someone'}):
            found = life(**{'sts.get_caller_identity': answer})
            self.assertEqual((found['verdict'], found['reason']), ('IDENTITY_MISMATCH', 'IDENTITY_NOT_MATCHED'))

    def test_class_3_an_account_problem_is_not_an_iam_diagnosis(self):
        for code in ('AccountProblem', 'AllAccessDisabled'):
            found = life(**{'s3.get_bucket_lifecycle_configuration': Denied(code, 403)})
            self.assertEqual((found['verdict'], found['reason'], found['authorizes']), ('IDENTITY_MISMATCH', 'ACCOUNT_STATE', 'FIX_CONFIGURATION_OR_IDENTITY'))

    # --- class 4: cause of the denial undetermined
    def test_class_4_a_denial_without_the_preconditions_is_inconclusive(self):
        found = life(**{'s3.head_bucket': Denied('403', 403), 's3.get_bucket_lifecycle_configuration': Denied()})
        self.assertEqual((found['verdict'], found['result_class'], found['authorizes']), ('DENIED_CAUSE_UNKNOWN', 'DENIAL_CAUSE_UNDETERMINED', 'INCONCLUSIVE'))
        found = life(**{'sts.get_caller_identity': Denied()})
        self.assertEqual((found['verdict'], found['reason']), ('DENIED_CAUSE_UNKNOWN', 'IDENTITY_NOT_READ'))

    # --- class 5: transient error
    def test_class_5_throttling_server_network_and_timeout_are_transient(self):
        cases = [(Denied(code, status), 'THROTTLING') for code, status in (('SlowDown', 503), ('Throttling', 400), ('ThrottlingException', 400),
                                                                           ('RequestLimitExceeded', 503), ('TooManyRequestsException', 429))]
        cases += [(Denied(code, status), 'SERVER_ERROR') for code, status in (('InternalError', 500), ('ServiceUnavailable', 503), ('Whatever', 502))]
        cases += [(named(kind), 'NETWORK_OR_TIMEOUT') for kind in ('EndpointConnectionError', 'ConnectionClosedError', 'ReadTimeoutError',
                                                                 'ConnectTimeoutError', 'SSLError', 'TimeoutError', 'OSError')]
        cases += [(Denied('RequestTimeout', 400), 'NETWORK_OR_TIMEOUT'), (named('SomethingNew'), 'UNCLASSIFIED_ERROR'),
                  (Denied('WeirdCode', 400), 'UNCLASSIFIED_ERROR')]
        for error, reason in cases:
            found = life(**{'s3.get_bucket_lifecycle_configuration': error})
            self.assertEqual((found['verdict'], found['result_class'], found['reason'], found['authorizes']),
                             ('TRANSIENT_ERROR', 'TRANSIENT_ERROR', reason, 'INCONCLUSIVE'), repr(getattr(error, 'response', type(error).__name__)))

    # --- class 6: invalid configuration
    def test_class_6_credential_signature_clock_region_and_configuration(self):
        cases = [(Denied('UnrecognizedClientException', 403), 'CREDENTIAL'), (Denied('InvalidAccessKeyId', 403), 'CREDENTIAL'),
                 (Denied('ExpiredToken', 400), 'CREDENTIAL'), (named('NoCredentialsError'), 'CREDENTIAL'), (named('PartialCredentialsError'), 'CREDENTIAL'),
                 (Denied('SignatureDoesNotMatch', 403), 'SIGNATURE_OR_CLOCK'), (Denied('RequestTimeTooSkewed', 403), 'SIGNATURE_OR_CLOCK'),
                 (Denied('AuthorizationHeaderMalformed', 400), 'REGION_OR_CONFIGURATION'), (Denied('PermanentRedirect', 301), 'REGION_OR_CONFIGURATION'),
                 (named('NoRegionError'), 'REGION_OR_CONFIGURATION'), (named('ProfileNotFound'), 'REGION_OR_CONFIGURATION'),
                 (Denied('NoSuchBucket', 404), 'BUCKET_ABSENT'), (Denied('SomethingElse', 403), 'FORBIDDEN_OTHER_CODE')]
        for error, reason in cases:
            found = life(**{'s3.get_bucket_lifecycle_configuration': error})
            self.assertEqual((found['verdict'], found['result_class'], found['reason'], found['authorizes']),
                             ('INVALID_CONFIGURATION', 'INVALID_CONFIGURATION', reason, 'FIX_CONFIGURATION_OR_IDENTITY'),
                             repr(getattr(error, 'response', type(error).__name__)))

    def test_an_odd_403_never_authorizes_an_iam_change(self):
        # The sweep: whatever the answer, the IAM adjustment is authorized only by a DENIED with the cause identity_policy.
        errors = [Denied(code, status) for code in ('AccessDenied', 'SlowDown', 'SignatureDoesNotMatch', 'NoSuchBucket', '403', 'Weird', 'AccountProblem')
                  for status in (400, 403, 404, 500)]
        errors += [Denied(message=message) for message in ('', 'Access Denied', _denied_message('s3:ListBucket', 'because no identity-based policy allows the action'),
                                                           _denied_message('s3:GetLifecycleConfiguration', 'with an explicit deny in a service control policy'))]
        errors += [named(kind) for kind in ('NoCredentialsError', 'EndpointConnectionError', 'ValueError')]
        seen = set()
        for error in errors:
            for extra in ({}, {'s3.head_bucket': Denied('403', 403)}, {'s3.get_bucket_versioning': Denied()}):
                found = life(**{'s3.get_bucket_lifecycle_configuration': error, **extra})
                seen.add(found['authorizes'])
                if found['authorizes'] == 'IAM_MINIMAL_ADJUSTMENT':
                    self.assertEqual((found['verdict'], found['denied_by'], found['reason']), ('DENIED', 'identity_policy_implicit', None))
                if found['authorizes'] == 'IAM_DENY_REVIEW':
                    self.assertEqual((found['verdict'], found['denied_by'], found['reason']), ('DENIED', 'identity_policy_explicit_deny', None))
        self.assertLessEqual(seen, {'CLOSES_G6', 'IAM_MINIMAL_ADJUSTMENT', 'IAM_DENY_REVIEW', 'NO_IAM_CHANGE', 'FIX_CONFIGURATION_OR_IDENTITY',
                                    'INCONCLUSIVE'})

    def test_every_class_is_reachable_and_the_exit_status_follows_the_class(self):
        reached = {}
        scenarios = {'ALLOWED': {}, 'DENIAL_OBSERVED': {'s3.get_bucket_lifecycle_configuration': Denied(message=LIFECYCLE_IAM_MESSAGE)},
                     'IDENTITY_OR_ACCOUNT_MISMATCH': {'s3.head_bucket': Denied('403', 403), 's3.get_bucket_versioning': Denied(),
                                                      's3.get_bucket_lifecycle_configuration': Denied(), 's3.get_bucket_policy': Denied()},
                     'DENIAL_CAUSE_UNDETERMINED': {'s3.get_bucket_lifecycle_configuration': Denied()},
                     'TRANSIENT_ERROR': {'s3.get_bucket_lifecycle_configuration': Denied('SlowDown', 503)},
                     'INVALID_CONFIGURATION': {'s3.get_bucket_lifecycle_configuration': Denied('SignatureDoesNotMatch', 403)}}
        for expected, over in scenarios.items():
            out = tempfile.mkdtemp()
            with redirect_stdout(io.StringIO()):
                rc = PROOF.main(['--out', out, '--profile', 'p', '--proof-start', PROOF_START, '--window-start', WINDOW_START,
                                 '--window-end', WINDOW_END], environ=ENVIRON, clients=clients(**over), now=NOW)
            written = json.loads((Path(out) / 'report.json').read_text(encoding='utf-8'))
            reached[expected] = (written['lifecycle_read']['result_class'], rc)
            self.assertIn(f'bucket lifecycle class: {expected}', (Path(out) / 'summary.md').read_text(encoding='utf-8'))
        self.assertEqual(reached, {'ALLOWED': ('ALLOWED', 0), 'DENIAL_OBSERVED': ('DENIAL_OBSERVED', 0),
                                   'IDENTITY_OR_ACCOUNT_MISMATCH': ('IDENTITY_OR_ACCOUNT_MISMATCH', 1),
                                   'DENIAL_CAUSE_UNDETERMINED': ('DENIAL_CAUSE_UNDETERMINED', 1),
                                   'TRANSIENT_ERROR': ('TRANSIENT_ERROR', 1), 'INVALID_CONFIGURATION': ('INVALID_CONFIGURATION', 1)})

    def test_the_summary_states_class_reason_cause_and_what_is_authorized(self):
        report, _, _ = run(**{'s3.get_bucket_lifecycle_configuration': Denied(message=_denied_message(
            's3:GetLifecycleConfiguration', 'with an explicit deny in a resource-based policy'))})
        lines = PROOF.summary_text(report).splitlines()
        for line in ('bucket lifecycle read (s3:GetLifecycleConfiguration): DENIED', 'bucket lifecycle class: DENIAL_OBSERVED',
                     'bucket lifecycle reason: none', 'bucket lifecycle denied by: resource_policy', 'bucket lifecycle authorizes: NO_IAM_CHANGE'):
            self.assertIn(line, lines)
        report, _, _ = run(**{'s3.get_bucket_lifecycle_configuration': Denied(message=LIFECYCLE_IAM_MESSAGE)})
        self.assertIn('bucket lifecycle authorizes: IAM_MINIMAL_ADJUSTMENT', PROOF.summary_text(report).splitlines())
        report, _, _ = run(**{'s3.get_bucket_lifecycle_configuration': Denied('SlowDown', 503)})
        lines = PROOF.summary_text(report).splitlines()
        for line in ('bucket lifecycle class: TRANSIENT_ERROR', 'bucket lifecycle reason: THROTTLING', 'bucket lifecycle denied by: none',
                     'bucket lifecycle authorizes: INCONCLUSIVE'):
            self.assertIn(line, lines)


class DeniedByTest(unittest.TestCase):
    """P2-2 / P3-1: who denied, from the standard words of the AWS message only, never the message; a cause that the
    table does not map, or any doubt, is unknown (corrective of the two PASS of PR #248)."""

    CASES = (('identity_policy_implicit', 'because no identity-based policy allows the s3:GetLifecycleConfiguration action'),
             ('identity_policy_explicit_deny', 'with an explicit deny in an identity-based policy'),
             ('resource_policy', 'because no resource-based policy allows the s3:GetLifecycleConfiguration action'),
             ('resource_policy', 'with an explicit deny in a resource-based policy'),
             ('scp', 'because no service control policy allows the s3:GetLifecycleConfiguration action'),
             ('scp', 'with an explicit deny in a service control policy'),
             ('permissions_boundary', 'because no permissions boundary allows the s3:GetLifecycleConfiguration action'),
             ('permissions_boundary', 'with an explicit deny in a permissions boundary'),
             ('session_policy', 'because no session policy allows the s3:GetLifecycleConfiguration action'),
             ('session_policy', 'with an explicit deny in a session policy'))
    # Messages that the AWS can form for a cause the table does not map, and the forgeries of the second review.
    UNMAPPED = ('because no VPC endpoint policy allows the s3:GetLifecycleConfiguration action',
                'with an explicit deny in a VPC endpoint policy', 'with an explicit deny in a resource control policy',
                'because no resource control policy allows the action', 'because of a trust policy')
    FORGERIES = ('because no identity-based policy allows the s3:GetLifecycleConfiguration action; and an explicit deny in a VPC endpoint policy',
                 'because no identity-based policy allows the s3:GetLifecycleConfiguration action with an explicit deny in a resource-based policy',
                 'because no identity-based policy allows the action and with an explicit deny in a resource control policy',
                 'because no identity-based policy allows the action, and a VPC endpoint policy that does not allow it',
                 'BECAUSE NO IDENTITY-BASED POLICY ALLOWS THE ACTION', 'because no  identity-based policy allows the action',
                 'because no identity-based policy allows the action because no resource-based policy allows the action',
                 'with an explicit deny in an identity-based policy with an explicit deny in a service control policy',
                 'because no identity-based policy allows the action. The organizations policy also denies it')

    def by(self, tail):
        report, _, _ = run(**{'s3.get_bucket_lifecycle_configuration': Denied(message=_denied_message('s3:GetLifecycleConfiguration', tail))})
        return report['lifecycle_read']

    def test_each_standard_phrase_names_its_cause(self):
        for cause, tail in self.CASES:
            with self.subTest(tail=tail):
                found = self.by(tail)
                self.assertEqual((found['verdict'], found['denied_by']), ('DENIED', cause))

    def test_a_cause_outside_the_table_is_unknown_and_the_cause_is_undetermined(self):
        for tail in self.UNMAPPED + self.FORGERIES:
            with self.subTest(tail=tail):
                found = self.by(tail)
                self.assertEqual((found['verdict'], found['result_class'], found['denied_by'], found['reason'], found['authorizes']),
                                 ('DENIED_CAUSE_UNKNOWN', 'DENIAL_CAUSE_UNDETERMINED', 'unknown', 'DENIAL_CAUSE_NOT_IDENTIFIED', 'NO_IAM_CHANGE'))

    def test_the_identity_phrase_alone_and_unmodified_is_the_only_one_that_authorizes_the_adjustment(self):
        for tail in self.UNMAPPED + self.FORGERIES + ('because something else', ''):
            self.assertNotEqual(self.by(tail)['authorizes'], 'IAM_MINIMAL_ADJUSTMENT', tail)
        self.assertEqual(self.by('because no identity-based policy allows the s3:GetLifecycleConfiguration action')['authorizes'], 'IAM_MINIMAL_ADJUSTMENT')

    def test_the_arns_of_the_message_do_not_count_as_words(self):
        # a role or a bucket that is called "policy" or "control" must not turn a clear phrase into unknown
        message = (f'User: arn:aws:sts::{ACCOUNT}:assumed-role/policy-control-deny/session is not authorized to perform: s3:GetLifecycleConfiguration '
                   f'on resource: "arn:aws:s3:::policy-endpoint-bucket" because no identity-based policy allows the s3:GetLifecycleConfiguration action')
        report, _, _ = run(**{'s3.get_bucket_lifecycle_configuration': Denied(message=message)})
        self.assertEqual(report['lifecycle_read']['denied_by'], 'identity_policy_implicit')

    def test_the_words_are_matched_as_written_and_the_message_is_never_copied(self):
        report, _, _ = run(**{'s3.get_bucket_lifecycle_configuration': Denied(message=_denied_message(
            's3:GetLifecycleConfiguration', 'with an explicit deny in a service control policy'))})
        self.assertEqual(report['lifecycle_read']['denied_by'], 'scp')
        self.assertNotIn('explicit deny', json.dumps(report))
        self.assertEqual(self.by('WITH AN EXPLICIT DENY IN A SERVICE CONTROL POLICY')['denied_by'], 'unknown')

    def test_no_words_or_several_causes_is_unknown(self):
        for message in ('Access Denied', '', _denied_message('s3:GetLifecycleConfiguration', 'because something else'),
                        _denied_message('s3:GetLifecycleConfiguration',
                                        'because no identity-based policy allows the action; with an explicit deny in a service control policy')):
            report, _, _ = run(**{'s3.get_bucket_lifecycle_configuration': Denied(message=message)})
            self.assertEqual(report['lifecycle_read']['denied_by'], 'unknown', message)

    def test_the_values_are_closed(self):
        closed = {'identity_policy_implicit', 'identity_policy_explicit_deny', 'resource_policy', 'scp', 'permissions_boundary',
                  'session_policy', 'unknown'}
        self.assertEqual(PROOF.DENIED_BY_VALUES, closed)
        self.assertEqual({cause for cause, _ in PROOF.DENIED_BY_CLAUSES} | {'unknown'}, closed)
        for _, tail in self.CASES + tuple(('', tail) for tail in self.UNMAPPED + self.FORGERIES):
            report, _, _ = run(**{'s3.get_bucket_lifecycle_configuration': Denied(message=_denied_message('s3:GetLifecycleConfiguration', tail))})
            self.assertIn(report['lifecycle_read']['denied_by'], closed)

    def test_the_implicit_denial_and_the_explicit_deny_of_the_identity_policy_are_two_causes(self):
        implicit = self.by('because no identity-based policy allows the s3:GetLifecycleConfiguration action')
        explicit = self.by('with an explicit deny in an identity-based policy')
        self.assertEqual((implicit['denied_by'], implicit['authorizes']), ('identity_policy_implicit', 'IAM_MINIMAL_ADJUSTMENT'))
        self.assertEqual((explicit['denied_by'], explicit['authorizes']), ('identity_policy_explicit_deny', 'IAM_DENY_REVIEW'))
        self.assertIn('bucket lifecycle authorizes: IAM_DENY_REVIEW', PROOF.summary_text(run(**{'s3.get_bucket_lifecycle_configuration': Denied(
            message=_denied_message('s3:GetLifecycleConfiguration', 'with an explicit deny in an identity-based policy'))})[0]).splitlines())

    def test_who_denied_is_only_recorded_for_an_authorization_answer(self):
        report, _, _ = run(**{'s3.get_bucket_lifecycle_configuration': Denied('SlowDown', 503, message=_denied_message(
            's3:GetLifecycleConfiguration', 'because no identity-based policy allows the action'))})
        self.assertIsNone(probe(report, 'bucket-lifecycle')['error']['denied_by'])
        self.assertIsNone(report['lifecycle_read']['denied_by'])


class ClosedReportTest(unittest.TestCase):
    """P1-1 (the coordination's decision) and P3-5: no request id, no raw message, free names only in closed form,
    shapes that must not be published are refused, not masked."""

    def test_no_request_id_anywhere_not_even_on_the_happy_path(self):
        report, _, _ = run()
        self.assertNotIn('request_id', json.dumps(report))
        self.assertNotIn('REQ123', json.dumps(report))
        report, _, _ = run(**{'s3.get_bucket_policy': Denied('NoSuchBucketPolicy', 404), 's3.get_bucket_lifecycle_configuration': Denied()})
        self.assertNotIn('request_id', json.dumps(report))
        self.assertNotIn('REQ123', json.dumps(report))

    def test_no_message_key_and_no_raw_text_in_any_error_path(self):
        message = f'role {ROLE} {ACCOUNT} {BUCKET} AKIAABCDEFGHIJKLMNOP 2001:db8::1 session kiro-proof secret-words'
        over = {f'{service}.{name}': Denied('AccessDenied', 403, message=message) for service, name in (
            ('s3', 'head_bucket'), ('s3', 'get_bucket_versioning'), ('s3', 'get_bucket_lifecycle_configuration'), ('s3', 'get_bucket_policy'),
            ('s3', 'list_object_versions'), ('cloudtrail', 'lookup_events'), ('config', 'describe_configuration_recorders'),
            ('ecr', 'describe_repositories'))}
        report, sanitizer, _ = run(**over)
        text = json.dumps(report) + PROOF.summary_text(report)
        for item in report['probes']:
            self.assertNotIn('message', item.get('error') or {})
        for literal in (ROLE, ACCOUNT, BUCKET, 'AKIA', '2001:db8', 'kiro-proof', 'secret-words'):
            self.assertNotIn(literal, text)
        self.assertFalse(sanitizer.remains(text))

    def test_an_exception_text_and_an_odd_type_name_never_reach_the_report(self):
        class Odd(Exception):
            pass
        Odd.__name__ = 'not a name: secret'
        report, _, _ = run(**{'s3.get_bucket_policy': Odd('secret text')})
        entry = probe(report, 'bucket-policy')
        self.assertEqual((entry['outcome'], entry['error']['exception']), ('ERROR', 'Exception'))
        self.assertNotIn('secret', json.dumps(report))

    def test_a_policy_sid_enters_only_in_a_closed_form_and_the_rest_is_counted(self):
        policy = {'Statement': [{'Sid': 'DenyVersioningChange', 'Effect': 'Deny'}, {'Sid': f'Allow{ACCOUNT}Read', 'Effect': 'Allow'},
                                {'Sid': 'AKIAABCDEFGHIJKLMNOP', 'Effect': 'Allow'}, {'Sid': 'has space', 'Effect': 'Allow'},
                                {'Sid': 'Fine1', 'Effect': 'Allow'}, {'Effect': 'Allow'}]}
        report, sanitizer, _ = run(**{'s3.get_bucket_policy': {'Policy': json.dumps(policy)}})
        facts = probe(report, 'bucket-policy')['facts']
        self.assertEqual((facts['sids'], facts['sids_refused']), (['DenyVersioningChange', 'Fine1'], 3))
        self.assertFalse(sanitizer.remains(json.dumps(report)))

    def test_a_repository_name_with_an_identifier_is_counted_not_listed(self):
        repositories = {'repositories': [{'repositoryName': 'image-base-go1-26'}, {'repositoryName': f'image-base-{ACCOUNT}-x'},
                                         {'repositoryName': 'image-base-AKIAABCDEFGHIJKLMNOP'}, {'repositoryName': 'image-base-Bad Name'},
                                         {'repositoryName': 'other'}]}
        report, _, stand_ins = run(**{'ecr.describe_repositories': repositories})
        facts = probe(report, 'registry-repositories')['facts']
        self.assertEqual(facts, {'repositories': 4, 'names': ['image-base-go1-26'], 'names_refused': 3})
        self.assertEqual([call[1]['repositoryName'] for call in stand_ins['ecr'].calls if call[0] == 'describe_images'], ['image-base-go1-26'])

    def test_free_text_of_cloudtrail_and_config_enters_only_in_a_closed_form(self):
        body = {'eventTime': 'yesterday at noon', 'eventName': 'PutBucketVersioning', 'errorCode': f'Err {ACCOUNT} text',
                'requestParameters': {'bucketName': BUCKET, 'VersioningConfiguration': {'Status': 'Weird status'}},
                'userIdentity': {'type': 'Some Odd Type 123456789012'}}
        report, sanitizer, _ = run(**{'cloudtrail.lookup_events': {'Events': [{'EventName': 'x', 'CloudTrailEvent': json.dumps(body)}]}})
        row = probe(report, 'cloudtrail:PutBucketVersioning')['facts']['events'][0]
        # not closed: None; a forbidden form (a twelve-digit run, here): the closed marker, counted
        self.assertEqual(row, {'event_time': None, 'actor': {'omitted': 'FORBIDDEN_FORM'}, 'error_code': {'omitted': 'FORBIDDEN_FORM'},
                               'versioning_status': None})
        self.assertEqual(report['omitted_forbidden_forms'], 8)   # two fields, in each of the four CloudTrail probes
        self.assertFalse(sanitizer.remains(json.dumps(report)))
        item = {'configurationItemCaptureTime': _dt('2026-11-07T15:00:00Z'), 'configurationItemStatus': 'free text status',
                'configuration': json.dumps({'versioningConfiguration': {'status': 'Weird'}})}
        report, _, _ = run(**{'config.describe_configuration_recorders': {'ConfigurationRecorders': [{'name': 'x'}]},
                              'config.describe_configuration_recorder_status': {'ConfigurationRecordersStatus': [{'recording': True}]},
                              'config.get_resource_config_history': {'configurationItems': [item]}})
        self.assertEqual(probe(report, 'config-bucket-history')['facts']['history'],
                         [{'capture_time': '2026-11-07T15:00:00Z', 'status': None, 'versioning': None}])
        self.assertEqual(report['omitted_forbidden_forms'], 0)

    def test_the_shapes_that_must_not_be_published_are_refused_not_masked(self):
        sanitizer = PROOF.Sanitizer(ACCOUNT, ROLE_ARN, BUCKET)
        for label, text in {'AKIA key': 'x AKIAABCDEFGHIJKLMNOP y', 'ASIA key': 'ASIAABCDEFGHIJKLMNOP', 'AIDA id': 'AIDAABCDEFGHIJKLMNOP',
                            'AROA id': 'AROAABCDEFGHIJKLMNOP', 'IPv6 full': 'a 2001:0db8:85a3:0000:0000:8a2e:0370:7334 b',
                            'IPv6 short': 'a 2001:db8::1 b', 'IPv6 loopback': 'a ::1 b', 'assumed role': 'assumed-role/x/s',
                            'account glued to letters': f'Allow{ACCOUNT}Read', 'account in a digest': 'a' * 10 + ACCOUNT + 'b' * 42}.items():
            with self.subTest(label):
                self.assertTrue(sanitizer.remains(text))
                out = tempfile.mkdtemp()
                report = {'identity_matched': True, 'probes': [], 'summary': {'ALLOWED': 0, 'DENIED': 0, 'ERROR': 0, 'NOT_RUN': 0},
                          'lifecycle_read': PROOF.lifecycle_read([]), 'leak': text}
                self.assertFalse(PROOF.write_outputs(report, sanitizer, out))
                self.assertEqual(list(Path(out).iterdir()), [])

    def test_instants_digests_and_actions_are_not_taken_for_those_shapes(self):
        sanitizer = PROOF.Sanitizer(ACCOUNT, ROLE_ARN, BUCKET)
        for text in ('2026-11-21T12:00:00Z', 'sha256:' + 'a1b2' * 16, 's3:GetLifecycleConfiguration', 'sts:AssumeRoleWithWebIdentity',
                     'cloudtrail:LookupEvents', 'range 2026-11-19T14:00:00Z to 2026-11-19T14:20:00Z', 'ecr:DescribeImages',
                     'bucket lifecycle read (s3:GetLifecycleConfiguration): DENIED'):
            self.assertFalse(sanitizer.remains(text), text)

    def test_a_complete_happy_report_is_written(self):
        # The refusals above must not stop a real, clean report: every probe of the happy path, written whole.
        out = tempfile.mkdtemp()
        with redirect_stdout(io.StringIO()):
            rc = PROOF.main(['--out', out, '--profile', 'p', '--proof-start', PROOF_START, '--window-start', WINDOW_START,
                             '--window-end', WINDOW_END], environ=ENVIRON, clients=clients(), now=NOW)
        self.assertEqual((rc, sorted(path.name for path in Path(out).iterdir())), (0, ['report.json', 'summary.md']))


class ForbiddenFormOmissionTest(unittest.TestCase):
    """A forbidden form in a field of a third party (CloudTrail, Config, ECR, the bucket policy) is omitted, never
    masked, and does not cost the verdict; only a forbidden form in a field of the report itself refuses the report."""

    MARK = {'omitted': 'FORBIDDEN_FORM'}

    @staticmethod
    def trail(**fields):
        body = {'eventTime': '2026-11-07T15:00:00Z', 'eventName': 'PutBucketVersioning', 'requestParameters': {
            'bucketName': BUCKET, 'VersioningConfiguration': {'Status': 'Enabled'}}, 'userIdentity': {'type': 'IAMUser'},
            'sourceIPAddress': '2001:db8::1', 'errorCode': None}
        body.update(fields)
        return {'Events': [{'EventName': 'x', 'CloudTrailEvent': json.dumps(body)}]}

    def written(self, **over):
        out = tempfile.mkdtemp()
        printed = io.StringIO()
        with redirect_stdout(printed):
            rc = PROOF.main(['--out', out, '--profile', 'p', '--proof-start', PROOF_START, '--window-start', WINDOW_START,
                             '--window-end', WINDOW_END], environ=ENVIRON, clients=clients(**over), now=NOW)
        files = {path.name: path.read_text(encoding='utf-8') for path in Path(out).iterdir()}
        return rc, files, printed.getvalue()

    def row(self, report):
        return probe(report, 'cloudtrail:PutBucketVersioning')['facts']['events'][0]

    def test_an_ipv6_an_account_glued_to_letters_and_an_assumed_role_in_a_cloudtrail_field_are_omitted_and_the_report_is_written(self):
        for label, fields, key in (('IPv6 in the error code', {'errorCode': '2001:db8::1'}, 'error_code'),
                                   ('full IPv6 in the error code', {'errorCode': '2001:0db8:85a3:0000:0000:8a2e:0370:7334'}, 'error_code'),
                                   ('account glued to letters in the error code', {'errorCode': f'Err{ACCOUNT}Code'}, 'error_code'),
                                   ('assumed role in the actor type', {'userIdentity': {'type': 'assumed-role/x/s'}}, 'actor'),
                                   ('IPv6 in the actor type', {'userIdentity': {'type': '2001:db8::1'}}, 'actor'),
                                   ('assumed role in the status', {'requestParameters': {'bucketName': BUCKET, 'VersioningConfiguration': {'Status': 'assumed-role/x/s'}}},
                                    'versioning_status'),
                                   ('an access key in the event time', {'eventTime': 'AKIAABCDEFGHIJKLMNOP'}, 'event_time'),
                                   ('an ARN in the error code', {'errorCode': 'arn:aws:iam::1:role/x'}, 'error_code')):
            with self.subTest(label):
                report, sanitizer, _ = run(**{'cloudtrail.lookup_events': self.trail(**fields)})
                self.assertEqual(self.row(report)[key], self.MARK)
                self.assertEqual(report['omitted_forbidden_forms'], 4)   # the same event reaches the four CloudTrail probes
                self.assertEqual(report['lifecycle_read']['verdict'], 'ALLOWED_WITH_CONFIGURATION')
                rc, files, printed = self.written(**{'cloudtrail.lookup_events': self.trail(**fields)})
                self.assertEqual((rc, sorted(files)), (0, ['report.json', 'summary.md']))
                self.assertEqual(json.loads(files['report.json'])['lifecycle_read']['verdict'], 'ALLOWED_WITH_CONFIGURATION')
                self.assertIn('fields omitted for a forbidden form: 4', files['summary.md'])
                text = files['report.json'] + files['summary.md'] + printed
                for literal in ('2001:', 'AKIA', 'assumed-role', ACCOUNT, 'arn:aws'):
                    self.assertNotIn(literal, text, label)

    def test_the_source_address_of_an_event_is_never_recorded(self):
        report, _, _ = run(**{'cloudtrail.lookup_events': self.trail()})
        self.assertNotIn('2001:db8', json.dumps(report))
        self.assertNotIn('sourceIPAddress', json.dumps(report))
        self.assertEqual(report['omitted_forbidden_forms'], 0)

    def test_an_identifier_of_the_run_in_a_third_party_field_is_omitted_too(self):
        for literal in (BUCKET, ROLE, f'x-{BUCKET}-y'):
            with self.subTest(literal):
                report, sanitizer, _ = run(**{'cloudtrail.lookup_events': self.trail(errorCode=literal)})
                self.assertEqual(self.row(report)['error_code'], self.MARK)
                self.assertFalse(sanitizer.remains(json.dumps(report)))
                self.assertEqual(self.written(**{'cloudtrail.lookup_events': self.trail(errorCode=literal)})[0], 0)

    def test_a_clean_report_has_no_omission(self):
        report, _, _ = run()
        self.assertEqual(report['omitted_forbidden_forms'], 0)
        self.assertIn('fields omitted for a forbidden form: 0', PROOF.summary_text(report).splitlines())

    def test_a_hex_digest_with_twelve_decimal_digits_is_kept(self):
        # Twelve decimal digits in a row happen by chance in about one hex digest in five: never a reason to drop it.
        digest = 'sha256:' + 'ab' * 5 + '987654321098' + 'cd' * 21
        self.assertEqual(len(digest), 7 + 64)
        report, _, _ = run(**{'ecr.describe_images': {'imageDetails': [{'imageDigest': digest}]}})
        self.assertEqual(probe(report, 'registry-stable:image-base-go1-26')['facts']['digests'], [digest])
        self.assertEqual(report['omitted_forbidden_forms'], 0)
        self.assertEqual(self.written(**{'ecr.describe_images': {'imageDetails': [{'imageDigest': digest}]}})[0], 0)

    def test_the_account_inside_a_digest_is_omitted_not_masked_and_does_not_refuse_the_report(self):
        digest = 'sha256:' + 'a' * 10 + ACCOUNT + 'b' * 42
        report, _, _ = run(**{'ecr.describe_images': {'imageDetails': [{'imageDigest': digest}]}})
        self.assertEqual(probe(report, 'registry-stable:image-base-go1-26')['facts']['digests'], [self.MARK])
        self.assertEqual(report['omitted_forbidden_forms'], 1)
        rc, files, _ = self.written(**{'ecr.describe_images': {'imageDetails': [{'imageDigest': digest}]}})
        self.assertEqual(rc, 0)
        self.assertNotIn(ACCOUNT, files['report.json'])

    def test_a_forbidden_form_in_a_field_of_a_list_or_of_the_policy_is_counted_not_listed(self):
        policy = {'Statement': [{'Sid': 'AKIAABCDEFGHIJKLMNOP', 'Effect': 'Allow'}, {'Sid': f'Allow{ACCOUNT}Read', 'Effect': 'Allow'},
                                {'Sid': 'Fine', 'Effect': 'Allow'}]}
        report, _, _ = run(**{'s3.get_bucket_policy': {'Policy': json.dumps(policy)}})
        facts = probe(report, 'bucket-policy')['facts']
        self.assertEqual((facts['sids'], facts['sids_refused']), (['Fine'], 2))
        self.assertEqual(self.written(**{'s3.get_bucket_policy': {'Policy': json.dumps(policy)}})[0], 0)

    def test_a_forbidden_form_in_the_region_header_is_omitted(self):
        report, _, _ = run(**{'s3.head_bucket': {'BucketRegion': f'us-east-{ACCOUNT}'}})
        self.assertEqual(probe(report, 'bucket-head')['facts']['bucket_region_header'], self.MARK)
        self.assertEqual(report['lifecycle_read']['verdict'], 'ALLOWED_WITH_CONFIGURATION')

    def test_the_omission_never_reaches_the_fields_of_the_report_itself_which_are_still_refused(self):
        sanitizer = PROOF.Sanitizer(ACCOUNT, ROLE_ARN, BUCKET)
        base = {'identity_matched': True, 'probes': [], 'summary': {'ALLOWED': 0, 'DENIED': 0, 'ERROR': 0, 'NOT_RUN': 0},
                'lifecycle_read': PROOF.lifecycle_read([]), 'omitted_forbidden_forms': 0}
        for label, mutate in (('a top-level field', lambda report: report.update(leak=f'x {ACCOUNT}')),
                              ('the verdict', lambda report: report['lifecycle_read'].update(verdict=f'DENIED {ACCOUNT}')),
                              ('the class', lambda report: report['lifecycle_read'].update(result_class='2001:db8::1')),
                              ('the denied action', lambda report: report['lifecycle_read'].update(denied_action='arn:aws:s3:::x')),
                              ('a probe name', lambda report: report['probes'].append({'probe': f'p-{BUCKET}', 'service': 's3', 'operation': 'X', 'outcome': 'ALLOWED'}))):
            with self.subTest(label):
                report = json.loads(json.dumps(base))
                mutate(report)
                out = tempfile.mkdtemp()
                self.assertFalse(PROOF.write_outputs(report, sanitizer, out))
                self.assertEqual(list(Path(out).iterdir()), [])

    def test_the_omission_is_a_closed_marker_and_the_counter_counts_each_replacement(self):
        sanitizer = PROOF.Sanitizer(ACCOUNT, ROLE_ARN, BUCKET)
        counter = [0]
        facts = {'a': 'ok', 'b': ['fine', f'x{ACCOUNT}', '198.51.100.7'], 'c': {'d': '2001:db8::1', 'e': 3, 'f': {'omitted': 'FORBIDDEN_FORM'}}}
        cleaned = PROOF._omit_forbidden(facts, sanitizer, counter)
        self.assertEqual(cleaned, {'a': 'ok', 'b': ['fine', self.MARK, self.MARK], 'c': {'d': self.MARK, 'e': 3, 'f': self.MARK}})
        self.assertEqual(counter[0], 4)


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

    def test_the_list_of_reads_is_exactly_this_one(self):
        # Adding an operation to the list, a write above all, must fail a test: the set is fixed here, by value.
        self.assertEqual(PROOF.READ_OPERATIONS, {
            'sts': frozenset({'GetCallerIdentity', 'AssumeRoleWithWebIdentity'}),
            's3': frozenset({'HeadBucket', 'GetBucketVersioning', 'GetBucketLifecycleConfiguration', 'GetBucketPolicy', 'ListObjectVersions'}),
            'cloudtrail': frozenset({'LookupEvents'}),
            'config': frozenset({'DescribeConfigurationRecorders', 'DescribeConfigurationRecorderStatus', 'GetResourceConfigHistory'}),
            'ecr': frozenset({'DescribeRepositories', 'DescribeImages'})})
        self.assertEqual(sum(len(names) for names in PROOF.READ_OPERATIONS.values()), 13)
        for names in PROOF.READ_OPERATIONS.values():
            for name in names:
                self.assertRegex(name, r'^(Get|Head|List|Describe|Lookup|AssumeRoleWithWebIdentity)')
        self.assertEqual(PROOF.Guard().allowed, PROOF.READ_OPERATIONS)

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
