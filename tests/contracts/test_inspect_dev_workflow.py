"""Static and offline contract of .github/workflows/inspect-dev.yml and its checks (#124).

The workflow reads DEV only: two reconcile --mode inspect (directed by --operation, then by
discovery) and independent reads of the receipt, the event, the states and the stable tags by
pipeline/scripts/inspect_dev_checks.py. These tests never reach the network nor AWS: the steps that
read are run with a stand-in CLI and a local OIDC endpoint on 127.0.0.1, and the independent reads
with stand-in clients over records written by the codecs of this package.

Not covered: the run on GitHub (the role, the policy of the role, the token service, the real
records and images); the shared steps of promote-dev.yml are covered by its own tests.
"""
import contextlib
import hashlib
import http.server
import importlib.util
import json
import os
import re
import subprocess
import sys
import tempfile
import threading
import unittest
from datetime import datetime, timezone
from pathlib import Path

from tests.contracts.test_promote_dev_workflow import CHECK_SOURCE, OIDC_SOURCE, PINS, _step as _promote_step, load

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / '.github' / 'workflows' / 'inspect-dev.yml'
CHECKS = ROOT / 'pipeline' / 'scripts' / 'inspect_dev_checks.py'
TEXT = WORKFLOW.read_text(encoding='utf-8')
DOC = load(TEXT)
JOB = DOC['jobs']['inspect-dev']
STEPS = JOB['steps']
GROUP = 'factory-v2-destination-DEV'

OPERATION = 'op-promote-r43042729874-a1'
RELEASE = 'r43023239543-a1'
UNIT = 'java25'
RUNTIME = 'sha256:8e475fef7cc853d6dd46b74bfbc28e7d5718c8c338be7ca0895bbe8b670ecfea'
DEV = 'sha256:f08a990a6bc1f0d84995deab5c1a968fb3623d48f70e63e0733c8060c95f30d5'
RUN_ID, ATTEMPT = '50000000001', '1'
OP_ID = f'op-promote-r{RUN_ID}-a{ATTEMPT}'
SHA = 'b' * 40
CONFIG_SHA256 = 'c' * 64
WINDOW = 'dev-v2-inspect-java25'
VERSION = f'0.1.0.dev0+g{SHA}'

STEP_NAMES = (
    'Record the start of the run', 'Check the dispatch inputs', 'Check out the authorized commit',
    'Confirm the checked-out commit', 'Set up Python', 'Extract the shared steps of promote-dev.yml',
    'Install the pinned CLI (shared with promote-dev)', 'Read back the CLI identity (shared with promote-dev)',
    'Install the pinned AWS SDK (shared with promote-dev)',
    'Prepare the configuration, the profiles and the helpers (shared with promote-dev)',
    'Read 1 of 3 - reconcile --mode inspect --operation', 'Read 2 of 3 - reconcile --mode inspect (discovery)',
    'Read 3 of 3 - receipt, event, states and stable (independent reads)', 'Verdict', 'Sanitize the reports',
    'Upload the sanitized reports (retention RD-09)')
SHARED = {'install-cli.sh': 'Install the pinned CLI (KI-16, slice 2)',
          'read-back.sh': 'Read back the CLI identity (CL-17 §3.2.8)',
          'install-sdk.sh': 'Install the pinned AWS SDK into the CLI venv',
          'prepare.sh': 'Prepare the configuration and the profiles'}
INPUTS = ('sha', 'window', 'config_sha256', 'operation', 'release', 'unit', 'runtime_digest', 'dev_digest',
          'receipt_sha256')


def _step(name):
    found = [step for step in STEPS if step['name'] == name]
    if len(found) != 1:
        raise AssertionError(f'expected one step named {name!r}, found {len(found)}')
    return found[0]


def _heredoc(script, opener, terminator='PY'):
    start = script.index(opener) + len(opener)
    return script[start:script.index(f'\n{terminator}\n', start) + 1]


def _checks_module():
    spec = importlib.util.spec_from_file_location('inspect_dev_checks', CHECKS)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


CHECKS_MODULE = _checks_module()


def _all_run_text():
    return '\n'.join(step.get('run', '') for step in STEPS)


class StructureTests(unittest.TestCase):
    def test_only_a_manual_dispatch_triggers_it(self):
        self.assertEqual(list(DOC['on']), ['workflow_dispatch'])
        self.assertNotRegex(TEXT, r'(?m)^\s*(schedule|push|pull_request|workflow_run|repository_dispatch|cron):')

    def test_every_input_is_required_with_an_empty_default_that_fails(self):
        inputs = DOC['on']['workflow_dispatch']['inputs']
        self.assertEqual(tuple(inputs), INPUTS)
        for name, spec in inputs.items():
            with self.subTest(input=name):
                self.assertEqual((spec['required'], spec['type'], spec['default']), (True, 'string', ''))

    def test_permissions_are_minimal(self):
        self.assertEqual(DOC['permissions'], {'contents': 'read'})
        self.assertEqual(JOB['permissions'], {'contents': 'read', 'id-token': 'write'})
        self.assertEqual(list(DOC['jobs']), ['inspect-dev'])

    def test_it_shares_the_destination_group_of_the_writers(self):
        self.assertEqual(JOB['concurrency'], {'group': GROUP, 'cancel-in-progress': False})
        promote = load((ROOT / '.github' / 'workflows' / 'promote-dev.yml').read_text(encoding='utf-8'))
        self.assertEqual(promote['jobs']['promote-dev']['concurrency']['group'], GROUP)

    def test_the_steps_are_exactly_the_read_steps(self):
        self.assertEqual(tuple(step['name'] for step in STEPS), STEP_NAMES)

    def test_the_actions_are_pinned_by_sha(self):
        for step in STEPS:
            if 'uses' in step:
                action, _, ref = step['uses'].partition('@')
                with self.subTest(action=action):
                    self.assertEqual(ref.split()[0], PINS[action])

    def test_the_step_limits_fit_the_job_limit(self):
        self.assertGreaterEqual(JOB['timeout-minutes'], sum(step['timeout-minutes'] for step in STEPS))
        for step in STEPS:
            with self.subTest(step=step['name']):
                self.assertLessEqual(step['timeout-minutes'], 50)

    def test_the_emitter_is_this_repository_develop_and_this_file_before_any_token(self):
        check = _step('Check the dispatch inputs')
        self.assertEqual(check['env']['AUTHORIZED_REPOSITORY'], 'alric-corp/alric-containers-image-base-v2')
        self.assertEqual(check['env']['AUTHORIZED_REF'], 'refs/heads/develop')
        self.assertEqual(check['env']['AUTHORIZED_WORKFLOW'], '.github/workflows/inspect-dev.yml')
        for line in ('[ "$GITHUB_EVENT_NAME" = workflow_dispatch ] || fail',
                     '[ "$GITHUB_REPOSITORY" = "$AUTHORIZED_REPOSITORY" ]', '[ "$GITHUB_REF" = "$AUTHORIZED_REF" ]',
                     '[ "$workflow_path" = "$AUTHORIZED_WORKFLOW" ]', '[ "$DISPATCH_SHA" = "$GITHUB_SHA" ]',
                     '[ "$INSPECT_OPERATION" != "op-promote-r${GITHUB_RUN_ID}-a${GITHUB_RUN_ATTEMPT}" ]'):
            with self.subTest(line=line):
                self.assertIn(line, check['run'])
        first_token = min(index for index, step in enumerate(STEPS) if 'oidc_token.py' in step.get('run', ''))
        self.assertLess(STEPS.index(check), first_token)

    def test_the_identity_is_the_role_of_promote_dev(self):
        prepare = _step('Prepare the configuration, the profiles and the helpers (shared with promote-dev)')
        self.assertEqual(prepare['env'], {
            'FACTORY_V2_DEV_ACCOUNT': '${{ vars.FACTORY_V2_DEV_ACCOUNT }}',
            'FACTORY_V2_DEV_OPERATOR_ROLE_ARN': '${{ vars.FACTORY_V2_DEV_OPERATOR_ROLE_ARN }}',
            'FACTORY_V2_DEV_RECORDS_BUCKET': '${{ vars.FACTORY_V2_DEV_RECORDS_BUCKET }}'})
        self.assertNotRegex(TEXT, r'(?i)assume-role|AWS_ACCESS_KEY|AWS_SECRET|aws-actions/|--profile default')

    def test_only_the_upload_runs_always_and_it_takes_only_the_sanitized_copy(self):
        upload = _step('Upload the sanitized reports (retention RD-09)')
        self.assertEqual(upload['with']['path'], '${{ runner.temp }}/factory-v2/public/')
        self.assertEqual(upload['with']['retention-days'], 90)
        self.assertEqual([step['name'] for step in STEPS if step.get('if') == 'always()'],
                         ['Sanitize the reports', 'Upload the sanitized reports (retention RD-09)'])


# What no step may run: the CLI writers, a repair, any other tool that writes, the AWS CLI.
FORBIDDEN = (
    r'distroless-factory"?\s+(promote|plan|approve|register-release)\b', r'--mode\s+repair', r'--resume\b',
    r'(?m)^\s*aws\s', r'\baws\s+(s3|s3api|ecr|sts|iam)\b', r'\b(cosign|trivy|apko|crane|oras|docker|skopeo)\b\s',
    r'\b(put_object|delete_object|put_image|batch_delete_image|tag_resource|copy_object|upload_file|create_)',
    r'prefetch_candidate\.py',
)


def write_violations(text):
    return [pattern for pattern in FORBIDDEN if re.search(pattern, text)]


class NoWriteTests(unittest.TestCase):
    def test_no_step_runs_a_write(self):
        self.assertEqual(write_violations(_all_run_text()), [])

    def test_the_cli_runs_only_reconcile_inspect_twice(self):
        calls = re.findall(r'"\$base/venv/bin/distroless-factory" (\w[\w-]*) .*?--mode (\w+)', _all_run_text(), re.S)
        self.assertEqual(calls, [('reconcile', 'inspect'), ('reconcile', 'inspect')])

    def test_an_introduced_write_is_refused(self):
        run = _all_run_text()
        for injected in ('"$base/venv/bin/distroless-factory" promote --config x', '--mode repair',
                         'aws s3api put-object --bucket b', 'aws ecr put-image', 'cosign sign x', 'aws s3 cp a b',
                         's3.put_object(Bucket=b)', 'python3 pipeline/scripts/prefetch_candidate.py',
                         '"$base/venv/bin/distroless-factory" plan --release r1-a1'):
            with self.subTest(injected=injected):
                self.assertNotEqual(write_violations(run + '\n' + injected + '\n'), [])

    def test_the_shared_steps_carry_no_write_either(self):
        # The extracted steps of promote-dev.yml install, read back and prepare: no CLI writer, no AWS.
        for name in SHARED.values():
            with self.subTest(step=name):
                self.assertEqual(write_violations(_promote_step(name)['run']), [])
                self.assertNotIn('distroless-factory" reconcile', _promote_step(name)['run'])

    def test_the_checks_module_calls_only_the_three_reads(self):
        self.assertEqual(CHECKS_MODULE.READ_OPERATIONS,
                         {'s3': frozenset({'GetObject'}), 'ecr': frozenset({'DescribeImages', 'BatchGetImage'})})
        source = CHECKS.read_text(encoding='utf-8')
        called = set(re.findall(r'\b(?:s3|ecr)\.([a-z_]+)\(', source))
        self.assertEqual(called, {'get_object', 'describe_images', 'batch_get_image'})


class SharedStepsTests(unittest.TestCase):
    EXTRACT = _heredoc(_step('Extract the shared steps of promote-dev.yml')['run'],
                       'python3 -I - "$GITHUB_WORKSPACE/.github/workflows/promote-dev.yml" "$base/shared" '
                       '<<\'PY\' | tee -a "$GITHUB_STEP_SUMMARY"\n')

    def _extract(self, promote_text):
        with tempfile.TemporaryDirectory() as scratch:
            source, out = Path(scratch) / 'promote-dev.yml', Path(scratch) / 'shared'
            source.write_text(promote_text, encoding='utf-8')
            out.mkdir()
            done = subprocess.run([sys.executable, '-I', '-c', self.EXTRACT, str(source), str(out)],
                                  capture_output=True, text=True)
            return done, {path.name: path.read_text(encoding='utf-8') for path in out.iterdir()}

    def test_each_extract_is_the_run_block_of_promote_dev_byte_for_byte(self):
        done, files = self._extract((ROOT / '.github' / 'workflows' / 'promote-dev.yml').read_text(encoding='utf-8'))
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(sorted(files), sorted(SHARED))
        for file, name in SHARED.items():
            with self.subTest(step=name):
                self.assertEqual(files[file], _promote_step(name)['run'])
                self.assertIn(hashlib.sha256(files[file].encode()).hexdigest(), done.stdout)

    def test_a_missing_or_repeated_shared_step_fails(self):
        text = (ROOT / '.github' / 'workflows' / 'promote-dev.yml').read_text(encoding='utf-8')
        line = '      - name: Read back the CLI identity (CL-17 §3.2.8)\n'
        for broken in (text.replace(line, '      - name: Renamed\n'),
                       text + line + '        run: |\n          true\n'):
            with self.subTest(length=len(broken)):
                done, _ = self._extract(broken)
                self.assertNotEqual(done.returncode, 0)

    def test_the_shared_steps_run_unchanged(self):
        for file in SHARED:
            self.assertIn(f'bash --noprofile --norc -eo pipefail "$RUNNER_TEMP/factory-v2/shared/{file}"'
                          if file != 'prepare.sh' else 'bash --noprofile --norc -eo pipefail "$base/shared/prepare.sh"',
                          _all_run_text())

    def test_the_read_profiles_change_only_the_token_file_and_the_session(self):
        prepare = _step('Prepare the configuration, the profiles and the helpers (shared with promote-dev)')['run']
        code = _heredoc(prepare, '"$base/identity/$label/aws-config" "$label" <<\'PY\'\n')
        source = ('[profile factory-v2-dev-operator]\nrole_arn = ROLE\n'
                  'web_identity_token_file = /tmp/base/identity/1-inspect/oidc-token\n'
                  'role_session_name = github-r1-a1-1-inspect\nregion = us-east-1\n')
        with tempfile.TemporaryDirectory() as scratch:
            src, dst = Path(scratch) / 'src', Path(scratch) / 'dst'
            src.write_text(source, encoding='utf-8')
            done = subprocess.run([sys.executable, '-I', '-c', code, str(src), str(dst), 'i1-directed'],
                                  capture_output=True, text=True)
            self.assertEqual(done.returncode, 0, done.stderr)
            self.assertEqual(dst.read_text(encoding='utf-8'), source.replace('1-inspect/', 'i1-directed/').replace(
                '-1-inspect\n', '-i1-directed\n'))
            src.write_text(source.replace('-1-inspect\n', '-other\n'), encoding='utf-8')
            self.assertNotEqual(subprocess.run([sys.executable, '-I', '-c', code, str(src), str(dst), 'x'],
                                               capture_output=True).returncode, 0)


# --- report fixtures -----------------------------------------------------------------------------

def _policies():
    root = ROOT / 'policies'
    return [{'path': path.relative_to(root).as_posix(), 'sha256': hashlib.sha256(path.read_bytes()).hexdigest()}
            for path in sorted(root.rglob('*')) if path.is_file()]


def report(label, operation=None, operations=(), code=0, preflight='MATCH', op_id=OP_ID):
    outcome = {0: 'DONE', 1: 'DECLINED', 2: 'INVALID_INVOCATION', 3: 'NOT_CONCLUDED', 70: 'DEFECT'}[code]
    return {
        'record': 'operation-report', 'schema_version': 2, 'command': 'reconcile', 'environment': 'DEV',
        'op_id': op_id, 'window': WINDOW, 'exit_code': code, 'outcome': outcome,
        'provenance': {'arguments': {'command': 'reconcile', 'config': 'dev.toml', 'environment': 'DEV',
                                     'mode': 'inspect', 'op_id': op_id, 'operation': operation, 'release': None,
                                     'resume': False, 'window': WINDOW},
                       'caller_arn': 'redacted', 'config_sha256': CONFIG_SHA256,
                       'executor': {'package': 'distroless-factory', 'revision': SHA, 'version': VERSION},
                       'finished_at': None, 'operator': f'github-r{RUN_ID}-a{ATTEMPT}-{label}',
                       'policies': _policies(), 'started_at': None},
        'configuration': None, 'preflight': {'result': preflight}, 'gates': None, 'plan': None, 'execution': None,
        'reconciliation': {'mode': 'inspect', 'operation': operation, 'operations': list(operations)},
        'error': None if code in (0, 1, 3) else {'kind': 'DEFECT', 'type': 'X', 'detail': 'x'}, 'verifier': None}


def operation_entry(classification='COMPLETE', evidence='CONSISTENT', op=OPERATION, release=RELEASE, unit=UNIT,
                    repaired=()):
    return {'op_id': op, 'release': {'producer': {'owner_id': 1, 'repository': 'alric-corp/x', 'repository_id': 2},
                                     'release_id': release},
            'units': [{'classification': classification, 'detail': '', 'evidence': evidence,
                       'repaired': list(repaired), 'unconfirmed': [], 'unit': unit}]}


def directed(**changes):
    entry = changes.pop('entry', operation_entry())
    return report('i1-directed', operation=changes.pop('operation', OPERATION), operations=[entry], **changes)


class DirectedAndGeneralChecksTests(unittest.TestCase):
    def check_directed(self, document, op_id=OP_ID):
        return CHECKS_MODULE.check_directed(document, op_id, OPERATION, RELEASE, UNIT, ('java25', 'java25-dev'))

    def test_the_operation_complete_and_consistent_holds(self):
        self.assertEqual(self.check_directed(directed()), [])

    def test_counterproofs_of_the_directed_read(self):
        other = directed()
        other['reconciliation']['operation'] = 'op-promote-r1-a1'
        cases = {
            'another operation requested': (other, 'reconciliation.operation is the requested operation'),
            'another operation in the arguments': (directed(operation='op-promote-r1-a1'),
                                                   'provenance.arguments.operation is the requested operation'),
            'another operation reported': (directed(entry=operation_entry(op='op-promote-r1-a1')),
                                           'the operation reported is the requested one'),
            'an operation that does not exist (NOT_STARTED)': (directed(entry=operation_entry('NOT_STARTED', 'ABSENT')),
                                                               'the unit is COMPLETE'),
            'no operation reported': (report('i1-directed', operation=OPERATION, operations=[]),
                                      'exactly one operation is reported'),
            'another release': (directed(entry=operation_entry(release='r1-a1')),
                                'the operation release is the requested release'),
            'another unit': (directed(entry=operation_entry(unit='java21')),
                             'the operation covers exactly the requested unit'),
            'PROMOTED_UNVERIFIED': (directed(entry=operation_entry('PROMOTED_UNVERIFIED')), 'the unit is COMPLETE'),
            'PROMOTED_INCOMPLETE': (directed(entry=operation_entry('PROMOTED_INCOMPLETE')), 'the unit is COMPLETE'),
            'CONFLICT': (directed(entry=operation_entry('CONFLICT', None)), 'the unit is COMPLETE'),
            'event absent': (directed(entry=operation_entry(evidence='ABSENT')), 'the unit evidence is CONSISTENT'),
            'something repaired': (directed(entry=operation_entry(repaired=('event',))),
                                   'nothing is repaired or unconfirmed'),
            'preflight MISMATCH': (directed(preflight='MISMATCH'), 'preflight.result is MATCH'),
            'preflight NOT_CONCLUDED': (directed(preflight='NOT_CONCLUDED'), 'preflight.result is MATCH'),
            'exit 1': (directed(code=1), 'exit_code is 0'), 'exit 3': (directed(code=3), 'exit_code is 0'),
            'exit 70': (directed(code=70), 'exit_code is 0'),
            'not a report': (None, 'the directed report is one JSON object'),
        }
        for name, (document, reason) in cases.items():
            with self.subTest(case=name):
                self.assertIn(reason, self.check_directed(document))
        self.assertIn('the op_id of this run is not the inspected operation',
                      self.check_directed(directed(op_id=OPERATION), op_id=OPERATION))

    def test_the_general_read_holds_only_without_any_operation(self):
        self.assertEqual(CHECKS_MODULE.check_general(report('i2-general'), OP_ID, OPERATION), [])
        residual = report('i2-general', operations=[operation_entry('INCOMPLETE', 'ABSENT')])
        v1_hold = report('i2-general', operations=[{'op_id': None, 'release': None, 'units': [
            {'classification': 'V1_HOLD', 'detail': '', 'evidence': None, 'repaired': [], 'unconfirmed': [],
             'unit': UNIT}]}])
        for name, document in {'residual hold': residual, 'V1 hold': v1_hold,
                               'directed instead': directed(), 'exit 3': report('i2-general', code=3),
                               'preflight MISMATCH': report('i2-general', preflight='MISMATCH')}.items():
            with self.subTest(case=name):
                self.assertNotEqual(CHECKS_MODULE.check_general(document, OP_ID, OPERATION), [])

    def test_the_report_checker_of_promote_dev_refuses_the_exit_codes(self):
        # check_report.py inspect-go, run first by each read step, wants exit 0 and coherence.
        with tempfile.TemporaryDirectory() as scratch:
            checker = Path(scratch) / 'check_report.py'
            checker.write_text(CHECK_SOURCE, encoding='utf-8')
            for code in (0, 1, 3, 70):
                path = Path(scratch) / f'r{code}.json'
                path.write_text(json.dumps(directed(code=code)), encoding='utf-8')
                done = subprocess.run([sys.executable, '-I', str(checker), 'inspect-go', str(path), str(code),
                                       str(Path(scratch) / 'checks.jsonl'), 'command=reconcile', f'op_id={OP_ID}',
                                       f'window={WINDOW}', f'session=github-r{RUN_ID}-a{ATTEMPT}-i1-directed',
                                       f'config_sha256={CONFIG_SHA256}', f'sha={SHA}', f'version={VERSION}',
                                       f'policies={ROOT / "policies"}'], capture_output=True, text=True)
                with self.subTest(code=code):
                    self.assertEqual(done.returncode, 0 if code == 0 else 1, done.stdout[-400:])


# --- the independent reads -----------------------------------------------------------------------

class _Body:
    def __init__(self, data):
        self.data = data

    def read(self):
        return self.data


class NotFound(Exception):
    def __init__(self):
        super().__init__('NoSuchKey: secret-bucket-name/v2/DEV/receipts/java25')
        self.response = {'Error': {'Code': 'NoSuchKey', 'Message': 'secret-bucket-name'}}


class FakeS3:
    def __init__(self, objects):
        self.objects, self.calls = objects, []

    def get_object(self, Bucket, Key):
        self.calls.append(('get_object', Bucket, Key))
        if Key not in self.objects:
            raise NotFound()
        return {'Body': _Body(self.objects[Key])}

    def put_object(self, **_):   # present so the wrapper is what refuses it
        raise AssertionError('a write reached the store')


class FakeECR:
    def __init__(self, account, images):
        self.account, self.images, self.calls = account, images, []

    def describe_images(self, registryId, repositoryName, imageIds):
        self.calls.append(('describe_images', repositoryName, imageIds))
        digest = self.images[repositoryName][0]
        return {'imageDetails': [{'registryId': registryId, 'repositoryName': repositoryName, 'imageDigest': digest,
                                  'imageTags': ['stable', 'b1'], 'imageStatus': 'ACTIVE'}]}

    def batch_get_image(self, registryId, repositoryName, imageIds, acceptedMediaTypes):
        self.calls.append(('batch_get_image', repositoryName, imageIds))
        _, manifest = self.images[repositoryName]
        return {'images': [{'imageManifest': manifest,
                            'imageManifestMediaType': 'application/vnd.oci.image.index.v1+json'}], 'failures': []}

    def put_image(self, **_):
        raise AssertionError('a write reached the registry')


def _index(name):
    return json.dumps({'schemaVersion': 2, 'mediaType': 'application/vnd.oci.image.index.v1+json',
                       'manifests': [], 'annotations': {'name': name}})


class RecordsTests(unittest.TestCase):
    ACCOUNT, BUCKET = '111122223333', 'secret-bucket-name'

    def setUp(self):
        from distroless_factory.adapters.receipt_codec import encode_evidence, encode_receipt
        from distroless_factory.adapters.state_codec import encode_state
        from distroless_factory.lifecycle.identity import (
            OperationId, ProducerIdentity, ReleaseId, ReleaseRef, UnitId,
        )
        from distroless_factory.lifecycle.model import (
            ArtifactState, DerivedEvidence, Environment, EvidenceKind, Hold, HoldCause, TerminalReceipt,
            OperationPhase, TerminalStatus, Watermark,
        )
        self.m = dict(locals())
        manifests = {'java25': _index('java25'), 'java25-dev': _index('java25-dev')}
        self.digests = {name: 'sha256:' + hashlib.sha256(text.encode()).hexdigest() for name, text in manifests.items()}
        self.manifests = manifests
        self.ref = ReleaseRef(ProducerIdentity('alric-corp/alric-containers-image-base-v2', 2, 1),
                              ReleaseId.parse(RELEASE))
        self.receipt = TerminalReceipt(UnitId.parse(UNIT), OperationId.parse(OPERATION), Environment.DEV, self.ref,
                                       TerminalStatus.PROMOTED, datetime(2026, 11, 11, 14, 54, 20, tzinfo=timezone.utc),
                                       tuple(self.digests.items()))
        self.objects = {
            f'v2/DEV/receipts/{UNIT}/{OPERATION}.json': encode_receipt(self.receipt),
            f'v2/DEV/evidence/{UNIT}/{OPERATION}/COMPLETED.json': encode_evidence(DerivedEvidence(
                EvidenceKind.COMPLETED, self.receipt.unit, self.receipt.op_id, Environment.DEV, self.ref,
                self.receipt.completed_at)),
        }
        for name, digest in self.digests.items():
            self.objects[f'v2/DEV/state/{name}.json'] = encode_state(
                ArtifactState(Environment.DEV, name, self.ref, digest, Watermark(self.ref)))
        self.sha = hashlib.sha256(self.objects[f'v2/DEV/receipts/{UNIT}/{OPERATION}.json']).hexdigest()

    def run_reads(self, objects=None, images=None, digests=None, sha=None):
        s3 = FakeS3(self.objects if objects is None else objects)
        images = images or {f'image-base-{name}': (digest, self.manifests[name]) for name, digest in self.digests.items()}
        ecr = FakeECR(self.ACCOUNT, images)
        failed, facts = CHECKS_MODULE.read_records(
            CHECKS_MODULE.ReadOnlyClient('s3', s3), CHECKS_MODULE.ReadOnlyClient('ecr', ecr), self.ACCOUNT,
            self.BUCKET, OPERATION, RELEASE, UNIT, digests or self.digests, sha or self.sha)
        return failed, facts, s3, ecr

    def test_the_records_of_a_complete_operation_hold(self):
        failed, facts, s3, ecr = self.run_reads()
        self.assertEqual(failed, [])
        self.assertEqual(facts['receipt_sha256'], self.sha)
        self.assertEqual((facts['receipt_status'], facts['event']), ('PROMOTED', 'COMPLETED'))
        self.assertEqual({call[0] for call in s3.calls}, {'get_object'})
        self.assertEqual({call[0] for call in ecr.calls}, {'describe_images', 'batch_get_image'})

    def _with(self, key, body):
        return {**self.objects, key: body}

    def test_counterproofs_of_the_records(self):
        from distroless_factory.adapters.receipt_codec import encode_evidence, encode_receipt
        from distroless_factory.adapters.state_codec import encode_state
        from dataclasses import replace
        m = self.m
        receipt_key = f'v2/DEV/receipts/{UNIT}/{OPERATION}.json'
        state_key = 'v2/DEV/state/java25.json'
        other_ref = m['ReleaseRef'](self.ref.producer, m['ReleaseId'].parse('r1-a1'))
        held = m['ArtifactState'](m['Environment'].DEV, 'java25', self.ref, self.digests['java25'], m['Watermark'](self.ref),
                                  m['Hold'](next(iter(m['HoldCause'])), 'held', None, m['OperationId'].parse(OPERATION)))
        other_digest = m['ArtifactState'](m['Environment'].DEV, 'java25', self.ref, 'sha256:' + '3' * 64,
                                          m['Watermark'](self.ref))
        late_event = encode_evidence(m['DerivedEvidence'](
            m['EvidenceKind'].COMPLETED, self.receipt.unit, self.receipt.op_id, m['Environment'].DEV, self.ref,
            datetime(2026, 11, 11, 15, 0, tzinfo=timezone.utc)))
        event_key = f'v2/DEV/evidence/{UNIT}/{OPERATION}/COMPLETED.json'
        stable = lambda digest, manifest: {'image-base-java25': (digest, manifest),
                                           'image-base-java25-dev': (self.digests['java25-dev'],
                                                                     self.manifests['java25-dev'])}
        # Each case names the check that must refuse it, so dropping any one check fails here.
        cases = {
            'receipt absent': (dict(objects={k: v for k, v in self.objects.items() if k != receipt_key}),
                               'the receipt could not be read (NotFound NoSuchKey)'),
            'receipt divergent (other digests)': (dict(objects=self._with(receipt_key, encode_receipt(replace(
                self.receipt, digests=(('java25', 'sha256:' + '0' * 64), ('java25-dev', self.digests['java25-dev'])))))),
                'the receipt binds the expected member digests'),
            'receipt FAILED': (dict(objects=self._with(receipt_key, encode_receipt(replace(
                self.receipt, status=m['TerminalStatus'].FAILED, digests=(),
                failed_phase=m['OperationPhase'].GATES, detail='failed')))), 'the receipt is terminal PROMOTED'),
            'receipt of another release': (dict(objects=self._with(receipt_key, encode_receipt(replace(
                self.receipt, release=other_ref)))), 'the receipt binds the requested release'),
            'receipt integrity: not its canonical bytes': (dict(objects=self._with(
                receipt_key, self.objects[receipt_key] + b' ')), 'the receipt is not a valid record (RecordIntegrityError)'),
            'receipt integrity: another record_sha256 expected': (dict(sha='0' * 64), 'record_sha256 is the expected one'),
            'receipt not a record': (dict(objects=self._with(receipt_key, b'{}')), 'the receipt is not a valid record'),
            'event absent': (dict(objects={k: v for k, v in self.objects.items() if k != event_key}),
                             'the COMPLETED event could not be read'),
            'event not the one the receipt derives': (dict(objects=self._with(event_key, late_event)),
                                                      'the COMPLETED event is the one the receipt derives'),
            'state with a residual hold': (dict(objects=self._with(state_key, encode_state(held))),
                                           'the state of java25 has no hold'),
            'state of another release': (dict(objects=self._with(state_key, encode_state(m['ArtifactState'](
                m['Environment'].DEV, 'java25', other_ref, self.digests['java25'], m['Watermark'](other_ref))))),
                'the state of java25 is at the release'),
            'state with another digest': (dict(objects=self._with(state_key, encode_state(other_digest))),
                                          'the state of java25 has the expected digest'),
            'state absent': (dict(objects={k: v for k, v in self.objects.items() if k != state_key}),
                             'the state of java25 could not be read'),
            'stable with another digest': (dict(images=stable('sha256:' + '1' * 64, self.manifests['java25'])),
                                           'the stable of java25 has the expected digest'),
            'stable manifest that does not hash to the digest': (dict(images=stable(
                self.digests['java25'], self.manifests['java25'] + ' ')),
                'the stable manifest of java25 hashes to the expected digest'),
            'an expected digest that differs': (dict(digests={'java25': 'sha256:' + '2' * 64,
                                                              'java25-dev': self.digests['java25-dev']}),
                                                'the receipt binds the expected member digests'),
        }
        for name, (change, reason) in cases.items():
            with self.subTest(case=name):
                failed, _, _, _ = self.run_reads(**change)
                self.assertTrue(any(item.startswith(reason) for item in failed), failed)
                self.assertNotIn(self.BUCKET, ' '.join(failed))

    def test_a_write_through_the_wrapper_is_refused_before_the_client(self):
        s3, ecr = FakeS3(self.objects), FakeECR(self.ACCOUNT, {})
        for service, client, method in (('s3', s3, 'put_object'), ('ecr', ecr, 'put_image'),
                                        ('s3', s3, 'delete_object'), ('ecr', ecr, 'batch_delete_image')):
            with self.subTest(method=method), self.assertRaises(CHECKS_MODULE.WriteRefused):
                getattr(CHECKS_MODULE.ReadOnlyClient(service, client), method)
        with self.assertRaises(CHECKS_MODULE.WriteRefused):
            CHECKS_MODULE.ReadOnlyClient('iam', s3)

    def test_the_botocore_hook_refuses_a_write_before_it_is_sent(self):
        import botocore.session
        session = botocore.session.get_session()
        session.set_credentials('AKIDEXAMPLE', 'example', None)
        sent = []
        for service, call, allowed in (('s3', lambda c: c.put_object(Bucket='b', Key='k', Body=b''), 'get_object'),
                                       ('ecr', lambda c: c.put_image(repositoryName='image-base-java25', imageManifest='{}'), 'describe_images')):
            client = session.create_client(service, region_name='us-east-1')
            client.meta.events.register('before-send', lambda **kwargs: sent.append(kwargs))
            wrapped = CHECKS_MODULE.ReadOnlyClient(service, client)
            with self.subTest(service=service), self.assertRaises(CHECKS_MODULE.WriteRefused):
                call(client)
            self.assertTrue(callable(getattr(wrapped, allowed)))
        self.assertEqual(sent, [])

    def test_the_command_line_fails_closed_and_prints_no_identifier(self):
        with tempfile.TemporaryDirectory() as scratch:
            record = str(Path(scratch) / 'checks.jsonl')
            args = ['records', record, '--operation', OPERATION, '--release', RELEASE, '--unit', UNIT,
                    '--runtime-digest', self.digests['java25'], '--dev-digest', self.digests['java25-dev'],
                    '--receipt-sha256', self.sha]
            environ = {'FACTORY_V2_DEV_ACCOUNT': self.ACCOUNT, 'FACTORY_V2_DEV_RECORDS_BUCKET': self.BUCKET}
            ok = lambda: (CHECKS_MODULE.ReadOnlyClient('s3', FakeS3(self.objects)), CHECKS_MODULE.ReadOnlyClient(
                'ecr', FakeECR(self.ACCOUNT, {f'image-base-{n}': (d, self.manifests[n]) for n, d in self.digests.items()})))
            out = __import__('io').StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(CHECKS_MODULE.main(args, environ, ok), 0)
                self.assertEqual(CHECKS_MODULE.main(args, environ, lambda: (CHECKS_MODULE.ReadOnlyClient(
                    's3', FakeS3({})), CHECKS_MODULE.ReadOnlyClient('ecr', FakeECR(self.ACCOUNT, {})))), 1)

                def unavailable():
                    raise RuntimeError(f'no token for {self.ACCOUNT}')
                self.assertEqual(CHECKS_MODULE.main(args, environ, unavailable), 1)
                self.assertEqual(CHECKS_MODULE.main(args, {}, ok), 1)
                bad = list(args)
                bad[bad.index('--runtime-digest') + 1] = 'sha256:short'
                self.assertEqual(CHECKS_MODULE.main(bad, environ, ok), 2)
            lines = [json.loads(line) for line in open(record, encoding='utf-8')]
            self.assertEqual([line['holds'] for line in lines], [True, False, False, False])
            for text in (out.getvalue(), open(record, encoding='utf-8').read()):
                self.assertNotIn(self.ACCOUNT, text)
                self.assertNotIn(self.BUCKET, text)


# --- the read steps, run with a stand-in CLI and a local token endpoint --------------------------

class _TokenHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = json.dumps({'value': 'aaa.bbb.ccc'}).encode()
        self.send_response(200)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


class ReadStepsRunTests(unittest.TestCase):
    """The run: blocks of the two inspect steps and the Verdict, under bash, with no network."""

    def setUp(self):
        self.scratch = tempfile.TemporaryDirectory()
        self.addCleanup(self.scratch.cleanup)
        root = Path(self.scratch.name)
        self.root, self.base = root, root / 'runner' / 'factory-v2'
        for path in ('bin', 'reports', 'run', 'venv/bin', 'config', 'stubs', 'answers'):
            (self.base / path if path != 'stubs' and path != 'answers' else root / path).mkdir(parents=True, exist_ok=True)
        for label in ('i1-directed', 'i2-general', 'i3-records'):
            (self.base / 'identity' / label).mkdir(parents=True)
        (self.base / 'bin' / 'oidc_token.py').write_text(OIDC_SOURCE, encoding='utf-8')
        (self.base / 'bin' / 'check_report.py').write_text(CHECK_SOURCE, encoding='utf-8')
        (self.base / 'bin' / 'inspect_dev_checks.py').write_text(CHECKS.read_text(encoding='utf-8'), encoding='utf-8')
        # Wrappers, not symlinks: a venv interpreter finds its site-packages only from its own path.
        for wrapper in (self.base / 'venv' / 'bin' / 'python', root / 'stubs' / 'python3'):
            wrapper.write_text(f'#!/bin/sh\nexec "{sys.executable}" "$@"\n', encoding='utf-8')
            wrapper.chmod(0o755)
        cli = self.base / 'venv' / 'bin' / 'distroless-factory'
        cli.write_text(f'#!/bin/sh\necho "$*" >> "{root}/calls"\n'
                       f'case "$*" in *--operation*) f=directed;; *) f=general;; esac\n'
                       f'cat "{root}/answers/$f.json"\nexit "$(cat "{root}/answers/$f.exit")"\n', encoding='utf-8')
        cli.chmod(0o755)
        self.server = http.server.HTTPServer(('127.0.0.1', 0), _TokenHandler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.shutdown)

    def answer(self, name, document, code):
        (self.root / 'answers' / f'{name}.json').write_text(json.dumps(document), encoding='utf-8')
        (self.root / 'answers' / f'{name}.exit').write_text(str(code), encoding='utf-8')

    def run_step(self, name, token=True, **extra):
        environ = {'PATH': f'{self.root / "stubs"}:/usr/bin:/bin', 'RUNNER_TEMP': str(self.root / 'runner'),
                   'GITHUB_RUN_ID': RUN_ID, 'GITHUB_RUN_ATTEMPT': ATTEMPT, 'GITHUB_WORKSPACE': str(ROOT),
                   'GITHUB_STEP_SUMMARY': str(self.root / 'summary'), 'DISPATCH_SHA': SHA, 'DISPATCH_WINDOW': WINDOW,
                   'DISPATCH_CONFIG_SHA256': CONFIG_SHA256, 'INSPECT_OPERATION': OPERATION, 'INSPECT_RELEASE': RELEASE,
                   'INSPECT_UNIT': UNIT, 'INSPECT_RUNTIME_DIGEST': RUNTIME, 'INSPECT_DEV_DIGEST': DEV,
                   'INSPECT_RECEIPT_SHA256': 'e' * 64, 'FACTORY_PUBLIC_VERSION': '0.1.0.dev0',
                   # The job env of the workflow defines every one of these; an unset one would meet a
                   # bash 3.2 quirk (an unbound variable under an EXIT trap ends with 0), not bash 5.
                   'FACTORY_V2_DEV_ACCOUNT': '', 'FACTORY_V2_DEV_RECORDS_BUCKET': ''}
        if token:
            environ.update({'ACTIONS_ID_TOKEN_REQUEST_URL': f'http://127.0.0.1:{self.server.server_port}/t?x=1',
                            'ACTIONS_ID_TOKEN_REQUEST_TOKEN': 'request'})
        environ.update(extra)
        script = self.root / 'step.sh'
        script.write_text(_step(name)['run'], encoding='utf-8')
        return subprocess.run(['bash', '--noprofile', '--norc', '-eo', 'pipefail', str(script)], env=environ,
                              capture_output=True, text=True)

    def calls(self):
        path = self.root / 'calls'
        return path.read_text(encoding='utf-8').splitlines() if path.exists() else []

    DIRECTED = 'Read 1 of 3 - reconcile --mode inspect --operation'
    GENERAL = 'Read 2 of 3 - reconcile --mode inspect (discovery)'

    def test_both_reads_hold_and_leave_no_token(self):
        self.answer('directed', directed(), 0)
        self.answer('general', report('i2-general'), 0)
        for name in (self.DIRECTED, self.GENERAL):
            done = self.run_step(name)
            self.assertEqual(done.returncode, 0, done.stdout[-600:] + done.stderr[-600:])
        self.assertEqual(len(self.calls()), 2)
        self.assertIn(f'--op-id {OP_ID} --mode inspect --operation {OPERATION} --window {WINDOW}', self.calls()[0])
        self.assertNotIn('--operation', self.calls()[1])
        self.assertEqual(list(self.base.glob('identity/*/oidc-token')), [])
        lines = [json.loads(line) for line in open(self.base / 'reports' / 'inspect-checks.jsonl', encoding='utf-8')]
        self.assertEqual([(line['check'], line['holds']) for line in lines], [('directed', True), ('general', True)])

    def test_the_cli_exit_codes_1_3_and_70_stop_the_read(self):
        for code in (1, 3, 70):
            with self.subTest(code=code):
                self.answer('directed', directed(code=code), code)
                self.assertNotEqual(self.run_step(self.DIRECTED).returncode, 0)

    def test_an_unavailable_oidc_token_stops_before_the_cli(self):
        self.answer('directed', directed(), 0)
        done = self.run_step(self.DIRECTED, token=False)
        self.assertNotEqual(done.returncode, 0)
        self.assertEqual(self.calls(), [])
        self.assertIn('the OIDC token request failed', done.stdout + done.stderr)

    def test_a_preflight_mismatch_stops_the_read(self):
        for result in ('MISMATCH', 'NOT_CONCLUDED'):
            with self.subTest(result=result):
                self.answer('directed', directed(preflight=result), 0)
                self.assertNotEqual(self.run_step(self.DIRECTED).returncode, 0)

    def test_a_general_read_that_fails_after_a_directed_one_holds_fails_the_job(self):
        self.answer('directed', directed(), 0)
        self.answer('general', report('i2-general', operations=[operation_entry('INCOMPLETE', 'ABSENT')]), 3)
        self.assertEqual(self.run_step(self.DIRECTED).returncode, 0)
        self.assertNotEqual(self.run_step(self.GENERAL).returncode, 0)
        verdict = self.run_step('Verdict')
        self.assertNotEqual(verdict.returncode, 0)

    def test_a_report_the_checker_of_promote_dev_refuses_stops_the_read(self):
        # The inspect checks hold; only check_report.py sees the configuration of another window.
        document = directed()
        document['provenance']['config_sha256'] = 'd' * 64
        self.answer('directed', document, 0)
        done = self.run_step(self.DIRECTED)
        self.assertNotEqual(done.returncode, 0)
        self.assertIn('provenance.config_sha256 is the recorded digest', done.stdout)

    def test_an_operation_that_does_not_exist_stops_the_directed_read(self):
        # NOT_STARTED ends with 0 and is coherent for check_report.py: only the inspect checks refuse it.
        self.answer('directed', directed(entry=operation_entry('NOT_STARTED', 'ABSENT')), 0)
        done = self.run_step(self.DIRECTED)
        self.assertNotEqual(done.returncode, 0)
        self.assertIn('directed: the unit is COMPLETE', done.stdout)

    def test_an_operation_discovered_by_its_hold_stops_the_general_read(self):
        self.answer('general', report('i2-general', operations=[operation_entry()]), 0)
        done = self.run_step(self.GENERAL)
        self.assertNotEqual(done.returncode, 0)
        self.assertIn('the discovery finds no operation (no residual hold)', done.stdout)

    def test_the_independent_reads_fail_closed_without_their_identifiers(self):
        # GitHub gives an unset repository variable as an empty string.
        done = self.run_step('Read 3 of 3 - receipt, event, states and stable (independent reads)',
                             FACTORY_V2_DEV_ACCOUNT='', FACTORY_V2_DEV_RECORDS_BUCKET='')
        self.assertNotEqual(done.returncode, 0)
        lines = [json.loads(line) for line in open(self.base / 'reports' / 'inspect-checks.jsonl', encoding='utf-8')]
        self.assertEqual([(line['check'], line['holds']) for line in lines], [('records', False)])
        self.assertEqual(list(self.base.glob('identity/*/oidc-token')), [])

    def test_the_verdict_needs_the_three_reads_in_order(self):
        reports = self.base / 'reports'
        good_reports = '\n'.join(json.dumps({'mode': 'inspect-go', 'process_exit': 0, 'holds': True}) for _ in range(2))
        lines = [{'check': name, 'holds': True, 'facts': {}} for name in ('directed', 'general', 'records')]
        variants = {'all three': (lines, 0), 'records missing': (lines[:2], 1),
                    'records failed': (lines[:2] + [{'check': 'records', 'holds': False}], 1),
                    'out of order': ([lines[1], lines[0], lines[2]], 1), 'a report that ended 3': (lines, 1)}
        for name, (content, expected) in variants.items():
            with self.subTest(case=name):
                (reports / 'checks.jsonl').write_text(good_reports.replace(
                    '"process_exit": 0', '"process_exit": 3', 1 if name == 'a report that ended 3' else 0) + '\n',
                    encoding='utf-8')
                (reports / 'inspect-checks.jsonl').write_text(
                    ''.join(json.dumps(line) + '\n' for line in content), encoding='utf-8')
                self.assertEqual(self.run_step('Verdict').returncode != 0, bool(expected))


class InputsStepTests(unittest.TestCase):
    """The step "Check the dispatch inputs", under bash, on the runner context and the inputs."""

    GOOD = {'GITHUB_EVENT_NAME': 'workflow_dispatch', 'GITHUB_REPOSITORY': 'alric-corp/alric-containers-image-base-v2',
            'GITHUB_REF': 'refs/heads/develop', 'GITHUB_SHA': SHA, 'GITHUB_RUN_ID': RUN_ID, 'GITHUB_RUN_ATTEMPT': ATTEMPT,
            'GITHUB_WORKFLOW_REF': f'alric-corp/alric-containers-image-base-v2/.github/workflows/inspect-dev.yml@refs/heads/develop',
            'AUTHORIZED_REPOSITORY': 'alric-corp/alric-containers-image-base-v2', 'AUTHORIZED_REF': 'refs/heads/develop',
            'AUTHORIZED_WORKFLOW': '.github/workflows/inspect-dev.yml', 'DISPATCH_SHA': SHA, 'DISPATCH_WINDOW': WINDOW,
            'DISPATCH_CONFIG_SHA256': CONFIG_SHA256, 'INSPECT_OPERATION': OPERATION, 'INSPECT_RELEASE': RELEASE,
            'INSPECT_UNIT': UNIT, 'INSPECT_RUNTIME_DIGEST': RUNTIME, 'INSPECT_DEV_DIGEST': DEV,
            'INSPECT_RECEIPT_SHA256': 'e' * 64, 'PATH': '/usr/bin:/bin'}

    def run_inputs(self, **changes):
        return subprocess.run(['bash', '--noprofile', '--norc', '-eo', 'pipefail', '-c',
                               _step('Check the dispatch inputs')['run']], env={**self.GOOD, **changes},
                              capture_output=True, text=True)

    def test_the_inputs_of_the_java25_read_are_accepted(self):
        done = self.run_inputs()
        self.assertEqual(done.returncode, 0, done.stdout)
        self.assertEqual(self.run_inputs(INSPECT_RELEASE='alric-corp/alric-containers-image-base-v2@r43023239543-a1')
                         .returncode, 0)

    def test_every_other_emitter_or_input_is_refused(self):
        cases = {'event': dict(GITHUB_EVENT_NAME='push'), 'repository': dict(GITHUB_REPOSITORY='other/fork'),
                 'branch': dict(GITHUB_REF='refs/heads/main'),
                 'workflow': dict(GITHUB_WORKFLOW_REF='alric-corp/alric-containers-image-base-v2/.github/workflows/promote-dev.yml@refs/heads/develop'),
                 'sha not the head': dict(DISPATCH_SHA='a' * 40), 'sha short': dict(DISPATCH_SHA='b' * 39, GITHUB_SHA='b' * 39),
                 'empty sha': dict(DISPATCH_SHA=''), 'window': dict(DISPATCH_WINDOW='X'), 'config': dict(DISPATCH_CONFIG_SHA256='c' * 63),
                 'operation empty': dict(INSPECT_OPERATION=''), 'operation recover': dict(INSPECT_OPERATION='op-recover-r1-a1'),
                 'operation with a suffix': dict(INSPECT_OPERATION=OPERATION + 'x'),
                 'operation of this run': dict(INSPECT_OPERATION=f'op-promote-r{RUN_ID}-a{ATTEMPT}'),
                 'release': dict(INSPECT_RELEASE='r0-a1'), 'release empty': dict(INSPECT_RELEASE=''),
                 'unit': dict(INSPECT_UNIT='Java25'), 'runtime digest': dict(INSPECT_RUNTIME_DIGEST=RUNTIME[:-1]),
                 'runtime digest upper': dict(INSPECT_RUNTIME_DIGEST=RUNTIME.upper()),
                 'dev digest': dict(INSPECT_DEV_DIGEST='sha256:' + 'g' * 64), 'dev digest empty': dict(INSPECT_DEV_DIGEST=''),
                 'receipt sha': dict(INSPECT_RECEIPT_SHA256='e' * 63), 'receipt sha empty': dict(INSPECT_RECEIPT_SHA256='')}
        for name, change in cases.items():
            with self.subTest(case=name):
                done = self.run_inputs(**change)
                self.assertNotEqual(done.returncode, 0)
                self.assertNotIn('inputs accepted', done.stdout)


class SanitizeTests(unittest.TestCase):
    def test_the_identifiers_never_reach_the_published_copy(self):
        code = _heredoc(_step('Sanitize the reports')['run'], 'python3 -I - "$base/reports" "$base/public" <<\'PY\'\n')
        account, bucket = '111122223333', 'factory-records-bucket'
        role_arn = f'arn:aws:iam::{account}:role/factory-operator'
        with tempfile.TemporaryDirectory() as scratch:
            source, target = Path(scratch) / 'reports', Path(scratch) / 'public'
            source.mkdir()
            target.mkdir()
            (source / 'i1.json').write_text(json.dumps({
                'caller_arn': f'arn:aws:sts::{account}:assumed-role/factory-operator/github-r1-a1-i1',
                'role_arn': role_arn, 'bucket': bucket, 'user_id': 'AROAEXAMPLEEXAMPLE12:github',
                'digest': RUNTIME}), encoding='utf-8')
            (source / 'i1.stderr.txt').write_text(f'error at s3://{bucket}/v2 for {account}\n', encoding='utf-8')
            environ = {'FACTORY_V2_DEV_ACCOUNT': account, 'FACTORY_V2_DEV_OPERATOR_ROLE_ARN': role_arn,
                       'FACTORY_V2_DEV_RECORDS_BUCKET': bucket, 'PATH': '/usr/bin:/bin'}
            done = subprocess.run([sys.executable, '-I', '-c', code, str(source), str(target)], env=environ,
                                  capture_output=True, text=True)
            self.assertEqual(done.returncode, 0, done.stderr)
            published = ''.join(path.read_text(encoding='utf-8') for path in target.iterdir())
            for secret in (account, bucket, 'factory-operator', 'arn:aws', 'AROA'):
                self.assertNotIn(secret, published)
            self.assertIn(RUNTIME, published)
            json.loads((target / 'i1.json').read_text(encoding='utf-8'))
            for name in list(target.iterdir()):
                name.unlink()
            done = subprocess.run([sys.executable, '-I', '-c', code, str(source), str(target)],
                                  env={'PATH': '/usr/bin:/bin'}, capture_output=True, text=True)
            self.assertNotEqual(done.returncode, 0)
            self.assertIn('the identifiers to remove are not known', done.stderr)
            self.assertEqual(list(target.iterdir()), [])


if __name__ == '__main__':
    unittest.main()
