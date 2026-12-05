"""Static and offline contract of .github/workflows/health-collect-dev.yml (OS-2a-1 of KI-34, #158).

The workflow collects the health readings of DEV by manual dispatch: plan and reconcile --mode
inspect by the CLI in-process, and the catalog through the ports, each reading in its own process,
with its own profile and its own fresh OIDC token, under the guard of AWS operations of
pipeline/scripts/health_collect_guard.py. These tests never reach the network nor AWS: the steps are
run under bash with a stand-in of the sources script and a local OIDC endpoint on 127.0.0.1; the
sources and the guard themselves are covered by test_health_collect_sources and
test_health_collect_guard, over the real CLI and drivers.

Not covered: the run on GitHub (the role, its policy and trust, the token service, the real records
and images); the shared steps of promote-dev.yml are covered by its own tests.
"""
import hashlib
import http.server
import json
import os
import re
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path

from tests.contracts import test_inspect_dev_workflow as inspect_dev
from tests.contracts.test_promote_dev_workflow import OIDC_SOURCE, PINS, _step as _promote_step, load

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / '.github' / 'workflows' / 'health-collect-dev.yml'
TEXT = WORKFLOW.read_text(encoding='utf-8')
DOC = load(TEXT)
JOB = DOC['jobs']['health-collect-dev']
STEPS = JOB['steps']
GROUP = 'factory-v2-destination-DEV'

RUN_ID, ATTEMPT = '50000000002', '1'
OP_ID = f'op-promote-r{RUN_ID}-a{ATTEMPT}'
SHA = 'b' * 40
CONFIG_SHA256 = 'c' * 64
WINDOW = 'dev-v2-health-collect'
READBACK_WINDOW = 'dev-v2-hold-r46795777125'
READBACK_STEP = 'Read the DEV registry gate under OIDC'
PLAN_OR_REGISTRY = ("${{ inputs.mode == 'registry-readback' && 'Read the DEV registry gate under OIDC' || "
                    "'Read 1 of 3 - plan (the CLI in-process, under the guard)' }}")
TOKEN = 'aaa.bbb.ccc'

REPORT = 'Report the health of DEV (hosted)'
READS = {'plan': PLAN_OR_REGISTRY,
         'inspect': 'Read 2 of 3 - reconcile --mode inspect (the CLI in-process, under the guard)',
         'catalog': 'Read 3 of 3 - the catalog through the ports (under the guard)'}
LABELS = {'plan': 'h1-plan', 'inspect': 'h2-inspect', 'catalog': 'h3-catalog'}
STEP_NAMES = (
    'Record the start of the run', 'Check the dispatch inputs', 'Check out the authorized commit',
    'Confirm the checked-out commit', 'Set up Python', 'Extract the shared steps of promote-dev.yml',
    'Install the pinned CLI (shared with promote-dev)', 'Read back the CLI identity (shared with promote-dev)',
    'Install the pinned AWS SDK (shared with promote-dev)',
    'Prepare the configuration, the profiles and the helpers (shared with promote-dev)',
    *READS.values(), 'Verdict', REPORT, 'Sanitize the reports', 'Upload the sanitized reports (retention RD-09)')
INPUTS = ('sha', 'window', 'config_sha256')
TRIGGERS = ('schedule', 'push', 'pull_request', 'workflow_run')


def _step(name):
    found = [step for step in STEPS if step['name'] == name]
    if len(found) != 1:
        raise AssertionError(f'expected one step named {name!r}, found {len(found)}')
    return found[0]


def _inspect_step(name):
    return [step for step in inspect_dev.STEPS if step['name'] == name][0]


def _all_run_text():
    return '\n'.join(step.get('run', '') for step in STEPS)


# --- the checks of test (3) and test (5), with their counter-proofs -------------------------------

def trigger_problems(text):
    """Only a manual dispatch starts the job: the triggers of the text and of the document."""
    problems = [f'trigger {name} in the text' for name in
                re.findall(r'(?m)^\s*(schedule|push|pull_request|pull_request_target|workflow_run|repository_dispatch|cron):', text)]
    try:
        document = load(text)
    except ValueError:
        return problems + ['the workflow cannot be read']
    if list(document['on']) != ['workflow_dispatch']:
        problems.append(f'triggers {sorted(document["on"])}')
    return problems


def group_problems(text):
    """The literal group of the DEV destination, never cancelled, and no read of the Actions API."""
    document = load(text)
    job = document['jobs']['health-collect-dev']
    problems = []
    if job.get('concurrency') != {'group': GROUP, 'cancel-in-progress': False}:
        problems.append(f'concurrency {job.get("concurrency")}')
    if document.get('permissions') != {'contents': 'read'}:
        problems.append(f'workflow permissions {document.get("permissions")}')
    # #49 (#36/7429750151): the one change of permission is actions: read, for the report step.
    if job.get('permissions') != {'contents': 'read', 'id-token': 'write', 'actions': 'read'}:
        problems.append(f'job permissions {job.get("permissions")}')
    if re.findall(r'(?m)^\s*actions:\s*(\w+)', text) != ['read']:
        problems.append('actions permission in the text')
    if re.search(r'(?m)^\s*(issues|pull-requests|checks|statuses|deployments|packages|security-events):', text):
        problems.append('a write-capable permission in the text')
    return problems


class StructureTests(unittest.TestCase):
    def test_only_a_manual_dispatch_triggers_it(self):
        self.assertEqual(trigger_problems(TEXT), [])
        self.assertEqual(list(DOC['on']), ['workflow_dispatch'])

    def test_each_other_trigger_is_refused(self):
        # Counter-proof of test (3): schedule, push, pull_request and workflow_run, each injected.
        injected = {'schedule': "  schedule:\n    - cron: '0 6 * * *'\n", 'push': '  push:\n    branches: [develop]\n',
                    'pull_request': '  pull_request:\n    branches: [develop]\n',
                    'workflow_run': '  workflow_run:\n    workflows: [Promote DEV]\n    types: [completed]\n'}
        self.assertEqual(sorted(injected), sorted(TRIGGERS))
        for name, block in injected.items():
            with self.subTest(trigger=name):
                text = TEXT.replace('on:\n  workflow_dispatch:\n', f'on:\n{block}  workflow_dispatch:\n', 1)
                self.assertNotEqual(text, TEXT)
                self.assertTrue(any(name in problem for problem in trigger_problems(text)))

    def test_every_input_is_required_with_an_empty_default_that_fails(self):
        inputs = DOC['on']['workflow_dispatch']['inputs']
        self.assertEqual(tuple(inputs), INPUTS + ('mode',))
        for name in INPUTS:
            spec = inputs[name]
            with self.subTest(input=name):
                self.assertEqual((spec['required'], spec['type'], spec['default']), (True, 'string', ''))
        mode = inputs['mode']
        self.assertEqual((mode['required'], mode['type'], mode['default']), (False, 'string', 'health'))

    def test_the_readback_and_normal_collection_are_separate(self):
        first = _step(PLAN_OR_REGISTRY)
        self.assertNotIn('if', first)
        self.assertIn(f"inputs.mode == 'registry-readback' && '{READBACK_STEP}'", first['name'])
        for name in (READS['inspect'], READS['catalog'], 'Verdict'):
            self.assertEqual(_step(name)['if'], "inputs.mode != 'registry-readback'")
        self.assertIn("format('DEV registry readback {0}', inputs.window)", DOC['run-name'])

    def test_the_group_of_the_writers_never_cancelled_and_only_the_actions_read_permission(self):
        self.assertEqual(group_problems(TEXT), [])
        self.assertEqual(list(DOC['jobs']), ['health-collect-dev'])
        promote = load((ROOT / '.github' / 'workflows' / 'promote-dev.yml').read_text(encoding='utf-8'))
        self.assertEqual(promote['jobs']['promote-dev']['concurrency']['group'], GROUP)
        # Counter-proofs of test (5): another group, a cancellation, a read of the Actions API.
        for name, (old, new) in {
                'group': ('      group: factory-v2-destination-DEV\n', '      group: factory-v2-health\n'),
                'cancel': ('      cancel-in-progress: false\n', '      cancel-in-progress: true\n'),
                'actions write': ('      actions: read\n', '      actions: write\n'),
                'issues': ('      actions: read\n', '      actions: read\n      issues: write\n'),
                'no actions read': ('      actions: read\n', '')}.items():
            with self.subTest(change=name):
                self.assertEqual(TEXT.count(old), 1)
                self.assertNotEqual(group_problems(TEXT.replace(old, new)), [])

    def test_the_steps_are_exactly_the_collection_steps(self):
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
        self.assertEqual(check['env']['AUTHORIZED_WORKFLOW'], '.github/workflows/health-collect-dev.yml')
        for line in ('[ "$GITHUB_EVENT_NAME" = workflow_dispatch ] || fail',
                     '[ "$GITHUB_REPOSITORY" = "$AUTHORIZED_REPOSITORY" ]', '[ "$GITHUB_REF" = "$AUTHORIZED_REF" ]',
                     '[ "$workflow_path" = "$AUTHORIZED_WORKFLOW" ]', '[ "$DISPATCH_SHA" = "$GITHUB_SHA" ]'):
            with self.subTest(line=line):
                self.assertIn(line, check['run'])
        first_token = min(index for index, step in enumerate(STEPS) if 'oidc_token.py' in step.get('run', ''))
        self.assertLess(STEPS.index(check), first_token)
        self.assertLess(STEPS.index(check), STEPS.index(_step('Check out the authorized commit')))

    def test_no_text_claims_a_barrier_of_iam(self):
        # Test (4): the checks of the emitter are the workflow's, the trust of the role keeps any branch
        # (CL-09 §3.4, §10.6), and the identity can write: the text says so and claims nothing else.
        self.assertIn('That role can write', TEXT)
        self.assertIn('not a barrier of IAM', _step('Check the dispatch inputs')['run'])
        self.assertNotRegex(TEXT, r'(?i)read[- ]only (role|identity|credential)|role is read[- ]only|ReadOnlyAccess'
                                  r'|somente[- ]leitura|only reads because of (IAM|its trust)')

    def test_the_identity_is_the_role_of_promote_dev(self):
        prepare = _step('Prepare the configuration, the profiles and the helpers (shared with promote-dev)')
        self.assertEqual(prepare['env'], {
            'FACTORY_V2_DEV_ACCOUNT': '${{ vars.FACTORY_V2_DEV_ACCOUNT }}',
            'FACTORY_V2_DEV_OPERATOR_ROLE_ARN': '${{ vars.FACTORY_V2_DEV_OPERATOR_ROLE_ARN }}',
            'FACTORY_V2_DEV_RECORDS_BUCKET': '${{ vars.FACTORY_V2_DEV_RECORDS_BUCKET }}'})
        self.assertNotRegex(TEXT, r'(?i)assume-role|AWS_ACCESS_KEY|AWS_SECRET|aws-actions/|--profile default|secrets\.')
        self.assertNotIn('environment:', TEXT)

    def test_only_the_sanitize_and_the_upload_run_always_and_nothing_fails_quietly(self):
        self.assertEqual([(step['name'], step['if']) for step in STEPS if 'always()' in step.get('if', '')],
                         [('Sanitize the reports', 'always()'),
                          ('Upload the sanitized reports (retention RD-09)', 'always()')])
        self.assertNotRegex(TEXT, r'continue-on-error|\|\|\s*true\b|set \+e')

    def test_the_upload_takes_only_the_sanitized_copy_with_its_declared_retention(self):
        upload = _step('Upload the sanitized reports (retention RD-09)')
        self.assertEqual(upload['with']['path'], '${{ runner.temp }}/factory-v2/public/')
        self.assertEqual(upload['with']['retention-days'], 90)
        self.assertEqual(upload['with']['name'],
                         'factory-v2-dev-health-collect-reports-r${{ github.run_id }}-a${{ github.run_attempt }}')
        policy = json.loads((ROOT / '.github' / 'artifact-retention.json').read_text(encoding='utf-8'))
        self.assertIn({'workflow': 'health-collect-dev.yml', 'name_prefix': 'factory-v2-dev-health-collect-reports-r',
                       'retention_days': 90, 'basis': 'RD-09'}, policy['artifacts'])


# --- test (6): no step writes ----------------------------------------------------------------------

# What no step may run: the CLI itself (the readings run it in-process, under the guard), a writer, a
# repair or a resume, a signature, the AWS CLI, another tool that writes.
FORBIDDEN = (
    r'distroless-factory', r'--mode\s+repair', r'--resume\b', r'(?m)^\s*aws\s', r'\baws\s+(s3|s3api|ecr|sts|iam)\b',
    r'\b(cosign|trivy|apko|crane|oras|docker|skopeo)\b\s',
    r'\b(put_object|delete_object|put_image|batch_delete_image|tag_resource|copy_object|upload_file|create_)',
    r'prefetch_candidate\.py', r'window_attestation\.py', r'check_report\.py', r'inspect_dev_checks\.py',
)
SUBCOMMANDS = re.compile(r'health_collect_sources\.py" ([a-z-]+)\b')
READ_ARGUMENTS = re.compile(r'\bread_args=\(([a-z-]+)\b')


def write_violations(text):
    found = [pattern for pattern in FORBIDDEN if re.search(pattern, text)]
    return found + [f'step {name}' for name in SUBCOMMANDS.findall(text) + READ_ARGUMENTS.findall(text)
                    if name not in ('plan', 'inspect', 'catalog', 'verdict', 'registry-readback')]


class NoWriteTests(unittest.TestCase):
    def test_no_step_runs_a_write(self):
        self.assertEqual(write_violations(_all_run_text()), [])

    def test_the_steps_run_the_three_readings_and_the_verdict_in_order(self):
        self.assertEqual(SUBCOMMANDS.findall(_all_run_text()), ['inspect', 'catalog', 'verdict'])
        self.assertEqual(READ_ARGUMENTS.findall(_step(PLAN_OR_REGISTRY)['run']), ['plan', 'registry-readback'])
        for reading, name in READS.items():
            if reading != 'plan':
                with self.subTest(reading=reading):
                    self.assertEqual(SUBCOMMANDS.findall(_step(name)['run']), [reading])

    def test_an_introduced_write_is_refused(self):
        run = _all_run_text()
        for injected in ('"$base/venv/bin/distroless-factory" promote --config x', '--mode repair', '--resume',
                         '"$base/venv/bin/python" -I "$base/bin/health_collect_sources.py" promote --config x',
                         'aws s3api put-object --bucket b', 'aws ecr put-image', 'cosign sign x', 'aws s3 cp a b',
                         'aws s3 rm s3://b/k', 's3.put_object(Bucket=b)', 'python3 pipeline/scripts/prefetch_candidate.py'):
            with self.subTest(injected=injected):
                self.assertNotEqual(write_violations(run + '\n' + injected + '\n'), [])

    def test_the_shared_steps_carry_no_write_either(self):
        # The extracted steps of promote-dev.yml install, read back and prepare: no CLI writer, no AWS.
        for name in inspect_dev.SHARED.values():
            with self.subTest(step=name):
                self.assertEqual(inspect_dev.write_violations(_promote_step(name)['run']), [])


# --- the shared steps -------------------------------------------------------------------------------

class SharedStepsTests(unittest.TestCase):
    OPENER = 'python3 -I - "$GITHUB_WORKSPACE/.github/workflows/promote-dev.yml" "$base/shared" <<\'PY\' | tee -a "$GITHUB_STEP_SUMMARY"\n'
    EXTRACT = inspect_dev._heredoc(_step('Extract the shared steps of promote-dev.yml')['run'], OPENER)

    def test_the_extraction_is_the_one_of_inspect_dev_byte_for_byte(self):
        self.assertEqual(_step('Extract the shared steps of promote-dev.yml')['run'],
                         _inspect_step('Extract the shared steps of promote-dev.yml')['run'])

    def test_each_extract_is_the_run_block_of_promote_dev_byte_for_byte(self):
        with tempfile.TemporaryDirectory() as scratch:
            out = Path(scratch) / 'shared'
            out.mkdir()
            done = subprocess.run([sys.executable, '-I', '-c', self.EXTRACT,
                                   str(ROOT / '.github' / 'workflows' / 'promote-dev.yml'), str(out)],
                                  capture_output=True, text=True)
            self.assertEqual(done.returncode, 0, done.stderr)
            files = {path.name: path.read_text(encoding='utf-8') for path in out.iterdir()}
        self.assertEqual(sorted(files), sorted(inspect_dev.SHARED))
        for file, name in inspect_dev.SHARED.items():
            with self.subTest(step=name):
                self.assertEqual(files[file], _promote_step(name)['run'])
                self.assertIn(hashlib.sha256(files[file].encode()).hexdigest(), done.stdout)

    def test_the_shared_steps_run_unchanged(self):
        for file in inspect_dev.SHARED:
            self.assertIn(f'bash --noprofile --norc -eo pipefail "$RUNNER_TEMP/factory-v2/shared/{file}"'
                          if file != 'prepare.sh' else 'bash --noprofile --norc -eo pipefail "$base/shared/prepare.sh"',
                          _all_run_text())

    def test_the_reading_profiles_change_only_the_token_file_and_the_session(self):
        prepare = _step('Prepare the configuration, the profiles and the helpers (shared with promote-dev)')['run']
        self.assertIn('labels=(h1-plan h2-inspect h3-catalog)', prepare)
        self.assertIn('labels=(h0-registry)', prepare)
        code = inspect_dev._heredoc(prepare, '"$base/identity/$label/aws-config" "$label" <<\'PY\'\n')
        source = ('[profile factory-v2-dev-operator]\nrole_arn = ROLE\n'
                  'web_identity_token_file = /tmp/base/identity/1-inspect/oidc-token\n'
                  'role_session_name = github-r1-a1-1-inspect\nregion = us-east-1\n')
        with tempfile.TemporaryDirectory() as scratch:
            src, dst = Path(scratch) / 'src', Path(scratch) / 'dst'
            src.write_text(source, encoding='utf-8')
            for label in (*LABELS.values(), 'h0-registry'):
                with self.subTest(label=label):
                    done = subprocess.run([sys.executable, '-I', '-c', code, str(src), str(dst), label],
                                          capture_output=True, text=True)
                    self.assertEqual(done.returncode, 0, done.stderr)
                    self.assertEqual(dst.read_text(encoding='utf-8'), source.replace('1-inspect/', f'{label}/').replace(
                        '-1-inspect\n', f'-{label}\n'))

    def test_the_guard_and_the_sources_are_installed_side_by_side(self):
        prepare = _step('Prepare the configuration, the profiles and the helpers (shared with promote-dev)')['run']
        for name in ('health_collect_guard.py', 'health_collect_sources.py', 'health_report_dev.py'):
            self.assertIn(f'install -m 0755 "$GITHUB_WORKSPACE/pipeline/scripts/{name}" "$base/bin/{name}"', prepare)


# --- the steps, run under bash with a stand-in of the sources and a local token endpoint ----------

class _TokenHandler(http.server.BaseHTTPRequestHandler):
    requests = 0

    def do_GET(self):
        type(self).requests += 1
        body = json.dumps({'value': TOKEN}).encode()
        self.send_response(200)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


STAND_IN = '''import json, os, re, sys
root = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', '..'))
config = os.environ.get('AWS_CONFIG_FILE')
token = None
if config:
    path = re.search(r'web_identity_token_file = (\\S+)', open(config, encoding='utf-8').read())[1]
    token = open(path, encoding='ascii').read() if os.path.exists(path) else None
with open(os.path.join(root, 'calls'), 'a', encoding='utf-8') as calls:
    calls.write(json.dumps({'argv': sys.argv[1:], 'env': dict(os.environ), 'token': token}) + '\\n')
step = sys.argv[1]
answer = os.path.join(root, 'answers', step + '.exit')
sys.exit(int(open(answer).read()) if os.path.exists(answer) else 0)
'''


class StepsRunTests(unittest.TestCase):
    """The run: blocks of the three readings and of the Verdict, under bash, with no network."""

    def setUp(self):
        self.scratch = tempfile.TemporaryDirectory()
        self.addCleanup(self.scratch.cleanup)
        root = Path(self.scratch.name)
        self.root, self.base = root, root / 'runner' / 'factory-v2'
        for path in ('bin', 'reports', 'run', 'venv/bin', 'config'):
            (self.base / path).mkdir(parents=True, exist_ok=True)
        for path in ('stubs', 'answers'):
            (root / path).mkdir()
        for label in (*LABELS.values(), 'h0-registry'):
            (self.base / 'identity' / label).mkdir(parents=True)
            (self.base / 'identity' / label / 'aws-config').write_text(
                '[profile factory-v2-dev-operator]\nrole_arn = ROLE\n'
                f'web_identity_token_file = {self.base}/identity/{label}/oidc-token\n'
                f'role_session_name = github-r{RUN_ID}-a{ATTEMPT}-{label}\nregion = us-east-1\n', encoding='utf-8')
        (self.base / 'bin' / 'oidc_token.py').write_text(OIDC_SOURCE, encoding='utf-8')
        (self.base / 'bin' / 'health_collect_sources.py').write_text(STAND_IN, encoding='utf-8')
        # Wrappers, not symlinks: a venv interpreter finds its site-packages only from its own path.
        for wrapper in (self.base / 'venv' / 'bin' / 'python', root / 'stubs' / 'python3'):
            wrapper.write_text(f'#!/bin/sh\nexec "{sys.executable}" "$@"\n', encoding='utf-8')
            wrapper.chmod(0o755)
        _TokenHandler.requests = 0
        self.server = http.server.HTTPServer(('127.0.0.1', 0), _TokenHandler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

    def run_step(self, name, token=True, **extra):
        environ = {'PATH': f'{self.root / "stubs"}:/usr/bin:/bin', 'RUNNER_TEMP': str(self.root / 'runner'),
                   'GITHUB_RUN_ID': RUN_ID, 'GITHUB_RUN_ATTEMPT': ATTEMPT, 'GITHUB_WORKSPACE': str(ROOT),
                   'GITHUB_STEP_SUMMARY': str(self.root / 'summary'), 'DISPATCH_SHA': SHA, 'DISPATCH_WINDOW': WINDOW,
                   'DISPATCH_CONFIG_SHA256': CONFIG_SHA256, 'FACTORY_PUBLIC_VERSION': '0.1.0.dev0',
                   'FACTORY_V2_DEV_ACCOUNT': '111122223333'}
        if token:
            environ.update({'ACTIONS_ID_TOKEN_REQUEST_URL': f'http://127.0.0.1:{self.server.server_port}/t?x=1',
                            'ACTIONS_ID_TOKEN_REQUEST_TOKEN': 'request-credential'})
        environ.update(extra)
        script = self.root / 'step.sh'
        script.write_text(_step(name)['run'], encoding='utf-8')
        return subprocess.run(['bash', '--noprofile', '--norc', '-eo', 'pipefail', str(script)], env=environ,
                              capture_output=True, text=True)

    def calls(self):
        path = self.root / 'calls'
        return [json.loads(line) for line in path.read_text(encoding='utf-8').splitlines()] if path.exists() else []

    def test_each_reading_runs_in_its_own_process_with_its_own_fresh_token_and_profile(self):
        for reading, name in READS.items():
            with self.subTest(reading=reading):
                done = self.run_step(name)
                self.assertEqual(done.returncode, 0, done.stdout[-600:] + done.stderr[-600:])
        calls = self.calls()
        self.assertEqual([call['argv'][0] for call in calls], ['plan', 'inspect', 'catalog'])
        self.assertEqual(_TokenHandler.requests, 3)   # one fresh token per reading, never shared
        for call, (reading, label) in zip(calls, LABELS.items()):
            with self.subTest(reading=reading):
                self.assertEqual(call['argv'], [reading, '--config', f'{self.base}/config/dev.toml', '--op-id', OP_ID,
                                                '--window', WINDOW, '--out', f'{self.base}/reports'])
                self.assertEqual(call['env']['AWS_CONFIG_FILE'], f'{self.base}/identity/{label}/aws-config')
                self.assertEqual(call['env']['AWS_SHARED_CREDENTIALS_FILE'], f'{self.base}/identity/{label}/no-credentials')
                self.assertEqual(call['token'], TOKEN)   # the token of this reading, present while it runs
                # env -i: no request credential, no runner variable and no identifier reach the reading.
                self.assertFalse([key for key in call['env'] if key.startswith(('ACTIONS_', 'GITHUB_', 'FACTORY_'))])
                self.assertFalse([key for key in call['env'] if key.startswith('AWS_')
                                  and key not in ('AWS_CONFIG_FILE', 'AWS_SHARED_CREDENTIALS_FILE')])
                # Test (8): no credential and no token on the command line.
                self.assertFalse([argument for argument in call['argv'] if TOKEN in argument or 'request-credential' in argument])
        self.assertEqual(list(self.base.glob('identity/*/oidc-token')), [])

    def test_a_reading_that_does_not_complete_fails_its_step_and_leaves_no_token(self):
        for reading, name in READS.items():
            with self.subTest(reading=reading):
                (self.root / 'answers' / f'{reading}.exit').write_text('1', encoding='ascii')
                self.assertNotEqual(self.run_step(name).returncode, 0)
                self.assertEqual(list(self.base.glob('identity/*/oidc-token')), [])

    def test_an_unavailable_token_stops_before_the_reading(self):
        done = self.run_step(READS['plan'], token=False)
        self.assertNotEqual(done.returncode, 0)
        self.assertEqual(self.calls(), [])
        self.assertIn('the OIDC token request failed', done.stdout + done.stderr)

    def test_the_registry_step_uses_a_fresh_guarded_profile_and_only_the_admitted_read(self):
        done = self.run_step(PLAN_OR_REGISTRY, DISPATCH_MODE='registry-readback', DISPATCH_WINDOW=READBACK_WINDOW)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertEqual(len(self.calls()), 1)
        call = self.calls()[0]
        self.assertEqual(call['argv'], ['registry-readback', '--sha', SHA, '--config', f'{self.base}/config/dev.toml',
                                        '--op-id', OP_ID, '--window', READBACK_WINDOW,
                                        '--out', f'{self.base}/reports'])
        self.assertEqual(call['env']['AWS_CONFIG_FILE'], f'{self.base}/identity/h0-registry/aws-config')
        self.assertEqual(call['token'], TOKEN)
        self.assertEqual(_TokenHandler.requests, 1)
        self.assertEqual(list(self.base.glob('identity/*/oidc-token')), [])

    def test_the_verdict_has_no_token_and_no_profile_and_fails_with_the_collection(self):
        done = self.run_step('Verdict')
        self.assertEqual(done.returncode, 0, done.stderr[-600:])
        call = self.calls()[-1]
        self.assertEqual(call['argv'], ['verdict', '--op-id', OP_ID, '--window', WINDOW, '--out', f'{self.base}/reports'])
        self.assertFalse([key for key in call['env'] if key.startswith(('AWS_', 'ACTIONS_', 'GITHUB_'))])
        self.assertEqual(_TokenHandler.requests, 0)
        self.assertNotIn('oidc_token.py', _step('Verdict')['run'])
        (self.root / 'answers' / 'verdict.exit').write_text('1', encoding='ascii')
        self.assertNotEqual(self.run_step('Verdict').returncode, 0)


STAND_IN_REPORT = '''import json, os, sys
root = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', '..'))
with open(os.path.join(root, 'report-calls'), 'a', encoding='utf-8') as calls:
    calls.write(json.dumps({'argv': sys.argv[1:], 'env': sorted(os.environ), 'stdin': sys.stdin.read()}) + '\\n')
answer = os.path.join(root, 'answers', 'report.exit')
print('{"state": "STAND-IN"}')
sys.exit(int(open(answer).read()) if os.path.exists(answer) else 0)
'''


class ReportStepTests(unittest.TestCase):
    """#49: the step that composes the files of the readings into the health report, under bash, with a stand-in
    of the script. What the script does with the files is covered by build_tests/test_health_report_dev.py."""

    def setUp(self):
        self.scratch = tempfile.TemporaryDirectory()
        self.addCleanup(self.scratch.cleanup)
        self.root = Path(self.scratch.name)
        self.base = self.root / 'runner' / 'factory-v2'
        for path in ('bin', 'run', 'venv/bin', 'reports'):
            (self.base / path).mkdir(parents=True)
        (self.root / 'answers').mkdir()
        (self.base / 'bin' / 'health_report_dev.py').write_text(STAND_IN_REPORT, encoding='utf-8')
        wrapper = self.base / 'venv' / 'bin' / 'python'
        wrapper.write_text(f'#!/bin/sh\nexec "{sys.executable}" "$@"\n', encoding='utf-8')
        wrapper.chmod(0o755)

    def run_step(self, **extra):
        environ = {'PATH': '/usr/bin:/bin', 'RUNNER_TEMP': str(self.root / 'runner'), 'GITHUB_RUN_ID': RUN_ID,
                   'GITHUB_RUN_ATTEMPT': ATTEMPT, 'GITHUB_WORKSPACE': str(ROOT), 'GH_TOKEN': 'github-token-value',
                   'GITHUB_REPOSITORY': 'alric-corp/alric-containers-image-base-v2',
                   'GITHUB_STEP_SUMMARY': str(self.root / 'summary'), 'DISPATCH_WINDOW': WINDOW,
                   'DISPATCH_CONFIG_SHA256': CONFIG_SHA256, 'ACTIONS_ID_TOKEN_REQUEST_TOKEN': 'request-credential',
                   'AWS_CONFIG_FILE': '/nowhere'}
        environ.update(extra)
        script = self.root / 'step.sh'
        script.write_text(_step(REPORT)['run'], encoding='utf-8')
        return subprocess.run(['bash', '--noprofile', '--norc', '-eo', 'pipefail', str(script)], env=environ,
                              capture_output=True, text=True)

    def calls(self):
        path = self.root / 'report-calls'
        return [json.loads(line) for line in path.read_text(encoding='utf-8').splitlines()] if path.exists() else []

    def test_the_step_follows_the_verdict_and_never_runs_for_the_registry_readback_or_a_cancelled_job(self):
        names = [step['name'] for step in STEPS]
        self.assertEqual(names.index(REPORT), names.index('Verdict') + 1)
        self.assertEqual(names.index('Sanitize the reports'), names.index(REPORT) + 1)
        self.assertEqual(_step(REPORT)['if'], "${{ !cancelled() && inputs.mode != 'registry-readback' }}")
        self.assertNotIn('always()', _step(REPORT)['if'])

    def test_the_only_credential_of_the_step_is_the_github_token_and_it_goes_by_stdin(self):
        step = _step(REPORT)
        self.assertEqual(step['env'], {'GH_TOKEN': '${{ github.token }}'})
        self.assertEqual(step['run'].count('$GH_TOKEN'), 1)
        self.assertIn('printf \'%s\' "$GH_TOKEN" | env -i PATH=/usr/bin:/bin', step['run'])
        self.assertNotRegex(step['run'], r'oidc|aws-config|AWS_|--token|secrets\.')
        # No other step receives the token.
        self.assertEqual([other['name'] for other in STEPS if 'github.token' in str(other.get('env', ''))], [REPORT])

    def test_the_script_gets_the_arguments_of_the_window_and_only_the_token_on_its_standard_input(self):
        done = self.run_step()
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        (call,) = self.calls()
        self.assertEqual(call['argv'], [
            '--reports', f'{self.base}/reports', '--contract-source', 'reference', '--op-id', OP_ID, '--window', WINDOW, '--config-sha256', CONFIG_SHA256,
            '--repository', 'alric-corp/alric-containers-image-base-v2'])
        self.assertEqual(call['stdin'], 'github-token-value')
        self.assertFalse([name for name in call['env'] if name.startswith(('ACTIONS_', 'GITHUB_', 'GH_', 'AWS_'))])
        self.assertFalse([argument for argument in call['argv'] if 'github-token-value' in argument])
        self.assertNotIn('tests/', _step(REPORT)['run'])   # a privileged workflow reads protected paths only

    def test_a_state_is_a_result_of_the_step_and_never_fails_the_job_but_a_refusal_does(self):
        for code, ends in (('0', 0), ('1', 0), ('2', 0), ('3', 1), ('70', 1)):
            with self.subTest(code=code):
                (self.root / 'answers' / 'report.exit').write_text(code, encoding='ascii')
                done = self.run_step()
                self.assertEqual(done.returncode, ends, done.stdout + done.stderr)
                summary = (self.root / 'summary').read_text(encoding='utf-8')
                self.assertIn(f'health report step exit code {code} ', summary)

    def test_an_unprepared_job_is_not_a_second_failure(self):
        (self.base / 'bin' / 'health_report_dev.py').unlink()
        done = self.run_step()
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertEqual(self.calls(), [])

    def test_the_step_keeps_the_job_free_of_quiet_failures(self):
        self.assertNotRegex(_step(REPORT)['run'], r'continue-on-error|\|\|\s*true\b|set \+e')
        self.assertNotIn('continue-on-error', _step(REPORT))


class InputsStepTests(unittest.TestCase):
    """The step "Check the dispatch inputs", under bash, on the runner context and the inputs."""

    GOOD = {'GITHUB_EVENT_NAME': 'workflow_dispatch', 'GITHUB_REPOSITORY': 'alric-corp/alric-containers-image-base-v2',
            'GITHUB_REF': 'refs/heads/develop', 'GITHUB_SHA': SHA, 'GITHUB_RUN_ID': RUN_ID, 'GITHUB_RUN_ATTEMPT': ATTEMPT,
            'GITHUB_WORKFLOW_REF': 'alric-corp/alric-containers-image-base-v2/.github/workflows/health-collect-dev.yml@refs/heads/develop',
            'AUTHORIZED_REPOSITORY': 'alric-corp/alric-containers-image-base-v2', 'AUTHORIZED_REF': 'refs/heads/develop',
            'AUTHORIZED_WORKFLOW': '.github/workflows/health-collect-dev.yml', 'DISPATCH_SHA': SHA,
            'DISPATCH_WINDOW': WINDOW, 'DISPATCH_CONFIG_SHA256': CONFIG_SHA256, 'PATH': '/usr/bin:/bin'}

    def run_inputs(self, **changes):
        return subprocess.run(['bash', '--noprofile', '--norc', '-eo', 'pipefail', '-c',
                               _step('Check the dispatch inputs')['run']], env={**self.GOOD, **changes},
                              capture_output=True, text=True)

    def test_the_inputs_of_a_collection_are_accepted(self):
        done = self.run_inputs()
        self.assertEqual(done.returncode, 0, done.stdout)
        self.assertIn('inputs accepted', done.stdout)

    def test_registry_readback_requires_the_exact_window_and_first_attempt(self):
        inputs = {'DISPATCH_MODE': 'registry-readback', 'DISPATCH_WINDOW': READBACK_WINDOW}
        self.assertEqual(self.run_inputs(**inputs).returncode, 0)
        self.assertNotEqual(self.run_inputs(**dict(inputs, DISPATCH_WINDOW=WINDOW)).returncode, 0)
        self.assertNotEqual(self.run_inputs(**dict(inputs, GITHUB_RUN_ATTEMPT='2')).returncode, 0)
        self.assertNotEqual(self.run_inputs(DISPATCH_MODE='unknown').returncode, 0)

    def test_every_other_emitter_or_input_is_refused_without_repeating_it(self):
        cases = {**{f'event {name}': dict(GITHUB_EVENT_NAME=name) for name in TRIGGERS},
                 'repository': dict(GITHUB_REPOSITORY='other/fork-x9'), 'branch': dict(GITHUB_REF='refs/heads/feature-x9'),
                 'workflow': dict(GITHUB_WORKFLOW_REF='alric-corp/alric-containers-image-base-v2/.github/workflows/inspect-dev.yml@refs/heads/develop'),
                 'sha not the head': dict(DISPATCH_SHA='a' * 40), 'sha short': dict(DISPATCH_SHA='b' * 39, GITHUB_SHA='b' * 39),
                 'empty sha': dict(DISPATCH_SHA=''), 'window': dict(DISPATCH_WINDOW='X9-window'),
                 'empty window': dict(DISPATCH_WINDOW=''), 'config': dict(DISPATCH_CONFIG_SHA256='c' * 63),
                 'empty config': dict(DISPATCH_CONFIG_SHA256='')}
        for name, change in cases.items():
            with self.subTest(case=name):
                done = self.run_inputs(**change)
                self.assertNotEqual(done.returncode, 0)
                self.assertNotIn('inputs accepted', done.stdout)
                for value in change.values():
                    if 'x9' in value.lower():
                        self.assertNotIn(value, done.stdout + done.stderr)


class SanitizeTests(unittest.TestCase):
    CODE = inspect_dev._heredoc(_step('Sanitize the reports')['run'], 'python3 -I - "$base/reports" "$base/public" <<\'PY\'\n')

    def test_the_sanitize_step_is_the_one_of_inspect_dev(self):
        self.assertEqual(_step('Sanitize the reports')['run'], _inspect_step('Sanitize the reports')['run'])
        self.assertEqual(_step('Sanitize the reports')['env'], _inspect_step('Sanitize the reports')['env'])

    def test_the_identifiers_never_reach_the_published_copy(self):
        account, bucket = '111122223333', 'factory-records-bucket'
        role_arn = f'arn:aws:iam::{account}:role/factory-operator'
        digest = 'sha256:' + 'e' * 64
        with tempfile.TemporaryDirectory() as scratch:
            source, target = Path(scratch) / 'reports', Path(scratch) / 'public'
            source.mkdir()
            target.mkdir()
            (source / 'plan.json').write_text(json.dumps({
                'caller_arn': f'arn:aws:sts::{account}:assumed-role/factory-operator/github-r1-a1-h1-plan',
                'role_arn': role_arn, 'bucket': bucket, 'user_id': 'AROAEXAMPLEEXAMPLE12:github', 'digest': digest}),
                encoding='utf-8')
            (source / 'plan.stderr.txt').write_text(f'error at s3://{bucket}/v2 for {account}\n', encoding='utf-8')
            (source / 'collection.json').write_text(json.dumps({'complete': True, 'problems': []}), encoding='utf-8')
            environ = {'FACTORY_V2_DEV_ACCOUNT': account, 'FACTORY_V2_DEV_OPERATOR_ROLE_ARN': role_arn,
                       'FACTORY_V2_DEV_RECORDS_BUCKET': bucket, 'PATH': '/usr/bin:/bin'}
            done = subprocess.run([sys.executable, '-I', '-c', self.CODE, str(source), str(target)], env=environ,
                                  capture_output=True, text=True)
            self.assertEqual(done.returncode, 0, done.stderr)
            self.assertEqual(sorted(path.name for path in target.iterdir()),
                             ['collection.json', 'plan.json', 'plan.stderr.txt'])
            published = ''.join(path.read_text(encoding='utf-8') for path in target.iterdir())
            for secret in (account, bucket, 'factory-operator', 'arn:aws', 'AROA'):
                self.assertNotIn(secret, published)
            self.assertIn(digest, published)
            json.loads((target / 'plan.json').read_text(encoding='utf-8'))
            for path in list(target.iterdir()):
                path.unlink()
            done = subprocess.run([sys.executable, '-I', '-c', self.CODE, str(source), str(target)],
                                  env={'PATH': '/usr/bin:/bin'}, capture_output=True, text=True)
            self.assertNotEqual(done.returncode, 0)
            self.assertIn('the identifiers to remove are not known', done.stderr)
            self.assertEqual(list(target.iterdir()), [])


if __name__ == '__main__':
    unittest.main()
