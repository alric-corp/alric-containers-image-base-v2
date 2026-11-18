"""#186: closed manual observer workflow and its actual shell/module boundary.

Shared install/OIDC/sanitization mechanisms stay those of the existing workflows.
Shell stand-ins measure parsing, arguments, provenance, failure and token cleanup;
they do not prove AWS access. The real-module test requires the composed source
tree and a normally installed CLI, and refuses before any live source is opened.
No network, real credential, workflow dispatch or AWS operation runs here.
"""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from tests.contracts.test_promote_dev_workflow import PINS, load

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / '.github/workflows/cycle-observe-dev.yml'
TEXT = WORKFLOW.read_text(encoding='utf-8')
DOC = load(TEXT)
JOB = DOC['jobs']['cycle-observe-dev']
STEPS = JOB['steps']
REFERENCE = load((ROOT / '.github/workflows/independent-read-dev.yml').read_text(encoding='utf-8'))
SHARED = {s['name']: s for s in REFERENCE['jobs']['independent-read-dev']['steps']}
INPUTS = ('sha', 'window', 'config_sha256', 'release', 'source_sha', 'units')
NAMES = (
    'Check the dispatch inputs', 'Check out the authorized commit', 'Confirm the checked-out commit',
    'Set up Python', 'Extract the shared steps of promote-dev.yml',
    'Install the pinned CLI (shared with promote-dev)', 'Read back the CLI identity (shared with promote-dev)',
    'Install the pinned AWS SDK (shared with promote-dev)',
    'Prepare the configuration, the profiles and the helpers (shared with promote-dev)',
    'Observe the DEV cycle with the pipeline role', 'Sanitize the reports',
    'Upload the sanitized reports (retention RD-09)')
FILES = ('cycle-observation.json', 'observer.stdout.txt', 'observer.stderr.txt', 'observer.exit', 'observer.check')
CUSTOM_BLOCKS = {
    NAMES[2]: 'ef130f3f2593dab7583e40575ea287ca4ce775b1f0f2e63071a7e06cfdf50fcc',
    NAMES[0]: '5f744663357f963b2639984ab3398b0744a07e6ee1dcfe50f0831d03d6176af1',
    NAMES[8]: '42025d29b927e4a597f4aa96542a71756a71588638302182145d6587cfac2482',
    NAMES[9]: '366991c999a283b769ade70d78977696bb3d37b2d2a59f92c3c330f61106aba5',
    NAMES[10]: 'e24c0b851a3434a7c94bae7d27410ce59c4f7decaa519dd2fe68788824e434a7',
}
VARIABLES = {key: '${{ vars.' + key + ' }}' for key in (
    'FACTORY_V2_DEV_ACCOUNT', 'FACTORY_V2_DEV_OPERATOR_ROLE_ARN', 'FACTORY_V2_DEV_RECORDS_BUCKET')}


def step(name):
    return next(s for s in STEPS if s['name'] == name)


def workflow_problems(text):
    try:
        doc = load(text)
    except (ValueError, KeyError):
        return ['unreadable workflow']
    problems = []
    if set(doc) != {'name', 'run-name', 'on', 'permissions', 'defaults', 'jobs'}:
        problems.append('unexpected workflow capability')
    if list(doc.get('on', {})) != ['workflow_dispatch']:
        problems.append('manual trigger required')
    if doc.get('permissions') != {'contents': 'read'} or list(doc.get('jobs', {})) != ['cycle-observe-dev']:
        return problems + ['one declared observer job and workflow read permission required']
    job = doc['jobs']['cycle-observe-dev']
    if set(job) != {'name', 'runs-on', 'timeout-minutes', 'permissions', 'concurrency', 'env', 'steps'}:
        problems.append('unexpected job capability')
    if job.get('permissions') != {'contents': 'read', 'actions': 'read', 'id-token': 'write'}:
        problems.append('minimum contents/actions read and OIDC permissions required')
    if job.get('concurrency') != {'group': 'factory-v2-destination-DEV', 'cancel-in-progress': False}:
        problems.append('managed destination group required; not an AWS lock')
    expected_env = {f'DISPATCH_{key.upper()}': '${{ inputs.' + key + ' }}' for key in ('sha', 'window', 'config_sha256')}
    expected_env.update({f'READ_{key.upper()}': '${{ inputs.' + key + ' }}' for key in ('release', 'source_sha', 'units')})
    expected_env['FACTORY_PUBLIC_VERSION'] = '0.1.0.dev0'
    if job.get('env') != expected_env or doc.get('defaults') != {'run': {'shell': 'bash'}}:
        problems.append('only declared inputs and bash shell admitted')
    steps = job.get('steps', [])
    if tuple(s.get('name') for s in steps) != NAMES:
        problems.append('step outside closed observe/evidence list')
    for s in steps:
        name = s.get('name')
        if name in CUSTOM_BLOCKS:
            if hashlib.sha256(s.get('run', '').encode()).hexdigest() != CUSTOM_BLOCKS[name]:
                problems.append('shell program outside closed list: ' + name)
            env = (None if name == NAMES[2] else
                   {'GITHUB_WORKFLOW_REF': '${{ github.workflow_ref }}',
                    'GITHUB_WORKFLOW_SHA': '${{ github.workflow_sha }}'} if name == NAMES[0] else
                   {'GITHUB_TOKEN': '${{ github.token }}'} if name == NAMES[9] else VARIABLES)
            keys = {'name', 'timeout-minutes', 'run'} | ({'env'} if env is not None else set())
            keys |= {'if'} if name == NAMES[10] else set()
            if set(s) != keys or s.get('env') != env or s.get('if') != ('always()' if name == NAMES[10] else None):
                problems.append('custom step environment/control changed: ' + name)
        elif name in SHARED and name != NAMES[-1]:
            if s != SHARED[name]:
                problems.append('shared block changed: ' + name)
        elif name == NAMES[-1]:
            expected = dict(SHARED[name])
            expected['with'] = dict(name='factory-v2-dev-cycle-observe-reports-r${{ github.run_id }}-a${{ github.run_attempt }}',
                path=''.join('${{ runner.temp }}/factory-v2/public/' + file + '\n' for file in (*FILES, 'manifest.json')),
                **{'if-no-files-found': 'error', 'include-hidden-files': False, 'retention-days': 90})
            if s != expected:
                problems.append('only the closed sanitized evidence list and RD-09 admitted')
        if 'uses' in s:
            action, _, revision = s['uses'].partition('@')
            if PINS.get(action) != revision:
                problems.append('action outside pinned list')
    return problems


class WorkflowTests(unittest.TestCase):
    def test_closed_manual_workflow_permissions_origin_and_artifact(self):
        self.assertEqual(workflow_problems(TEXT), [])
        self.assertEqual(tuple(DOC['on']['workflow_dispatch']['inputs']), INPUTS)
        for spec in DOC['on']['workflow_dispatch']['inputs'].values():
            self.assertEqual(spec, dict(description=spec['description'], required=True, type='string', default=''))
        self.assertEqual(JOB['runs-on'], 'ubuntu-24.04')
        self.assertGreaterEqual(JOB['timeout-minutes'], sum(s['timeout-minutes'] for s in STEPS))
        self.assertIn('CAN WRITE', TEXT)
        self.assertIn('NOT IAM read-only', TEXT)
        self.assertIn('NOT an AWS lock', TEXT)
        self.assertIn('prior clients', TEXT)
        self.assertIn('Complete/coherent collection does not mean', TEXT)
        self.assertNotIn('--proposal-file', TEXT)
        self.assertNotIn('--profile', TEXT)
        self.assertNotRegex(TEXT, r'\b(?:python3-13|nodejs22|go1-26)\b')

    def test_shared_install_is_from_the_same_checkout_and_hashlocked(self):
        for name in (NAMES[1], *NAMES[3:8]):
            with self.subTest(name=name):
                self.assertEqual(step(name), SHARED[name])
        promote = load((ROOT / '.github/workflows/promote-dev.yml').read_text())['jobs']['promote-dev']['steps']
        scripts = {s['name']: s.get('run', '') for s in promote}
        for name, lock in (('Install the pinned CLI (KI-16, slice 2)', 'build-tooling.txt'),
                           ('Install the pinned AWS SDK into the CLI venv', 'aws-sdk.txt')):
            with self.subTest(name=name):
                body = scripts[name]
                for required in ('--require-hashes', '--only-binary :all:', '--no-deps', 'pipeline/requirements/' + lock):
                    self.assertIn(required, body)
        self.assertTrue(step(NAMES[10])['run'].startswith(SHARED[NAMES[10]]['run']))

    def test_new_trigger_action_command_permissions_or_upload_path_fails_closed(self):
        mutants = (
            TEXT.replace('on:\n', 'on:\n  push:\n', 1),
            TEXT.replace('  workflow_dispatch:\n', "  schedule:\n    - cron: '0 6 * * *'\n  workflow_dispatch:\n"),
            TEXT.replace('    steps:\n', '    steps:\n      - name: Unexpected\n        run: aws s3 cp x s3://synthetic/x\n'),
            TEXT.replace('          set -euo pipefail\n', '          aws ecr put-image x\n          set -euo pipefail\n', 1),
            TEXT.replace('--identity role', '--identity local'),
            TEXT.replace('id-token: write', 'id-token: read'),
            TEXT.replace('cancel-in-progress: false', 'cancel-in-progress: true'),
            TEXT.replace('actions/setup-python@', 'unknown/action@'),
            TEXT.replace('public/observer.stderr.txt\n', 'identity/1-inspect/oidc-token\n'),
            TEXT.replace('--observer-sha "$GITHUB_SHA"', '--observer-sha "$READ_SOURCE_SHA"'),
            TEXT.replace('          install -m 0755 "$GITHUB_WORKSPACE/pipeline/scripts/independent_read_dev.py"',
                         '          echo skip "$GITHUB_WORKSPACE/pipeline/scripts/independent_read_dev.py"'),
        )
        for mutant in mutants:
            with self.subTest(sha256=hashlib.sha256(mutant.encode()).hexdigest()):
                self.assertNotEqual(mutant, TEXT)
                self.assertTrue(workflow_problems(mutant))


class InputsTests(unittest.TestCase):
    GOOD = dict(GITHUB_EVENT_NAME='workflow_dispatch', GITHUB_REPOSITORY='alric-corp/alric-containers-image-base-v2',
                GITHUB_REF='refs/heads/develop', GITHUB_SHA='c' * 40, GITHUB_WORKFLOW_SHA='c' * 40,
                GITHUB_RUN_ID='300', GITHUB_RUN_ATTEMPT='2',
                GITHUB_WORKFLOW_REF='alric-corp/alric-containers-image-base-v2/.github/workflows/cycle-observe-dev.yml@refs/heads/develop',
                DISPATCH_SHA='c' * 40, DISPATCH_WINDOW='synthetic-window', DISPATCH_CONFIG_SHA256='d' * 64,
                READ_RELEASE='r100-a1', READ_SOURCE_SHA='a' * 40, READ_UNITS='go1-26 python3-14', PATH='/usr/bin:/bin')

    def run_inputs(self, **changes):
        return subprocess.run(['bash', '--noprofile', '--norc', '-eo', 'pipefail', '-c', step(NAMES[0])['run']],
                              env={**self.GOOD, **changes}, capture_output=True, text=True, timeout=30)

    def test_valid_single_and_multiple_unit_forms_with_distinct_source_and_observer(self):
        self.assertEqual(self.run_inputs().returncode, 0)
        self.assertEqual(self.run_inputs(READ_UNITS='python3-14').returncode, 0)

    def test_wrong_emitter_sha_attempt_or_inputs_fail_before_checkout_and_token(self):
        for change in (dict(GITHUB_EVENT_NAME='push'), dict(GITHUB_REF='refs/heads/other'),
                       dict(GITHUB_REPOSITORY='synthetic/other'), dict(GITHUB_WORKFLOW_REF='synthetic/workflow'),
                       dict(DISPATCH_SHA='b' * 40), dict(GITHUB_WORKFLOW_SHA='b' * 40), dict(DISPATCH_SHA='bad'),
                       dict(GITHUB_RUN_ID='0'), dict(GITHUB_RUN_ATTEMPT='0'), dict(GITHUB_RUN_ATTEMPT='2;true'),
                       dict(DISPATCH_WINDOW='../bad'), dict(DISPATCH_CONFIG_SHA256='bad'),
                       dict(READ_RELEASE='r0-a1'), dict(READ_SOURCE_SHA='bad'), dict(READ_UNITS=''),
                       dict(READ_UNITS='unit; exit 0')):
            with self.subTest(change=change):
                done = self.run_inputs(**change)
                self.assertNotEqual(done.returncode, 0, done.stdout + done.stderr)


class CheckoutTests(unittest.TestCase):
    """Real, isolated Git state; query failures never admit the following step."""

    def setUp(self):
        holder = tempfile.TemporaryDirectory()
        self.addCleanup(holder.cleanup)
        self.root = Path(holder.name)
        self.checkout = self.root / 'checkout'
        self.checkout.mkdir()
        self.git_bin = shutil.which('git')
        self.assertIsNotNone(self.git_bin)
        self.env = dict(PATH=os.environ['PATH'], HOME=str(self.root), LC_ALL='C',
                        GIT_CONFIG_NOSYSTEM='1', GIT_CONFIG_GLOBAL=os.devnull,
                        GIT_CONFIG_COUNT='2', GIT_CONFIG_KEY_0='core.fsmonitor', GIT_CONFIG_VALUE_0='false',
                        GIT_CONFIG_KEY_1='commit.gpgsign', GIT_CONFIG_VALUE_1='false',
                        GIT_AUTHOR_NAME='Synthetic checkout fixture', GIT_AUTHOR_EMAIL='fixture@invalid.local',
                        GIT_COMMITTER_NAME='Synthetic checkout fixture', GIT_COMMITTER_EMAIL='fixture@invalid.local')
        self.git('init', '-q')
        self.helper = self.checkout / 'tracked-helper.py'
        self.helper.write_text('# synthetic original\n')
        self.git('add', 'tracked-helper.py')
        self.git('-c', 'core.hooksPath=/dev/null', 'commit', '-qm', 'Synthetic checkout fixture')
        self.head = self.git('rev-parse', 'HEAD').stdout.strip()
        self.git('checkout', '--detach', '-q', self.head)
        self.env.update(GITHUB_WORKSPACE=str(self.checkout), DISPATCH_SHA=self.head)

    def git(self, *args, check=True):
        return subprocess.run([self.git_bin, '-C', str(self.checkout), *args], env=self.env,
                              capture_output=True, text=True, check=check, timeout=30)

    def confirm(self, **changes):
        return subprocess.run(['bash', '--noprofile', '--norc', '-eo', 'pipefail', '-c',
            step(NAMES[2])['run'] + '\nprintf "NEXT_STEP_REACHED\\n"\n'],
            env={**self.env, **changes}, capture_output=True, text=True, timeout=30)

    def refused(self, done):
        self.assertNotEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertNotIn('NEXT_STEP_REACHED', done.stdout)

    def test_clean_detached_control_reaches_the_next_step(self):
        self.assertEqual(self.git('symbolic-ref', '-q', 'HEAD', check=False).returncode, 1)
        done = self.confirm()
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn('NEXT_STEP_REACHED', done.stdout)

    def test_attached_and_dirty_controls_are_refused(self):
        self.git('checkout', '-qb', 'attached-fixture')
        self.assertEqual(self.git('symbolic-ref', '-q', 'HEAD', check=False).returncode, 0)
        self.refused(self.confirm())
        self.git('checkout', '--detach', '-q', self.head)
        self.helper.write_text('# synthetic changed helper\n')
        status = self.git('status', '--porcelain')
        self.assertTrue(status.stdout)
        self.refused(self.confirm())

    def test_a_corrupt_index_and_changed_tracked_helper_are_not_a_clean_checkout(self):
        self.helper.write_text('# synthetic changed helper\n')
        (self.checkout / '.git/index').write_bytes(b'invalid index for the regression\n')
        status = self.git('status', '--porcelain', check=False)
        self.assertEqual((status.returncode, status.stdout), (128, ''))
        self.assertNotEqual(self.helper.read_text(), '# synthetic original\n')
        done = self.confirm()
        self.refused(done)
        self.assertEqual(done.returncode, 128)

    def test_symbolic_ref_query_errors_are_not_the_legitimate_detached_result(self):
        shim = self.root / 'query-shim'
        shim.mkdir()
        git = shim / 'git'
        # Only the selected query fails; all other operations still use the real clean Git repo.
        for code in (2, 128, 255):
            git.write_text('#!/bin/sh\nif [ "$3" = symbolic-ref ]; then exit ' + str(code) + '; fi\n'
                           'exec "$REAL_GIT" "$@"\n')
            git.chmod(0o755)
            with self.subTest(code=code):
                done = self.confirm(PATH=str(shim) + os.pathsep + self.env['PATH'], REAL_GIT=self.git_bin)
                self.refused(done)
                self.assertEqual(done.returncode, code)

    def test_a_head_query_error_is_refused_even_if_its_stdout_names_the_expected_head(self):
        shim = self.root / 'query-shim'
        shim.mkdir()
        git = shim / 'git'
        git.write_text('#!/bin/sh\nif [ "$3" = rev-parse ]; then printf "%s\\n" "$DISPATCH_SHA"; exit 128; fi\n'
                       'exec "$REAL_GIT" "$@"\n')
        git.chmod(0o755)
        done = self.confirm(PATH=str(shim) + os.pathsep + self.env['PATH'], REAL_GIT=self.git_bin)
        self.refused(done)
        self.assertEqual(done.returncode, 128)


STAND_IN = '''import json, os, pathlib, sys
base = pathlib.Path(__file__).parent.parent
(base/'run/call.json').write_text(json.dumps(dict(argv=sys.argv[1:], env=dict(os.environ),
    token=(base/'identity/1-inspect/oidc-token').read_text())))
report = json.loads((base/'run/fixture.json').read_text())
if report is not None:
    (base/'reports/cycle-observation.json').write_text(json.dumps(report))
print('synthetic collector stdout')
print('synthetic collector stderr', file=sys.stderr)
sys.exit(int((base/'run/exit').read_text()))
'''


class ShellFixture(unittest.TestCase):
    def setUp(self):
        self.holder = tempfile.TemporaryDirectory()
        self.addCleanup(self.holder.cleanup)
        self.root = Path(self.holder.name)
        self.base = self.root / 'factory-v2'
        self.workspace = self.root / 'checkout'
        for name in ('bin', 'run', 'reports', 'venv/bin', 'identity/1-inspect', 'config', 'shared'):
            (self.base / name).mkdir(parents=True)
        (self.workspace / 'pipeline/scripts').mkdir(parents=True)
        (self.base / 'shared/prepare.sh').write_text('true\n')
        (self.base / 'bin/oidc_token.py').write_text('import pathlib,sys\npathlib.Path(sys.argv[1]).write_text("synthetic-token")\n')
        for module in ('cycle_observer', 'independent_read_dev', 'health_collect_guard'):
            (self.workspace / f'pipeline/scripts/{module}.py').write_text(STAND_IN if module == 'cycle_observer' else '# synthetic sibling\n')
        wrapper = self.base / 'venv/bin/python'
        wrapper.write_text(f'#!/bin/sh\nexec "{sys.executable}" "$@"\n')
        wrapper.chmod(0o755)
        (self.base / 'run/exit').write_text('0')
        (self.base / 'run/fixture.json').write_text(json.dumps(self.report()))
        self.environ = {**InputsTests.GOOD, 'RUNNER_TEMP': str(self.root), 'GITHUB_WORKSPACE': str(self.workspace),
                        'GITHUB_TOKEN': 'synthetic-github-token',
                        'AWS_ACCESS_KEY_ID': 'must-not-reach-observer', 'AWS_SECRET_ACCESS_KEY': 'must-not-reach-observer',
                        'AWS_PROFILE': 'default', 'AWS_ENDPOINT_URL': 'must-not-reach-observer',
                        'PYTHONPATH': 'must-not-reach-observer', 'HTTP_PROXY': 'must-not-reach-observer',
                        'FACTORY_V2_DEV_ACCOUNT': '000000000001',
                        'FACTORY_V2_DEV_OPERATOR_ROLE_ARN': 'arn:aws:iam::000000000001:role/synthetic-operator',
                        'FACTORY_V2_DEV_RECORDS_BUCKET': 'synthetic-records-bucket'}

    @staticmethod
    def report(**changes):
        report = dict(record='cycle-observation', schema_version=1,
            observer=dict(run='r300-a2', sha='c' * 40), config_sha256='d' * 64,
            cycle=dict(release='r100-a1', units=['go1-26', 'python3-14']),
            sha_roles=dict(source=dict(expected='a' * 40)), exit_code=0,
            identity=dict(binding='PIPELINE_ROLE', judgement='MATCH', account_matches_expected=True,
                          proves_pipeline_role_permission=True),
            complete=True, consistent=True, complete_means='EVERY_READING_CONCLUDED_NOT_CYCLE_CONCLUDED',
            guard=dict(seen=['sts AssumeRoleWithWebIdentity', 'sts GetCallerIdentity'], refused=[]))
        return {**report, **changes}

    def run_step(self, name, **changes):
        return subprocess.run(['bash', '--noprofile', '--norc', '-eo', 'pipefail', '-c', step(name)['run']],
            env={**self.environ, **changes}, capture_output=True, text=True, timeout=60)

    def prepare(self):
        done = self.run_step(NAMES[8])
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        return done


class ObserveStepTests(ShellFixture):
    def test_all_siblings_are_staged_then_actual_shell_supplies_role_run_and_clean_environment(self):
        self.prepare()
        for module in ('cycle_observer', 'independent_read_dev', 'health_collect_guard'):
            self.assertEqual((self.workspace / f'pipeline/scripts/{module}.py').read_bytes(),
                             (self.base / f'bin/{module}.py').read_bytes())
        done = self.run_step(NAMES[9])
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        call = json.loads((self.base / 'run/call.json').read_text())
        self.assertEqual(call['argv'], ['observe', '--config', str(self.base / 'config/dev.toml'),
            '--config-sha256', 'd' * 64, '--identity', 'role', '--observer-run', 'r300-a2',
            '--observer-sha', 'c' * 40, '--release', 'r100-a1', '--source-sha', 'a' * 40,
            '--units', 'go1-26 python3-14', '--out', str(self.base / 'reports/cycle-observation.json')])
        self.assertEqual(call['token'], 'synthetic-token')
        for name in ('AWS_ACCESS_KEY_ID', 'AWS_SECRET_ACCESS_KEY', 'AWS_PROFILE', 'AWS_ENDPOINT_URL', 'PYTHONPATH', 'HTTP_PROXY'):
            self.assertNotIn(name, call['env'])
        self.assertEqual(call['env']['HOME'], str(self.base / 'identity/1-inspect'))
        self.assertEqual(call['env']['AWS_CONFIG_FILE'], str(self.base / 'identity/1-inspect/aws-config'))
        self.assertEqual(call['env']['AWS_SHARED_CREDENTIALS_FILE'], str(self.base / 'identity/1-inspect/no-credentials'))
        self.assertEqual(call['env']['GITHUB_TOKEN'], 'synthetic-github-token')
        self.assertFalse((self.base / 'identity/1-inspect/oidc-token').exists())
        self.assertEqual((self.base / 'reports/observer.exit').read_text(), '0\n')
        self.assertEqual((self.base / 'reports/observer.check').read_text(), '0\n')
        self.assertEqual((self.base / 'reports/observer.stdout.txt').read_text(), 'synthetic collector stdout\n')
        self.assertEqual((self.base / 'reports/observer.stderr.txt').read_text(), 'synthetic collector stderr\n')

    def test_a_missing_sibling_refuses_preparation_before_oidc(self):
        for module in ('cycle_observer', 'independent_read_dev', 'health_collect_guard'):
            path = self.workspace / f'pipeline/scripts/{module}.py'
            text = path.read_text()
            path.unlink()
            with self.subTest(module=module):
                self.assertNotEqual(self.run_step(NAMES[8]).returncode, 0)
                self.assertFalse((self.base / 'identity/1-inspect/oidc-token').exists())
                self.assertFalse((self.base / 'run/call.json').exists())
            path.write_text(text)

    def test_failures_propagate_and_cleanup_runs_for_all_observer_exit_classes(self):
        self.prepare()
        for status in (1, 2, 7):
            (self.base / 'reports/cycle-observation.json').unlink(missing_ok=True)
            (self.base / 'run/exit').write_text(str(status))
            (self.base / 'run/fixture.json').write_text(json.dumps(self.report(exit_code=status) if status == 1 else None))
            with self.subTest(status=status):
                self.assertEqual(self.run_step(NAMES[9]).returncode, status)
                self.assertEqual((self.base / 'reports/observer.exit').read_text(), str(status) + '\n')
                self.assertFalse((self.base / 'identity/1-inspect/oidc-token').exists())

    def test_missing_oidc_or_preexisting_report_stops_before_module(self):
        self.prepare()
        token = self.base / 'bin/oidc_token.py'
        original = token.read_text()
        token.write_text('raise SystemExit(1)\n')
        self.assertNotEqual(self.run_step(NAMES[9]).returncode, 0)
        self.assertFalse((self.base / 'run/call.json').exists())
        token.write_text(original)
        report = self.base / 'reports/cycle-observation.json'
        report.write_text('prior report')
        self.assertNotEqual(self.run_step(NAMES[9]).returncode, 0)
        self.assertEqual(report.read_text(), 'prior report')
        self.assertFalse((self.base / 'run/call.json').exists())

    def test_green_process_without_a_bound_role_report_or_observed_exchange_is_not_success(self):
        self.prepare()
        variants = (None, self.report(observer=dict(run='r999-a1', sha='c' * 40)),
                    self.report(observer=dict(run='r300-a2', sha='b' * 40)),
                    self.report(config_sha256='e' * 64), self.report(cycle=dict(release='r999-a1', units=['go1-26'])),
                    self.report(sha_roles=dict(source=dict(expected='b' * 40))), self.report(exit_code=1),
                    self.report(identity=dict(binding='LOCAL_PRINCIPAL')), self.report(complete=False),
                    self.report(guard=dict(seen=['sts GetCallerIdentity'], refused=[])),
                    self.report(guard=dict(seen=['sts AssumeRoleWithWebIdentity'], refused=['s3 PutObject'])))
        for report in variants:
            (self.base / 'reports/cycle-observation.json').unlink(missing_ok=True)
            (self.base / 'run/fixture.json').write_text(json.dumps(report))
            with self.subTest(report=report):
                self.assertNotEqual(self.run_step(NAMES[9]).returncode, 0)
                self.assertFalse((self.base / 'identity/1-inspect/oidc-token').exists())


class EvidenceTests(ShellFixture):
    def test_sanitized_manifest_hashes_only_declared_files_and_preserves_actual_run_origin(self):
        self.prepare()
        self.assertEqual(self.run_step(NAMES[9]).returncode, 0)
        private = ' '.join(self.environ[k] for k in VARIABLES)
        (self.base / 'reports/observer.stderr.txt').write_text(private)
        (self.base / 'reports/unexpected-secret.txt').write_text('must-never-be-uploaded')
        (self.base / 'reports/.cycle-observation.incomplete.staging').mkdir()
        (self.base / 'reports/symlink.txt').symlink_to(self.base / 'run/fixture.json')
        done = self.run_step(NAMES[10])
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        public = self.base / 'public'
        for name in FILES:
            text = (public / name).read_text()
            for key in VARIABLES:
                self.assertNotIn(self.environ[key], text)
        manifest = json.loads((public / 'manifest.json').read_text())
        self.assertEqual(manifest['consumer'], dict(run='r300-a2', sha='c' * 40,
            workflow_ref=InputsTests.GOOD['GITHUB_WORKFLOW_REF'], workflow_sha='c' * 40))
        self.assertEqual(manifest['requested_cycle'], dict(release='r100-a1', source_sha='a' * 40,
                                                         units=['go1-26', 'python3-14']))
        self.assertEqual(manifest['identity_mode_requested'], 'role')
        self.assertEqual([row['name'] for row in manifest['files']], list(FILES))
        for row in manifest['files']:
            data = (public / row['name']).read_bytes()
            self.assertEqual((row['bytes'], row['sha256']), (len(data), hashlib.sha256(data).hexdigest()))
        paths = step(NAMES[-1])['with']['path'].splitlines()
        self.assertEqual([path.rsplit('/', 1)[-1] for path in paths], [*FILES, 'manifest.json'])
        self.assertNotIn('unexpected-secret.txt', paths)
        self.assertFalse((public / 'symlink.txt').exists())
        self.assertFalse((public / '.cycle-observation.incomplete.staging').exists())

    def test_refusal_keeps_stderr_and_exit_without_fabricating_a_report(self):
        self.prepare()
        (self.base / 'run/exit').write_text('2')
        (self.base / 'run/fixture.json').write_text('null')
        self.assertEqual(self.run_step(NAMES[9]).returncode, 2)
        self.assertEqual(self.run_step(NAMES[10]).returncode, 0)
        manifest = json.loads((self.base / 'public/manifest.json').read_text())
        self.assertNotIn('cycle-observation.json', [row['name'] for row in manifest['files']])
        self.assertEqual((self.base / 'public/observer.exit').read_text(), '2\n')

    def test_unknown_identifiers_are_not_written_in_the_manifest(self):
        done = self.run_step(NAMES[10], READ_UNITS=self.environ['FACTORY_V2_DEV_ACCOUNT'])
        self.assertNotEqual(done.returncode, 0)
        self.assertFalse((self.base / 'public/manifest.json').exists())


class RealModuleTests(ShellFixture):
    def test_real_composed_siblings_and_installed_cli_reach_the_observe_parser_without_credentials(self):
        # A missing OP2 module is an integration failure, never a skip or a traceback accepted as success.
        for module in ('cycle_observer', 'independent_read_dev', 'health_collect_guard'):
            source = ROOT / f'pipeline/scripts/{module}.py'
            self.assertTrue(source.is_file(), f'compose the approved OP2 module and siblings before integrating: {source}')
            shutil.copyfile(source, self.workspace / f'pipeline/scripts/{module}.py')
        self.prepare()
        # Invalid configuration refuses before live_sources; this exercises the real -I imports and CLI.
        (self.base / 'config/dev.toml').write_text('deliberately invalid configuration\n')
        done = self.run_step(NAMES[9])
        self.assertEqual(done.returncode, 2, done.stdout + done.stderr)
        stderr = (self.base / 'reports/observer.stderr.txt').read_text()
        self.assertEqual(stderr, 'cycle observation refused: invalid invocation/configuration or unavailable observer\n')
        self.assertEqual((self.base / 'reports/observer.stdout.txt').read_text(), '')
        self.assertFalse((self.base / 'reports/cycle-observation.json').exists())
        self.assertFalse((self.base / 'identity/1-inspect/oidc-token').exists())


if __name__ == '__main__':
    unittest.main()
