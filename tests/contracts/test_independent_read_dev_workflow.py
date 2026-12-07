"""F-4: closed workflow capability list, real shell blocks over local stand-ins.

The hashes admit three reviewed literal shell programs, not arbitrary commands
with a read-looking name. A new command/action/step fails closed. Shared blocks
must remain byte-identical to inspect-dev, which extracts promote-dev of the same
checked-out SHA. Updating this admission list requires independent review too.
No AWS, real token, dispatch or remote GitHub API is executed by these tests.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

from tests.contracts.test_promote_dev_workflow import PINS, load
from tests.contracts.test_inspect_dev_workflow import _heredoc

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / '.github/workflows/independent-read-dev.yml'
TEXT = WORKFLOW.read_text(encoding='utf-8')
DOC = load(TEXT)
JOB = DOC['jobs']['independent-read-dev']
STEPS = JOB['steps']
SHARED = load((ROOT / '.github/workflows/inspect-dev.yml').read_text())['jobs']['inspect-dev']['steps']
INPUTS = ('sha', 'window', 'config_sha256', 'release', 'source_sha', 'units', 'operation', 'operation_sha', 'observe_promotion')
NAMES = (
    'Check the dispatch inputs', 'Check out the authorized commit', 'Confirm the checked-out commit',
    'Set up Python', 'Extract the shared steps of promote-dev.yml',
    'Install the pinned CLI (shared with promote-dev)', 'Read back the CLI identity (shared with promote-dev)',
    'Install the pinned AWS SDK (shared with promote-dev)',
    'Prepare the configuration, the profiles and the helpers (shared with promote-dev)',
    'Collect independent DEV reads', 'Sanitize the reports', 'Upload the sanitized reports (retention RD-09)')
PREPARE = 'Prepare the configuration, the profiles and the helpers (shared with promote-dev)'
SANITIZE = 'Sanitize the reports'
MASKED_PREPARE_ENV = {
    'FACTORY_V2_DEV_ACCOUNT': '${{ secrets.DEV_CONFIG_ACCOUNT }}',
    'FACTORY_V2_DEV_OPERATOR_ROLE_ARN': '${{ secrets.DEV_CONFIG_ROLE }}',
    'FACTORY_V2_DEV_RECORDS_BUCKET': '${{ secrets.DEV_CONFIG_BUCKET }}',
    'DEV_CONFIG_MATCHES': ('${{ secrets.DEV_CONFIG_ACCOUNT == vars.FACTORY_V2_DEV_ACCOUNT && '
                           'secrets.DEV_CONFIG_ROLE == vars.FACTORY_V2_DEV_OPERATOR_ROLE_ARN && '
                           'secrets.DEV_CONFIG_BUCKET == vars.FACTORY_V2_DEV_RECORDS_BUCKET }}'),
}
MASKED_SANITIZER_ENV = {
    'FACTORY_V2_DEV_ACCOUNT':
        "${{ secrets.DEV_CONFIG_ACCOUNT == vars.FACTORY_V2_DEV_ACCOUNT && secrets.DEV_CONFIG_ACCOUNT || '' }}",
    'FACTORY_V2_DEV_OPERATOR_ROLE_ARN':
        "${{ secrets.DEV_CONFIG_ROLE == vars.FACTORY_V2_DEV_OPERATOR_ROLE_ARN && secrets.DEV_CONFIG_ROLE || '' }}",
    'FACTORY_V2_DEV_RECORDS_BUCKET':
        "${{ secrets.DEV_CONFIG_BUCKET == vars.FACTORY_V2_DEV_RECORDS_BUCKET && secrets.DEV_CONFIG_BUCKET || '' }}",
}
PARITY_ERROR = 'the masked DEV config must match the admitted configuration'
SHARED_SANITIZER = next(s for s in SHARED if s['name'] == SANITIZE)
MASKED_SANITIZER = {**SHARED_SANITIZER, 'env': MASKED_SANITIZER_ENV}
CUSTOM_BLOCKS = {
    'Check the dispatch inputs': '354e417f069e3b0fdda1c74134616baaae7b1fb86215993f04e90bc698188ff1',
    PREPARE: 'f71febb2194e5b8035f73545c48e1daa4030bf1d4a039139ad4da5bb3dc10b9a',
    'Collect independent DEV reads': '17becff35fa6bc19c2066fa2aa2badcda57f9556b248e574b1b7071a3e270762',
}


def step(name):
    return next(s for s in STEPS if s['name'] == name)


def workflow_problems(text):
    try:
        doc = load(text)
    except (ValueError, KeyError):
        return ['unreadable workflow']
    problems = []
    if list(doc.get('on', {})) != ['workflow_dispatch']:
        problems.append('manual trigger required')
    if doc.get('permissions') != {'contents': 'read'} or list(doc.get('jobs', {})) != ['independent-read-dev']:
        return problems + ['only the declared workflow and one read job are admitted']
    job = doc['jobs']['independent-read-dev']
    if job.get('permissions') != {'contents': 'read', 'actions': 'read', 'id-token': 'write'}:
        problems.append('minimum contents/actions read and OIDC permissions required')
    if job.get('concurrency') != {'group': 'factory-v2-destination-DEV', 'cancel-in-progress': False}:
        problems.append('managed destination group required by CL-09; not an AWS lock')
    steps = job.get('steps', [])
    if tuple(s.get('name') for s in steps) != NAMES:
        problems.append('step outside closed read/evidence list')
    shared = {s['name']: s for s in SHARED}
    for s in steps:
        name = s.get('name')
        if s.get('continue-on-error') or s.get('if') not in (None, 'always()'):
            problems.append('conditional/suppressed execution not admitted')
        if name == PREPARE and s.get('env') != MASKED_PREPARE_ENV:
            problems.append('prepare must use the masked DEV configuration and parity guard')
        if name in CUSTOM_BLOCKS:
            digest = hashlib.sha256(s.get('run', '').encode()).hexdigest()
            if digest != CUSTOM_BLOCKS[name]:
                problems.append('shell program outside closed list: ' + name)
        elif name in shared and name != NAMES[-1]:
            expected = MASKED_SANITIZER if name == SANITIZE else shared[name]
            if s != expected:
                problems.append('shared block changed: ' + name)
        if 'uses' in s:
            action, _, revision = s['uses'].partition('@')
            if PINS.get(action) != revision:
                problems.append('action outside pinned list')
    return problems


class WorkflowTests(unittest.TestCase):
    def test_closed_workflow_contract(self):
        self.assertEqual(workflow_problems(TEXT), [])
        self.assertEqual(tuple(DOC['on']['workflow_dispatch']['inputs']), INPUTS)
        self.assertEqual(JOB['runs-on'], 'ubuntu-24.04')
        self.assertGreaterEqual(JOB['timeout-minutes'], sum(s['timeout-minutes'] for s in STEPS))
        for name, spec in DOC['on']['workflow_dispatch']['inputs'].items():
            if name == 'observe_promotion':
                self.assertEqual(spec['type'], 'boolean')
                self.assertIs(spec['default'], False)
                self.assertIs(spec['required'], False)
                continue
            self.assertEqual(spec['type'], 'string')
            self.assertEqual(spec['default'], '')
            self.assertEqual(spec['required'], name not in ('operation', 'operation_sha'))

    def test_writer_group_has_an_explicit_mechanism_and_external_writer_limit(self):
        self.assertIn('Coherence of managed jobs only', TEXT)
        self.assertIn('NOT an AWS lock', TEXT)
        broken = TEXT.replace('group: factory-v2-destination-DEV', 'group: factory-v2-independent')
        self.assertTrue(any('group' in p for p in workflow_problems(broken)))
        self.assertIn('CAN WRITE', TEXT)
        self.assertIn('NOT IAM read-only', TEXT)
        self.assertIn('prior clients', TEXT)

    def test_every_extra_trigger_action_step_or_command_is_refused(self):
        mutants = [TEXT.replace('on:\n', 'on:\n  push:\n', 1),
                   TEXT.replace('  workflow_dispatch:\n', "  schedule:\n    - cron: '0 6 * * *'\n  workflow_dispatch:\n"),
                   TEXT.replace('    steps:\n', '    steps:\n      - name: Write operational data\n        run: aws s3 cp x s3://synthetic/x\n'),
                   TEXT.replace('          set -euo pipefail\n', '          aws ecr put-image --repository-name synthetic\n          set -euo pipefail\n', 1),
                   TEXT.replace('actions/setup-python@', 'unknown/action@'),
                   TEXT.replace('cancel-in-progress: false', 'cancel-in-progress: true')]
        for mutant in mutants:
            with self.subTest(text_sha=hashlib.sha256(mutant.encode()).hexdigest()):
                self.assertNotEqual(mutant, TEXT)
                self.assertTrue(workflow_problems(mutant))

    def test_catalog_is_loaded_from_the_installed_cli_no_unit_is_hardcoded(self):
        self.assertNotRegex(TEXT, r'\b(?:go1-26|python3-14|nodejs22)\b')
        read = step('Collect independent DEV reads')['run']
        self.assertIn('"$base/venv/bin/python" -I', read)
        self.assertNotIn('PYTHONPATH=', read)
        self.assertNotIn('pip install', read)

    def test_minimum_github_read_permission_is_separate_from_aws_write_capability(self):
        self.assertEqual(JOB['permissions']['actions'], 'read')
        self.assertIn('reads exact run attempts', TEXT)
        self.assertIn('Artifact upload is evidence output', TEXT)

    def test_sanitization_is_shared_and_upload_cannot_include_raw_records(self):
        self.assertEqual(step(SANITIZE), MASKED_SANITIZER)
        upload = STEPS[-1]
        self.assertEqual(upload['if'], 'always()')
        self.assertEqual(upload['with'], dict(name='factory-v2-dev-independent-read-reports-r${{ github.run_id }}-a${{ github.run_attempt }}',
                                             path='${{ runner.temp }}/factory-v2/public/',
                                             **{'if-no-files-found': 'error', 'include-hidden-files': False, 'retention-days': 90}))

    def test_masked_values_are_confined_to_the_prepare_and_sanitize_steps(self):
        self.assertNotRegex(TEXT, r'\$\{\{\s*vars\.FACTORY_V2_DEV_(?:ACCOUNT|OPERATOR_ROLE_ARN|RECORDS_BUCKET)\s*\}\}')
        for name in ('ACCOUNT', 'ROLE', 'BUCKET'):
            self.assertEqual(TEXT.count('secrets.DEV_CONFIG_' + name), 4)


class ConfigurationParityTests(unittest.TestCase):
    ACCOUNT = '0' * 12
    ROLE = f'arn:aws:iam::{ACCOUNT}:role/synthetic-reader'
    BUCKET = 'synthetic-records'

    def setUp(self):
        holder = tempfile.TemporaryDirectory()
        self.addCleanup(holder.cleanup)
        self.root = Path(holder.name)
        self.base = self.root / 'factory-v2'
        shared = self.base / 'shared'
        shared.mkdir(parents=True)
        (shared / 'prepare.sh').write_text('mkdir -p "$RUNNER_TEMP/factory-v2/bin"\n')
        self.workspace = self.root / 'workspace'
        scripts = self.workspace / 'pipeline/scripts'
        scripts.mkdir(parents=True)
        for name in ('independent_read_dev.py', 'health_collect_guard.py'):
            (scripts / name).write_text('# synthetic\n')
        self.raw = self.base / 'reports/report.txt'
        self.raw.parent.mkdir()
        self.original = f'{self.ACCOUNT} {self.ROLE} {self.BUCKET}\n'
        self.raw.write_text(self.original)
        self.public = self.base / 'public/report.txt'

    def run_step(self, name, parity=None, **overrides):
        env = {'PATH': f'{Path(sys.executable).parent}:/usr/bin:/bin', 'RUNNER_TEMP': str(self.root),
               'GITHUB_WORKSPACE': str(self.workspace), 'FACTORY_V2_DEV_ACCOUNT': self.ACCOUNT,
               'FACTORY_V2_DEV_OPERATOR_ROLE_ARN': self.ROLE, 'FACTORY_V2_DEV_RECORDS_BUCKET': self.BUCKET}
        if parity is not None:
            env['DEV_CONFIG_MATCHES'] = parity
        env.update(overrides)
        return subprocess.run(['bash', '--noprofile', '--norc', '-c', step(name)['run']],
                              env=env, capture_output=True, text=True)

    def test_missing_or_divergent_copy_stops_preparation(self):
        for parity in (None, 'false'):
            with self.subTest(parity=parity):
                done = self.run_step(PREPARE, parity)
                self.assertEqual(done.returncode, 1)
                self.assertIn(PARITY_ERROR, done.stdout)
                self.assertFalse((self.base / 'bin').exists())

    def test_sanitizer_writes_no_report_if_any_copy_is_withheld(self):
        for key in MASKED_SANITIZER_ENV:
            with self.subTest(key=key):
                done = self.run_step(SANITIZE, **{key: ''})
                self.assertEqual(done.returncode, 1)
                self.assertIn('nothing is published', done.stderr)
                self.assertFalse(self.public.exists())
                self.assertEqual(self.raw.read_text(), self.original)

    def test_matching_copies_run_preparation_and_preserve_the_original_report(self):
        prepared = self.run_step(PREPARE, 'true')
        self.assertEqual(prepared.returncode, 0, prepared.stdout + prepared.stderr)
        self.assertTrue((self.base / 'bin/independent_read_dev.py').is_file())
        sanitized = self.run_step(SANITIZE)
        self.assertEqual(sanitized.returncode, 0, sanitized.stdout + sanitized.stderr)
        self.assertEqual(self.raw.read_text(), self.original)
        self.assertEqual(self.public.read_text(), '<ACCOUNT> <ARN> <BUCKET>\n')


class InputsTests(unittest.TestCase):
    GOOD = dict(GITHUB_EVENT_NAME='workflow_dispatch', GITHUB_REPOSITORY='alric-corp/alric-containers-image-base-v2',
                GITHUB_REF='refs/heads/develop', GITHUB_SHA='c' * 40,
                GITHUB_WORKFLOW_REF='alric-corp/alric-containers-image-base-v2/.github/workflows/independent-read-dev.yml@refs/heads/develop',
                DISPATCH_SHA='c' * 40, DISPATCH_WINDOW='synthetic-window', DISPATCH_CONFIG_SHA256='d' * 64,
                READ_RELEASE='r100-a2', READ_SOURCE_SHA='a' * 40, READ_UNITS='go1-26 python3-14',
                READ_OPERATION='', READ_OPERATION_SHA='', READ_OBSERVE_PROMOTION='false', PATH='/usr/bin:/bin')

    def run_inputs(self, **changes):
        return subprocess.run(['bash', '--noprofile', '--norc', '-eo', 'pipefail', '-c', step(NAMES[0])['run']],
                              env={**self.GOOD, **changes}, capture_output=True, text=True)

    def test_release_and_operation_modes_are_accepted_with_distinct_shas(self):
        self.assertEqual(self.run_inputs().returncode, 0)
        self.assertEqual(self.run_inputs(READ_OPERATION='op-promote-r200-a3', READ_OPERATION_SHA='b' * 40).returncode, 0)

    def test_additional_promotion_mode_requires_explicit_choice_and_operation(self):
        self.assertEqual(self.run_inputs(READ_OBSERVE_PROMOTION='true',READ_OPERATION='op-promote-r200-a3',READ_OPERATION_SHA='b'*40).returncode,0)
        for value in ('true','TRUE','1','', 'true; exit 0'):
            self.assertNotEqual(self.run_inputs(READ_OBSERVE_PROMOTION=value).returncode,0)

    def test_invalid_emitter_and_inputs_fail_before_checkout_or_token(self):
        for change in (dict(GITHUB_EVENT_NAME='push'), dict(GITHUB_REF='refs/heads/other'),
                       dict(GITHUB_REPOSITORY='synthetic/other'), dict(DISPATCH_SHA='b' * 40),
                       dict(GITHUB_WORKFLOW_REF='synthetic/workflow'), dict(DISPATCH_CONFIG_SHA256='bad'),
                       dict(READ_RELEASE='bad'), dict(READ_SOURCE_SHA='bad'), dict(READ_UNITS=''),
                       dict(READ_UNITS='unit; exit 0'), dict(READ_OPERATION='op-promote-r200-a3'),
                       dict(READ_OPERATION_SHA='b' * 40), dict(READ_OPERATION='op-recover-r200-a3', READ_OPERATION_SHA='b' * 40)):
            with self.subTest(change=change):
                self.assertNotEqual(self.run_inputs(**change).returncode, 0)


STAND_IN = '''import json, os, pathlib, sys
base=pathlib.Path(__file__).parent.parent
(base/'run/call.json').write_text(json.dumps(dict(argv=sys.argv[1:], env=dict(os.environ),
    token=(base/'identity/1-inspect/oidc-token').read_text())))
sys.exit(int((base/'run/exit').read_text()))
'''


class ReadStepTests(unittest.TestCase):
    def setUp(self):
        self.holder = tempfile.TemporaryDirectory()
        self.addCleanup(self.holder.cleanup)
        self.root = Path(self.holder.name)
        self.base = self.root / 'factory-v2'
        for directory in ('bin', 'run', 'reports', 'venv/bin', 'identity/1-inspect', 'config'):
            (self.base / directory).mkdir(parents=True)
        (self.base / 'bin/oidc_token.py').write_text('import pathlib,sys\npathlib.Path(sys.argv[1]).write_text("synthetic-token")\n')
        (self.base / 'bin/independent_read_dev.py').write_text(STAND_IN)
        wrapper = self.base / 'venv/bin/python'
        wrapper.write_text(f'#!/bin/sh\nexec "{sys.executable}" "$@"\n')
        wrapper.chmod(0o755)
        (self.base / 'run/exit').write_text('0')

    def run_read(self, **changes):
        environ = {**InputsTests.GOOD, 'RUNNER_TEMP': str(self.root), 'GITHUB_TOKEN': 'synthetic-github-read-token',
                   'GITHUB_RUN_ID': '300', 'GITHUB_RUN_ATTEMPT': '1',
                   'AWS_ACCESS_KEY_ID': 'must-not-reach-reader', 'PYTHONPATH': 'must-not-reach-reader'}
        environ.update(changes)
        return subprocess.run(['bash', '--noprofile', '--norc', '-eo', 'pipefail', '-c', step('Collect independent DEV reads')['run']],
                              env=environ, capture_output=True, text=True)

    def test_actual_run_block_supplies_exact_identity_and_cleans_token(self):
        done = self.run_read()
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        call = json.loads((self.base / 'run/call.json').read_text())
        self.assertEqual(call['token'], 'synthetic-token')
        self.assertEqual(call['argv'][call['argv'].index('--source-sha') + 1], 'a' * 40)
        self.assertEqual(call['argv'][call['argv'].index('--collector-sha') + 1], 'c' * 40)
        self.assertEqual(call['argv'][call['argv'].index('--collector-run') + 1], 'r300-a1')
        self.assertNotIn('PYTHONPATH', call['env'])
        self.assertNotIn('AWS_ACCESS_KEY_ID', call['env'])
        self.assertNotIn('synthetic-github-read-token', call['argv'])
        self.assertEqual(call['env']['GITHUB_TOKEN'], 'synthetic-github-read-token')
        self.assertNotIn('--observe-promotion',call['argv'])
        self.assertFalse((self.base / 'identity/1-inspect/oidc-token').exists())

    def test_promotion_mode_passes_the_flag_and_the_same_exact_operation_identity(self):
        done=self.run_read(READ_OBSERVE_PROMOTION='true',READ_OPERATION='op-promote-r200-a3',READ_OPERATION_SHA='b'*40)
        self.assertEqual(done.returncode,0,done.stdout+done.stderr)
        call=json.loads((self.base/'run/call.json').read_text())
        self.assertEqual(call['argv'].count('--observe-promotion'),1)
        self.assertEqual(call['argv'][call['argv'].index('--operation')+1],'op-promote-r200-a3')
        self.assertEqual(call['argv'][call['argv'].index('--operation-sha')+1],'b'*40)

    def test_failed_collection_fails_job_and_still_removes_token(self):
        (self.base / 'run/exit').write_text('1')
        self.assertEqual(self.run_read().returncode, 1)
        self.assertFalse((self.base / 'identity/1-inspect/oidc-token').exists())

    def test_missing_oidc_stops_before_collector(self):
        (self.base / 'bin/oidc_token.py').write_text('raise SystemExit(1)\n')
        self.assertEqual(self.run_read().returncode, 1)
        self.assertFalse((self.base / 'run/call.json').exists())


if __name__ == '__main__':
    unittest.main()
