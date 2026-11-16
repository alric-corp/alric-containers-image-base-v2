"""Closed capability contract for the checkout-only cycle-facts wrapper.

The shell controls use an explicitly synthetic GitHub context and a local git
stand-in. They neither call the OP1 producer nor generate facts. The producer's
argv, filenames, schema and exit-code ABI require its confirmed interface;
these tests deliberately do not invent or duplicate that Python semantics.
"""
import copy
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

from tests.contracts.test_promote_dev_workflow import PINS, load

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / '.github/workflows/cycle-facts.yml'
REPOSITORY = 'alric-corp/alric-containers-image-base-v2'
WORKFLOW_REF = REPOSITORY + '/.github/workflows/cycle-facts.yml@refs/heads/develop'
NAMES = (
    'Check dispatch origin', 'Check out the requested commit',
    'Confirm checked-out commit', 'Set up Python',
    'Install the pinned core package', 'Collect and validate cycle facts',
    'Upload cycle facts',
)
ALLOWED_ACTIONS = ('actions/checkout', 'actions/setup-python', 'actions/upload-artifact')
ARTIFACT = 'cycle-facts-r${{ github.run_id }}-a${{ github.run_attempt }}'


def document():
    return load(WORKFLOW.read_text(encoding='utf-8'))


def step(doc, name):
    return next(s for s in doc['jobs']['facts']['steps'] if s.get('name') == name)


def workflow_problems(doc):
    """Admit only the declared read-only workflow surface, without facts semantics."""
    problems = []
    if list(doc.get('on', {})) != ['workflow_dispatch']:
        problems.append('manual trigger only')
    if doc.get('permissions') != {'contents': 'read'}:
        problems.append('top-level contents read only')
    jobs = doc.get('jobs', {})
    if list(jobs) != ['facts'] or not isinstance(jobs.get('facts'), dict):
        return problems + ['one facts job only']
    job = jobs['facts']
    if job.get('permissions') != {'contents': 'read'}:
        problems.append('job contents read only')
    if 'concurrency' in doc or 'concurrency' in job:
        problems.append('no destination concurrency group')
    steps = job.get('steps', [])
    if tuple(s.get('name') for s in steps) != NAMES:
        problems.append('closed step list')
    observed_actions = []
    for s in steps:
        if s.get('continue-on-error'):
            problems.append('failure must not be suppressed')
        if s.get('if') not in (None, 'success()', '${{ success() }}'):
            problems.append('steps only run after successful predecessors')
        if 'uses' in s:
            action, _, revision = s['uses'].partition('@')
            observed_actions.append(action)
            if action not in ALLOWED_ACTIONS or PINS.get(action) != revision:
                problems.append('action outside pinned capability list')
        if re.search(r'\$\{\{\s*inputs\.', s.get('run', '')):
            problems.append('dispatch input interpolated into shell')
    if tuple(observed_actions) != ALLOWED_ACTIONS:
        problems.append('checkout, Python and artifact actions only')
    return problems


class CycleFactsWorkflowTests(unittest.TestCase):
    def test_manual_checkout_only_capability_contract(self):
        doc = document()
        self.assertEqual(workflow_problems(doc), [])
        inputs = doc['on']['workflow_dispatch']['inputs']
        self.assertEqual(set(inputs), {'sha', 'unit'})
        for name in inputs:
            self.assertEqual(inputs[name]['type'], 'string')
            self.assertIs(inputs[name]['required'], True)
        job = doc['jobs']['facts']
        self.assertEqual(job['runs-on'], 'ubuntu-24.04')
        self.assertIs(type(job['timeout-minutes']), int)
        self.assertGreater(job['timeout-minutes'], 0)
        self.assertEqual(job['env']['DISPATCH_SHA'], '${{ inputs.sha }}')
        self.assertEqual(job['env']['DISPATCH_UNIT'], '${{ inputs.unit }}')
        guard = step(doc, NAMES[0])
        self.assertEqual(guard['id'], 'guard')
        self.assertEqual(guard['env']['FACTS_WORKFLOW_REF'], '${{ github.workflow_ref }}')
        self.assertEqual(guard['env']['FACTS_WORKFLOW_SHA'], '${{ github.workflow_sha }}')
        self.assertEqual(step(doc, NAMES[5])['id'], 'facts')

    def test_checkout_and_python_are_bound_to_the_requested_commit(self):
        doc = document()
        checkout = step(doc, NAMES[1])
        self.assertEqual(checkout['with']['ref'], '${{ inputs.sha }}')
        self.assertIs(checkout['with']['persist-credentials'], False)
        self.assertEqual(str(step(doc, NAMES[3])['with']['python-version']), '3.15')
        for name in (NAMES[0], NAMES[2]):
            code = step(doc, name)['run']
            self.assertNotIn('cycle_facts.py', code)
            self.assertNotIn('pip install', code)

    def test_evidence_upload_is_named_retained_and_never_overwrites(self):
        upload = step(document(), NAMES[-1])
        args = upload['with']
        self.assertEqual(args['name'], ARTIFACT)
        self.assertEqual(args['retention-days'], 90)
        self.assertEqual(args['if-no-files-found'], 'error')
        self.assertIs(args['include-hidden-files'], False)
        self.assertNotIn('overwrite', args)
        self.assertTrue(args['path'])
        self.assertNotIn('always()', upload.get('if', ''))

    def test_no_operational_credentials_or_commands_are_present(self):
        # Ignore explanatory whole-line comments, as the existing inventory does.
        text = '\n'.join(l for l in WORKFLOW.read_text().splitlines()
                         if not l.lstrip().startswith('#'))
        for forbidden in (
            r'\bid-token\b', r'aws-actions/', r'\bAWS_[A-Z_]+\b',
            r'\b(?:aws|cosign|crane|docker|terraform)\s',
            r'\$\{\{\s*secrets\.', r'\brole-to-assume\b',
            r'factory-v2-destination', r'\bcron\s*:',
        ):
            with self.subTest(forbidden=forbidden):
                self.assertNotRegex(text, forbidden)

    def test_extra_triggers_permissions_steps_and_actions_are_rejected(self):
        original = document()
        mutants = []
        for trigger in ('push', 'schedule', 'workflow_run', 'workflow_call'):
            value = copy.deepcopy(original); value['on'][trigger] = {}; mutants.append(value)
        for where in ('top', 'job'):
            value = copy.deepcopy(original)
            grant = value if where == 'top' else value['jobs']['facts']
            grant['permissions']['id-token'] = 'write'; mutants.append(value)
        value = copy.deepcopy(original)
        value['jobs']['facts']['steps'].insert(0, {'name': 'Unexpected command', 'run': 'echo extra'})
        mutants.append(value)
        value = copy.deepcopy(original)
        value['jobs']['facts']['steps'][0], value['jobs']['facts']['steps'][5] = (
            value['jobs']['facts']['steps'][5], value['jobs']['facts']['steps'][0])
        mutants.append(value)
        value = copy.deepcopy(original)
        step(value, NAMES[3])['uses'] = 'unknown/action@' + 'a' * 40; mutants.append(value)
        value = copy.deepcopy(original)
        step(value, NAMES[-1])['if'] = 'always()'; mutants.append(value)
        value = copy.deepcopy(original)
        step(value, NAMES[5])['continue-on-error'] = True; mutants.append(value)
        value = copy.deepcopy(original)
        value['jobs']['facts']['concurrency'] = {'group': 'factory-v2-destination-DEV'}
        mutants.append(value)
        for index, mutant in enumerate(mutants):
            with self.subTest(mutant=index):
                self.assertTrue(workflow_problems(mutant))


class SyntheticShellTests(unittest.TestCase):
    """Actual guard shell over synthetic context; no producer invocation or facts output."""
    def setUp(self):
        holder = tempfile.TemporaryDirectory()
        self.addCleanup(holder.cleanup)
        self.root = Path(holder.name)
        self.env = {
            'PATH': '/usr/bin:/bin', 'GITHUB_EVENT_NAME': 'workflow_dispatch',
            'GITHUB_REPOSITORY': REPOSITORY, 'GITHUB_REF': 'refs/heads/develop',
            'GITHUB_SHA': 'a' * 40, 'DISPATCH_SHA': 'a' * 40,
            'FACTS_WORKFLOW_REF': WORKFLOW_REF, 'FACTS_WORKFLOW_SHA': 'a' * 40,
            'GITHUB_RUN_ID': '17', 'GITHUB_RUN_ATTEMPT': '3',
            'DISPATCH_UNIT': 'python3-13', 'GITHUB_WORKSPACE': str(self.root),
            'RUNNER_TEMP': str(self.root),
        }

    def run_block(self, name, changes=None):
        env = {**self.env, **(changes or {})}
        return subprocess.run(
            ['/bin/bash', '--noprofile', '--norc', '-e', '-o', 'pipefail',
             '-c', step(document(), name)['run']], cwd=self.root, env=env,
            capture_output=True, text=True, timeout=10)

    def test_expected_synthetic_origin_is_accepted_without_producer_or_files(self):
        # The emitting workflow and the checked-out material have distinct SHA roles.
        for workflow_sha in ('a' * 40, 'b' * 40):
            with self.subTest(workflow_sha=workflow_sha):
                done = self.run_block(NAMES[0], {'FACTS_WORKFLOW_SHA': workflow_sha})
                self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
                self.assertEqual(list(self.root.iterdir()), [])

    def test_origin_identity_and_pilot_fail_closed_before_the_producer(self):
        cases = [
            {'GITHUB_EVENT_NAME': 'push'}, {'GITHUB_REPOSITORY': 'other/repository'},
            {'GITHUB_REF': 'refs/heads/candidate'},
            {'FACTS_WORKFLOW_REF': REPOSITORY + '/.github/workflows/other.yml@refs/heads/develop'},
            {'FACTS_WORKFLOW_REF': REPOSITORY + '/.github/workflows/cycle-facts.yml@refs/heads/candidate'},
            {'DISPATCH_SHA': 'b' * 40}, {'DISPATCH_SHA': 'a' * 39},
            {'DISPATCH_SHA': 'g' * 40}, {'DISPATCH_SHA': 'A' * 40},
            {'FACTS_WORKFLOW_SHA': 'g' * 40}, {'FACTS_WORKFLOW_SHA': 'a' * 39},
            {'FACTS_WORKFLOW_SHA': 'A' * 40}, {'FACTS_WORKFLOW_SHA': ''},
            {'DISPATCH_UNIT': 'go1-26'}, {'DISPATCH_UNIT': ''},
            {'DISPATCH_UNIT': 'python3-13; touch unexpected'},
            {'GITHUB_RUN_ID': '0'}, {'GITHUB_RUN_ID': '-1'}, {'GITHUB_RUN_ID': 'x'},
            {'GITHUB_RUN_ATTEMPT': '0'}, {'GITHUB_RUN_ATTEMPT': '-1'},
            {'GITHUB_RUN_ATTEMPT': 'x'},
        ]
        for changes in cases:
            with self.subTest(changes=changes):
                done = self.run_block(NAMES[0], changes)
                self.assertNotEqual(done.returncode, 0, done.stdout + done.stderr)
                self.assertEqual(list(self.root.iterdir()), [])

    def install_git_stand_in(self):
        tools = self.root / 'tools'; tools.mkdir()
        executable = tools / 'git'
        executable.write_text('''#!/bin/sh
if [ "$1" = -C ]; then shift 2; fi
case "$*" in
  "rev-parse HEAD"|"rev-parse --verify HEAD") printf '%s\\n' "$FAKE_GIT_HEAD" ;;
  "symbolic-ref -q HEAD")
    if [ "$FAKE_GIT_ATTACHED" = true ]; then printf 'refs/heads/develop\\n'; else exit 1; fi ;;
  "status --porcelain") printf '%s' "$FAKE_GIT_DIRTY" ;;
  *) exit 97 ;;
esac
''', encoding='utf-8')
        executable.chmod(0o755)
        self.env.update(PATH=str(tools) + ':/usr/bin:/bin', FAKE_GIT_HEAD='a' * 40,
                        FAKE_GIT_ATTACHED='false', FAKE_GIT_DIRTY='')

    def test_checkout_control_requires_matching_detached_clean_tree(self):
        self.install_git_stand_in()
        done = self.run_block(NAMES[2])
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        for changes in ({'FAKE_GIT_HEAD': 'b' * 40}, {'FAKE_GIT_ATTACHED': 'true'},
                        {'FAKE_GIT_DIRTY': ' M changed.txt'}):
            with self.subTest(changes=changes):
                done = self.run_block(NAMES[2], changes)
                self.assertNotEqual(done.returncode, 0, done.stdout + done.stderr)


if __name__ == '__main__':
    unittest.main()
