"""Closed capability contract for the checkout-only cycle-facts wrapper.

The shell controls use an explicitly synthetic GitHub context and a local git
stand-in. The wrapper consumes OP1's confirmed produce/validate interface; it
does not implement the meaning of source, components or reevaluation. Synthetic
control executions are not evidence of a GitHub run or of operational facts.
"""
import copy
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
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
    'Read back facts step outputs', 'Upload cycle facts',
)
ALLOWED_ACTIONS = ('actions/checkout', 'actions/setup-python', 'actions/upload-artifact')
ARTIFACT = 'cycle-facts-r${{ github.run_id }}-a${{ github.run_attempt }}'
OUTPUT_FILES = ('cycle-facts.json', 'cycle-facts-origin.json', 'SHA256SUMS')
PRODUCE_ARGUMENTS = {
    '--cli': '$cli', '--root': '$GITHUB_WORKSPACE', '--unit': '$DISPATCH_UNIT',
    '--out-dir': '$output_dir', '--repository': '$GITHUB_REPOSITORY',
    '--run-id': '$GITHUB_RUN_ID', '--run-attempt': '$GITHUB_RUN_ATTEMPT',
    '--sha': '$GITHUB_SHA', '--ref': '$GITHUB_REF',
    '--workflow-ref': '$FACTS_WORKFLOW_REF', '--workflow-sha': '$FACTS_WORKFLOW_SHA',
}
READBACK_BINDINGS = {
    'EMITTED_COMMIT_SHA': '${{ steps.facts.outputs.commit_sha }}',
    'EMITTED_UNIT': '${{ steps.facts.outputs.unit }}',
    'EMITTED_FACTS_SHA256': '${{ steps.facts.outputs.facts_sha256 }}',
}


def shell_lines(code):
    """Join shell continuations without rewriting the body executed by controls."""
    return [line.strip() for line in code.replace('\\\n', ' ').splitlines()
            if line.strip() and not line.lstrip().startswith('#')]


def collection_problems(code):
    """Check only the producer ABI, failure propagation and wrapper sequencing."""
    problems, calls = [], {}
    lines = shell_lines(code)
    if 'set -euo pipefail' not in lines:
        problems.append('collection requires strict shell failure handling')
    for command in ('produce', 'validate'):
        matches = [i for i, line in enumerate(lines) if line.startswith(
            '"$python" -B "$producer" ' + command + ' ')]
        if len(matches) != 1:
            problems.append(command + ' must run once without masking its exit')
            continue
        index = matches[0]
        try:
            argv = shlex.split(lines[index])
        except ValueError:
            argv = []
        if command == 'produce':
            arguments = argv[4:]
            valid = (argv[:4] == ['$python', '-B', '$producer', 'produce']
                     and len(arguments) == 2 * len(PRODUCE_ARGUMENTS)
                     and len(set(arguments[::2])) == len(PRODUCE_ARGUMENTS)
                     and dict(zip(arguments[::2], arguments[1::2])) == PRODUCE_ARGUMENTS)
        else:
            valid = argv == ['$python', '-B', '$producer', 'validate', '--dir', '$output_dir']
        if not valid:
            problems.append(command + ' must use the confirmed ABI and preserve its exit')
        calls[command] = index
    output_loop = 'for name in ' + ' '.join(OUTPUT_FILES) + '; do'
    checks = [i for i, line in enumerate(lines) if re.fullmatch(
        r'\[ -f "\$output_dir/\$name" \] && '
        r'\[ -s "\$output_dir/\$name" \] && '
        r'\[ ! -L "\$output_dir/\$name" \] \|\| '
        r'\{ echo "[^"\n]*"; exit 3; \}', line)]
    if output_loop not in lines or len(checks) != 1 or 'done' not in lines:
        problems.append('all three output files must be regular, nonempty and nonsymlinks')
    elif len(calls) == 2 and not (
            calls['produce'] < lines.index(output_loop) < checks[0]
            < lines.index('done') < calls['validate']):
        problems.append('produce, file checks and validation must run in order')
    bridges = [i for i, line in enumerate(lines) if re.fullmatch(
        r'"\$python" -I -B - "\$output_dir"(?: "\$GITHUB_OUTPUT")? <<\x27PY\x27', line)]
    if len(bridges) != 1 or 'validate' not in calls or bridges[0] <= calls['validate']:
        problems.append('the output bridge must run only after successful validation')
    return problems


def document():
    return load(WORKFLOW.read_text(encoding='utf-8'))


def step(doc, name):
    return next(s for s in doc['jobs']['facts']['steps'] if s.get('name') == name)


def output_bridge():
    """Return the literal output-only heredoc; never execute the producer here."""
    lines = step(document(), NAMES[5])['run'].splitlines(keepends=True)
    marker = '"$python" -I -B - "$output_dir" "$GITHUB_OUTPUT" <<\x27PY\x27'
    start = next(index for index, line in enumerate(lines) if line.strip() == marker)
    end = next(index for index in range(start + 1, len(lines)) if lines[index].strip() == 'PY')
    return ''.join(lines[start:end + 1]) + '\n'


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
    if job.get('continue-on-error'):
        problems.append('job failure must not be suppressed')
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
        if s.get('name') == NAMES[5]:
            problems.extend(collection_problems(s.get('run', '')))
        if s.get('name') == NAMES[6] and s.get('env') != READBACK_BINDINGS:
            problems.append('readback must consume the three facts step outputs')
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
        facts = step(doc, NAMES[5])
        self.assertEqual(facts['id'], 'facts')
        self.assertEqual(facts['env']['FACTS_WORKFLOW_REF'], '${{ github.workflow_ref }}')
        self.assertEqual(facts['env']['FACTS_WORKFLOW_SHA'], '${{ github.workflow_sha }}')
        self.assertEqual(job['outputs'], {
            name: '${{ steps.facts.outputs.' + name + ' }}'
            for name in ('commit_sha', 'unit', 'facts_sha256')
        })
        self.assertEqual(step(doc, NAMES[6])['env'], READBACK_BINDINGS)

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

    def test_collection_uses_the_installed_cli_and_unchanged_versioned_producer(self):
        code = step(document(), NAMES[5])['run']
        for required in (
            'cli="$RUNNER_TEMP/cycle-facts-venv/bin/distroless-factory"',
            'producer="$GITHUB_WORKSPACE/pipeline/scripts/cycle_facts.py"',
            'git -C "$GITHUB_WORKSPACE" ls-files --error-unmatch -- pipeline/scripts/cycle_facts.py',
            '[ -f "$producer" ] && [ ! -L "$producer" ]',
            'git -C "$GITHUB_WORKSPACE" diff --quiet HEAD --',
            '[ ! -e "$output_dir" ] && [ ! -L "$output_dir" ]',
            '[ -x "$cli" ]', 'mkdir "$output_dir"',
        ):
            with self.subTest(required=required):
                self.assertIn(required, code)

    def test_evidence_upload_is_named_retained_and_never_overwrites(self):
        upload = step(document(), NAMES[-1])
        args = upload['with']
        self.assertEqual(args['name'], ARTIFACT)
        self.assertEqual(args['retention-days'], 90)
        self.assertEqual(args['if-no-files-found'], 'error')
        self.assertIs(args['include-hidden-files'], False)
        self.assertNotIn('overwrite', args)
        self.assertEqual(args['path'].splitlines(), [
            '${{ runner.temp }}/cycle-facts/' + name for name in OUTPUT_FILES])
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
        value = copy.deepcopy(original)
        value['jobs']['facts']['steps'].remove(step(value, NAMES[6])); mutants.append(value)
        for binding in READBACK_BINDINGS:
            value = copy.deepcopy(original)
            step(value, NAMES[6])['env'][binding] = 'unbound literal'; mutants.append(value)
        value = copy.deepcopy(original)
        step(value, NAMES[6])['continue-on-error'] = True; mutants.append(value)
        for index, mutant in enumerate(mutants):
            with self.subTest(mutant=index):
                self.assertTrue(workflow_problems(mutant))

    def test_collection_failure_and_incomplete_output_guards_cannot_be_removed(self):
        original = document()
        code = step(original, NAMES[5])['run']
        code = code.replace('\\\n', ' ')
        produce = next(line for line in code.splitlines() if '"$producer" produce ' in line)
        validate = next(line for line in code.splitlines() if '"$producer" validate ' in line)
        file_checks = next(line for line in code.splitlines() if '[ -f "$output_dir/$name" ]' in line)
        bridge = next(line for line in code.splitlines() if re.search(
            r'"\$python" -I -B - "\$output_dir"', line))
        output_loop = 'for name in ' + ' '.join(OUTPUT_FILES) + '; do'
        mutations = {
            'missing-output-checks': code.replace(file_checks, ''),
            'missing-validation': code.replace(validate, ''),
            'masked-production': code.replace(produce, produce + ' || true'),
            'masked-validation': code.replace(validate, validate + ' || true'),
            'missing-pipefail': code.replace('set -euo pipefail', 'set -eu'),
            'missing-output-loop': code.replace(output_loop, ''),
            'missing-origin-file': code.replace('for name in cycle-facts.json cycle-facts-origin.json SHA256SUMS; do',
                                                'for name in cycle-facts.json SHA256SUMS; do'),
            'missing-regular-file-check': code.replace('[ -f "$output_dir/$name" ] && ', ''),
            'missing-nonempty-check': code.replace('[ -s "$output_dir/$name" ] && ', ''),
            'missing-nonsymlink-check': code.replace('[ ! -L "$output_dir/$name" ]', 'true'),
            'missing-file-refusal': code.replace('exit 3; }', 'true; }'),
            'validation-before-production': code.replace(produce, '__PRODUCE_CALL__').replace(
                validate, produce).replace('__PRODUCE_CALL__', validate),
            'missing-output-bridge': code.replace(bridge, ''),
            'outputs-before-validation': code.replace(validate, '__VALIDATE_CALL__').replace(
                bridge, validate).replace('__VALIDATE_CALL__', bridge),
        }
        for flag, value in PRODUCE_ARGUMENTS.items():
            mutations['missing-' + flag[2:]] = code.replace(flag + ' "' + value + '"', '')
        mutations['wrong-attempt-binding'] = code.replace(
            '--run-attempt "$GITHUB_RUN_ATTEMPT"', '--run-attempt "$GITHUB_RUN_ID"')
        mutations['obsolete-collection-command'] = code.replace('"$producer" produce ', '"$producer" collect ')
        mutations['obsolete-validation-argv'] = code.replace('--dir "$output_dir"', '--output-dir "$output_dir"')
        for name, changed in mutations.items():
            with self.subTest(mutation=name):
                self.assertNotEqual(changed, code)
                mutant = copy.deepcopy(original)
                step(mutant, NAMES[5])['run'] = changed
                self.assertTrue(workflow_problems(mutant))

    def test_job_cannot_mask_a_failed_collection(self):
        for masked in (True, '${{ always() }}', '${{ true }}'):
            with self.subTest(continue_on_error=masked):
                mutant = copy.deepcopy(document())
                mutant['jobs']['facts']['continue-on-error'] = masked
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
  "rev-parse HEAD"|"rev-parse --verify HEAD") printf '%s\\n' "$FAKE_GIT_HEAD"; exit "${FAKE_GIT_HEAD_EXIT:-0}" ;;
  "symbolic-ref -q HEAD")
    if [ "$FAKE_GIT_ATTACHED" = true ]; then printf 'refs/heads/develop\\n'; else exit "${FAKE_GIT_REF_EXIT:-1}"; fi ;;
  "status --porcelain") printf '%s' "$FAKE_GIT_DIRTY"; exit "${FAKE_GIT_STATUS_EXIT:-0}" ;;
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

    def test_checkout_read_errors_are_not_detached_or_clean(self):
        self.install_git_stand_in()
        for changes in ({'FAKE_GIT_HEAD_EXIT': '128'},
                        {'FAKE_GIT_STATUS_EXIT': '128'}, {'FAKE_GIT_STATUS_EXIT': '1'},
                        {'FAKE_GIT_REF_EXIT': '128'}, {'FAKE_GIT_REF_EXIT': '2'}):
            with self.subTest(changes=changes):
                done = self.run_block(NAMES[2], changes)
                self.assertEqual(done.returncode, 3, done.stdout + done.stderr)

    def test_real_git_index_error_stops_before_the_next_step(self):
        # A local Git fixture, never a GitHub run or facts artifact.
        repo = self.root / 'repository'
        self.env.update(HOME=str(self.root), GIT_CONFIG_GLOBAL='/dev/null',
                        GIT_CONFIG_NOSYSTEM='1', GITHUB_WORKSPACE=str(repo))

        def git(*args):
            return subprocess.run(['/usr/bin/git', '-C', str(repo), *args],
                                  env=self.env, capture_output=True, text=True, timeout=10)

        repo.mkdir()
        self.assertEqual(git('init', '-q').returncode, 0)
        material = repo / 'material.txt'
        material.write_text('committed material\n')
        self.assertEqual(git('add', 'material.txt').returncode, 0)
        commit = git('-c', 'user.name=Local fixture', '-c', 'user.email=fixture@example.invalid',
                     'commit', '-q', '--no-gpg-sign', '-m', 'local checkout control')
        self.assertEqual(commit.returncode, 0, commit.stderr)
        self.assertEqual(git('checkout', '--detach', '-q').returncode, 0)
        self.env['DISPATCH_SHA'] = git('rev-parse', 'HEAD').stdout.strip()
        accepted = self.run_block(NAMES[2])
        self.assertEqual(accepted.returncode, 0, accepted.stdout + accepted.stderr)
        material.write_text('changed material\n')
        (repo / '.git/index').write_bytes(b'corrupt index')
        broken = git('status', '--porcelain')
        self.assertNotEqual(broken.returncode, 0)
        self.assertEqual(broken.stdout, '')
        guard = step(document(), NAMES[2])['run'] + '\nprintf reached-next-step\n'
        refused = subprocess.run(['/bin/bash', '--noprofile', '--norc', '-e', '-c', guard],
                                 cwd=repo, env=self.env, capture_output=True,
                                 text=True, timeout=10)
        self.assertEqual(refused.returncode, 3, refused.stdout + refused.stderr)
        self.assertNotIn('reached-next-step', refused.stdout)


class SyntheticOutputBridgeTests(unittest.TestCase):
    """Literal bridge only, over synthetic JSON fragments that are not OP1 facts.

    These controls deliberately do not run produce or validate and do not claim
    complete material facts. Their scope is the context/bytes-to-Actions bridge
    after the real validator's success, enforced separately by the workflow
    contract. The real producer plus pinned CLI is exercised outside this suite
    against the recoverable composed commit, without installation or skips here.
    """
    def setUp(self):
        holder = tempfile.TemporaryDirectory()
        self.addCleanup(holder.cleanup)
        self.root = Path(holder.name)
        self.folder = self.root / 'synthetic-bridge-inputs'
        self.folder.mkdir()
        self.outputs = self.root / 'github-output'
        self.env = {
            'PATH': os.environ.get('PATH', '/usr/bin:/bin'),
            'python': sys.executable, 'output_dir': str(self.folder),
            'GITHUB_OUTPUT': str(self.outputs),
            'GITHUB_REPOSITORY': REPOSITORY, 'GITHUB_RUN_ID': '17',
            'GITHUB_RUN_ATTEMPT': '3', 'GITHUB_SHA': 'a' * 40,
            'GITHUB_REF': 'refs/heads/develop', 'FACTS_WORKFLOW_REF': WORKFLOW_REF,
            'FACTS_WORKFLOW_SHA': 'b' * 40, 'DISPATCH_UNIT': 'python3-13',
        }
        self.facts = {'record': 'cycle-material-facts', 'schema_version': 1,
                      'commit': self.env['GITHUB_SHA'], 'units': [{'unit': 'python3-13'}]}
        self.origin = {
            'record': 'cycle-facts-origin', 'schema_version': 1,
            'repository': self.env['GITHUB_REPOSITORY'], 'run_id': self.env['GITHUB_RUN_ID'],
            'run_attempt': self.env['GITHUB_RUN_ATTEMPT'], 'sha': self.env['GITHUB_SHA'],
            'ref': self.env['GITHUB_REF'], 'workflow_ref': self.env['FACTS_WORKFLOW_REF'],
            'workflow_sha': self.env['FACTS_WORKFLOW_SHA'], 'unit': self.env['DISPATCH_UNIT'],
        }
        self.write_inputs()

    def write_inputs(self):
        body = (json.dumps(self.facts, sort_keys=True, indent=2) + '\n').encode('utf-8')
        (self.folder / 'cycle-facts.json').write_bytes(body)
        self.origin['facts_sha256'] = hashlib.sha256(body).hexdigest()
        (self.folder / 'cycle-facts-origin.json').write_text(
            json.dumps(self.origin, sort_keys=True, indent=2) + '\n', encoding='utf-8')
        return body

    def run_bridge(self):
        return subprocess.run(
            ['/bin/bash', '--noprofile', '--norc', '-e', '-o', 'pipefail', '-c', output_bridge()],
            cwd=self.root, env=self.env, capture_output=True, text=True, timeout=10)

    def assert_refused_without_outputs(self, expected):
        done = self.run_bridge()
        self.assertEqual(done.returncode, expected, done.stdout + done.stderr)
        self.assertFalse(self.outputs.exists(), 'a refused binding must not emit partial job outputs')

    def test_matching_synthetic_context_emits_exact_fields_and_byte_hash(self):
        body = (self.folder / 'cycle-facts.json').read_bytes()
        done = self.run_bridge()
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertEqual(self.outputs.read_text(encoding='utf-8'),
                         'commit_sha=' + self.env['GITHUB_SHA'] + '\nunit=python3-13\nfacts_sha256='
                         + hashlib.sha256(body).hexdigest() + '\n')
        self.assertEqual(self.origin['workflow_sha'], 'b' * 40)

    def test_each_origin_binding_is_checked_before_any_output(self):
        original = copy.deepcopy(self.origin)
        changes = {
            'repository': 'other/repository', 'run_id': '18', 'run_attempt': '4',
            'sha': 'c' * 40, 'ref': 'refs/heads/candidate',
            'workflow_ref': WORKFLOW_REF.replace('cycle-facts.yml', 'other.yml'),
            'workflow_sha': 'c' * 40, 'unit': 'go1-26',
        }
        for key, value in changes.items():
            with self.subTest(binding=key):
                self.origin = {**original, key: value}
                self.write_inputs()
                self.assert_refused_without_outputs(3)

    def test_commit_single_unit_and_unit_identity_must_agree(self):
        original = copy.deepcopy(self.facts)
        cases = (
            None, [], {**original, 'commit': 'c' * 40},
            {**original, 'units': []}, {**original, 'units': [{}, {}]},
            {**original, 'units': [None]},
            {**original, 'units': [{'unit': 'go1-26'}]},
        )
        for facts in cases:
            with self.subTest(facts=facts):
                self.facts = facts
                self.write_inputs()
                self.assert_refused_without_outputs(3)

    def test_changed_bytes_cannot_reuse_the_origin_hash(self):
        path = self.folder / 'cycle-facts.json'
        path.write_bytes(path.read_bytes() + b' ')
        self.assert_refused_without_outputs(3)

    def test_missing_or_unreadable_json_fails_without_outputs(self):
        for name in ('cycle-facts.json', 'cycle-facts-origin.json'):
            path = self.folder / name
            for data, expected in ((None, 1), (b'{', 3), (b'\xff', 3)):
                with self.subTest(file=name, data=data):
                    self.write_inputs()
                    if data is None:
                        path.unlink()
                    else:
                        path.write_bytes(data)
                    self.assert_refused_without_outputs(expected)

    def test_output_append_error_remains_an_io_failure(self):
        self.outputs.mkdir()
        done = self.run_bridge()
        self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
        self.assertTrue(self.outputs.is_dir())
        self.assertEqual(list(self.outputs.iterdir()), [])


class SyntheticReadbackShellTests(unittest.TestCase):
    """Literal readback consumer only; local bytes are not an OP1 facts document.

    An interpreter symlink supplies the fixed workflow path without an install.
    These fixtures prove output consumption, never a GitHub run, producer result
    or uploaded evidence. The whole real step/producer proof is kept separately.
    """
    def setUp(self):
        holder = tempfile.TemporaryDirectory()
        self.addCleanup(holder.cleanup)
        self.root = Path(holder.name)
        interpreter = self.root / 'cycle-facts-venv/bin/python'
        interpreter.parent.mkdir(parents=True)
        interpreter.symlink_to(sys.executable)
        self.facts = self.root / 'cycle-facts/cycle-facts.json'
        self.facts.parent.mkdir()
        self.facts.write_bytes(b'Synthetic readback byte fixture; not OP1 material facts.\n')
        self.env = {
            'PATH': os.environ.get('PATH', '/usr/bin:/bin'), 'RUNNER_TEMP': str(self.root),
            'GITHUB_SHA': 'a' * 40, 'DISPATCH_UNIT': 'python3-13',
            'EMITTED_COMMIT_SHA': 'a' * 40, 'EMITTED_UNIT': 'python3-13',
            'EMITTED_FACTS_SHA256': hashlib.sha256(self.facts.read_bytes()).hexdigest(),
        }

    def run_readback(self, changes=None):
        return subprocess.run(
            ['/bin/bash', '--noprofile', '--norc', '-e', '-o', 'pipefail',
             '-c', step(document(), NAMES[6])['run']], cwd=self.root,
            env={**self.env, **(changes or {})}, capture_output=True, text=True, timeout=10)

    def test_matching_synthetic_outputs_emit_only_the_readback_receipt(self):
        done = self.run_readback()
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertEqual(json.loads(done.stdout), {
            'record': 'cycle-facts-output-readback', 'schema_version': 1,
            'outputs': {
                'commit_sha': self.env['GITHUB_SHA'], 'unit': self.env['DISPATCH_UNIT'],
                'facts_sha256': hashlib.sha256(self.facts.read_bytes()).hexdigest(),
            },
        })

    def test_each_wrong_output_binding_refuses_without_a_receipt(self):
        for key, value in {
            'EMITTED_COMMIT_SHA': 'b' * 40, 'EMITTED_UNIT': 'go1-26',
            'EMITTED_FACTS_SHA256': '0' * 64,
        }.items():
            with self.subTest(binding=key):
                done = self.run_readback({key: value})
                self.assertEqual(done.returncode, 3, done.stdout + done.stderr)
                self.assertEqual(done.stdout, '')

    def test_missing_facts_bytes_remain_an_io_failure_without_a_receipt(self):
        self.facts.unlink()
        done = self.run_readback()
        self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
        self.assertEqual(done.stdout, '')


if __name__ == '__main__':
    unittest.main()
