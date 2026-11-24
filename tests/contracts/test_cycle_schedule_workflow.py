"""Contract of .github/workflows/cycle-schedule.yml (#179 cut 3c-1, #239): the evaluator reads and starts nothing.

It decides, for each unit, whether a cycle is needed, and writes one record. The contract is closed and offline:

- the only trigger is workflow_dispatch (no schedule, no cron, no workflow_call: the schedule is the next increment);
- the one value of the input `mode` is `evaluate`, with a default and a guard that refuse any other;
- the top-level permissions are contents: read, and the one job adds actions: read and nothing else: no actions write,
  no id-token, no role, no AWS action, no environment, no repository variable;
- its concurrency group is its own, never cancels in progress, and is neither the group of the destination nor the one
  of the cycle;
- every action is pinned by commit SHA and is one of the three the other workflows use;
- the closed list of steps, no dispatch input interpolated into a shell, no continue-on-error;
- the title is simple (no expression function);
- the token is handed to the one step that evaluates, and the evaluator runs isolated;
- the record is uploaded always, with the declared name and retention.

What it does not cover: what the run does (build_tests/test_cycle_schedule.py) and the real GitHub.
Standard library only; no network, no AWS, no git.
"""
from importlib import util
from pathlib import Path
import json
import re
import subprocess
import unittest

from tests.contracts.test_promote_dev_workflow import PINS, load

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / '.github/workflows/cycle-schedule.yml'
TEXT = WORKFLOW.read_text(encoding='utf-8')
NAMES = ('Check dispatch origin', 'Check out the requested commit', 'Confirm checked-out commit', 'Set up Python',
         'Install the pinned core package', 'Evaluate the schedule', 'Upload the decision record')
ALLOWED_ACTIONS = ('actions/checkout', 'actions/setup-python', 'actions/upload-artifact')
FORBIDDEN_TEXT = ('id-token', 'role-to-assume', 'OPERATOR_ROLE_ARN', 'AWS_', 'aws-actions', 'configure-aws-credentials',
                  'workflow_call', 'cron', 'environment:', 'secrets.', 'vars.', 'toJSON', 'pull_request', 'push:',
                  'factory-v2-destination-DEV', 'actions: write', 'workflow_run', 'gh ', 'curl', 'format(')


def _script():
    spec = util.spec_from_file_location('cycle_schedule', ROOT / 'pipeline/scripts/cycle_schedule.py')
    module = util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def problems(text):
    """The reasons a text is not the closed contract; the empty list is the contract."""
    out = []
    try:
        doc = load(text)
    except ValueError as error:
        return [f'unreadable: {error}']
    if list(doc.get('on', {})) != ['workflow_dispatch']:
        out.append('manual trigger only')
    inputs = doc.get('on', {}).get('workflow_dispatch', {}).get('inputs', {})
    if set(inputs) != {'sha', 'mode', 'units', 'expected_interval_minutes'} \
            or any(inputs.get(name, {}).get('type') != 'string' for name in inputs) \
            or inputs.get('sha', {}).get('required') is not True \
            or inputs.get('mode', {}).get('required') is not True or inputs.get('mode', {}).get('default') != 'evaluate' \
            or inputs.get('units', {}).get('required') is not False or inputs.get('units', {}).get('default') != '' \
            or inputs.get('expected_interval_minutes', {}).get('required') is not False \
            or inputs.get('expected_interval_minutes', {}).get('default') != '1440':
        out.append('inputs are sha, mode (evaluate by default), units (optional, empty) and expected_interval_minutes (optional)')
    if doc.get('permissions') != {'contents': 'read'}:
        out.append('top-level contents read only')
    if doc.get('concurrency') != {'group': 'factory-v2-cycle-schedule', 'cancel-in-progress': False}:
        out.append('own concurrency group that never cancels in progress')
    jobs = doc.get('jobs', {})
    if list(jobs) != ['evaluate']:
        return out + ['one evaluate job only']
    job = jobs['evaluate']
    if job.get('permissions') != {'actions': 'read', 'contents': 'read'}:
        out.append('job permissions are actions read and contents read, nothing else')
    if 'concurrency' in job or 'environment' in job or job.get('continue-on-error') or 'container' in job \
            or 'services' in job or 'uses' in job:
        out.append('no job-level concurrency, environment, container, services, reuse or suppressed failure')
    steps = job.get('steps', [])
    if tuple(step.get('name') for step in steps) != NAMES:
        out.append('closed step list')
    actions = []
    for step in steps:
        if step.get('continue-on-error'):
            out.append('failure must not be suppressed')
        if 'uses' in step:
            action, _, revision = step['uses'].partition('@')
            actions.append(action)
            if action not in ALLOWED_ACTIONS or PINS.get(action) != revision:
                out.append('action outside the pinned list')
        if re.search(r'\$\{\{\s*inputs\.', step.get('run', '')):
            out.append('dispatch input interpolated into a shell')
    if [step.get('if') for step in steps] != [None] * 6 + ['always()']:
        out.append('every step runs after success, and only the upload runs always')
    guard = next((step.get('run', '') for step in steps if step.get('name') == NAMES[0]), '')
    for line in ('[ "$DISPATCH_MODE" = evaluate ]', '[[ "$DISPATCH_INTERVAL" =~ ^[1-9][0-9]{0,4}$ ]]',
                 '[ "$GITHUB_EVENT_NAME" = workflow_dispatch ]', '[ "$GITHUB_REF" = refs/heads/develop ]',
                 '[ "$DISPATCH_SHA" = "$GITHUB_SHA" ]', '[[ "$DISPATCH_SHA" =~ ^[0-9a-f]{40}$ ]]',
                 '.github/workflows/cycle-schedule.yml@$GITHUB_REF'):
        if line not in guard:
            out.append(f'the guard does not check {line}')
    for name in ('GITHUB_TOKEN', 'GH_TOKEN', 'github.token'):
        holders = [step.get('name') for step in steps if name in json.dumps(step)]
        if holders not in ([], ['Evaluate the schedule']) or name in json.dumps(job.get('env', {})) or name in json.dumps(doc.get('env', {})):
            out.append('the token is handed to the evaluate step only')
    if not any(re.search(r'"\$python" -I -B ', step.get('run', '')) for step in steps if step.get('name') == 'Evaluate the schedule'):
        out.append('the evaluator runs isolated (-I)')
    if tuple(actions) != ALLOWED_ACTIONS:
        out.append('checkout, Python and artifact actions only, in that order')
    for token in FORBIDDEN_TEXT:
        if token in re.sub(r'(?m)^\s*#.*$', '', text):
            out.append(f'text {token!r} is not allowed')
    return out


class CycleScheduleWorkflowContractTests(unittest.TestCase):
    def test_the_workflow_is_the_closed_contract(self):
        self.assertEqual(problems(TEXT), [])

    def test_the_title_is_a_plain_text_with_two_inputs_and_no_function(self):
        name = next(line for line in TEXT.splitlines() if line.startswith('run-name:'))
        self.assertEqual(name, 'run-name: cycle schedule ${{ inputs.mode }} at ${{ inputs.sha }}')
        self.assertNotRegex(name, r'format\(|&&|\|\||fromJSON|toJSON|contains\(')

    def test_the_evaluate_step_hands_the_token_and_nothing_else_and_names_no_variable(self):
        step = next(s for s in load(TEXT)['jobs']['evaluate']['steps'] if s['name'] == 'Evaluate the schedule')
        self.assertEqual(step['env'], {'GITHUB_TOKEN': '${{ github.token }}'})
        code = step['run']
        self.assertIn('set -euo pipefail', code)
        self.assertEqual(len(re.findall(r'cycle_schedule\.py"? evaluate', code)), 1)
        self.assertNotIn('vars', TEXT.replace('variables', ''))
        for argument in ('--mode "$DISPATCH_MODE"', '--sha "$DISPATCH_SHA"', '--units "$DISPATCH_UNITS"',
                         '--expected-interval-minutes "$DISPATCH_INTERVAL"', '--deadline-seconds 600',
                         '--workflows "$GITHUB_WORKSPACE/.github/workflows"', '--root "$GITHUB_WORKSPACE"'):
            self.assertIn(argument, code)
        self.assertNotRegex(code, r'\bgh\b|curl|dispatch(es)?\b.*api')

    def test_the_token_is_in_the_evaluate_step_only_and_the_evaluator_runs_isolated(self):
        doc = load(TEXT)
        self.assertNotIn('env', doc)
        job = doc['jobs']['evaluate']
        for name, step in ((s['name'], s) for s in job['steps']):
            carries = 'GITHUB_TOKEN' in str(step.get('env', {})) or 'GH_TOKEN' in str(step.get('env', {})) \
                or 'github.token' in str(step) or 'GITHUB_TOKEN' in step.get('run', '') or 'GH_TOKEN' in step.get('run', '')
            self.assertEqual(carries, name == 'Evaluate the schedule', name)
        self.assertEqual(set(job['env']), {'DISPATCH_SHA', 'DISPATCH_MODE', 'DISPATCH_UNITS', 'DISPATCH_INTERVAL'})
        install = next(s for s in job['steps'] if s['name'] == 'Install the pinned core package')
        self.assertNotIn('token', json.dumps(install).lower())
        run = next(s for s in job['steps'] if s['name'] == 'Evaluate the schedule')['run']
        self.assertRegex(run, r'"\$python" -I -B "\$GITHUB_WORKSPACE/pipeline/scripts/cycle_schedule\.py" evaluate')

    def test_the_mode_guard_takes_evaluate_and_nothing_else(self):
        guard = next(s for s in load(TEXT)['jobs']['evaluate']['steps'] if s['name'] == NAMES[0])['run']
        lines = [line.strip() for line in guard.splitlines() if line.strip().startswith('[ "$DISPATCH_MODE"')]
        self.assertEqual(len(lines), 1)
        script = 'fail() { exit 2; }\n' + lines[0] + '\nexit 0\n'
        for value in ('evaluate', 'run', 'dispatch', '', 'Evaluate', 'evaluate ', ' evaluate', 'evaluate\n', 'execute', 'apply', 'mutable', 'evaluate;x'):
            status = subprocess.run(['bash', '-c', script], env={'DISPATCH_MODE': value, 'PATH': '/usr/bin:/bin'},
                                    capture_output=True).returncode
            self.assertEqual(status, 0 if value == 'evaluate' else 2, repr(value))
        inputs = load(TEXT)['on']['workflow_dispatch']['inputs']
        self.assertEqual(inputs['mode']['default'], 'evaluate')
        self.assertEqual(_script().MODE, 'evaluate')

    def test_the_units_guard_takes_nothing_or_one_to_sixteen_unit_ids_and_nothing_else(self):
        guard = next(s for s in load(TEXT)['jobs']['evaluate']['steps'] if s['name'] == NAMES[0])['run']
        lines = [line.strip() for line in guard.splitlines() if line.strip().startswith(("unit=", '[[ "$DISPATCH_UNITS"'))]
        self.assertEqual(len(lines), 2)
        script = 'fail() { exit 2; }\n' + '\n'.join(lines) + '\nexit 0\n'
        unit = 'a' + '0' * 62
        sixteen = ' '.join(f'u{number}' for number in range(16))
        accepted = ['', 'python3-13', 'a', 'a b', 'go1-26 python3-14', unit, '9a', sixteen]
        refused = ['a b c d e f g h i j k l m n o p q', 'a  b', ' a', 'a ', 'A', 'a_b', '-a', 'a\tb', 'a\nb', 'a' + '0' * 63, 'a;b',
                   'a$(x)', ' ', 'a b\n']
        for value in accepted + refused:
            status = subprocess.run(['bash', '-c', script], env={'DISPATCH_UNITS': value, 'PATH': '/usr/bin:/bin'},
                                    capture_output=True).returncode
            self.assertEqual(status, 0 if value in accepted else 2, repr(value))
        self.assertEqual(_script().BOUNDS['max_units'][1], 16)

    def test_the_interval_guard_takes_a_whole_number_of_minutes_inside_the_bounds_of_the_script(self):
        guard = next(s for s in load(TEXT)['jobs']['evaluate']['steps'] if s['name'] == NAMES[0])['run']
        lines = [line.strip() for line in guard.splitlines() if line.strip().startswith('[[ "$DISPATCH_INTERVAL"')]
        self.assertEqual(len(lines), 1)
        script = 'fail() { exit 2; }\n' + lines[0] + '\nexit 0\n'
        for value in ('1', '5', '1440', '10080', '99999'):
            self.assertEqual(subprocess.run(['bash', '-c', script], env={'DISPATCH_INTERVAL': value, 'PATH': '/usr/bin:/bin'}).returncode, 0, value)
        for value in ('', '0', '01', '-5', '1.5', '100000', ' 5', '5 ', 'x', '5\n6', '1e3'):
            self.assertEqual(subprocess.run(['bash', '-c', script], env={'DISPATCH_INTERVAL': value, 'PATH': '/usr/bin:/bin'}).returncode, 2, repr(value))
        low, high = _script().BOUNDS['expected_interval_minutes']
        self.assertEqual((low, high), (5, 10080))   # the script is the second line of defence for 1..4 and 10081..99999

    def test_the_decision_record_is_uploaded_always_with_the_declared_retention(self):
        step = next(s for s in load(TEXT)['jobs']['evaluate']['steps'] if s['name'] == 'Upload the decision record')
        self.assertEqual(step['if'], 'always()')
        self.assertEqual(step['with']['name'], 'cycle-schedule-decision-r${{ github.run_id }}-a${{ github.run_attempt }}')
        self.assertEqual(step['with']['retention-days'], 90)
        policy = json.loads((ROOT / '.github/artifact-retention.json').read_text(encoding='utf-8'))
        self.assertIn({'workflow': 'cycle-schedule.yml', 'name_prefix': 'cycle-schedule-decision-r', 'retention_days': 90,
                       'basis': 'RD-09'}, policy['artifacts'])

    def test_the_guard_binds_the_run_to_develop_and_to_the_sha(self):
        doc = load(TEXT)
        checkout = next(s for s in doc['jobs']['evaluate']['steps'] if s['name'] == NAMES[1])
        self.assertEqual(checkout['with']['ref'], '${{ inputs.sha }}')
        self.assertIs(checkout['with']['persist-credentials'], False)

    def test_the_python_is_3_15_and_the_time_limits_hold_the_budget_of_the_evaluator(self):
        job = load(TEXT)['jobs']['evaluate']
        setup = next(s for s in job['steps'] if s['name'] == 'Set up Python')
        self.assertEqual(str(setup['with']['python-version']), '3.15')
        run = next(s for s in job['steps'] if s['name'] == 'Evaluate the schedule')
        self.assertLessEqual(job['timeout-minutes'], 30)
        self.assertLess(run['timeout-minutes'], job['timeout-minutes'])

    def test_no_workflow_has_a_schedule_trigger_and_the_evaluator_has_no_way_to_dispatch(self):
        for path in sorted((ROOT / '.github/workflows').glob('*.yml')):
            if path.name == 'ci.yml':
                continue
            self.assertNotIn('schedule', load(path.read_text(encoding='utf-8')).get('on', {}), path.name)
        code = re.sub(r'(?m)^\s*#.*$', '', TEXT)
        self.assertNotRegex(code, r'workflow_dispatch:\s*\n(?:.*\n)*?\s+schedule:')
        self.assertEqual(list(load(TEXT)['on']), ['workflow_dispatch'])

    def test_the_identity_matrix_says_no_aws_and_no_write(self):
        matrix = json.loads((ROOT / 'pipeline/identity/matriz-identidades-autonomia.json').read_text(encoding='utf-8'))
        function = next(item for item in matrix['functions'] if item['id'] == 'cycle_schedule_evaluation')
        self.assertEqual((function['env'], function['read_only'], function['workflows'], function['needs']),
                         ('DEV', True, ['cycle-schedule.yml'], {}))
        row = next(item for item in matrix['workflows'] if item['file'] == 'cycle-schedule.yml')
        self.assertEqual(row, {'file': 'cycle-schedule.yml', 'function': 'cycle_schedule_evaluation',
                               'triggers': ['workflow_dispatch'], 'id_token': False, 'assumes_role': False})


class CycleScheduleWorkflowMutantTests(unittest.TestCase):
    """Each rule of the contract catches the text that breaks it."""

    def broken(self, old, new):
        self.assertIn(old, TEXT)
        return TEXT.replace(old, new, 1)

    def test_every_mutant_is_reported(self):
        cases = {
            'schedule added': self.broken('on:\n  workflow_dispatch:', "on:\n  schedule:\n    - cron: '0 6 * * *'\n  workflow_dispatch:"),
            'workflow_call added': self.broken('on:\n  workflow_dispatch:', 'on:\n  workflow_call:\n  workflow_dispatch:'),
            'push added': self.broken('on:\n  workflow_dispatch:', 'on:\n  push:\n  workflow_dispatch:'),
            'actions write': self.broken('      actions: read\n', '      actions: write\n'),
            'id-token at the job': self.broken('      actions: read\n', '      actions: read\n      id-token: write\n'),
            'write-all': self.broken('    permissions:\n      actions: read\n      contents: read', '    permissions: write-all'),
            'contents write': self.broken('      actions: read\n      contents: read', '      actions: read\n      contents: write'),
            'top-level actions': self.broken('permissions:\n  contents: read\n\ndefaults', 'permissions:\n  contents: read\n  actions: read\n\ndefaults'),
            'a repository variable': self.broken('      DISPATCH_UNITS: ${{ inputs.units }}\n',
                                                 '      DISPATCH_UNITS: ${{ inputs.units }}\n      X: ${{ vars.FACTORY_V2_DEV_ACCOUNT }}\n'),
            'toJSON': self.broken('      DISPATCH_UNITS: ${{ inputs.units }}\n', '      DISPATCH_UNITS: ${{ inputs.units }}\n      X: ${{ toJSON(vars) }}\n'),
            'aws action': self.broken('      - name: Set up Python', '      - name: Aws\n        uses: aws-actions/configure-aws-credentials@v4\n\n      - name: Set up Python'),
            'destination group': self.broken('group: factory-v2-cycle-schedule', 'group: factory-v2-destination-DEV'),
            'cycle group': self.broken('group: factory-v2-cycle-schedule', 'group: factory-v2-cycle-DEV'),
            'cancels in progress': self.broken('cancel-in-progress: false', 'cancel-in-progress: true'),
            'action not pinned': self.broken('actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1', 'actions/checkout@v7'),
            'another action': self.broken('actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0', 'actions/cache@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0'),
            'input in a shell': self.broken('--units "$DISPATCH_UNITS"', '--units "${{ inputs.units }}"'),
            'failure suppressed': self.broken('      - name: Evaluate the schedule\n', '      - name: Evaluate the schedule\n        continue-on-error: true\n'),
            'environment': self.broken('    runs-on: ubuntu-24.04\n', '    runs-on: ubuntu-24.04\n    environment: dev\n'),
            'mode guard removed': self.broken('          [ "$DISPATCH_MODE" = evaluate ] || fail "the only mode is evaluate"\n', ''),
            'mode default changed': self.broken('        default: evaluate\n', '        default: execute\n'),
            'mode optional': self.broken('        description: The one mode of this cut, `evaluate`; any other value is refused. Evaluation only; nothing is started\n        required: true',
                                         '        description: x\n        required: false'),
            'extra input': self.broken('      units:\n', '      resume:\n        description: x\n        required: false\n        type: string\n      units:\n'),
            'interval guard removed': self.broken('          [[ "$DISPATCH_INTERVAL" =~ ^[1-9][0-9]{0,4}$ ]] || fail "the expected interval is a whole number of minutes"\n', ''),
            'sha guard removed': self.broken('          [ "$DISPATCH_SHA" = "$GITHUB_SHA" ] || fail "input SHA differs from executed ref"\n', ''),
            'token in the install step': self.broken(
                '          DISTROLESS_FACTORY_BUILD_MODE: pinned\n', '          DISTROLESS_FACTORY_BUILD_MODE: pinned\n          GITHUB_TOKEN: ${{ github.token }}\n'),
            'token at the job': self.broken('      DISPATCH_UNITS: ${{ inputs.units }}\n',
                                            '      DISPATCH_UNITS: ${{ inputs.units }}\n      GH_TOKEN: ${{ github.token }}\n'),
            'evaluator not isolated': self.broken('"$python" -I -B ', '"$python" -B '),
            'gh in the evaluate step': self.broken('          mkdir "$RUNNER_TEMP/cycle-schedule-record"\n',
                                                   '          mkdir "$RUNNER_TEMP/cycle-schedule-record"\n          gh workflow run cycle-dev.yml\n'),
            'a function in the title': self.broken('run-name: cycle schedule ${{ inputs.mode }} at ${{ inputs.sha }}',
                                                   "run-name: cycle schedule ${{ format('{0}', inputs.mode) }} at ${{ inputs.sha }}"),
            'step removed': self.broken('      - name: Confirm checked-out commit', '      - name: Another'),
            'upload not always': self.broken('        if: always()\n', ''),
        }
        for label, text in cases.items():
            with self.subTest(label=label):
                self.assertNotEqual(problems(text), [], label)


if __name__ == '__main__':
    unittest.main()
