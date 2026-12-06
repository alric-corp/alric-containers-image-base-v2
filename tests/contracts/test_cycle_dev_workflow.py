"""Contract of .github/workflows/cycle-dev.yml (#179 cut 1, #239): the cycle workflow has no AWS and no role.

It dispatches the workflows that already exist and waits for them. The contract is closed and offline:

- the only trigger is workflow_dispatch (no schedule, no cron, no workflow_call);
- the top-level permissions are contents: read, and the one job adds actions: write and nothing else: no
  id-token, no role, no AWS action, no environment;
- its concurrency group is its own, never cancels in progress, and is not the group of the destination;
- every action is pinned by commit SHA and is one of the three the other workflows use;
- the closed list of steps, no dispatch input interpolated into a shell, no continue-on-error;
- the workflows it dispatches stay workflow_dispatch only, and none of them gained workflow_call;
- the time limits of the step and of the job leave room for the budget the runner enforces.

What it does not cover: what the run does (build_tests/test_cycle_runner.py) and the real GitHub.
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
WORKFLOW = ROOT / '.github/workflows/cycle-dev.yml'
TEXT = WORKFLOW.read_text(encoding='utf-8')
NAMES = ('Check dispatch origin', 'Check out the requested commit', 'Confirm checked-out commit', 'Set up Python',
         'Install the pinned core package', 'Run the cycle', 'Upload the cycle record')
HOM_GUARD = ("github.ref_protected && github.run_attempt == 1 && inputs.decision != '' "
             "&& vars.CYCLE_HOM_ENABLED == 'true'")
ALLOWED_ACTIONS = ('actions/checkout', 'actions/setup-python', 'actions/upload-artifact')
CHAIN = ('build-scan-publish-dev.yml', 'sign-dev.yml', 'release-register-dev.yml', 'consumer-smoke-dev.yml',
         'approve-policy-dev.yml', 'promote-dev.yml', 'independent-read-dev.yml')
FORBIDDEN_TEXT = ('id-token', 'role-to-assume', 'OPERATOR_ROLE_ARN', 'AWS_', 'aws-actions', 'configure-aws-credentials',
                  'workflow_call', 'schedule:', 'cron:', 'environment:', 'pull_request', 'push:',
                  'factory-v2-destination-DEV')
CONFIG_ENV = {name: '${{ secrets.' + name + ' }}' for name in
              ('DEV_CONFIG_ACCOUNT', 'DEV_CONFIG_ROLE', 'DEV_CONFIG_BUCKET')}


def _runner():
    spec = util.spec_from_file_location('cycle_runner', ROOT / 'pipeline/scripts/cycle_runner.py')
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
    if set(inputs) != {'sha', 'units', 'resume_run', 'decision'} \
            or any(inputs.get(name, {}).get('type') != 'string' or inputs.get(name, {}).get('required') is not True
                   for name in ('sha', 'units')) \
            or inputs.get('resume_run', {}).get('type') != 'string' \
            or inputs.get('resume_run', {}).get('required') is not False \
            or inputs.get('resume_run', {}).get('default') != '' \
            or any(inputs.get('decision', {}).get(k) != v for k, v in {'type': 'string', 'default': '', 'required': False}.items()):
        out.append('sha and units are required; resume_run and decision are optional strings')
    if doc.get('permissions') != {'contents': 'read'}:
        out.append('top-level contents read only')
    if doc.get('concurrency') != {'group': 'factory-v2-cycle-DEV', 'cancel-in-progress': False}:
        out.append('own concurrency group that never cancels in progress')
    jobs = doc.get('jobs', {})
    if list(jobs) != ['cycle', 'hom']:
        return out + ['only the DEV job and the gated HOM continuation']
    hom = jobs['hom']
    if hom.get('needs') != 'cycle' or hom.get('if') != HOM_GUARD or hom.get('continue-on-error') is not True:
        out.append('HOM is separately gated after the sealed DEV job')
    if hom.get('permissions') != {'actions': 'write', 'contents': 'read'} or any(
            key in hom for key in ('concurrency', 'environment', 'container', 'services', 'uses')):
        out.append('HOM caller has only actions write and contents read')
    for step in hom.get('steps', []):
        if 'uses' in step:
            action, _, revision = step['uses'].partition('@')
            if action not in ALLOWED_ACTIONS or PINS.get(action) != revision:
                out.append('HOM action outside the pinned list')
        if re.search(r'\$\{\{\s*inputs\.', step.get('run', '')):
            out.append('dispatch input interpolated into the HOM shell')
    job = jobs['cycle']
    if job.get('permissions') != {'actions': 'write', 'contents': 'read'}:
        out.append('job permissions are actions write and contents read, nothing else')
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
        if step.get('if') not in (None, 'always()'):
            out.append('a step runs after success, or the upload runs always')
        if 'uses' in step:
            action, _, revision = step['uses'].partition('@')
            actions.append(action)
            if action not in ALLOWED_ACTIONS or PINS.get(action) != revision:
                out.append('action outside the pinned list')
        if re.search(r'\$\{\{\s*inputs\.', step.get('run', '')):
            out.append('dispatch input interpolated into a shell')
    guard = next((step.get('run', '') for step in steps if step.get('name') == NAMES[0]), '')
    if '[[ "$DISPATCH_RESUME_RUN" =~ ^([1-9][0-9]{0,18}(-a[1-9][0-9]{0,18})?)?$ ]]' not in guard:
        out.append('resume_run is checked before it is used')
    for name in ('GITHUB_TOKEN', 'GH_TOKEN', 'github.token'):
        holders = [step.get('name') for step in steps if name in json.dumps(step)]
        if holders not in ([], ['Run the cycle']) or name in json.dumps(job.get('env', {})) or name in json.dumps(doc.get('env', {})):
            out.append('the token is handed to the run step only')
    if not any(re.search(r'"\$python" -I -B "[^"\n]*/cycle_runner\.py" run', step.get('run', ''))
               for step in steps if step.get('name') == 'Run the cycle'):
        out.append('the runner runs isolated (-I)')
    if tuple(actions) != ALLOWED_ACTIONS:
        out.append('checkout, Python and artifact actions only, in that order')
    visible = re.sub(r'(?m)^\s*#.*$', '', text)
    for token in FORBIDDEN_TEXT:
        if token in visible:
            out.append(f'text {token!r} is not allowed')
    if re.search(r'toJSON\s*\(\s*vars\s*\)', visible, re.IGNORECASE):
        out.append('the variables context is not expanded')
    if sorted(re.findall(r'\bsecrets\.(\w+)', visible)) != sorted(CONFIG_ENV):
        out.append('only the three masked configuration values may enter')
    return out


class CycleWorkflowContractTests(unittest.TestCase):
    def test_the_workflow_is_the_closed_contract(self):
        self.assertEqual(problems(TEXT), [])

    def test_the_run_step_hands_the_token_and_the_variables_and_nothing_else(self):
        step = next(s for s in load(TEXT)['jobs']['cycle']['steps'] if s['name'] == 'Run the cycle')
        self.assertEqual(step['env'], {'GITHUB_TOKEN': '${{ github.token }}', **CONFIG_ENV})
        code = step['run']
        self.assertIn('set -euo pipefail', code)
        self.assertEqual(len(re.findall(r'cycle_runner\.py"? run', code)), 1)
        # the one optional argument: --from-run, from the environment, only when the input is not empty
        self.assertEqual(code.count('--from-run'), 1)
        self.assertIn('if [ -n "$DISPATCH_RESUME_RUN" ]; then resume=(--from-run "$DISPATCH_RESUME_RUN"); fi', code)
        self.assertEqual(code.count('"${resume[@]}"'), 1)
        self.assertIn('decision=(--decision "$DISPATCH_DECISION")', code)
        self.assertIn('finops=(--finops-params "$params")', code)
        self.assertIn('params="$GITHUB_WORKSPACE/pipeline/cycle-finops.json"', code)
        self.assertNotIn('gh ', code)
        for argument in ('--sha "$DISPATCH_SHA"', '--units "$DISPATCH_UNITS"', '--workflows "$GITHUB_WORKSPACE/.github/workflows"'):
            self.assertIn(argument, code)

    def test_the_token_is_in_the_run_step_only_and_the_runner_runs_isolated(self):
        doc = load(TEXT)
        self.assertNotIn('env', doc)
        job = doc['jobs']['cycle']
        for name, step in ((s['name'], s) for s in job['steps']):
            carries = 'GITHUB_TOKEN' in str(step.get('env', {})) or 'GH_TOKEN' in str(step.get('env', {})) \
                or 'github.token' in str(step) or 'GITHUB_TOKEN' in step.get('run', '') or 'GH_TOKEN' in step.get('run', '')
            self.assertEqual(carries, name == 'Run the cycle', name)
        self.assertEqual(set(job['env']), {'DISPATCH_SHA', 'DISPATCH_UNITS', 'DISPATCH_RESUME_RUN', 'DISPATCH_DECISION'})
        self.assertEqual(job['env']['DISPATCH_DECISION'], '${{ inputs.decision }}')
        self.assertEqual(job['env']['DISPATCH_RESUME_RUN'], '${{ inputs.resume_run }}')
        install = next(s for s in job['steps'] if s['name'] == 'Install the pinned core package')
        self.assertNotIn('token', json.dumps(install).lower())
        run = next(s for s in job['steps'] if s['name'] == 'Run the cycle')['run']
        self.assertRegex(run, r'"\$python" -I -B "\$GITHUB_WORKSPACE/pipeline/scripts/cycle_runner\.py" run')

    def test_the_units_guard_takes_one_to_four_unit_ids_and_nothing_else(self):
        guard = next(s for s in load(TEXT)['jobs']['cycle']['steps'] if s['name'] == NAMES[0])['run']
        lines = [line.strip() for line in guard.splitlines() if line.strip().startswith(("unit=", '[[ "$DISPATCH_UNITS"'))]
        self.assertEqual(len(lines), 2)
        script = 'fail() { exit 2; }\n' + '\n'.join(lines) + '\nexit 0\n'
        unit = 'a' + '0' * 62
        accepted = ['python3-13', 'a', 'a b', 'a b c d', 'go1-26 python3-14', unit, '9a']
        refused = ['', 'a b c d e', 'a  b', ' a', 'a ', 'A', 'a_b', '-a', 'a\tb', 'a\nb', 'a' + '0' * 63, 'a;b', 'a$(x)', 'a b c d\n e']
        for value in accepted + refused:
            status = subprocess.run(['bash', '-c', script], env={'DISPATCH_UNITS': value, 'PATH': '/usr/bin:/bin'},
                                    capture_output=True).returncode
            self.assertEqual(status, 0 if value in accepted else 2, repr(value))
        self.assertEqual(_runner().MAX_UNITS, 4)

    def test_the_resume_guard_takes_empty_or_a_run_id_with_an_optional_attempt_and_nothing_else(self):
        guard = next(s for s in load(TEXT)['jobs']['cycle']['steps'] if s['name'] == NAMES[0])['run']
        lines = [line.strip() for line in guard.splitlines() if line.strip().startswith('[[ "$DISPATCH_RESUME_RUN"')]
        self.assertEqual(len(lines), 1)
        script = 'fail() { exit 2; }\n' + lines[0] + '\nexit 0\n'
        accepted = ['', '1', '45206840659', '45206840659-a1', '9' * 19, '1-a' + '9' * 19]
        refused = ['0', '01', '-a1', '1-a', '1-a0', '1-a01', 'a1', '1 ', ' 1', '1-a1 ', '1\n', '1;x', '$(x)', '1-A1', '9' * 20,
                   '1-a' + '9' * 20, '1-b1', '1-a1-a1', '1\n2']
        for value in accepted + refused:
            status = subprocess.run(['bash', '-c', script], env={'DISPATCH_RESUME_RUN': value, 'PATH': '/usr/bin:/bin'},
                                    capture_output=True).returncode
            self.assertEqual(status, 0 if value in accepted else 2, repr(value))

    def test_the_title_names_the_cycle_a_run_resumes_and_the_runner_reads_it_back(self):
        name = next(line for line in TEXT.splitlines() if line.startswith('run-name:'))
        self.assertEqual(name, "run-name: cycle DEV ${{ inputs.units }} at ${{ inputs.sha }}"
                               "${{ inputs.resume_run && format(' resume {0}', inputs.resume_run) || "
                               "inputs.decision && format(' decision {0}', inputs.decision) || '' }}")
        runner = _runner()
        for text, resumes in (('cycle DEV python3-13 at ' + '1' * 40, None),
                              ('cycle DEV a b at ' + '2' * 40 + ' resume 45206840659', '45206840659'),
                              ('cycle DEV a at ' + '3' * 40 + ' resume 45206840659-a2', '45206840659-a2')):
            match = runner.CYCLE_TITLE.fullmatch(text)
            self.assertIsNotNone(match, text)
            self.assertEqual(match[3], resumes)

    def test_the_record_is_uploaded_always_with_the_declared_retention(self):
        step = next(s for s in load(TEXT)['jobs']['cycle']['steps'] if s['name'] == 'Upload the cycle record')
        self.assertEqual(step['if'], 'always()')
        self.assertEqual(step['with']['name'], 'cycle-dev-record-r${{ github.run_id }}-a${{ github.run_attempt }}')
        self.assertEqual(step['with']['retention-days'], 90)

    def test_the_guard_binds_the_run_to_develop_and_to_the_sha(self):
        guard = next(s for s in load(TEXT)['jobs']['cycle']['steps'] if s['name'] == NAMES[0])['run']
        for line in ('[ "$GITHUB_EVENT_NAME" = workflow_dispatch ]', '[ "$GITHUB_REF" = refs/heads/develop ]',
                     '[ "$DISPATCH_SHA" = "$GITHUB_SHA" ]', '[[ "$DISPATCH_SHA" =~ ^[0-9a-f]{40}$ ]]',
                     '.github/workflows/cycle-dev.yml@$GITHUB_REF'):
            self.assertIn(line, guard)
        checkout = next(s for s in load(TEXT)['jobs']['cycle']['steps'] if s['name'] == NAMES[1])
        self.assertEqual(checkout['with']['ref'], '${{ inputs.sha }}')
        self.assertIs(checkout['with']['persist-credentials'], False)

    def test_the_python_is_3_15_and_the_time_limits_leave_room_for_the_budget(self):
        doc = load(TEXT)
        job = doc['jobs']['cycle']
        setup = next(s for s in job['steps'] if s['name'] == 'Set up Python')
        self.assertEqual(str(setup['with']['python-version']), '3.15')
        run = next(s for s in job['steps'] if s['name'] == 'Run the cycle')
        runner = _runner()
        self.assertLessEqual(job['timeout-minutes'], 360)
        self.assertLess(run['timeout-minutes'], job['timeout-minutes'])
        self.assertLess(runner.DEADLINE_MINUTES, run['timeout-minutes'])

    def test_the_workflows_it_dispatches_stay_dispatch_only_and_none_gained_workflow_call(self):
        for name in CHAIN:
            text = (ROOT / '.github/workflows' / name).read_text(encoding='utf-8')
            with self.subTest(workflow=name):
                code = re.sub(r'(?m)^\s*#.*$', '', text)
                self.assertEqual(list(load(text)['on']), ['workflow_dispatch'])
                self.assertNotIn('workflow_call', code)
                self.assertNotIn('schedule', code)

    def test_the_chain_of_the_runner_is_the_chain_of_the_adapter(self):
        runner = _runner()
        self.assertEqual(tuple(runner.STAGE_WORKFLOW[stage] for stage in runner.STAGES), CHAIN)


class CycleWorkflowMutantTests(unittest.TestCase):
    """Each rule of the contract catches the text that breaks it."""

    def broken(self, old, new):
        self.assertIn(old, TEXT)
        return TEXT.replace(old, new, 1)

    def test_every_mutant_is_reported(self):
        cases = {
            'schedule added': self.broken('on:\n  workflow_dispatch:', "on:\n  schedule:\n    - cron: '0 6 * * *'\n  workflow_dispatch:"),
            'workflow_call added': self.broken('on:\n  workflow_dispatch:', 'on:\n  workflow_call:\n  workflow_dispatch:'),
            'push added': self.broken('on:\n  workflow_dispatch:', 'on:\n  push:\n  workflow_dispatch:'),
            'id-token at the job': self.broken('      actions: write\n', '      actions: write\n      id-token: write\n'),
            'write-all': self.broken('    permissions:\n      actions: write\n      contents: read', '    permissions: write-all'),
            'contents write': self.broken('      actions: write\n      contents: read', '      actions: write\n      contents: write'),
            'top-level actions': self.broken('permissions:\n  contents: read\n\ndefaults', 'permissions:\n  contents: read\n  actions: write\n\ndefaults'),
            'role variable named': self.broken('DEV_CONFIG_ROLE: ${{ secrets.DEV_CONFIG_ROLE }}',
                                               'DEV_CONFIG_ROLE: ${{ vars.FACTORY_V2_DEV_OPERATOR_ROLE_ARN }}'),
            'entire variables context': self.broken('DEV_CONFIG_ROLE: ${{ secrets.DEV_CONFIG_ROLE }}',
                                                     'DEV_CONFIG_ROLE: ${{ toJSON( vars ) }}'),
            'unexpected secret': self.broken('DEV_CONFIG_ROLE: ${{ secrets.DEV_CONFIG_ROLE }}',
                                             'DEV_CONFIG_ROLE: ${{ secrets.DEV_CONFIG_ROLE }}\n          EXTRA: ${{ secrets.UNRELATED }}'),
            'aws action': self.broken('      - name: Set up Python', '      - name: Aws\n        uses: aws-actions/configure-aws-credentials@v4\n\n      - name: Set up Python'),
            'destination group': self.broken('group: factory-v2-cycle-DEV', 'group: factory-v2-destination-DEV'),
            'cancels in progress': self.broken('cancel-in-progress: false', 'cancel-in-progress: true'),
            'action not pinned': self.broken('actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1', 'actions/checkout@v7'),
            'another action': self.broken('actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0', 'actions/cache@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0'),
            'input in a shell': self.broken('--units "$DISPATCH_UNITS"', '--units "${{ inputs.units }}"'),
            'failure suppressed': self.broken('      - name: Run the cycle\n', '      - name: Run the cycle\n        continue-on-error: true\n'),
            'environment': self.broken('    runs-on: ubuntu-24.04\n', '    runs-on: ubuntu-24.04\n    environment: dev\n'),
            'resume_run required': self.broken('        required: false\n        default', '        required: true\n        default'),
            'resume_run not empty by default': self.broken("        default: ''", '        default: x'),
            'resume guard removed': self.broken('          [[ "$DISPATCH_RESUME_RUN" =~ ^([1-9][0-9]{0,18}(-a[1-9][0-9]{0,18})?)?$ ]] || fail "resume_run is a run id, or a run id and -a and an attempt"\n', ''),
            'resume input in a shell': self.broken('resume=(--from-run "$DISPATCH_RESUME_RUN")', 'resume=(--from-run "${{ inputs.resume_run }}")'),
            'extra input': self.broken('      units:\n', '      resume:\n        description: x\n        required: false\n        type: string\n      units:\n'),
            'token in the install step': self.broken(
                '          DISTROLESS_FACTORY_BUILD_MODE: pinned\n', '          DISTROLESS_FACTORY_BUILD_MODE: pinned\n          GITHUB_TOKEN: ${{ github.token }}\n'),
            'token at the job': self.broken('      DISPATCH_UNITS: ${{ inputs.units }}\n',
                                            '      DISPATCH_UNITS: ${{ inputs.units }}\n      GH_TOKEN: ${{ github.token }}\n'),
            'runner not isolated': self.broken('"$python" -I -B "$GITHUB_WORKSPACE/pipeline/scripts/cycle_runner.py"',
                                               '"$python" -B "$GITHUB_WORKSPACE/pipeline/scripts/cycle_runner.py"'),
            'step removed': self.broken('      - name: Confirm checked-out commit', '      - name: Another'),
            'HOM enabled by default': self.broken("vars.CYCLE_HOM_ENABLED == 'true'", "vars.CYCLE_HOM_ENABLED != 'false'"),
            'HOM loses DEV dependency': self.broken('    needs: cycle', '    needs: other'),
        }
        for case, text in cases.items():
            with self.subTest(case=case):
                self.assertNotEqual(problems(text), [], case)


if __name__ == '__main__':
    unittest.main()
