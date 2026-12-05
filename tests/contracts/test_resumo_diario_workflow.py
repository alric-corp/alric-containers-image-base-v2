"""Contract of .github/workflows/resumo-diario.yml (#220, D49): the daily summary of the self-healing, on #214.

It reads the detection, the chain and the origins and posts one comment. The contract is closed and offline:

- the one trigger is workflow_dispatch (D49, P3 a: "um workflow proprio so com workflow_dispatch"); the schedule is
  #179's, and neither a cron nor another trigger is here (the cron is described in the document, not enabled);
- the guard accepts exactly the manual dispatch, on develop, of the sha the run executes, and refuses any other event;
- the top-level permissions are contents: read, and the one job adds actions: read and issues: write, nothing else: no
  id-token, no role, no AWS action, no environment, no secret, no repository variable;
- its concurrency group is its own and never cancels in progress;
- every action is pinned by commit SHA and is one of the three the other workflows use;
- the closed list of steps, no dispatch input interpolated into a shell, no continue-on-error;
- the token is handed to the two steps that call GitHub (build and publish) and to no other, and both run the script
  isolated; the publish step runs only when the build says there is something to publish;
- the record is uploaded always, with the declared name and the 90 days of the policy;
- the optional input ``intent`` (the scheduled link of #215) only names the run: it is in the title and nowhere else;
- the optional inputs ``detection_attempt`` and ``detection_digest`` (the same link, review 7423688078) pin the attempt the
  link authenticated and the digest of its artifact; the guard takes them only with a named ``detection_run``;
- without the three, the workflow is, byte for byte, the one of before (``BEFORE_SHA256``): the manual path is today's.

What it does not cover: what the run does (build_tests/test_resumo_diario*.py) and the real GitHub.
Standard library only; no network, no AWS, no git.
"""
from importlib import util
from pathlib import Path
import hashlib
import json
import re
import subprocess
import unittest

from tests.contracts.test_promote_dev_workflow import PINS, load

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / '.github/workflows/resumo-diario.yml'
TEXT = WORKFLOW.read_text(encoding='utf-8')
NAMES = ('Check dispatch origin', 'Check out the requested commit', 'Confirm checked-out commit', 'Set up Python',
         'Build the summary', 'Publish the summary on the parent item', 'Upload the record of the run')
ENV = {'DISPATCH_SHA': '${{ inputs.sha }}', 'FIRST_RUN': '${{ inputs.first_run }}',
       'DETECTION_RUN': '${{ inputs.detection_run }}', 'DETECTION_ATTEMPT': '${{ inputs.detection_attempt }}',
       'DETECTION_DIGEST': '${{ inputs.detection_digest }}'}
ALLOWED_ACTIONS = ('actions/checkout', 'actions/setup-python', 'actions/upload-artifact')
# the title with the intent of the scheduled link (#215), the one of before, and the input that carries it
TITLE = "run-name: resumo diario ${{ github.event_name }} at ${{ github.sha }}${{ inputs.intent && format(' intent {0}', inputs.intent) || '' }}"
TITLE_BEFORE = 'run-name: resumo diario ${{ github.event_name }} at ${{ github.sha }}'
INTENT_INPUT = ("      intent:\n"
                "        description: Optional. The intent token of the cadence link of the daily detection; it only names the run and nothing reads it\n"
                "        required: false\n        default: ''\n        type: string\n")
BEFORE_SHA256 = '5721287b67838f6ba6f55b409c359dcf653580715836e894a5735db6b4e24c71'   # the file at 48ee71a8, before the input
# the text the pinned attempt added (review 7423688078), each piece exactly once
PINNED = (
    ("      detection_attempt:\n"
     "        description: Optional, with detection_run. The attempt to consume instead of the current one, the one the cadence link authenticated\n"
     "        required: false\n        default: ''\n        type: string\n"
     "      detection_digest:\n"
     "        description: Optional, with detection_attempt. The digest of the artifact of that attempt the link admitted; another one refuses\n"
     "        required: false\n        default: ''\n        type: string\n", ''),
    ("      DETECTION_ATTEMPT: ${{ inputs.detection_attempt }}\n      DETECTION_DIGEST: ${{ inputs.detection_digest }}\n", ''),
    ('          [[ "$DETECTION_ATTEMPT" =~ ^([1-9][0-9]{0,2})?$ ]] || fail "detection_attempt is empty or an attempt number"\n'
     '          [[ "$DETECTION_DIGEST" =~ ^(sha256:[0-9a-f]{64})?$ ]] || fail "detection_digest is empty or a SHA-256 digest"\n'
     '          [ -z "$DETECTION_ATTEMPT$DETECTION_DIGEST" ] || [ -n "$DETECTION_RUN" -a -n "$DETECTION_ATTEMPT" ] || fail "an attempt is of a named detection_run"\n', ''),
    (' --detection-run "$DETECTION_RUN" \\\n            --detection-attempt "$DETECTION_ATTEMPT" --detection-digest "$DETECTION_DIGEST"\n',
     ' --detection-run "$DETECTION_RUN"\n'),
)
TOKEN_STEPS = ('Build the summary', 'Publish the summary on the parent item')
FORBIDDEN_TEXT = ('id-token', 'role-to-assume', 'OPERATOR_ROLE_ARN', 'AWS_', 'aws-actions', 'configure-aws-credentials',
                  'workflow_call', 'environment:', 'secrets.', 'vars.', 'toJSON', 'pull_request', 'push:',
                  'factory-v2-destination-DEV', 'actions: write', 'workflow_run', 'curl', 'format(', 'schedule',
                  'cron')


def _script():
    spec = util.spec_from_file_location('resumo_diario_publicacao', ROOT / 'pipeline/scripts/resumo_diario_publicacao.py')
    module = util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _code(text):
    return re.sub(r'(?m)^\s*#.*$', '', text)


def _without_title(text):
    """The text with the one pinned title line left out: ``format(`` is allowed there and nowhere else."""
    return text.replace(TITLE + '\n', '', 1)


def problems(text):
    """The reasons a text is not the closed contract; the empty list is the contract."""
    out = []
    try:
        doc = load(text)
    except ValueError as error:
        return [f'unreadable: {error}']
    if sorted(doc.get('on', {})) != ['workflow_dispatch']:
        out.append('the only trigger is the manual dispatch')
    inputs = doc.get('on', {}).get('workflow_dispatch', {}).get('inputs', {})
    intent = inputs.get('intent', {})
    if not any(line == TITLE for line in text.splitlines()) or text.count('inputs.intent') != 2 \
            or set(intent) != {'description', 'required', 'default', 'type'} or intent.get('type') != 'string' \
            or intent.get('required') is not False or intent.get('default') != '':
        out.append('the optional intent (string, empty by default) is in the pinned title and read nowhere else')
    for name in ('detection_attempt', 'detection_digest'):
        item = inputs.get(name, {})
        if (item.get('type'), item.get('required'), item.get('default')) != ('string', False, ''):
            out.append(f'{name} is an optional string, empty by default')
    if set(inputs) != {'sha', 'first_run', 'detection_run', 'intent', 'detection_attempt', 'detection_digest'} \
            or inputs.get('sha', {}).get('type') != 'string' or inputs.get('sha', {}).get('required') is not True \
            or inputs.get('first_run', {}).get('type') != 'boolean' or inputs.get('first_run', {}).get('default') is not False \
            or inputs.get('first_run', {}).get('required') is not False \
            or inputs.get('detection_run', {}).get('type') != 'string' or inputs.get('detection_run', {}).get('default') != '' \
            or inputs.get('detection_run', {}).get('required') is not False:
        out.append('inputs are sha (required), first_run (boolean, false by default) and detection_run (optional, empty)')
    if doc.get('permissions') != {'contents': 'read'}:
        out.append('top-level contents read only')
    if doc.get('concurrency') != {'group': 'factory-v2-resumo-diario', 'cancel-in-progress': False}:
        out.append('own concurrency group that never cancels in progress')
    jobs = doc.get('jobs', {})
    if list(jobs) != ['summary']:
        return out + ['one summary job only']
    job = jobs['summary']
    if job.get('permissions') != {'actions': 'read', 'contents': 'read', 'issues': 'write'}:
        out.append('job permissions are actions read, contents read and issues write, nothing else')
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
    if [step.get('if') for step in steps] != [None] * 5 + ["steps.build.outputs.publicar == 'true'", 'always()']:
        out.append('every step runs after success, the post only when the build says so, and only the upload always')
    checkout = next((step for step in steps if step.get('name') == NAMES[1]), {})
    if checkout.get('with', {}).get('ref') != '${{ inputs.sha }}' or checkout.get('with', {}).get('persist-credentials') is not False:
        out.append('the checkout is of the sha input and keeps no credential')
    if job.get('env') != ENV:
        out.append('the job env is the five dispatch inputs the job reads')
    guard = next((step.get('run', '') for step in steps if step.get('name') == NAMES[0]), '')
    for line in ('case "$GITHUB_EVENT_NAME" in', 'workflow_dispatch) ;;', '*) fail "manual dispatch required" ;;',
                 '[ "$GITHUB_REF" = refs/heads/develop ]', '[ "$DISPATCH_SHA" = "$GITHUB_SHA" ]',
                 '[[ "$DISPATCH_SHA" =~ ^[0-9a-f]{40}$ ]]', '[[ "$FIRST_RUN" =~ ^(true|false)$ ]]',
                 '[[ "$DETECTION_RUN" =~ ^([1-9][0-9]{0,18})?$ ]]', '.github/workflows/resumo-diario.yml@$GITHUB_REF',
                 '[[ "$DETECTION_ATTEMPT" =~ ^([1-9][0-9]{0,2})?$ ]]', '[[ "$DETECTION_DIGEST" =~ ^(sha256:[0-9a-f]{64})?$ ]]',
                 '[ -z "$DETECTION_ATTEMPT$DETECTION_DIGEST" ] || [ -n "$DETECTION_RUN" -a -n "$DETECTION_ATTEMPT" ]'):
        if line not in guard:
            out.append(f'the guard does not check {line}')
    for name in ('GITHUB_TOKEN', 'GH_TOKEN', 'github.token'):
        holders = [step.get('name') for step in steps if name in json.dumps(step)]
        if holders not in ([], list(TOKEN_STEPS)) or name in json.dumps(job.get('env', {})) or name in json.dumps(doc.get('env', {})):
            out.append('the token is handed to the build and publish steps only')
    for name in TOKEN_STEPS:
        step = next((item for item in steps if item.get('name') == name), {})
        if step.get('env') != {'GITHUB_TOKEN': '${{ github.token }}'}:
            out.append(f'{name}: the token and nothing else')
        if not re.search(r'python3 -I -B "\$GITHUB_WORKSPACE/pipeline/scripts/resumo_diario_publicacao\.py" (build|publish) ',
                         step.get('run', '')):
            out.append(f'{name}: the script of the checkout runs isolated (-I)')
    if tuple(actions) != ALLOWED_ACTIONS:
        out.append('checkout, Python and artifact actions only, in that order')
    for token in FORBIDDEN_TEXT:
        if token in _code(_without_title(text)):
            out.append(f'text {token!r} is not allowed')
    return out


class ResumoDiarioWorkflowContractTests(unittest.TestCase):
    def test_the_workflow_is_the_closed_contract(self):
        self.assertEqual(problems(TEXT), [])

    def test_the_only_trigger_is_the_manual_dispatch_and_no_cron_is_here(self):
        """D49, P3 a. The cron is the coordination's decision (it also needs two tests of other reservations to change)."""
        self.assertEqual(sorted(load(TEXT)['on']), ['workflow_dispatch'])
        self.assertNotRegex(_code(TEXT), r'(?m)^\s*(schedule|push|pull_request\w*|workflow_run|workflow_call|repository_dispatch):')
        self.assertNotIn('cron', _code(TEXT))

    def test_the_title_is_the_one_of_before_plus_only_the_optional_intent(self):
        name = next(line for line in TEXT.splitlines() if line.startswith('run-name:'))
        self.assertEqual(name, TITLE)
        # with an empty intent the expression is '' and the title is the one of before
        self.assertTrue(TITLE.startswith(TITLE_BEFORE + '${{ inputs.intent && '))

    def test_without_the_link_inputs_the_workflow_is_the_one_of_before_byte_for_byte(self):
        # #215/7421290241: the intent changes nothing the summary reads, publishes or decides; the pinned attempt (review
        # 7423688078) is the only other text, so the manual path, with the three inputs empty, is the one of before
        self.assertEqual(TEXT.count(INTENT_INPUT), 1)
        before = TEXT.replace(TITLE, TITLE_BEFORE, 1).replace(INTENT_INPUT, '', 1)
        for added, original in PINNED:
            self.assertEqual(before.count(added), 1, added[:60])
            before = before.replace(added, original, 1)
        self.assertEqual(hashlib.sha256(before.encode('utf-8')).hexdigest(), BEFORE_SHA256)
        doc = load(TEXT)
        self.assertNotIn('intent', json.dumps(doc['jobs']))

    def test_the_two_token_steps_run_the_build_and_the_publish_once_each_and_in_that_order(self):
        steps = load(TEXT)['jobs']['summary']['steps']
        names = [step['name'] for step in steps]
        build = steps[names.index('Build the summary')]
        publish = steps[names.index('Publish the summary on the parent item')]
        self.assertEqual(len(re.findall(r'resumo_diario_publicacao\.py" build', build['run'])), 1)
        self.assertEqual(len(re.findall(r'resumo_diario_publicacao\.py" publish', publish['run'])), 1)
        self.assertEqual(build['id'], 'build')
        for argument in ('--out "$RUNNER_TEMP/resumo-diario"', '--first-run "$FIRST_RUN"', '--detection-run "$DETECTION_RUN"'):
            self.assertIn(argument, build['run'])
        self.assertIn('--plan "$RUNNER_TEMP/resumo-diario"', publish['run'])
        self.assertLess(names.index('Build the summary'), names.index('Publish the summary on the parent item'))
        self.assertEqual(publish['if'], "steps.build.outputs.publicar == 'true'")
        for step in (build, publish):
            self.assertIn('set -euo pipefail', step['run'])
            self.assertIn('unset PYTHONPATH PYTHONHOME', step['run'])
        self.assertNotRegex(_code(TEXT), r'\bgh\b')

    def test_the_arguments_and_outputs_are_the_ones_the_script_declares(self):
        script = _script()
        code = (ROOT / 'pipeline/scripts/resumo_diario_publicacao.py').read_text(encoding='utf-8')
        self.assertIn("add_parser('build')", code)
        self.assertIn("add_parser('publish')", code)
        for option in ('--out', '--first-run', '--detection-run', '--plan'):
            self.assertIn(f"'{option}'", code)
        self.assertIn("choices=('true', 'false')", code)
        self.assertIn('publicar=plan', code)
        self.assertEqual(script.ISSUE, 214)                      # D49: the parent item
        self.assertEqual(script.CHAIN_WORKFLOW, 'cycle-dev.yml')
        self.assertTrue((ROOT / '.github/workflows' / script.CHAIN_WORKFLOW).is_file())

    def test_the_first_run_and_detection_run_guards_take_what_the_script_takes_and_nothing_else(self):
        guard = next(s for s in load(TEXT)['jobs']['summary']['steps'] if s['name'] == NAMES[0])['run']
        lines = [line.strip() for line in guard.splitlines() if line.strip().startswith(('[[ "$FIRST_RUN"', '[[ "$DETECTION_RUN"'))]
        self.assertEqual(len(lines), 2)
        for value, first, run in (('true', 0, 0), ('false', 0, 0), ('', 2, 0), ('True', 2, 0), ('1', 2, 0), ('true ', 2, 0),
                                  ('true\nfalse', 2, 0)):
            script = 'fail() { exit 2; }\n' + lines[0] + '\nexit 0\n'
            status = subprocess.run(['bash', '-c', script], env={'FIRST_RUN': value, 'PATH': '/usr/bin:/bin'}).returncode
            self.assertEqual(status, first, repr(value))
        for value in ('', '1', '123456789', '9' * 19):
            script = 'fail() { exit 2; }\n' + lines[1] + '\nexit 0\n'
            self.assertEqual(subprocess.run(['bash', '-c', script], env={'DETECTION_RUN': value, 'PATH': '/usr/bin:/bin'}).returncode,
                             0, repr(value))
        for value in ('0', '01', '-1', 'abc', ' 1', '1 ', '1.5', '9' * 20, '1;x', '$(x)', '1\n2'):
            script = 'fail() { exit 2; }\n' + lines[1] + '\nexit 0\n'
            self.assertEqual(subprocess.run(['bash', '-c', script], env={'DETECTION_RUN': value, 'PATH': '/usr/bin:/bin'}).returncode,
                             2, repr(value))

    def test_the_pinned_attempt_guard_takes_an_attempt_of_a_named_run_or_nothing(self):
        guard = next(s for s in load(TEXT)['jobs']['summary']['steps'] if s['name'] == NAMES[0])['run']
        lines = [line.strip() for line in guard.splitlines()
                 if line.strip().startswith(('[[ "$DETECTION_ATTEMPT"', '[[ "$DETECTION_DIGEST"', '[ -z "$DETECTION_ATTEMPT'))]
        self.assertEqual(len(lines), 3)
        script = 'fail() { exit 2; }\n' + '\n'.join(lines) + '\nexit 0\n'
        digest = 'sha256:' + 'd' * 64
        for run, attempt, value, status in (('', '', '', 0),                   # the manual path: nothing pinned
                                            ('500', '', '', 0), ('500', '1', '', 0), ('500', '1', digest, 0),
                                            ('', '1', '', 2), ('', '', digest, 2), ('500', '', digest, 2),
                                            ('500', '0', '', 2), ('500', '1000', '', 2), ('500', 'a1', '', 2),
                                            ('500', '1', 'sha256:' + 'd' * 63, 2), ('500', '1', 'd' * 64, 2), ('500', '1', digest + ' ', 2)):
            with self.subTest(run=run, attempt=attempt, digest=value):
                env = {'DETECTION_RUN': run, 'DETECTION_ATTEMPT': attempt, 'DETECTION_DIGEST': value, 'PATH': '/usr/bin:/bin'}
                self.assertEqual(subprocess.run(['bash', '-c', script], env=env).returncode, status)

    def test_the_event_guard_takes_the_manual_dispatch_and_nothing_else(self):
        guard = next(s for s in load(TEXT)['jobs']['summary']['steps'] if s['name'] == NAMES[0])['run']
        start = guard.index('case "$GITHUB_EVENT_NAME" in')
        block = guard[start:guard.index('esac', start) + len('esac')]
        script = 'fail() { exit 2; }\n' + block + '\nexit 0\n'
        for event in ('workflow_dispatch',):
            self.assertEqual(subprocess.run(['bash', '-c', script], env={'GITHUB_EVENT_NAME': event, 'PATH': '/usr/bin:/bin'}).returncode, 0)
        for event in ('schedule', 'push', 'pull_request', 'pull_request_target', 'workflow_run', 'repository_dispatch',
                      'workflow_call', 'issue_comment', '', 'workflow_dispatch ', 'Workflow_dispatch'):
            self.assertEqual(subprocess.run(['bash', '-c', script], env={'GITHUB_EVENT_NAME': event, 'PATH': '/usr/bin:/bin'}).returncode,
                             2, repr(event))

    def test_the_record_is_uploaded_always_with_the_declared_retention(self):
        step = next(s for s in load(TEXT)['jobs']['summary']['steps'] if s['name'] == 'Upload the record of the run')
        self.assertEqual(step['if'], 'always()')
        self.assertEqual(step['with']['name'], 'resumo-diario-record-r${{ github.run_id }}-a${{ github.run_attempt }}')
        self.assertEqual(step['with']['path'], '${{ runner.temp }}/resumo-diario')
        self.assertEqual(step['with']['retention-days'], 90)
        policy = json.loads((ROOT / '.github/artifact-retention.json').read_text(encoding='utf-8'))
        self.assertIn({'workflow': 'resumo-diario.yml', 'name_prefix': 'resumo-diario-record-r', 'retention_days': 90,
                       'basis': 'RD-09'}, policy['artifacts'])

    def test_the_state_is_not_in_the_artifact(self):
        """The count lives in the comment (the artifact expires); the artifact is the diagnosis of one run."""
        code = (ROOT / 'pipeline/scripts/resumo_diario_publicacao.py').read_text(encoding='utf-8')
        self.assertIn('read_state(github.pages', code)
        self.assertNotIn('previous_artifact', code)
        self.assertNotIn('upload', code.lower())

    def test_the_python_is_3_15_and_the_time_limits_nest(self):
        job = load(TEXT)['jobs']['summary']
        setup = next(s for s in job['steps'] if s['name'] == 'Set up Python')
        self.assertEqual(str(setup['with']['python-version']), '3.15')
        limits = [step['timeout-minutes'] for step in job['steps'] if 'timeout-minutes' in step]
        self.assertLess(sum(limits), 25 + job['timeout-minutes'])
        self.assertLessEqual(job['timeout-minutes'], 30)
        for name in TOKEN_STEPS:
            self.assertLess(next(s for s in job['steps'] if s['name'] == name)['timeout-minutes'], job['timeout-minutes'])

    def test_the_contract_refuses_a_workflow_that_is_not_this_one(self):
        """Each rule has a mutant of the text that the contract refuses."""
        mutants = {
            'a schedule': TEXT.replace('on:\n  workflow_dispatch:', "on:\n  schedule:\n    - cron: '17 */2 * * *'\n  workflow_dispatch:"),
            'a push trigger': TEXT.replace('on:\n  workflow_dispatch:', 'on:\n  push:\n  workflow_dispatch:'),
            'the permission to write actions': TEXT.replace('      actions: read\n', '      actions: write\n'),
            'a wider job permission': TEXT.replace('      issues: write\n', '      issues: write\n      pull-requests: write\n'),
            'an id-token': TEXT.replace('      issues: write\n', '      issues: write\n      id-token: write\n'),
            'the token everywhere': TEXT.replace('      FIRST_RUN: ${{ inputs.first_run }}\n',
                                                 '      FIRST_RUN: ${{ inputs.first_run }}\n      GITHUB_TOKEN: ${{ github.token }}\n'),
            'no isolation of the build': TEXT.replace('python3 -I -B "$GITHUB_WORKSPACE/pipeline/scripts/resumo_diario_publicacao.py" build',
                                                      'python3 "$GITHUB_WORKSPACE/pipeline/scripts/resumo_diario_publicacao.py" build'),
            'the post always': TEXT.replace("        if: steps.build.outputs.publicar == 'true'\n", ''),
            'an unpinned action': TEXT.replace('actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1', 'actions/checkout@v4'),
            'another action': TEXT.replace('actions/upload-artifact@', 'actions/cache@'),
            'a failure suppressed': TEXT.replace("        id: build\n", "        id: build\n        continue-on-error: true\n"),
            'the guard without the event': TEXT.replace('*) fail "manual dispatch required" ;;', '*) ;;'),
            'the guard without develop': TEXT.replace('[ "$GITHUB_REF" = refs/heads/develop ] || fail "develop ref required"\n', ''),
            'the guard without the sha': TEXT.replace('[ "$DISPATCH_SHA" = "$GITHUB_SHA" ] || fail "input SHA differs from executed ref"\n', ''),
            'an input in a shell': TEXT.replace('--first-run "$FIRST_RUN"', '--first-run ${{ inputs.first_run }}'),
            'a cancelling group': TEXT.replace('cancel-in-progress: false', 'cancel-in-progress: true'),
            'another group': TEXT.replace('group: factory-v2-resumo-diario', 'group: factory-v2-destination-DEV'),
            'a role': TEXT.replace('      issues: write\n', '      issues: write\n    environment: dev\n'),
            'a secret': TEXT.replace('GITHUB_TOKEN: ${{ github.token }}', 'GITHUB_TOKEN: ${{ secrets.PAT }}', 1),
            'a step the list does not know': TEXT.replace('      - name: Set up Python', '      - name: Extra\n        run: echo\n      - name: Set up Python'),
            'the intent read by the job': TEXT.replace('      DETECTION_RUN: ${{ inputs.detection_run }}\n',
                                                       '      DETECTION_RUN: ${{ inputs.detection_run }}\n      INTENT: ${{ inputs.intent }}\n'),
            'the intent required': TEXT.replace(INTENT_INPUT, INTENT_INPUT.replace('required: false', 'required: true')),
            'another function in the title': TEXT.replace(TITLE, TITLE.replace("format(' intent {0}', inputs.intent)", 'toJSON(inputs)')),
            'the function outside the title': TEXT.replace('name: Factory - Resumo diario do self-healing (manual)',
                                                           "name: ${{ format('x{0}', 'y') }}"),
        }
        for name, text in mutants.items():
            with self.subTest(mutant=name):
                self.assertNotEqual(text, TEXT)
                self.assertNotEqual(problems(text), [])


if __name__ == '__main__':
    unittest.main()
