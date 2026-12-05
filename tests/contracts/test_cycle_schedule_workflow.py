"""Contract of .github/workflows/cycle-schedule.yml (#179 cut 3c-1 and 3c-2, #239): the evaluator reads and starts nothing.

It decides, for each unit, whether a cycle is needed, and writes one record. The contract is closed and offline:

- the triggers are workflow_dispatch and the schedule at minute 17 of each even UTC hour, as declared by the evaluator;
- a scheduled run takes no input: its sha is its own, the mode is fixed `evaluate`, the whole catalog, 120 minutes; the
  guard accepts exactly the manual dispatch and the declared schedule, on develop, and refuses any other event;
- the one value of the input `mode` is `evaluate`, with a default and a guard that refuse any other;
- the top-level permissions are contents: read, and the evaluate job adds only actions: read;
  the optional dispatch job uses actions: write and reads pull requests and checks; no id-token, role, AWS action or environment;
- its concurrency group is its own, never cancels in progress, and is neither the group of the destination nor the one
  of the cycle;
- every action is pinned by commit SHA and is one of the three the other workflows use;
- the closed list of steps, no dispatch input interpolated into a shell, no continue-on-error;
- the title is simple (no expression function);
- the token is handed to the one step that evaluates, and the evaluator runs isolated;
- the record is uploaded always, with the declared name and retention;
- the self-healing job (#215, reservation 7415305859, approval 7421230200) runs after the cycle dispatch, only with
  SELF_HEALING_SCHEDULE_ENABLED on the schedule or self_healing_step on the manual dispatch, with contents: read and
  actions: write and no other permission (no issues: read); its intent is uploaded before the one request, the request
  runs only after that upload, and the receipt follows it; the script runs isolated and the token is in its two steps only.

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
CRON = '17 */2 * * *'
SECOND = '32 */2 * * *'          # the second opportunity of each logical slot (Owner decision #179/7429412689)
CRONS = (CRON, SECOND)
NAMES = ('Check dispatch origin', 'Check out the requested commit', 'Confirm checked-out commit', 'Set up Python',
         'Install the pinned core package', 'Admit the run to its slot', 'Record the slot admission',
         'Record the duplicate of the slot', 'Evaluate the schedule', 'Upload the decision record')
# The admission of a scheduled run to its slot comes before anything of the catalog is read: only the admitted run evaluates,
# a duplicate leaves its receipt and no decision, and the token is in the two steps that read the service.
STEP_IFS = [None] * 5 + ["github.event_name == 'schedule'", "steps.admission.outputs.state == 'ADMITTED'",
                         "steps.admission.outputs.state == 'DUPLICATE'",
                         "github.event_name == 'workflow_dispatch' || steps.admission_record.outcome == 'success'",
                         "always() && steps.admission.outputs.state != 'DUPLICATE'"]
TOKEN_STEPS = ['Admit the run to its slot', 'Evaluate the schedule']
ADMISSION_NAME = 'cycle-schedule-admission-${{ steps.admission.outputs.slot_key }}'
DUPLICATE_NAME = 'cycle-schedule-duplicate-${{ steps.admission.outputs.slot_key }}-r${{ github.run_id }}-a${{ github.run_attempt }}'
EVALUATE_ENV = {'GITHUB_TOKEN': '${{ github.token }}', 'SCHEDULE_CRON': '${{ github.event.schedule }}',
                'ADMISSION_ID': '${{ steps.admission_record.outputs.artifact-id }}',
                'ADMISSION_SHA256': '${{ steps.admission_record.outputs.artifact-digest }}',
                'ADMISSION_READS': '${{ steps.admission.outputs.reads }}'}
ENV = {'DISPATCH_SHA': "${{ github.event_name == 'schedule' && github.sha || inputs.sha }}",
       'DISPATCH_MODE': "${{ github.event_name == 'schedule' && 'evaluate' || inputs.mode }}",
       'DISPATCH_UNITS': "${{ github.event_name == 'schedule' && '' || inputs.units }}",
       'DISPATCH_INTERVAL': "${{ github.event_name == 'schedule' && '120' || inputs.expected_interval_minutes }}"}
ALLOWED_ACTIONS = ('actions/checkout', 'actions/setup-python', 'actions/upload-artifact')
FORBIDDEN_TEXT = ('id-token', 'role-to-assume', 'OPERATOR_ROLE_ARN', 'AWS_', 'aws-actions', 'configure-aws-credentials',
                  'workflow_call', 'environment:', 'secrets.', 'vars.', 'toJSON', 'pull_request', 'push:',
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
    if sorted(doc.get('on', {})) != ['schedule', 'workflow_dispatch']:
        out.append('the triggers are the manual dispatch and the schedule only')
    if doc.get('on', {}).get('schedule') != [{'cron': cron} for cron in CRONS]:
        out.append('the schedule is the twelve daily slots at even hours and their second opportunity')
    inputs = doc.get('on', {}).get('workflow_dispatch', {}).get('inputs', {})
    if set(inputs) != {'sha', 'mode', 'units', 'expected_interval_minutes', 'execute_selected', 'self_healing_step'} \
            or any(inputs[name].get('type') != 'string' for name in inputs if name not in ('execute_selected', 'self_healing_step')) \
            or inputs['self_healing_step'].get('type') != 'boolean' or inputs['self_healing_step'].get('default') is not False \
            or inputs['self_healing_step'].get('required') is not False \
            or inputs['execute_selected'].get('type') != 'boolean' or inputs['execute_selected'].get('default') is not False \
            or inputs.get('sha', {}).get('required') is not True \
            or inputs.get('mode', {}).get('required') is not True or inputs.get('mode', {}).get('default') != 'evaluate' \
            or inputs.get('units', {}).get('required') is not False or inputs.get('units', {}).get('default') != '' \
            or inputs.get('expected_interval_minutes', {}).get('required') is not False \
            or inputs.get('expected_interval_minutes', {}).get('default') != '120':
        out.append('inputs are sha, mode (evaluate by default), units (optional, empty), expected_interval_minutes (optional) '
                   'and the two booleans execute_selected and self_healing_step (false by default)')
    if doc.get('permissions') != {'contents': 'read'}:
        out.append('top-level contents read only')
    if doc.get('concurrency') != {'group': 'factory-v2-cycle-schedule', 'cancel-in-progress': False}:
        out.append('own concurrency group that never cancels in progress')
    jobs = doc.get('jobs', {})
    if list(jobs) != ['evaluate', 'dispatch', 'self-healing']:
        return out + ['evaluation, governed dispatch and self-healing jobs required']
    out.extend(dispatch_problems(jobs['dispatch']))
    out.extend(self_healing_problems(jobs['self-healing']))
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
    if [step.get('if') for step in steps] != STEP_IFS:
        out.append('the admission comes first on the schedule, only an admitted run or a dispatch evaluates, and only the '
                   'upload of a decision runs always (a duplicate has none)')
    admit = next((step for step in steps if step.get('name') == NAMES[5]), {})
    if admit.get('id') != 'admission' or admit.get('env') != {'GITHUB_TOKEN': '${{ github.token }}',
                                                              'SCHEDULE_CRON': '${{ github.event.schedule }}'} \
            or not re.search(r'"\$RUNNER_TEMP/cycle-schedule-venv/bin/python" -I -B "\$GITHUB_WORKSPACE/pipeline/scripts/'
                             r'cycle_schedule\.py" admit', admit.get('run', '')):
        out.append('the admission runs the isolated evaluator with the token and the cron, nothing else')
    receipts = [step for step in steps if step.get('name') in NAMES[6:8]]
    if [(step.get('id'), step.get('with', {}).get('name'), step.get('with', {}).get('if-no-files-found'),
         step.get('with', {}).get('retention-days')) for step in receipts] != [
            ('admission_record', ADMISSION_NAME, 'error', 90), (None, DUPLICATE_NAME, 'error', 90)]:
        out.append('the admission is named by its slot alone and the duplicate by its slot, run and attempt')
    checkout = next((step for step in steps if step.get('name') == NAMES[1]), {})
    if checkout.get('with', {}).get('ref') != "${{ github.event_name == 'schedule' && github.sha || inputs.sha }}":
        out.append('the checkout is of the sha the run executes: its own on the schedule, the input on the dispatch')
    evaluate = next((step for step in steps if step.get('name') == 'Evaluate the schedule'), {})
    if evaluate.get('env') != EVALUATE_ENV:
        out.append('the evaluate step has the token, the cron that fired the run and the admission it verifies, nothing else')
    if job.get('env') != ENV:
        out.append('a scheduled run takes no input: its sha, the fixed mode, no units and 120 minutes')
    if job.get('outputs', {}).get('admission') != '${{ steps.admission.outputs.state }}':
        out.append('the evaluation tells the dispatch whether the run was admitted to its slot')
    guard = next((step.get('run', '') for step in steps if step.get('name') == NAMES[0]), '')
    for line in ('[ "$DISPATCH_MODE" = evaluate ]', '[[ "$DISPATCH_INTERVAL" =~ ^[1-9][0-9]{0,4}$ ]]',
                 'case "$GITHUB_EVENT_NAME" in', 'workflow_dispatch) ;;',
                 "[ \"$SCHEDULE_CRON\" = '17 */2 * * *' ]", "[ \"$SCHEDULE_CRON\" = '32 */2 * * *' ]",
                 "[ \"$DISPATCH_UNITS\" = '' ]", '[ "$DISPATCH_INTERVAL" = 120 ]',
                 '*) fail "manual dispatch or the declared schedule required" ;;', '[ "$GITHUB_REF" = refs/heads/develop ]',
                 '[ "$DISPATCH_SHA" = "$GITHUB_SHA" ]', '[[ "$DISPATCH_SHA" =~ ^[0-9a-f]{40}$ ]]',
                 '.github/workflows/cycle-schedule.yml@$GITHUB_REF'):
        if line not in guard:
            out.append(f'the guard does not check {line}')
    for name in ('GITHUB_TOKEN', 'GH_TOKEN', 'github.token'):
        holders = [step.get('name') for step in steps if name in json.dumps(step)]
        if holders not in ([], TOKEN_STEPS) or name in json.dumps(job.get('env', {})) or name in json.dumps(doc.get('env', {})):
            out.append('the token is handed to the admission and evaluate steps only')
    if not any(re.search(r'"\$python" -I -B ', step.get('run', '')) for step in steps if step.get('name') == 'Evaluate the schedule'):
        out.append('the evaluator runs isolated (-I)')
    if tuple(actions) != ALLOWED_ACTIONS + ('actions/upload-artifact',) * 2:
        out.append('checkout, Python and artifact actions only, in that order (the admission, the duplicate and the decision)')
    for token in FORBIDDEN_TEXT:
        if token in re.sub(r'(?m)^\s*#.*$', '', text.partition('\n  dispatch:\n')[0]):
            out.append(f'text {token!r} is not allowed')
    return out


SELF_HEALING_IF = ("!cancelled() && github.ref == 'refs/heads/develop' && ((github.event_name == 'schedule' && "
                   "vars.SELF_HEALING_SCHEDULE_ENABLED == 'true') || (github.event_name == 'workflow_dispatch' && "
                   "inputs.self_healing_step == true))")
SELF_HEALING_STEPS = ('Check the self-healing authority', 'Check out the scheduled source', 'Set up Python',
                      'Prepare the self-healing step', 'Record the self-healing intent', 'Dispatch the self-healing step',
                      'Record the self-healing receipt')
SELF_HEALING_ENV = {'SELF_HEALING_SCHEDULE_ENABLED': '${{ vars.SELF_HEALING_SCHEDULE_ENABLED }}',
                    'SELF_HEALING_STEP': '${{ inputs.self_healing_step }}', 'SCHEDULE_CRON': '${{ github.event.schedule }}'}
STEP_KEY = 'self-healing-intent-${{ steps.prepare.outputs.intent_key }}-r${{ github.run_id }}-a${{ github.run_attempt }}'
STEP_RECEIPT = 'self-healing-dispatch-${{ steps.prepare.outputs.intent_key }}-r${{ github.run_id }}-a${{ github.run_attempt }}'


def self_healing_problems(job):
    """The self-healing job as a closed contract; the empty list is the contract."""
    out = []
    if job.get('needs') != 'dispatch' or job.get('if') != SELF_HEALING_IF:
        out.append('self-healing follows the cycle dispatch and runs only on its own activation')
    if job.get('permissions') != {'contents': 'read', 'actions': 'write'} or job.get('runs-on') != 'ubuntu-24.04':
        out.append('self-healing permissions are contents read and actions write, nothing else')
    if set(job) != {'name', 'needs', 'if', 'runs-on', 'timeout-minutes', 'permissions', 'env', 'steps'} \
            or job.get('env') != SELF_HEALING_ENV:
        out.append('unexpected self-healing job capability')
    steps = job.get('steps', [])
    if tuple(step.get('name') for step in steps) != SELF_HEALING_STEPS:
        return out + ['closed self-healing step order']
    if steps[1].get('with') != {'ref': '${{ github.sha }}', 'persist-credentials': False}:
        out.append('self-healing checkout must use the scheduled SHA without persisted credentials')
    for index, step in enumerate(steps):
        if 'uses' in step:
            action, _, rev = step['uses'].partition('@')
            if action not in ALLOWED_ACTIONS or rev != PINS.get(action):
                out.append('unapproved action in self-healing')
        if 'continue-on-error' in step or '${{' in step.get('run', ''):
            out.append('self-healing cannot suppress failures or interpolate expressions into shell')
        if 'if' in step and index < 4:
            out.append('a required self-healing step can be skipped')
    if steps[4].get('if') != "steps.prepare.outputs.action == 'DETECCAO' || steps.prepare.outputs.action == 'RESUMO'" \
            or steps[5].get('if') != "steps.intent.outcome == 'success'" \
            or steps[6].get('if') != "!cancelled() && steps.send.outputs.receipt_written == 'true'":
        out.append('the request needs its uploaded intent, and the receipt follows the request')
    if steps[4].get('with', {}).get('name') != STEP_KEY or steps[6].get('with', {}).get('name') != STEP_RECEIPT \
            or steps[5].get('env', {}).get('INTENT_NAME') != STEP_KEY:
        out.append('the intent and the receipt are named by their literal prefixes, the key, the run and the attempt')
    holders = [step.get('name') for step in steps if 'github.token' in json.dumps(step)]
    if holders != ['Prepare the self-healing step', 'Dispatch the self-healing step'] or 'secrets.' in json.dumps(job) \
            or 'issues' in json.dumps(job.get('permissions')):
        out.append('the token is in the prepare and send steps only, and no other credential or permission')
    for index in (3, 5):
        if not re.search(r'python3 -I -B pipeline/scripts/self_healing_schedule\.py (prepare|send) ', steps[index].get('run', '')):
            out.append('the self-healing script runs isolated (-I)')
    return out


DISPATCH_IF = ("github.ref == 'refs/heads/develop' && ((github.event_name == 'schedule' && "
               "vars.CYCLE_DEV_SCHEDULE_ENABLED == 'true' && needs.evaluate.outputs.admission == 'ADMITTED') || "
               "(github.event_name == 'workflow_dispatch' && "
               "inputs.execute_selected == true))")


def dispatch_problems(job):
    out = []
    if job.get('needs') != 'evaluate' or job.get('if') != DISPATCH_IF:
        out.append('dispatch must follow successful evaluation and an explicit activation')
    if job.get('permissions') != {'actions': 'write', 'contents': 'read', 'pull-requests': 'read', 'checks': 'read'} \
            or job.get('runs-on') != 'ubuntu-24.04':
        out.append('dispatch permissions or runner outside contract')
    if set(job) != {'name', 'needs', 'if', 'runs-on', 'timeout-minutes', 'permissions', 'env', 'steps'}:
        out.append('unexpected dispatch job capability')
    steps = job.get('steps', [])
    expected = ('Check dispatch authority', 'Check out evaluated source', 'Set up Python',
                'Install the evaluated catalog', 'Verify the decision and prepare the handoff',
                'Record the dispatch intent', 'Dispatch through the cycle runner', 'Record the dispatched cycle',
                'Verify repetition of the manual proof', 'Publish pin update requests', 'Advance the PIN history checkpoint',
                'Upload the PIN history checkpoint', 'Dispatch mechanical PINs ${{ steps.prepare.outputs.pin_keys }}',
                'Record PINs stopped before POST ${{ steps.pin_send.outputs.unsubmitted_pin_keys }}',
                'Record the mechanical merge intent', 'Dispatch mechanical merge ${{ steps.pin_send.outputs.merge_operation }}')
    if tuple(step.get('name') for step in steps) != expected:
        return out + ['closed governed dispatch step order']
    if steps[1].get('with') != {'ref': '${{ github.sha }}', 'persist-credentials': False}:
        out.append('dispatch checkout must use the evaluated SHA without persisted credentials')
    for step in steps:
        if 'uses' in step:
            action, _, rev = step['uses'].partition('@')
            if action not in ALLOWED_ACTIONS or rev != PINS.get(action):
                out.append('unapproved action in dispatch')
        if 'continue-on-error' in step or '${{' in step.get('run', ''):
            out.append('dispatch cannot suppress failures or interpolate expressions into shell')
    for index, step in enumerate(steps):
        if 'if' in step and index < 5:
            out.append('required dispatch guard can be skipped')
    if 'secrets.' in json.dumps(job) or 'toJSON(vars)' in json.dumps(job):
        out.append('unexpected credential in dispatch')
    if steps[5].get('if') != "steps.prepare.outputs.action == 'CYCLE'" or steps[6].get('if') != steps[5].get('if'):
        out.append('cycle dispatch requires a recorded cycle intent')
    return out


class CycleScheduleWorkflowContractTests(unittest.TestCase):
    def test_pin_dispatch_uses_the_two_uploaded_zip_identities_only_on_the_authorized_cron(self):
        dispatch = load(TEXT)['jobs']['dispatch']
        publish, advance, upload, send, stopped = dispatch['steps'][-7:-2]
        self.assertEqual(publish['id'], 'pin_record')
        self.assertEqual(send['id'], 'pin_send')
        self.assertEqual(stopped['if'], "!cancelled() && steps.pin_send.outputs.unsubmitted_pin_keys != ''")
        self.assertEqual(publish['with']['name'], 'cycle-schedule-pin-requests-r${{ github.run_id }}-a${{ github.run_attempt }}')
        authorized_cron = "!cancelled() && github.event_name == 'schedule' && github.run_attempt == '1' && vars.CYCLE_DEV_SCHEDULE_ENABLED == 'true'"
        self.assertEqual(advance['if'], authorized_cron + " && steps.catalog.outcome == 'success'")
        self.assertIn('checkpoint-pin-history', advance['run'])
        self.assertEqual(upload['if'], "!cancelled() && steps.pin_history.outcome == 'success' && steps.pin_history.outputs.history_written == 'true'")
        self.assertEqual(upload['id'], 'pin_history_record')
        self.assertEqual(upload['with'], {'name': 'cycle-schedule-pin-history-v1', 'path': '${{ runner.temp }}/cycle-handoff/pin-history.json',
                                          'if-no-files-found': 'error', 'retention-days': 90})
        self.assertEqual(send['if'], authorized_cron + " && steps.pin_record.outcome == 'success'")
        self.assertEqual(send['env'], {'GITHUB_TOKEN': '${{ github.token }}', 'PIN_KEYS': '${{ steps.prepare.outputs.pin_keys }}',
                                       'PIN_ID': '${{ steps.pin_record.outputs.artifact-id }}',
                                       'PIN_SHA256': '${{ steps.pin_record.outputs.artifact-digest }}',
                                       'PIN_HISTORY_ID': '${{ steps.pin_history_record.outputs.artifact-id }}',
                                       'PIN_HISTORY_SHA256': '${{ steps.pin_history_record.outputs.artifact-digest }}',
                                       'PIN_HISTORY_READS': '${{ steps.pin_history.outputs.history_reads }}'})
        self.assertEqual(dispatch['env']['DECISION_ID'], '${{ needs.evaluate.outputs.decision_artifact_id }}')
        self.assertEqual(dispatch['env']['DECISION_SHA256'], '${{ needs.evaluate.outputs.decision_artifact_sha256 }}')
        self.assertIn('pipeline/scripts/cycle_runner.py dispatch-pin-requests', send['run'])
        for pair in ('--decision-run "$GITHUB_RUN_ID" --decision-attempt "$GITHUB_RUN_ATTEMPT"',
                     '--artifact-id "$DECISION_ID" --artifact-sha256 "$DECISION_SHA256"',
                     '--request-artifact-id "$PIN_ID" --request-artifact-sha256 "$PIN_SHA256"',
                     '--history-artifact-id "$PIN_HISTORY_ID" --history-artifact-sha256 "$PIN_HISTORY_SHA256"',
                     '--prepare-merge "$RUNNER_TEMP/cycle-handoff/merge-intent.json"'):
            self.assertIn(pair, send['run'])

    def test_mechanical_merge_requires_the_prior_uploaded_intent_and_both_activations(self):
        dispatch = load(TEXT)['jobs']['dispatch']
        intent, send = dispatch['steps'][-2:]
        self.assertEqual(dispatch['env']['MECHANICAL_UPDATE_ENABLED'], '${{ vars.MECHANICAL_UPDATE_ENABLED }}')
        self.assertEqual(intent['id'], 'merge_intent')
        self.assertEqual(intent['if'], "!cancelled() && steps.pin_send.outcome == 'success' && steps.pin_send.outputs.merge_operation != ''")
        self.assertEqual(intent['with'], {'name': 'cycle-schedule-pin-merge-intent-${{ steps.pin_send.outputs.merge_operation }}',
                                         'path': '${{ runner.temp }}/cycle-handoff/merge-intent.json',
                                         'if-no-files-found': 'error', 'retention-days': 90})
        self.assertEqual(send['if'], "!cancelled() && github.event_name == 'schedule' && github.run_attempt == '1' && "
                         "vars.CYCLE_DEV_SCHEDULE_ENABLED == 'true' && vars.MECHANICAL_UPDATE_ENABLED == 'true' && "
                         "steps.merge_intent.outcome == 'success'")
        self.assertEqual(send['env']['MERGE_INTENT_ID'], '${{ steps.merge_intent.outputs.artifact-id }}')
        self.assertEqual(send['env']['MERGE_INTENT_SHA256'], '${{ steps.merge_intent.outputs.artifact-digest }}')
        self.assertEqual(send['env']['MERGE_READS'], '${{ steps.pin_send.outputs.merge_reads }}')
        self.assertIn('pipeline/scripts/cycle_runner.py dispatch-pin-merge', send['run'])
        for pair in ('--merge-operation "$MERGE_OPERATION" --merge-reads "$MERGE_READS"',
                     '--merge-intent-id "$MERGE_INTENT_ID" --merge-intent-sha256 "$MERGE_INTENT_SHA256"',
                     '--artifact-id "$DECISION_ID" --artifact-sha256 "$DECISION_SHA256"',
                     '--request-artifact-id "$PIN_ID" --request-artifact-sha256 "$PIN_SHA256"'):
            self.assertIn(pair, send['run'])

    def test_the_evaluation_exposes_the_uploaded_decision_identity(self):
        job = load(TEXT)['jobs']['evaluate']
        upload = job['steps'][-1]
        self.assertEqual(upload['id'], 'decision_record')
        self.assertEqual(job['outputs'], {
            'decision_artifact_id': '${{ steps.decision_record.outputs.artifact-id }}',
            'decision_artifact_sha256': '${{ steps.decision_record.outputs.artifact-digest }}',
            'admission': '${{ steps.admission.outputs.state }}',
        })

    def test_the_workflow_is_the_closed_contract(self):
        self.assertEqual(problems(TEXT), [])

    def test_dispatch_guard_checks_event_switch_ref_and_decision(self):
        job = load(TEXT)['jobs']['dispatch']
        repo = 'alric-corp/alric-containers-image-base-v2'
        env = {'GITHUB_REPOSITORY': repo, 'GITHUB_REF': 'refs/heads/develop',
               'GITHUB_WORKFLOW_REF': repo + '/.github/workflows/cycle-schedule.yml@refs/heads/develop',
               'CYCLE_DEV_SCHEDULE_ENABLED': 'true', 'GITHUB_EVENT_NAME': 'schedule', 'EXECUTE_SELECTED': '',
               'DECISION_ID': '123', 'DECISION_SHA256': 'c' * 64}
        tests = [({}, True), ({'CYCLE_DEV_SCHEDULE_ENABLED': 'TRUE'}, False),
                 ({'CYCLE_DEV_SCHEDULE_ENABLED': ''}, False), ({'GITHUB_REF': 'refs/heads/other'}, False),
                 ({'GITHUB_WORKFLOW_REF': 'another'}, False), ({'GITHUB_EVENT_NAME': 'push'}, False),
                 ({'DECISION_ID': '0'}, False), ({'DECISION_SHA256': '123'}, False),
                 ({'GITHUB_EVENT_NAME': 'workflow_dispatch', 'EXECUTE_SELECTED': 'false'}, False),
                 ({'GITHUB_EVENT_NAME': 'workflow_dispatch', 'EXECUTE_SELECTED': 'true',
                   'CYCLE_DEV_SCHEDULE_ENABLED': ''}, True)]
        guard = job['steps'][0]['run']
        for changes, accepted in tests:
            with self.subTest(changes=changes):
                status = subprocess.run(['/bin/bash', '-c', guard], env=env | changes).returncode
                self.assertEqual(status, 0 if accepted else 2)

    def test_the_self_healing_guard_takes_its_own_activation_and_nothing_else(self):
        job = load(TEXT)['jobs']['self-healing']
        repo = 'alric-corp/alric-containers-image-base-v2'
        env = {'GITHUB_REPOSITORY': repo, 'GITHUB_REF': 'refs/heads/develop',
               'GITHUB_WORKFLOW_REF': repo + '/.github/workflows/cycle-schedule.yml@refs/heads/develop',
               'SELF_HEALING_SCHEDULE_ENABLED': 'true', 'GITHUB_EVENT_NAME': 'schedule', 'SELF_HEALING_STEP': '',
               'SCHEDULE_CRON': CRON}
        tests = [({}, True), ({'SELF_HEALING_SCHEDULE_ENABLED': 'TRUE'}, False), ({'SELF_HEALING_SCHEDULE_ENABLED': ''}, False),
                 ({'SCHEDULE_CRON': SECOND}, True), ({'SCHEDULE_CRON': '17 11 * * *'}, False), ({'SCHEDULE_CRON': '32 */3 * * *'}, False),
                 ({'SCHEDULE_CRON': ''}, False), ({'GITHUB_REF': 'refs/heads/other'}, False),
                 ({'GITHUB_WORKFLOW_REF': 'another'}, False), ({'GITHUB_EVENT_NAME': 'push'}, False),
                 ({'GITHUB_REPOSITORY': 'other/repository'}, False),
                 ({'GITHUB_EVENT_NAME': 'workflow_dispatch', 'SELF_HEALING_STEP': 'false'}, False),
                 ({'GITHUB_EVENT_NAME': 'workflow_dispatch', 'SELF_HEALING_STEP': 'true', 'SELF_HEALING_SCHEDULE_ENABLED': ''}, True)]
        guard = job['steps'][0]['run']
        for changes, accepted in tests:
            with self.subTest(changes=changes):
                status = subprocess.run(['/bin/bash', '-c', guard], env=env | changes).returncode
                self.assertEqual(status, 0 if accepted else 2)

    def test_the_self_healing_intent_precedes_its_request_and_its_receipt_follows(self):
        steps = load(TEXT)['jobs']['self-healing']['steps']
        prepare, intent, send, receipt = steps[3:7]
        self.assertIn('prepare --intent-out "$RUNNER_TEMP/self-healing-step/intent.json"', prepare['run'])
        self.assertEqual((intent['id'], intent['with']['path']), ('intent', '${{ runner.temp }}/self-healing-step/intent.json'))
        self.assertEqual(send['env']['INTENT_ID'], '${{ steps.intent.outputs.artifact-id }}')
        self.assertEqual(send['env']['INTENT_SHA256'], '${{ steps.intent.outputs.artifact-digest }}')
        for option in ('--intent-name "$INTENT_NAME"', '--intent-artifact-id "$INTENT_ID"',
                       '--intent-artifact-sha256 "$INTENT_SHA256"', '--receipt-out "$RUNNER_TEMP/self-healing-step/receipt.json"'):
            self.assertIn(option, send['run'])
        self.assertEqual(receipt['with']['path'], '${{ runner.temp }}/self-healing-step/receipt.json')
        for step in (intent, receipt):
            self.assertEqual((step['with']['if-no-files-found'], step['with']['retention-days']), ('error', 90))
        # the names the script reads are the names the workflow writes
        spec = util.spec_from_file_location('self_healing_schedule', ROOT / 'pipeline/scripts/self_healing_schedule.py')
        script = util.module_from_spec(spec)
        spec.loader.exec_module(script)
        rendered = STEP_KEY.replace('${{ steps.prepare.outputs.intent_key }}', '20261205-deteccao') \
            .replace('${{ github.run_id }}', '9').replace('${{ github.run_attempt }}', '1')
        self.assertEqual(rendered, script.intent_name('20261205', 'deteccao', 9, 1))
        self.assertEqual(rendered.replace('self-healing-intent-', 'self-healing-dispatch-', 1),
                         script.receipt_name('20261205', 'deteccao', 9, 1))
        self.assertEqual(script.SCHEDULE_CRONS, CRONS)
        self.assertEqual(script.ADMISSION_PREFIX + '${{ steps.admission.outputs.slot_key }}', ADMISSION_NAME)

    def test_the_contract_refuses_a_self_healing_job_that_is_not_this_one(self):
        mutants = {
            'issues read': TEXT.replace('      contents: read\n      actions: write\n    env:\n      SELF_HEALING',
                                        '      contents: read\n      actions: write\n      issues: read\n    env:\n      SELF_HEALING'),
            'the request without its intent': TEXT.replace("        if: steps.intent.outcome == 'success'\n", ''),
            'another variable': TEXT.replace("vars.SELF_HEALING_SCHEDULE_ENABLED == 'true') ||", "vars.CYCLE_DEV_SCHEDULE_ENABLED == 'true') ||"),
            'before the cycle dispatch': TEXT.replace('    needs: dispatch\n    if: "!cancelled()', '    needs: evaluate\n    if: "!cancelled()'),
            'not isolated': TEXT.replace('python3 -I -B pipeline/scripts/self_healing_schedule.py prepare',
                                         'python3 pipeline/scripts/self_healing_schedule.py prepare'),
            'an unnamed intent': TEXT.replace('name: self-healing-intent-${{', 'name: other-${{'),
        }
        for name, text in mutants.items():
            with self.subTest(mutant=name):
                self.assertNotEqual(text, TEXT)
                self.assertNotEqual(problems(text), [])

    def test_intent_precedes_post_and_child_receipt_follows_post(self):
        steps = load(TEXT)['jobs']['dispatch']['steps']
        prepare, intent, send, receipt, repeat, pins = steps[4:10]
        self.assertIn('--prepare-intent "$RUNNER_TEMP/cycle-handoff/intent.json"', prepare['run'])
        self.assertEqual(intent['id'], 'intent')
        self.assertEqual(send['env']['INTENT_ID'], '${{ steps.intent.outputs.artifact-id }}')
        self.assertEqual(send['env']['INTENT_SHA256'], '${{ steps.intent.outputs.artifact-digest }}')
        for option in ('--intent-artifact-id "$INTENT_ID"', '--intent-artifact-sha256 "$INTENT_SHA256"',
                       '--receipt-out "$RUNNER_TEMP/cycle-handoff/dispatch-receipt.json"'):
            self.assertIn(option, send['run'])
        self.assertEqual(receipt['if'], "steps.send.outputs.child_receipt == 'true'")
        self.assertEqual(repeat['if'], "github.event_name == 'workflow_dispatch' && steps.send.outputs.child_receipt == 'true'")
        self.assertIn('--prepare-intent "$repeat_dir/intent.json"', repeat['run'])
        self.assertNotIn('--intent-artifact-id', repeat['run'])
        self.assertIn("grep -Fxq 'action=ALREADY_DISPATCHED'", repeat['run'])
        self.assertIn('[[ ! -e "$repeat_dir/intent.json" ]]', repeat['run'])
        self.assertEqual(pins['if'], "!cancelled() && steps.prepare.outputs.pin_requests == 'true'")
        for step, filename in ((intent, 'intent.json'), (receipt, 'dispatch-receipt.json'), (pins, 'pin-update-request.json')):
            self.assertEqual(step['with']['path'], '${{ runner.temp }}/cycle-handoff/' + filename)
            self.assertEqual(step['with']['if-no-files-found'], 'error')
            self.assertEqual(step['with']['retention-days'], 90)

    def test_the_title_is_a_plain_text_with_two_inputs_and_no_function(self):
        name = next(line for line in TEXT.splitlines() if line.startswith('run-name:'))
        self.assertEqual(name, "run-name: cycle schedule ${{ github.event_name }} ${{ github.event_name == 'schedule' && 'evaluate' || inputs.mode }} at ${{ github.sha }}")
        self.assertNotRegex(name, r'format\(|fromJSON|toJSON|contains\(')

    def test_the_evaluate_step_hands_the_token_and_nothing_else_and_names_no_variable(self):
        step = next(s for s in load(TEXT)['jobs']['evaluate']['steps'] if s['name'] == 'Evaluate the schedule')
        self.assertEqual(step['env'], EVALUATE_ENV)
        code = step['run']
        self.assertIn('set -euo pipefail', code)
        self.assertEqual(len(re.findall(r'cycle_schedule\.py"? evaluate', code)), 1)
        self.assertNotIn('vars.', json.dumps(load(TEXT)['jobs']['evaluate']))
        for argument in ('--mode "$DISPATCH_MODE"', '--sha "$DISPATCH_SHA"', '--units "$DISPATCH_UNITS"',
                         '--expected-interval-minutes "$DISPATCH_INTERVAL"', '--deadline-seconds 600',
                         '--workflows "$GITHUB_WORKSPACE/.github/workflows"', '--root "$GITHUB_WORKSPACE"',
                         '--origins "$GITHUB_WORKSPACE/pipeline/route-origins.json"'):
            self.assertIn(argument, code)
        self.assertNotRegex(code, r'\bgh\b|curl|dispatch(es)?\b.*api')

    def test_the_evaluate_step_passes_no_limit_so_a_scheduled_run_takes_the_declared_defaults(self):
        run = next(s for s in load(TEXT)['jobs']['evaluate']['steps'] if s['name'] == 'Evaluate the schedule')['run']
        options = sorted(re.findall(r'(--[a-z0-9-]+)', run))
        # --origins is the one declaration of the commit (D42, #239): the evaluator refuses a scheduled run that reads another
        self.assertEqual(options, ['--admission-artifact-id', '--admission-artifact-sha256', '--admission-reads', '--cli',
                                   '--deadline-seconds', '--expected-interval-minutes', '--mode', '--origins', '--out-dir', '--root',
                                   '--sha', '--units', '--workflows'])
        # the admission is passed on the schedule only, from the step that uploaded it (a dispatch has no slot)
        self.assertIn('if [ "$GITHUB_EVENT_NAME" = schedule ]; then', run)
        for pair in ('--admission-artifact-id "$ADMISSION_ID"', '--admission-artifact-sha256 "$ADMISSION_SHA256"',
                     '--admission-reads "$ADMISSION_READS"', '"${admission[@]}"'):
            self.assertIn(pair, run)
        for limit in ('--max-units', '--max-requests', '--max-cycle-runs-per-day', '--window-hours', '--max-in-flight-minutes',
                      '--max-baseline-age-days', '--max-active-units'):
            self.assertNotIn(limit, run)
        self.assertEqual(len(re.findall(r'--origins "\$GITHUB_WORKSPACE/pipeline/route-origins\.json"', run)), 1)
        self.assertNotIn('inputs.', run)           # the declaration is no input: neither a dispatch nor a schedule picks the file

    def test_the_token_is_in_the_evaluate_step_only_and_the_evaluator_runs_isolated(self):
        doc = load(TEXT)
        self.assertNotIn('env', doc)
        job = doc['jobs']['evaluate']
        for name, step in ((s['name'], s) for s in job['steps']):
            carries = 'GITHUB_TOKEN' in str(step.get('env', {})) or 'GH_TOKEN' in str(step.get('env', {})) \
                or 'github.token' in str(step) or 'GITHUB_TOKEN' in step.get('run', '') or 'GH_TOKEN' in step.get('run', '')
            self.assertEqual(carries, name in TOKEN_STEPS, name)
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
        self.assertEqual(step['if'], "always() && steps.admission.outputs.state != 'DUPLICATE'")
        self.assertEqual(step['with']['name'], 'cycle-schedule-decision-r${{ github.run_id }}-a${{ github.run_attempt }}')
        self.assertEqual(step['with']['retention-days'], 90)
        policy = json.loads((ROOT / '.github/artifact-retention.json').read_text(encoding='utf-8'))
        for prefix in ('cycle-schedule-decision-r', 'cycle-schedule-admission-', 'cycle-schedule-duplicate-'):
            self.assertIn({'workflow': 'cycle-schedule.yml', 'name_prefix': prefix, 'retention_days': 90, 'basis': 'RD-09'},
                          policy['artifacts'])
        script = _script()
        self.assertEqual((script.ADMISSION_PREFIX, script.DUPLICATE_PREFIX), ('cycle-schedule-admission-', 'cycle-schedule-duplicate-'))
        # the admission reads the jobs of a run of the slot by these names (#179/7432045159): the job and the step of the evaluation
        job = load(TEXT)['jobs']['evaluate']
        self.assertEqual((script.EVALUATE_JOB, script.EVALUATE_STEP, script.ADMISSION_STEP), (job['name'], NAMES[8], NAMES[6]))
        self.assertEqual((job['steps'][8]['name'], job['steps'][6]['name']), (script.EVALUATE_STEP, script.ADMISSION_STEP))
        # every step of this version, in order, and those of the version before the second opportunity (b4fa317f, #377)
        self.assertEqual(script.EVALUATION_STEPS, tuple(step['name'] for step in job['steps']))
        self.assertEqual(TEXT.encode('utf-8').count(script.ADMISSION_MARKER), 1)       # the version of a run is told by this step
        self.assertEqual(script.EVALUATION_STEPS_BEFORE, ('Check dispatch origin', 'Check out the requested commit',
                                                          'Confirm checked-out commit', 'Set up Python', 'Install the pinned core package',
                                                          'Evaluate the schedule', 'Upload the decision record'))

    def test_the_guard_binds_the_run_to_develop_and_to_the_sha(self):
        doc = load(TEXT)
        checkout = next(s for s in doc['jobs']['evaluate']['steps'] if s['name'] == NAMES[1])
        self.assertEqual(checkout['with']['ref'], "${{ github.event_name == 'schedule' && github.sha || inputs.sha }}")
        self.assertIs(checkout['with']['persist-credentials'], False)

    def test_the_python_is_3_15_and_the_time_limits_hold_the_budget_of_the_evaluator(self):
        job = load(TEXT)['jobs']['evaluate']
        setup = next(s for s in job['steps'] if s['name'] == 'Set up Python')
        self.assertEqual(str(setup['with']['python-version']), '3.15')
        run = next(s for s in job['steps'] if s['name'] == 'Evaluate the schedule')
        self.assertLessEqual(job['timeout-minutes'], 30)
        self.assertLess(run['timeout-minutes'], job['timeout-minutes'])

    def test_no_workflow_has_a_schedule_trigger_and_the_evaluator_has_no_way_to_dispatch(self):
        # The name is kept from 3c-1 (no test name is lost); since 3c-2 the evaluator alone has the trigger, and it still cannot dispatch.
        scheduled = []
        for path in sorted((ROOT / '.github/workflows').glob('*.yml')):
            if path.name in ('ci.yml', 'identity-gate.yml'):   # lists outside the reader; its contract: test_identity_gate_workflow.py
                continue
            if 'schedule' in load(path.read_text(encoding='utf-8')).get('on', {}):
                scheduled.append(path.name)
        self.assertEqual(scheduled, ['cycle-schedule.yml'])
        code = re.sub(r'(?m)^\s*#.*$', '', TEXT.partition('\n  dispatch:\n')[0])
        self.assertNotRegex(code, r'(?i)workflow run|workflow_run|/dispatches|actions:\s*write|id-token|role-to-assume|secrets\.')
        self.assertEqual(sorted(load(TEXT)['on']), ['schedule', 'workflow_dispatch'])

    def test_the_declared_slots_are_the_ones_of_the_evaluator_in_utc_and_in_sao_paulo(self):
        script = _script()
        self.assertEqual(tuple(item['cron'] for item in load(TEXT)['on']['schedule']), script.SCHEDULE_CRONS)
        self.assertEqual(script.SCHEDULE_CRONS, CRONS)
        self.assertEqual(script.SLOT_CRONS, (CRON,))
        self.assertEqual(script.SCHEDULE_INTERVAL_MINUTES, 120)
        self.assertEqual(script.slots_between(0, 86400), 12)          # twelve logical slots: the second opportunity is not a slot
        self.assertEqual(script.previous_slot(CRON, 11 * 3600), 10 * 3600 + 17 * 60)
        self.assertEqual(script.previous_slot(SECOND, 11 * 3600), 10 * 3600 + 32 * 60)
        for cron in CRONS:     # both opportunities answer the HH:17 slot of their even hour
            self.assertEqual(script.slot_of({'event': 'schedule', 'cron': cron}, 11 * 3600), 10 * 3600 + 17 * 60)

    def test_the_guard_accepts_exactly_the_dispatch_and_the_declared_schedule_on_develop(self):
        guard = next(s for s in load(TEXT)['jobs']['evaluate']['steps'] if s['name'] == NAMES[0])['run']
        repository, head = 'alric-corp/alric-containers-image-base-v2', 'd' * 40
        base = {'PATH': '/usr/bin:/bin', 'GITHUB_REPOSITORY': repository, 'GITHUB_SHA': head, 'GITHUB_RUN_ID': '9',
                'GITHUB_RUN_ATTEMPT': '1', 'GITHUB_REF': 'refs/heads/develop', 'SCHEDULE_CRON': '', 'DISPATCH_MODE': 'evaluate',
                'DISPATCH_UNITS': '', 'DISPATCH_INTERVAL': '1440', 'DISPATCH_SHA': head}

        def status(**changes):
            env = dict(base, **changes)
            env.setdefault('SCHEDULE_WORKFLOW_REF', f"{repository}/.github/workflows/cycle-schedule.yml@{env['GITHUB_REF']}")
            return subprocess.run(['bash', '-c', guard], env=env, capture_output=True).returncode

        refs = ('refs/heads/develop', 'refs/heads/main', 'refs/tags/v1', 'refs/pull/1/merge', '')
        events = ('schedule', 'workflow_dispatch', 'push', 'pull_request', 'pull_request_target', 'workflow_run',
                  'repository_dispatch', 'workflow_call', 'issue_comment', '')
        inputs = ((CRON, '120', ''), (SECOND, '120', ''), (SECOND, '720', ''), (CRON, '720', ''), (CRON, '120', 'go1-26'),
                  ('32 */3 * * *', '120', ''),
                  ('', '120', ''), ('', '1440', 'go1-26'), ('17 11 * * *', '120', ''),
                  ('17 23 * * *', '720', ''), ('17 */3 * * *', '120', ''))
        accepted = 0
        for event in events:
            for ref in refs:
                for cron, interval, units in inputs:
                    expected = ref == 'refs/heads/develop' and (
                        (event == 'schedule' and cron in CRONS and interval == '120' and units == '')
                        or event == 'workflow_dispatch')
                    got = status(GITHUB_EVENT_NAME=event, GITHUB_REF=ref, SCHEDULE_CRON=cron, DISPATCH_INTERVAL=interval,
                                 DISPATCH_UNITS=units)
                    self.assertEqual(got, 0 if expected else 2, (event, ref, cron, interval, units))
                    accepted += got == 0
        self.assertEqual(accepted, 2 + len(inputs))
        schedule = dict(GITHUB_EVENT_NAME='schedule', SCHEDULE_CRON=CRON, DISPATCH_INTERVAL='120')
        self.assertEqual(status(**schedule), 0)
        self.assertEqual(status(GITHUB_EVENT_NAME='workflow_dispatch'), 0)
        # a schedule never takes another mode, another sha, another repository, workflow file or run id
        for change in (dict(DISPATCH_MODE='run'), dict(DISPATCH_MODE=''), dict(DISPATCH_SHA='e' * 40), dict(DISPATCH_SHA='short'),
                       dict(GITHUB_REPOSITORY='other/repo'), dict(GITHUB_RUN_ID='0'),
                       dict(SCHEDULE_WORKFLOW_REF=f'{repository}/.github/workflows/cycle-dev.yml@refs/heads/develop')):
            self.assertEqual(status(**dict(schedule, **change)), 2, change)
            self.assertEqual(status(**dict(GITHUB_EVENT_NAME='workflow_dispatch', **change)), 2, change)

    def test_the_identity_matrix_says_no_aws_and_no_write(self):
        matrix = json.loads((ROOT / 'pipeline/identity/matriz-identidades-autonomia.json').read_text(encoding='utf-8'))
        function = next(item for item in matrix['functions'] if item['id'] == 'cycle_schedule_evaluation')
        self.assertEqual((function['env'], function['read_only'], function['workflows'], function['needs']),
                         ('DEV', True, ['cycle-schedule.yml'], {}))
        row = next(item for item in matrix['workflows'] if item['file'] == 'cycle-schedule.yml')
        self.assertEqual(row, {'file': 'cycle-schedule.yml', 'function': 'cycle_schedule_evaluation',
                               'triggers': ['schedule', 'workflow_dispatch'], 'id_token': False, 'assumes_role': False})


class CycleScheduleWorkflowMutantTests(unittest.TestCase):
    """Each rule of the contract catches the text that breaks it."""

    def broken(self, old, new):
        self.assertIn(old, TEXT)
        return TEXT.replace(old, new, 1)

    def test_every_mutant_is_reported(self):
        cases = {
            'an additional expression': self.broken(f"    - cron: '{CRON}'\n", f"    - cron: '{CRON}'\n    - cron: '0 6 * * *'\n"),
            'an hourly slot': self.broken(f"    - cron: '{CRON}'\n", "    - cron: '17 * * * *'\n"),
            'the slot moved': self.broken(f"    - cron: '{CRON}'\n", "    - cron: '18 */2 * * *'\n"),
            'slot removed': self.broken(f"    - cron: '{CRON}'\n", ''),
            'schedule removed': self.broken(f"  schedule:\n    - cron: '{CRON}'\n", ''),
            'dispatch removed': self.broken('  workflow_dispatch:\n    inputs:', '  push:\n    inputs:'),
            'mode read on the schedule': self.broken("      DISPATCH_MODE: ${{ github.event_name == 'schedule' && 'evaluate' || inputs.mode }}",
                                                     '      DISPATCH_MODE: ${{ inputs.mode }}'),
            'sha from the input on the schedule': self.broken("      DISPATCH_SHA: ${{ github.event_name == 'schedule' && github.sha || inputs.sha }}",
                                                              '      DISPATCH_SHA: ${{ inputs.sha }}'),
            'interval from the input on the schedule': self.broken("${{ github.event_name == 'schedule' && '120' || inputs.expected_interval_minutes }}",
                                                                   '${{ inputs.expected_interval_minutes }}'),
            'interval 1440 on the schedule': self.broken("&& '120' ||", "&& '1440' ||"),
            'units from the input on the schedule': self.broken("${{ github.event_name == 'schedule' && '' || inputs.units }}", '${{ inputs.units }}'),
            'checkout of the input only': self.broken("ref: ${{ github.event_name == 'schedule' && github.sha || inputs.sha }}", 'ref: ${{ inputs.sha }}'),
            'any cron accepted': self.broken("""              [ "$SCHEDULE_CRON" = '17 */2 * * *' ] || [ "$SCHEDULE_CRON" = '32 */2 * * *' ] || fail "unexpected schedule expression"\n""", ''),
            'second opportunity removed': self.broken(f"    - cron: '{SECOND}'\n", ''),
            'second opportunity moved': self.broken(f"    - cron: '{SECOND}'\n", "    - cron: '47 */2 * * *'\n"),
            'the evaluation without its admission': self.broken(
                "        if: github.event_name == 'workflow_dispatch' || steps.admission_record.outcome == 'success'\n", ''),
            'a duplicate evaluates': self.broken("|| steps.admission_record.outcome == 'success'", "|| steps.admission.outcome == 'success'"),
            'admission only on a dispatch': self.broken("        id: admission\n        if: github.event_name == 'schedule'\n",
                                                         "        id: admission\n        if: github.event_name == 'workflow_dispatch'\n"),
            'admission not isolated': self.broken('/bin/python" -I -B "$GITHUB_WORKSPACE/pipeline/scripts/cycle_schedule.py" admit',
                                                  '/bin/python" -B "$GITHUB_WORKSPACE/pipeline/scripts/cycle_schedule.py" admit'),
            'admission named by the run': self.broken('name: cycle-schedule-admission-${{ steps.admission.outputs.slot_key }}\n',
                                                      'name: cycle-schedule-admission-${{ steps.admission.outputs.slot_key }}-r${{ github.run_id }}\n'),
            'a duplicate uploads a decision': self.broken("if: always() && steps.admission.outputs.state != 'DUPLICATE'", 'if: always()'),
            'dispatch without admission': self.broken(" && needs.evaluate.outputs.admission == 'ADMITTED'", ''),
            'admission not passed on': self.broken('          ADMISSION_READS: ${{ steps.admission.outputs.reads }}\n', ''),
            'admission output removed': self.broken('      admission: ${{ steps.admission.outputs.state }}\n', ''),
            'units not guarded on the schedule': self.broken("""              [ "$DISPATCH_UNITS" = '' ] || fail "a scheduled run evaluates the whole catalog"\n""", ''),
            'interval not guarded on the schedule': self.broken("""              [ "$DISPATCH_INTERVAL" = 120 ] || fail "a scheduled run keeps the 120 minute interval" ;;""", '              true ;;'),
            'any event accepted': self.broken('*) fail "manual dispatch or the declared schedule required" ;;', '*) ;;'),
            'push accepted': self.broken('            workflow_dispatch) ;;\n', '            workflow_dispatch|push) ;;\n'),
            'develop ref guard removed': self.broken('          [ "$GITHUB_REF" = refs/heads/develop ] || fail "develop ref required"\n', ''),
            'cron not given to the evaluator': self.broken('          GITHUB_TOKEN: ${{ github.token }}\n          SCHEDULE_CRON: ${{ github.event.schedule }}\n',
                                                           '          GITHUB_TOKEN: ${{ github.token }}\n'),
            'a secret': self.broken('      DISPATCH_UNITS:', '      X: ${{ secrets.TOKEN }}\n      DISPATCH_UNITS:'),
            'workflow_run added': self.broken('on:\n  # Twelve daily', 'on:\n  workflow_run:\n  # Twelve daily'),
            'workflow_call added': self.broken('on:\n  # Twelve daily', 'on:\n  workflow_call:\n  # Twelve daily'),
            'push added': self.broken('on:\n  # Twelve daily', 'on:\n  push:\n  # Twelve daily'),
            'actions write': self.broken('      actions: read\n', '      actions: write\n'),
            'id-token at the job': self.broken('      actions: read\n', '      actions: read\n      id-token: write\n'),
            'write-all': self.broken('    permissions:\n      actions: read\n      contents: read', '    permissions: write-all'),
            'contents write': self.broken('      actions: read\n      contents: read', '      actions: read\n      contents: write'),
            'top-level actions': self.broken('permissions:\n  contents: read\n\ndefaults', 'permissions:\n  contents: read\n  actions: read\n\ndefaults'),
            'a repository variable': self.broken('      DISPATCH_UNITS:', '      X: ${{ vars.FACTORY_V2_DEV_ACCOUNT }}\n      DISPATCH_UNITS:'),
            'toJSON': self.broken('      DISPATCH_UNITS:', '      X: ${{ toJSON(vars) }}\n      DISPATCH_UNITS:'),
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
            'mode optional': self.broken('        description: Evaluation mode (evaluate)\n        required: true',
                                         '        description: x\n        required: false'),
            'extra input': self.broken('      units:\n', '      resume:\n        description: x\n        required: false\n        type: string\n      units:\n'),
            'interval guard removed': self.broken('          [[ "$DISPATCH_INTERVAL" =~ ^[1-9][0-9]{0,4}$ ]] || fail "the expected interval is a whole number of minutes"\n', ''),
            'sha guard removed': self.broken('          [ "$DISPATCH_SHA" = "$GITHUB_SHA" ] || fail "input SHA differs from executed ref"\n', ''),
            'token in the install step': self.broken(
                '          DISTROLESS_FACTORY_BUILD_MODE: pinned\n', '          DISTROLESS_FACTORY_BUILD_MODE: pinned\n          GITHUB_TOKEN: ${{ github.token }}\n'),
            'token at the job': self.broken('      DISPATCH_UNITS:', '      GH_TOKEN: ${{ github.token }}\n      DISPATCH_UNITS:'),
            'evaluator not isolated': self.broken('"$python" -I -B ', '"$python" -B '),
            'gh in the evaluate step': self.broken('          mkdir -p "$RUNNER_TEMP/cycle-schedule-record"\n',
                                                   '          mkdir -p "$RUNNER_TEMP/cycle-schedule-record"\n          gh workflow run cycle-dev.yml\n'),
            'token in the duplicate upload': self.broken('      - name: Record the duplicate of the slot\n',
                                                         '      - name: Record the duplicate of the slot\n        env:\n          GH_TOKEN: ${{ github.token }}\n'),
            'a function in the title': self.broken('run-name: cycle schedule ${{ github.event_name }}',
                                                   "run-name: cycle schedule ${{ format('{0}', github.event_name) }}"),
            'step removed': self.broken('      - name: Confirm checked-out commit', '      - name: Another'),
            'upload not always': self.broken("        if: always() && steps.admission.outputs.state != 'DUPLICATE'\n", ''),
        }
        for label, text in cases.items():
            with self.subTest(label=label):
                self.assertNotEqual(problems(text), [], label)


if __name__ == '__main__':
    unittest.main()
