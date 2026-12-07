"""Contract of .github/workflows/mechanical-update.yml (#218, D19-R1 and D19-R2): verify reads, merge writes.

The contract is closed and offline. It holds the lines that the security of the mechanical merge rests on:

- the only trigger is workflow_dispatch: no pull_request, pull_request_target, push, schedule, workflow_run or
  workflow_call, so no content of a pull request starts a run;
- only the merge job has id-token (write), only to assume the shared OIDC role of the pipeline, named by the repository variable
  FACTORY_V2_DEV_OPERATOR_ROLE_ARN; no other job has it, no access key exists, and no account, ARN or role is written here;
- verify has only contents, pull-requests, checks and actions in read, and **no secret** in the whole job, nor
  ``secrets: inherit``; the pull request tree is checked out only as data, in the folder ``candidate``, and no
  step runs, imports or installs anything from it; the code that runs is under ``trusted``;
- every checkout sets persist-credentials: false and no job runs a local action (``uses: ./``);
- merge runs only when MECHANICAL_UPDATE_ENABLED is exactly ``true`` and from the develop, needs verify, **does not
  check anything out**, uses **one action only, the pinned AWS credentials step**, and is the only job that reads the PAT, from
  AWS Secrets Manager, in the single step that runs the executor through the wrapper (no ``secrets.*`` context anywhere). It runs no artifact: the decision is an output of the
  verify job of the same run and the executor and the policy are fetched again from the protected SHA and compared
  with their git object id; the decision names this run, attempt, workflow and trusted SHA;
- every action is pinned by a commit SHA and is one the other workflows use.

What it does not cover: what the scripts do (build_tests/test_mechanical_update_*.py) and the real GitHub.
Standard library only; no network, no AWS, no git.
"""
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

from tests.contracts.test_promote_dev_workflow import PINS, load

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / '.github/workflows/mechanical-update.yml'
TEXT = WORKFLOW.read_text(encoding='utf-8')
PAT = 'FACTORY_MECHANICAL_UPDATE_PAT'
ID_SECRET = 'secrets.DEV_CONFIG_PAT_SECRET_ID'
ROLE_SECRET = 'secrets.DEV_CONFIG_ROLE'   # the masked configuration of #413; the only secret context of the job
ROLE_ENV = '${{ secrets.DEV_CONFIG_ROLE }}'
ROLE_GUARD = '${{ secrets.DEV_CONFIG_ROLE == vars.FACTORY_V2_DEV_OPERATOR_ROLE_ARN }}'
ID_ENV = '${{ secrets.DEV_CONFIG_PAT_SECRET_ID }}'   # the masked copy of the secret id: a vars context would print it in the step header of the public log
ID_GUARD = '${{ secrets.DEV_CONFIG_PAT_SECRET_ID == vars.MECHANICAL_UPDATE_PAT_SECRET_ID }}'
ALLOWED_ACTIONS = ('actions/checkout', 'actions/upload-artifact')
FORBIDDEN_TRIGGERS = ('pull_request', 'pull_request_target', 'push', 'schedule', 'workflow_run', 'workflow_call', 'repository_dispatch')
AWS_ACTION = 'aws-actions/configure-aws-credentials'
WRAPPER = 'mechanical_update_pat.py'
FORBIDDEN_TEXT = ('MECHANICAL_UPDATE_AWS_ROLE_ARN', 'pat-read', 'environment:', 'AWS_ACCESS_KEY_ID', 'AWS_SECRET_ACCESS_KEY', 'AWS_SESSION_TOKEN', 'aws-access-key-id',
                  'aws-secret-access-key', 'aws-session-token', 'arn:aws', 'secrets: inherit', 'continue-on-error', 'cron', 'pull_request_target', 'uses: ./',
                  'pip install', 'pip3 install', 'setup-python')


def steps(job):
    return job['steps']


def problems(text):
    """The reasons a text is not the closed contract; the empty list is the contract."""
    out = []
    try:
        doc = load(text)
    except ValueError as exc:
        return [f'unreadable: {exc}']
    on = doc.get('on')
    if not isinstance(on, dict) or list(on) != ['workflow_dispatch']:
        out.append('the only trigger must be workflow_dispatch')
    inputs = (on or {}).get('workflow_dispatch', {}).get('inputs', {})
    captured = {'capture_run', 'capture_attempt', 'capture_digest'}
    if set(inputs) != {'pr', 'expected_head_sha'} | captured:
        out.append('the only inputs must be pr, expected_head_sha and the three of the capture')
    elif not all(isinstance(inputs[k], dict) and inputs[k].get('required') is True and inputs[k].get('type') == 'string' for k in ('pr', 'expected_head_sha')):
        out.append('pr and expected_head_sha must both be required strings')
    elif not all(inputs[k].get('required') is False and inputs[k].get('type') == 'string' and inputs[k].get('default') == '' for k in captured):
        out.append('the inputs of the capture must be optional strings with an empty default')
    if doc.get('permissions') != {'contents': 'read'}:
        out.append('the top-level permissions must be contents: read')
    if list(doc.get('jobs', {})) != ['verify', 'merge', 'record']:
        out.append('the jobs must be verify, merge and record')
        return out
    verify, merge, record = doc['jobs']['verify'], doc['jobs']['merge'], doc['jobs']['record']
    if verify.get('permissions') != {'contents': 'read', 'pull-requests': 'read', 'checks': 'read', 'actions': 'read'}:
        out.append('verify must have contents, pull-requests, checks and actions in read, and nothing else')
    if merge.get('permissions') != {'contents': 'read', 'id-token': 'write'}:
        out.append('merge must have contents in read and id-token in write, and nothing else')
    if text.count('id-token') != 1 or 'id-token' not in _job_text(text, 'merge', 'record'):
        out.append('only the merge job may have id-token, once')
    if merge.get('needs') != 'verify':
        out.append('merge must need verify')
    condition = merge.get('if', '')
    if "vars.MECHANICAL_UPDATE_ENABLED == 'true'" not in condition or "github.ref == 'refs/heads/develop'" not in condition \
            or "needs.verify.outputs.result == 'ELIGIBLE'" not in condition:
        out.append('merge must run only when enabled, from the develop and with an ELIGIBLE decision')
    if 'if' in verify:
        out.append('verify must not be conditional on a repository variable')
    verify_text = _job_text(text, 'verify', 'merge')
    merge_text = _job_text(text, 'merge', 'record')
    record_text = _job_text(text, 'record', None)
    if 'secrets.' in verify_text or 'secrets:' in verify_text or PAT in verify_text:
        out.append('verify must not see any secret')
    merge_uses = [step['uses'] for step in steps(merge) if 'uses' in step]
    if len(merge_uses) != 1 or not re.fullmatch(re.escape(AWS_ACTION) + r'@[0-9a-f]{40}( .*)?', merge_uses[0]):
        out.append('merge must not check anything out nor use any action but the pinned AWS credentials one')
    aws_step = next((step for step in steps(merge) if str(step.get('uses', '')).startswith(AWS_ACTION)), None)
    if aws_step is None or aws_step.get('with', {}).get('role-to-assume') != ROLE_ENV \
            or aws_step['with'].get('aws-region') != 'us-east-1' or set(aws_step['with']) - {'role-to-assume', 'aws-region', 'role-duration-seconds', 'mask-aws-account-id'}:
        out.append('the AWS step must assume only the masked configuration role, in us-east-1, with no access key')
    if 'artifact' in merge_text.replace('upload-artifact', ''):
        out.append('merge must not run an artifact')
    secret_refs = re.findall(r'secrets\.[A-Za-z0-9_]+', text)
    if sorted(secret_refs) != sorted([ROLE_SECRET] * 4 + [ID_SECRET] * 3) or 'secrets.' in verify_text or 'secrets.' in record_text or PAT in merge_text:
        out.append('the only secret contexts are the masked role (four times) and the masked secret id (three), in the merge job; the PAT comes from none and is named in no merge step: the wrapper hands it to the child')
    pat_steps = [s for s in steps(merge) if WRAPPER + '" run ' in s.get('run', '')]
    if len(pat_steps) != 1 or 'mechanical_update_merge.py' not in pat_steps[0].get('run', '') \
            or '--child-stdout "$RUNNER_TEMP/exec/merge-result.json"' not in pat_steps[0]['run']:
        out.append('the PAT must be read in the one step that runs the executor, through the wrapper')
    else:
        env = pat_steps[0].get('env', {})
        if env.get('MECHANICAL_UPDATE_PAT_SECRET_ID') != ID_ENV \
                or env.get('FACTORY_V2_DEV_OPERATOR_ROLE_ARN') != ROLE_ENV:
            out.append('the PAT step must take the secret id and the role from the masked configuration')
    names_of_merge = [s.get('name', '') for s in steps(merge)]
    check = next((s for s in steps(merge) if WRAPPER + '" check-config' in s.get('run', '')), None)
    if check is not None and (check.get('env') != {'MECHANICAL_UPDATE_PAT_SECRET_ID': ID_ENV,
                                                     'FACTORY_V2_DEV_OPERATOR_ROLE_ARN': ROLE_ENV, 'DEV_CONFIG_MATCHES': ROLE_GUARD, 'PAT_CONFIG_MATCHES': ID_GUARD}
                              or '[ "$DEV_CONFIG_MATCHES" = true ] ||' not in check['run'] or '[ "$PAT_CONFIG_MATCHES" = true ] ||' not in check['run']):
        out.append('the configuration step must compare the masked role and the masked secret id with the repository variables before the check')
    if check is None or aws_step is None or len(pat_steps) != 1 or not names_of_merge.index(check['name']) < names_of_merge.index(aws_step['name']) < names_of_merge.index(pat_steps[0]['name']):
        out.append('merge must validate the PAT configuration, then assume the role, then run the wrapper')
    for job_name, job in (('verify', verify), ('merge', merge), ('record', record)):
        for step in steps(job):
            uses = step.get('uses')
            if uses:
                name, _, ref = uses.partition('@')
                if name not in ALLOWED_ACTIONS + ((AWS_ACTION,) if job_name == 'merge' else ()) or not re.match(r'[0-9a-f]{40}( |$)', ref):
                    out.append(f'{job_name}: action {uses!r} must be one of the two, pinned by SHA')
                if name.endswith('checkout') and step.get('with', {}).get('persist-credentials') not in ('false', False):
                    out.append(f'{job_name}: every checkout must set persist-credentials: false')
    checkouts = [s for s in steps(verify) if s.get('uses', '').startswith('actions/checkout')]
    paths = {c['with'].get('path'): c['with'].get('ref') for c in checkouts}
    if set(paths) != {'trusted', 'candidate'}:
        out.append('verify must check out exactly trusted and candidate')
    elif not paths['trusted'].endswith('steps.base.outputs.sha }}') or paths['candidate'] != '${{ steps.head.outputs.sha }}':
        out.append('trusted must be the observed develop SHA and candidate the head observed on the API, as data')
    for step in steps(verify):
        run = step.get('run', '')
        if re.search(r'(python3?|bash|sh|source|\.)\s+(-\S+\s+)*\.?/?candidate/', run) or 'candidate/' in run.replace('--candidate-dir candidate', ''):
            out.append(f'verify: {step.get("name")!r} runs or reads the candidate folder as code')
        if '${{' in run:
            out.append(f'verify: {step.get("name")!r} interpolates an expression into a shell')
    for step in steps(merge):
        if '${{' in step.get('run', ''):
            out.append(f'merge: {step.get("name")!r} interpolates an expression into a shell')
        if 'run' in step and 'candidate' in step['run']:
            out.append('merge must not touch the candidate')
    run_step = next((s for s in steps(merge) if 'python3 -B' in s.get('run', '') and 'mechanical_update_merge.py' in s.get('run', '')), None)
    if run_step is None or '$RUNNER_TEMP/exec/mechanical_update_merge.py' not in run_step['run'] or 'trusted/' in run_step['run'] or WRAPPER not in run_step['run']:
        out.append('merge must run the executor it fetched from the protected SHA')
    elif (not all(flag in run_step['run'] for flag in ('--run-id', '--run-attempt', '--workflow-ref', '--decision-sha256', '--trusted-sha'))
          or 'needs.verify.outputs.trusted_sha' not in str(run_step.get('env', ''))):
        out.append('merge must pass the run, the attempt, the workflow, the decision hash and the SHA it fetched the code at to the executor')
    fetch = next((s for s in steps(merge) if 'git hash-object' in s.get('run', '')), None)
    if (fetch is None or 'contents/${f}?ref=${TRUSTED_SHA}' not in fetch['run'] or '"$got" = "$want"' not in fetch['run']
            or 'needs.verify.outputs.trusted_sha' not in str(fetch.get('env', ''))):
        out.append('merge must fetch the executor from the trusted SHA and compare each file with its git object id')
    write = next((s for s in steps(merge) if 'decision.json' in s.get('run', '') and 'printf' in s.get('run', '')), None)
    if write is None or 'needs.verify.outputs.decision' not in str(write.get('env', '')):
        out.append('merge must take the decision from the output of the verify job')
    if set(verify.get('outputs', {})) != {'result', 'decision', 'decision_sha256', 'trusted_sha'}:
        out.append('verify must publish exactly result, decision, decision_sha256 and trusted_sha')
    decide_step = next((s for s in steps(verify) if s.get('id') == 'decide'), None)
    if decide_step is None or not all(flag in decide_step.get('run', '') for flag in ('--run-id', '--run-attempt', '--workflow-ref', '--trusted-sha')):
        out.append('verify must write the run, the attempt, the workflow and the trusted SHA into the decision')
    if 'environment' in verify or 'environment' in merge or 'environment' in record or text.count('environment:') != 0:
        out.append('no job declares an environment: it would change the OIDC subject the shared role trusts')
    guard = next((st for st in steps(merge) if st.get('id') == 'guard'), None)
    if guard is None or steps(merge)[0] is not guard or 'if' in guard:
        out.append('the first step of merge must be the unconditional activation guard')
    else:
        for st in steps(merge)[1:]:
            if st.get('if') not in ("${{ steps.guard.outputs.enabled == 'true' }}", "${{ always() && steps.guard.outputs.enabled == 'true' }}"):
                out.append(f'merge: {st.get("name")!r} must run only when the guard output says so')
        if '"$ENABLED" = "true"' not in guard['run'] or '"$REF" = "refs/heads/develop"' not in guard['run']:
            out.append('the guard must compare the activation and the ref byte by byte')
    # a refusal before the executor ends in a HOLD receipt and a failed run, and the receipt is uploaded once, by record
    decide = next((st for st in steps(verify) if st.get('id') == 'outcome'), None)
    if decide is None or decide.get('if') != '${{ always() }}' or 'mechanical_update_merge_receipt.py refusal' not in decide.get('run', '') \
            or '--enabled "$ENABLED"' not in decide['run'] or 'ENABLED' not in str(decide.get('env', '')) or '--out "$RUNNER_TEMP/decision/receipt/merge-receipt.json"' not in decide['run']:
        out.append('verify must decide the refusal with the trusted receipt writer, always, from the variable of this run')
    names = [st.get('name', '') for st in steps(verify)]
    ending = next((st for st in steps(verify) if st.get('name', '').startswith('End the run in failure')), None)
    if ending is None or ending.get('if') != "${{ always() && steps.outcome.outputs.refused != 'false' }}" or 'exit 1' not in ending.get('run', '') \
            or names.index(ending['name']) < next((i for i, n in enumerate(names) if n == 'Upload the decision'), 99):
        out.append('a refusal must fail verify, after the decision (with the sealed receipt) is uploaded; default closed')
    sealed = next((st for st in steps(verify) if st.get('name') == 'Upload the decision'), None)
    if sealed is None or sealed.get('with', {}).get('path') != '${{ runner.temp }}/decision' or '--out "$RUNNER_TEMP/decision/receipt/merge-receipt.json"' not in decide.get('run', ''):
        out.append('the sealed receipt must travel inside the decision artifact')
    receipt_step = next((st for st in steps(merge) if st.get('id') == 'receipt'), None)
    if receipt_step is None or 'mechanical_update_merge_receipt.py" merge' not in receipt_step.get('run', '') or '--exit-code "$EXIT_CODE"' not in receipt_step['run'] \
            or 'OUTCOME_MISSING' in receipt_step['run'] or '[ "$rc" -eq 0 ] || ' not in receipt_step['run'] or re.search(r'(?m)^\s*exit 0\s*$', receipt_step['run']):
        out.append('the receipt of merge comes from the fetched writer and fails the run unless it is a success')
    if 'mechanical_update_merge_receipt.py' not in str(fetch.get('run', '')) if fetch else True:
        out.append('merge must fetch the receipt writer from the protected SHA too')
    if WRAPPER not in str(fetch.get('run', '')) if fetch else True:
        out.append('merge must fetch the PAT wrapper from the protected SHA too')
    fetching = (fetch or {}).get('run', '')
    compare, promote = fetching.find('[ "$got" = "$want" ]'), fetching.find('mv "$RUNNER_TEMP/fetched/${name}" "$RUNNER_TEMP/exec/${name}"')
    if '> "$RUNNER_TEMP/fetched/${name}"' not in fetching or '> "$RUNNER_TEMP/exec/' in fetching or not 0 <= compare < promote or 'rm -f "$RUNNER_TEMP/fetched/${name}"' not in fetching:
        out.append('merge must write a fetched file to a temporary path and promote it to the executed path only after the git object id agrees (git object id)')
    if record.get('needs') != 'merge' or 'always()' not in record.get('if', '') or '!cancelled()' not in record.get('if', '') \
            or record.get('permissions') != {'contents': 'read', 'actions': 'read'}:
        out.append('record must run after merge whatever it did (not cancelled), with contents and actions in read')
    if 'secrets.' in record_text or 'environment:' in record_text or 'checkout' in record_text:
        out.append('record must see no secret, environment or checkout')
    if record_text.count('actions/upload-artifact@') != 1 or text.count('name: factory-v2-mechanical-update-merge-receipt-r') != 1:
        out.append('record uploads the receipt once (the one step of the prefix)')
    if 'MERGE_RECEIPT: ${{ needs.merge.outputs.receipt }}' not in record_text or 'factory-v2-mechanical-update-decision-r${RUN_ID}-a${RUN_ATTEMPT}' not in record_text \
            or "sys.exit(0 if d['exit'] == '0' else 1)" not in record_text:
        out.append('record must take the receipt of merge or the sealed refusal and fail the run unless it is a success')
    group = doc.get('concurrency', {})
    if group.get('group') != 'factory-v2-mechanical-update' or str(group.get('cancel-in-progress')).lower() != 'false':
        out.append('the concurrency group must be its own and never cancel in progress')
    for needle in FORBIDDEN_TEXT:
        if needle in text:
            out.append(f'forbidden text {needle!r}')
    for trigger in FORBIDDEN_TRIGGERS:
        if re.search(rf'(?m)^\s*{trigger}\s*:', text):
            out.append(f'forbidden trigger {trigger}')
    return out


def _job_text(text, name, following):
    start = text.index(f'\n  {name}:\n')
    end = text.index(f'\n  {following}:\n') if following else len(text)
    return text[start:end]


class WorkflowContractTests(unittest.TestCase):
    def test_the_workflow_is_the_closed_contract(self):
        self.assertEqual(problems(TEXT), [])

    def mutated(self, old, new, count=1):
        self.assertEqual(TEXT.count(old), count, old)
        return TEXT.replace(old, new)

    def refused(self, text, fragment):
        found = problems(text)
        self.assertTrue(any(fragment in p for p in found), (fragment, found))

    def test_a_content_trigger_is_refused(self):
        for trigger in ('pull_request', 'pull_request_target', 'push', 'schedule', 'workflow_run', 'workflow_call'):
            with self.subTest(trigger=trigger):
                text = self.mutated('on:\n  workflow_dispatch:\n', f'on:\n  {trigger}:\n    types: opened\n  workflow_dispatch:\n')
                self.refused(text, 'trigger')

    def test_the_merge_is_off_unless_enabled_and_on_the_develop(self):
        self.refused(self.mutated("vars.MECHANICAL_UPDATE_ENABLED == 'true' && ", ''), 'only when enabled')
        self.refused(self.mutated("vars.MECHANICAL_UPDATE_ENABLED == 'true'", "vars.MECHANICAL_UPDATE_ENABLED != 'false'"), 'only when enabled')
        self.refused(self.mutated(" && github.ref == 'refs/heads/develop'", ''), 'only when enabled')
        self.refused(self.mutated(" && needs.verify.outputs.result == 'ELIGIBLE'", ''), 'only when enabled')
        self.refused(self.mutated('    needs: verify\n', ''), 'merge must need verify')

    def test_verify_has_no_secret_in_any_form(self):
        for secret in (f'${{{{ secrets.{PAT} }}}}', '${{ secrets.GITHUB_TOKEN }}', '${{ secrets.OTHER }}'):
            with self.subTest(secret=secret):
                text = self.mutated('      - name: Observe the protected base\n        id: base\n        env:\n          GH_TOKEN: ${{ github.token }}',
                                    f'      - name: Observe the protected base\n        id: base\n        env:\n          GH_TOKEN: {secret}')
                self.refused(text, 'verify must not see any secret')
        self.refused(self.mutated('  verify:\n    name: Verify\n', '  verify:\n    name: Verify\n    secrets: inherit\n'), 'verify must not see any secret')

    def test_the_pat_is_read_in_the_merge_job_once_through_the_wrapper_and_from_no_secret_context(self):
        other = "      - name: Write the decision of this run\n        if: ${{ steps.guard.outputs.enabled == 'true' }}\n        env:\n          DECISION: ${{ needs.verify.outputs.decision }}"
        extra = f"      - name: Write the decision of this run\n        if: ${{{{ steps.guard.outputs.enabled == 'true' }}}}\n        env:\n          {PAT}: ${{{{ secrets.X }}}}\n          DECISION: ${{{{ needs.verify.outputs.decision }}}}"
        self.refused(self.mutated(other, extra), 'PAT')
        plain = other.replace('DECISION:', f'{PAT}: x\n          DECISION:', 1)
        self.refused(self.mutated(other, plain), 'PAT')  # even a plain value: the PAT is named in no merge step
        self.refused(self.mutated('          MECHANICAL_UPDATE_PAT_SECRET_ID: ${{ secrets.DEV_CONFIG_PAT_SECRET_ID }}\n          FACTORY_V2_DEV_OPERATOR_ROLE_ARN: ${{ secrets.DEV_CONFIG_ROLE }}\n          DECISION_SHA256',
                                  '          GH_TOKEN: ${{ secrets.OTHER }}\n          DECISION_SHA256'), 'PAT')
        self.refused(self.mutated('          MECHANICAL_UPDATE_PAT_SECRET_ID: ${{ secrets.DEV_CONFIG_PAT_SECRET_ID }}\n          FACTORY_V2_DEV_OPERATOR_ROLE_ARN: ${{ secrets.DEV_CONFIG_ROLE }}\n          DECISION_SHA256',
                                  '          MECHANICAL_UPDATE_PAT_SECRET_ID: fixed\n          FACTORY_V2_DEV_OPERATOR_ROLE_ARN: ${{ secrets.DEV_CONFIG_ROLE }}\n          DECISION_SHA256'), 'secret id')
        self.refused(self.mutated('python3 -B "$RUNNER_TEMP/exec/mechanical_update_pat.py" run --child-stdout', 'python3 -B "$RUNNER_TEMP/exec/other.py" run --child-stdout'), 'through the wrapper')

    def test_the_pat_configuration_is_checked_before_the_role_is_assumed_and_the_role_comes_from_the_variable(self):
        step = "      - name: Validate the PAT configuration (fail closed)\n        if: ${{ steps.guard.outputs.enabled == 'true' }}\n"
        self.refused(self.mutated(step, "      - name: Validate the PAT configuration (fail closed)\n"), 'guard output')
        self.refused(self.mutated('role-to-assume: ${{ secrets.DEV_CONFIG_ROLE }}', 'role-to-assume: ${{ vars.OTHER_ROLE }}'), 'AWS step')
        self.refused(self.mutated('role-to-assume: ${{ secrets.DEV_CONFIG_ROLE }}', 'role-to-assume: ${{ vars.FACTORY_V2_DEV_OPERATOR_ROLE_ARN }}'), 'AWS step')  # the identifier would reach the log
        self.refused(self.mutated('aws-region: us-east-1', 'aws-region: us-west-2'), 'AWS step')
        self.refused(self.mutated('          role-duration-seconds: 900\n', '          role-duration-seconds: 900\n          aws-access-key-id: x\n'), 'AWS step')
        self.refused(self.mutated('          python3 -B "$RUNNER_TEMP/exec/mechanical_update_pat.py" check-config\n', '          true\n'), 'validate the PAT configuration')
        # the masked role is compared with the repository variable before anything uses it (the #413 guard)
        guard = '          [ "$DEV_CONFIG_MATCHES" = true ] || { echo "::error::the masked DEV role must match the admitted configuration"; exit 2; }\n'
        self.refused(self.mutated(guard, ''), 'compare the masked role')
        self.refused(self.mutated('          DEV_CONFIG_MATCHES: ${{ secrets.DEV_CONFIG_ROLE == vars.FACTORY_V2_DEV_OPERATOR_ROLE_ARN }}\n', ''), 'compare the masked role')
        self.refused(self.mutated('          DEV_CONFIG_MATCHES: ${{ secrets.DEV_CONFIG_ROLE == vars.FACTORY_V2_DEV_OPERATOR_ROLE_ARN }}', '          DEV_CONFIG_MATCHES: ${{ secrets.DEV_CONFIG_ROLE != vars.FACTORY_V2_DEV_OPERATOR_ROLE_ARN }}'), 'compare the masked role')
        self.refused(self.mutated('          FACTORY_V2_DEV_OPERATOR_ROLE_ARN: ${{ secrets.DEV_CONFIG_ROLE }}\n          DEV_CONFIG_MATCHES', '          FACTORY_V2_DEV_OPERATOR_ROLE_ARN: ${{ vars.FACTORY_V2_DEV_OPERATOR_ROLE_ARN }}\n          DEV_CONFIG_MATCHES'), 'compare the masked role')
        # the secret id reaches no step header in clear: the masked copy replaces the variable and is compared with it before anything uses it
        pid = '          MECHANICAL_UPDATE_PAT_SECRET_ID: ${{ secrets.DEV_CONFIG_PAT_SECRET_ID }}\n          FACTORY_V2_DEV_OPERATOR_ROLE_ARN: ${{ secrets.DEV_CONFIG_ROLE }}\n          DEV_CONFIG_MATCHES'
        self.refused(self.mutated(pid, pid.replace('${{ secrets.DEV_CONFIG_PAT_SECRET_ID }}', '${{ vars.MECHANICAL_UPDATE_PAT_SECRET_ID }}')), 'secret id')   # the header of the validation step
        pguard = '          [ "$PAT_CONFIG_MATCHES" = true ] || { echo "::error::the masked PAT secret id must match the admitted configuration"; exit 2; }\n'
        self.refused(self.mutated(pguard, ''), 'compare the masked role and the masked secret id')   # absence and divergence both end here
        self.refused(self.mutated('          PAT_CONFIG_MATCHES: ${{ secrets.DEV_CONFIG_PAT_SECRET_ID == vars.MECHANICAL_UPDATE_PAT_SECRET_ID }}\n', ''), 'compare the masked role and the masked secret id')
        self.refused(self.mutated('PAT_CONFIG_MATCHES: ${{ secrets.DEV_CONFIG_PAT_SECRET_ID == vars', 'PAT_CONFIG_MATCHES: ${{ secrets.DEV_CONFIG_PAT_SECRET_ID != vars'), 'compare the masked role and the masked secret id')
        self.refused(self.mutated('PAT_CONFIG_MATCHES: ${{ secrets.DEV_CONFIG_PAT_SECRET_ID == vars', 'PAT_CONFIG_MATCHES: ${{ vars.MECHANICAL_UPDATE_PAT_SECRET_ID == vars'), 'compare the masked role and the masked secret id')
        merge_id = '          MECHANICAL_UPDATE_PAT_SECRET_ID: ${{ secrets.DEV_CONFIG_PAT_SECRET_ID }}\n          FACTORY_V2_DEV_OPERATOR_ROLE_ARN: ${{ secrets.DEV_CONFIG_ROLE }}\n          DECISION_SHA256'
        self.refused(self.mutated(merge_id, merge_id.replace('${{ secrets.DEV_CONFIG_PAT_SECRET_ID }}', '${{ vars.MECHANICAL_UPDATE_PAT_SECRET_ID }}')), 'secret id')   # the header of the merge step
        wrong = self.mutated('uses: aws-actions/configure-aws-credentials', 'uses: aws-actions/configure-aws-credentials-x')
        self.refused(wrong, 'AWS')

    def test_the_wrapper_is_fetched_from_the_protected_sha_with_the_others(self):
        self.refused(self.mutated(' pipeline/scripts/mechanical_update_pat.py pipeline/mechanical-update/D19.json; do', ' pipeline/mechanical-update/D19.json; do'), 'PAT wrapper')

    def test_merge_uses_no_action_checks_nothing_out_and_runs_no_artifact(self):
        step = '      - name: Write the decision of this run\n'
        checkout = ('      - name: Check out\n        uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1\n'
                    '        with:\n          persist-credentials: false\n')
        self.refused(self.mutated(step, checkout + step), 'nor use any action')
        download = ('      - name: Download\n        uses: actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2\n'
                    '        with:\n          name: x\n          path: y\n')
        self.refused(self.mutated(step, download + step), 'nor use any action')
        self.refused(self.mutated('      - name: Write the decision of this run\n', '      - name: Write the decision of this run from an artifact\n'), 'artifact')

    def test_merge_runs_only_what_it_fetched_from_the_protected_sha_and_checks_it(self):
        self.refused(self.mutated('"$RUNNER_TEMP/exec/mechanical_update_merge.py" --decision', 'trusted/pipeline/scripts/mechanical_update_merge.py --decision'), 'fetched from the protected SHA')
        self.refused(self.mutated('[ "$got" = "$want" ]', '[ "$got" = "$got" ]'), 'git object id')
        self.refused(self.mutated('contents/${f}?ref=${TRUSTED_SHA}', 'contents/${f}?ref=develop'), 'git object id')
        self.refused(self.mutated('TRUSTED_SHA: ${{ needs.verify.outputs.trusted_sha }}', 'TRUSTED_SHA: develop', 3), 'git object id')
        self.refused(self.mutated('git hash-object', 'git cat-file'), 'git object id')

    def test_the_decision_is_an_output_of_the_same_run_and_names_the_run(self):
        self.refused(self.mutated('DECISION: ${{ needs.verify.outputs.decision }}', 'DECISION: ${{ inputs.pr }}'), 'output of the verify job')
        self.refused(self.mutated(' --run-id "$RUN_ID" --run-attempt "$RUN_ATTEMPT" --workflow-ref "$WORKFLOW_REF" --trusted-sha "$TRUSTED_SHA"', '', 2), 'verify must write the run')
        self.refused(self.mutated(' --workflow-ref "$WORKFLOW_REF" --trusted-sha "$TRUSTED_SHA" || rc=$?\n          echo "exit=${rc}"', ' --workflow-ref "$WORKFLOW_REF" || rc=$?\n          echo "exit=${rc}"'), 'pass the run')
        self.refused(self.mutated(' --run-id "$RUN_ID" --run-attempt "$RUN_ATTEMPT" --workflow-ref "$WORKFLOW_REF" --trusted-sha "$TRUSTED_SHA" || rc=$?\n          echo "exit=${rc}"', ' || rc=$?\n          echo "exit=${rc}"'), 'pass the run')
        self.refused(self.mutated("      trusted_sha: ${{ steps.base.outputs.sha }}\n", ''), 'verify must publish exactly')
        self.refused(self.mutated("      decision: ${{ steps.decide.outputs.decision }}\n", ''), 'verify must publish exactly')

    def guard_output(self, enabled, ref):
        guard = next(st for st in load(TEXT)['jobs']['merge']['steps'] if st.get('id') == 'guard')
        with tempfile.TemporaryDirectory() as folder:
            out = Path(folder) / 'out'
            out.touch()
            done = subprocess.run(['bash', '-c', guard['run']], capture_output=True, text=True, timeout=30,
                                  env={'PATH': '/usr/bin:/bin', 'ENABLED': enabled, 'REF': ref, 'GITHUB_OUTPUT': str(out)})
            self.assertEqual(done.returncode, 0, done.stderr)
            return out.read_text().strip()

    def test_the_guard_enables_only_on_exact_values_whatever_the_case(self):
        """The Actions comparison of an expression ignores case: TRUE and refs/heads/Develop must not enable the merge."""
        self.assertEqual(self.guard_output('true', 'refs/heads/develop'), 'enabled=true')
        for enabled in ('TRUE', 'True', 'tRuE', ' true', 'true ', 'true\n', '1', 'yes', ''):
            with self.subTest(enabled=enabled):
                self.assertEqual(self.guard_output(enabled, 'refs/heads/develop'), 'enabled=false')
        for ref in ('refs/heads/Develop', 'refs/heads/DEVELOP', 'refs/heads/develop2', 'refs/heads/feature', 'refs/tags/develop',
                    'develop', '', 'refs/heads/develop/x'):
            with self.subTest(ref=ref):
                self.assertEqual(self.guard_output('true', ref), 'enabled=false')

    def verify_step(self, name_part, env, gh_prints):
        """Run one ``verify`` step in bash with a fake ``gh`` that prints ``gh_prints``; its exit code and output file."""
        step = next(s for s in steps(load(TEXT)['jobs']['verify']) if name_part in s.get('name', ''))
        with tempfile.TemporaryDirectory() as folder:
            fake = Path(folder) / 'bin'
            fake.mkdir()
            gh = fake / 'gh'
            gh.write_text('#!/bin/sh\nprintf "%s" "$FAKE_GH"\n')
            gh.chmod(0o755)
            out = Path(folder) / 'out'
            out.touch()
            done = subprocess.run(['bash', '-c', step['run']], capture_output=True, text=True, timeout=30,
                                  env={'PATH': f'{fake}:/usr/bin:/bin', 'GITHUB_OUTPUT': str(out), 'FAKE_GH': gh_prints, **env})
            return done.returncode, out.read_text().strip()

    def test_the_dispatch_guard_of_verify_accepts_only_the_exact_develop_ref_and_a_number(self):
        """W12: the ref guard of verify was pinned by its text only; here the step runs."""
        ok = {'REF': 'refs/heads/develop', 'PR': '301', 'EXPECTED': 'a' * 40}
        self.assertEqual(self.verify_step('dispatch origin', ok, '')[0], 0)
        for expected in ('', 'a' * 39, 'a' * 41, 'A' * 40, 'g' * 40, ' ' + 'a' * 39, 'a' * 40 + '\n' + 'b' * 40, 'main', 'a' * 39 + '-'):
            with self.subTest(expected=expected):
                self.assertEqual(self.verify_step('dispatch origin', {**ok, 'EXPECTED': expected}, '')[0], 2)
        for ref in ('refs/heads/Develop', 'refs/heads/DEVELOP', 'refs/heads/develop2', 'refs/heads/feature', 'refs/tags/develop', 'develop', '',
                    'refs/heads/develop/x', ' refs/heads/develop', 'refs/heads/develop '):
            with self.subTest(ref=ref):
                self.assertEqual(self.verify_step('dispatch origin', {**ok, 'REF': ref}, '')[0], 2)
        for pr in ('', 'x', '1x', '-1', '1 2', '1.5', '0x1', '１２', '1\n2'):
            with self.subTest(pr=pr):
                self.assertEqual(self.verify_step('dispatch origin', {**ok, 'PR': pr}, '')[0], 2)
        for pr in ('1', '301', '007'):
            self.assertEqual(self.verify_step('dispatch origin', {**ok, 'PR': pr}, '')[0], 0)

    def test_the_shas_observed_on_the_api_must_be_forty_lowercase_hex(self):
        """W10: the format of the observed base and head is checked by running the steps."""
        sha = 'a' * 40
        env = {'GH_TOKEN': 't', 'REPO': 'o/r', 'PR': '1', 'EXPECTED': sha}
        for name, key in (('protected base', 'sha'), ('head of the pull request', 'sha')):
            code, out = self.verify_step(name, env, sha)
            self.assertEqual((code, out), (0, f'sha={sha}'), name)
            for bad in ('', 'a' * 39, 'a' * 41, 'A' * 40, 'g' * 40, ' ' + 'a' * 39, 'a' * 40 + '\n' + 'b' * 40, 'main', 'a' * 40 + 'x',
                        'a' * 20 + ' ' + 'a' * 19):
                with self.subTest(step=name, sha=bad):
                    code, out = self.verify_step(name, env, bad)
                    self.assertEqual(code, 2, (bad, out))
                    self.assertEqual(out, '')

    def test_a_head_that_is_not_the_expected_one_ends_the_run_at_the_first_read(self):
        """The head step is the first read of the run: another head than the one the caller decided on exits 2 before checkout or decision."""
        env = {'GH_TOKEN': 't', 'REPO': 'o/r', 'PR': '1', 'EXPECTED': 'a' * 40}
        code, out = self.verify_step('head of the pull request', env, 'b' * 40)
        self.assertEqual((code, out), (2, 'sha=' + 'b' * 40))  # the observed head is still named for the receipt
        self.assertEqual(self.verify_step('head of the pull request', env, 'a' * 40), (0, 'sha=' + 'a' * 40))

    def test_no_sha_is_checked_with_a_line_based_grep(self):
        """grep matches a line, so a value of two lines with one good SHA passed: the three checks use case and a length."""
        self.assertNotIn("grep -Eq '^[0-9a-f]{40}$'", TEXT)
        self.assertEqual(TEXT.count('[ "${#sha}" -eq 40 ]'), 2)
        self.assertNotIn('0-9a-f', TEXT.replace('[!0123456789abcdef]', ''))  # the digits written out: no locale-dependent range
        self.assertEqual(TEXT.count('*[!0123456789abcdef]*'), 4)
        self.assertEqual(TEXT.count('[ "${#TRUSTED_SHA}" -eq 40 ]'), 1)
        self.assertEqual(TEXT.count('[ "${#EXPECTED}" -eq 40 ]'), 1)

    def test_the_merge_step_that_fetches_the_code_refuses_a_trusted_sha_that_is_not_hex(self):
        """The check of the SHA of the fetch step, run: uppercase, short, long, two lines, a range character, empty."""
        step = next(s for s in steps(load(TEXT)['jobs']['merge']) if 'Fetch the executor' in s.get('name', ''))
        good = 'a' * 40
        for sha, refused in ((good, False), ('A' * 40, True), ('a' * 39, True), ('a' * 41, True), (good + '\n' + good, True), ('', True),
                             ('a' * 39 + '-', True), ('a' * 39 + 'g', True), ('a' * 39 + '[', True), (' ' + 'a' * 39, True)):
            with self.subTest(sha=repr(sha)):
                with tempfile.TemporaryDirectory() as folder:
                    fake = Path(folder) / 'bin'
                    fake.mkdir()
                    gh = fake / 'gh'
                    gh.write_text('#!/bin/sh\nexit 9\n')
                    gh.chmod(0o755)
                    done = subprocess.run(['bash', '-c', step['run']], capture_output=True, text=True, timeout=30,
                                          env={'PATH': f'{fake}:/usr/bin:/bin', 'TRUSTED_SHA': sha, 'REPO': 'o/r', 'GH_TOKEN': 't',
                                               'RUNNER_TEMP': folder})
                    said = 'the trusted SHA is not a commit' in done.stdout + done.stderr
                    self.assertEqual((done.returncode == 2 and said), refused, (done.returncode, done.stdout, done.stderr))

    def test_no_job_declares_an_environment(self):
        anchor = '    timeout-minutes: 10\n    permissions:\n      contents: read\n      id-token: write\n'
        for name in ('factory-pat-read', 'production', 'factory-mechanical-update'):
            self.refused(self.mutated(anchor, f'    timeout-minutes: 10\n    environment: {name}\n    permissions:\n      contents: read\n      id-token: write\n'), 'no job declares an environment')
        self.refused(self.mutated('  verify:\n    name: Verify\n', '  verify:\n    name: Verify\n    environment: factory-pat-read\n'), 'no job declares an environment')
        self.refused(self.mutated('  record:\n    name: Record\n', '  record:\n    name: Record\n    environment: production\n'), 'no job declares an environment')

    def test_every_merge_step_after_the_guard_waits_for_it(self):
        self.refused(self.mutated("        if: ${{ steps.guard.outputs.enabled == 'true' }}\n        env:\n          GH_TOKEN: ${{ github.token }}\n          REPO: ${{ github.repository }}\n          TRUSTED_SHA", "        env:\n          GH_TOKEN: ${{ github.token }}\n          REPO: ${{ github.repository }}\n          TRUSTED_SHA"), 'guard output')
        self.refused(self.mutated("      - name: Merge the decided pull request\n        id: merge\n        if: ${{ steps.guard.outputs.enabled == 'true' }}\n", "      - name: Merge the decided pull request\n        id: merge\n"), 'guard output')
        self.refused(self.mutated("        id: receipt\n        if: ${{ always() && steps.guard.outputs.enabled == 'true' }}\n", "        id: receipt\n        if: ${{ always() }}\n"), 'guard output')
        self.refused(self.mutated('[ "$ENABLED" = "true" ]', '[ "$ENABLED" == "true" ]'), 'byte by byte')
        self.refused(self.mutated('&& [ "$REF" = "refs/heads/develop" ]', '&& [ "$REF" != "" ]'), 'byte by byte')

    def test_the_candidate_is_pinned_to_the_head_read_on_the_api(self):
        self.refused(self.mutated('          ref: ${{ steps.head.outputs.sha }}\n          path: candidate\n', '          ref: refs/pull/${{ inputs.pr }}/head\n          path: candidate\n'), 'head observed on the API')
        self.assertIn('gh api "repos/${REPO}/pulls/${PR}" --jq .head.sha', TEXT)

    def test_the_candidate_is_data_and_never_code(self):
        self.refused(self.mutated('          path: candidate\n', '          path: elsewhere\n'), 'exactly trusted and candidate')
        self.refused(self.mutated('          ref: ${{ steps.head.outputs.sha }}\n          path: candidate\n', '          ref: ${{ inputs.pr }}\n          path: candidate\n'), 'as data')
        self.refused(self.mutated('          ref: ${{ steps.base.outputs.sha }}\n', '          ref: develop\n'), 'as data')
        self.refused(self.mutated('python3 -B trusted/pipeline/scripts/mechanical_update_verify.py', 'python3 -B candidate/pipeline/scripts/mechanical_update_verify.py'), 'candidate folder')
        self.refused(self.mutated('--policy trusted/pipeline/mechanical-update/D19.json', '--policy candidate/pipeline/mechanical-update/D19.json'), 'candidate folder')
        self.refused(self.mutated('          path: trusted\n          persist-credentials: false', '          path: trusted'), 'persist-credentials')

    def test_the_recalculation_of_the_class_has_its_own_empty_folder_outside_the_decision_and_enough_time(self):
        doc = load(TEXT)
        self.assertEqual(doc['jobs']['verify']['timeout-minutes'], 90)
        self.assertIn('--work-dir "$RUNNER_TEMP/coverage"', TEXT)  # not the decision folder: the artifact of the run must not carry tarballs
        self.assertNotIn('--work-dir "$RUNNER_TEMP/decision"', TEXT)
        self.assertNotIn('--work-dir candidate', TEXT)
        self.assertNotIn('--work-dir trusted', TEXT)

    def test_no_access_key_no_secret_context_no_literal_arn_no_local_action_no_install(self):
        for needle in ('aws-access-key-id', 'AWS_SECRET_ACCESS_KEY', 'arn:aws', 'uses: ./', 'pip install', 'secrets: inherit', 'setup-python'):
            with self.subTest(needle=needle):
                self.refused(self.mutated('permissions:\n  contents: read\n\nconcurrency:', f'# {needle}\npermissions:\n  contents: read\n\nconcurrency:'), 'forbidden text')
        # a secret context other than the masked role, even in a comment, breaks the exact count of the one that is allowed
        self.refused(self.mutated('permissions:\n  contents: read\n\nconcurrency:', '# secrets.X\npermissions:\n  contents: read\n\nconcurrency:'), 'only secret context')

    def test_permissions_are_the_minimum(self):
        self.refused(self.mutated('      checks: read\n', '      checks: read\n      issues: write\n'), 'verify must have')
        self.refused(self.mutated('      checks: read\n', '      checks: write\n'), 'verify must have')
        self.refused(self.mutated('      contents: read\n      id-token: write\n    outputs:\n', '      contents: read\n      id-token: write\n      packages: write\n    outputs:\n'), 'merge must have')
        self.refused(self.mutated('      contents: read\n      id-token: write\n    outputs:\n', '      contents: read\n      id-token: write\n      actions: read\n    outputs:\n'), 'merge must have')
        self.refused(self.mutated('      contents: read\n      id-token: write\n    outputs:\n', '      contents: read\n    outputs:\n'), 'merge must have')
        self.refused(self.mutated('      contents: read\n      id-token: write\n    outputs:\n', '      contents: read\n      id-token: read\n    outputs:\n'), 'merge must have')
        self.refused(self.mutated('      checks: read\n', '      checks: read\n      id-token: write\n'), 'only the merge job may have id-token')
        for duplicated in ('      contents: write\n',):
            self.refused(self.mutated('      checks: read\n', '      checks: read\n' + duplicated), 'unreadable')

    def test_actions_are_pinned_by_sha_and_from_the_known_three(self):
        self.refused(self.mutated('actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2', 'actions/upload-artifact@v7', 2), 'pinned by SHA')
        self.refused(self.mutated('actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1', 'someone/action@3d3c42e5aac5ba805825da76410c181273ba90b1', 2), 'one of the')
        self.refused(self.mutated('aws-actions/configure-aws-credentials@b47578312673ae6fa5b5096b330d9fbac3d116df # v4.2.1', 'aws-actions/configure-aws-credentials@v4'), 'pinned by SHA')
        self.refused(self.mutated('aws-actions/configure-aws-credentials@b47578312673ae6fa5b5096b330d9fbac3d116df # v4.2.1', 'someone/else@b47578312673ae6fa5b5096b330d9fbac3d116df'), 'one of the')

    def test_the_dispatch_is_checked_to_come_from_the_develop(self):
        self.assertIn('dispatch only from the develop', TEXT)
        self.assertIn('pr must be a number', TEXT)

    def test_the_decision_and_the_bundle_hash_travel_as_outputs_of_the_same_run(self):
        doc = load(TEXT)
        self.assertEqual(set(doc['jobs']['verify']['outputs']), {'result', 'decision', 'decision_sha256', 'trusted_sha'})
        self.assertIn('needs.verify.outputs.decision_sha256', TEXT)

    def test_the_pins_are_the_ones_the_other_workflows_use(self):
        pinned = set(re.findall(r'uses: (actions/[\w-]+@[0-9a-f]{40})', TEXT))
        self.assertTrue(pinned)
        for ref in pinned:
            self.assertIn(ref.split('@')[0], ALLOWED_ACTIONS)
        self.assertTrue(PINS)

    def test_the_class_coverage_evidence_is_on_by_the_act_7_and_every_use_still_asks_for_the_constant_and_the_merge_switch_stays_the_gate(self):
        # Act 7 of the Owner (#36/7371873320) turned the constant on. It is only the class's own switch: the merge job still runs only on
        # MECHANICAL_UPDATE_ENABLED == 'true' and result == 'ELIGIBLE', and every place that uses the class asks the constant first.
        source = (ROOT / 'pipeline/scripts/mechanical_update_eligibility.py').read_text(encoding='utf-8')
        self.assertEqual(re.findall(r'^COVERAGE_CLASS_ENABLED = (\w+)$', source, re.M), ['True'])
        body = source[source.index('def decide_coverage('):]
        first = body[:body.index('import mechanical_update_coverage')]
        self.assertIn("if COVERAGE_CLASS_ENABLED is not True:", first)
        self.assertIn("raise Hold('CLASS_NOT_ENABLED'", first)

    def test_every_use_of_the_class_asks_the_constant_first(self):
        # With the class on, the constant is still the one switch of the class: the verify, the opener, the executor and the decision each refuse with
        # CLASS_NOT_ENABLED when it is off (their own suites patch it to False and prove the refusal)
        for name, needle in (('mechanical_update_verify.py', 'if not elig.COVERAGE_CLASS_ENABLED:'), ('mechanical_update_open.py', 'if not elig.COVERAGE_CLASS_ENABLED:'),
                             ('mechanical_update_merge.py', 'if elig.COVERAGE_CLASS_ENABLED is not True:'), ('mechanical_update_eligibility.py', 'if COVERAGE_CLASS_ENABLED is not True:')):
            source = (ROOT / 'pipeline/scripts' / name).read_text(encoding='utf-8')
            self.assertEqual(source.count(needle), 1, name)
            self.assertIn("'CLASS_NOT_ENABLED'", source, name)

    def test_verify_checks_gpg_and_gpgv_before_the_recalculation_and_with_no_secret(self):
        steps = load(TEXT)['jobs']['verify']['steps']
        names = [step.get('name') for step in steps]
        tools = names.index('Check the tools of the coverage recalculation')
        self.assertLess(tools, names.index('Verify the pull request'))
        step = steps[tools]
        self.assertTrue(set(step) <= {'name', 'run'})  # no env, no secret, no action
        self.assertIn('for tool in gpg gpgv', step['run'])
        self.assertIn('exit 2', step['run'])

    def test_the_capture_reaches_the_verify_step_only_through_the_environment_and_never_the_merge_job(self):
        workflow = load(TEXT)
        step = next(s for s in workflow['jobs']['verify']['steps'] if s.get('name') == 'Verify the pull request')
        for name in ('CAPTURE_RUN', 'CAPTURE_ATTEMPT', 'CAPTURE_DIGEST'):
            self.assertIn('${{ inputs.' + name.lower() + ' }}', step['env'][name])
        for flag, name in (('--capture-run', 'CAPTURE_RUN'), ('--capture-attempt', 'CAPTURE_ATTEMPT'), ('--capture-digest', 'CAPTURE_DIGEST')):
            self.assertIn(f'{flag} "${name}"', step['run'])
        self.assertNotIn('inputs.capture', step['run'])  # no expression inside the shell
        self.assertEqual(workflow['jobs']['verify']['permissions']['actions'], 'read')  # read only: the artifact of the capture
        self.assertNotIn('inputs.capture', _job_text(TEXT, 'merge', 'record'))  # the writing job never sees the capture
        self.refused(self.mutated('actions: read  # the run', 'actions: write  # the run'), 'verify must have')
        self.refused(self.mutated('        default: \'\'\n        type: string\n      capture_attempt', '        default: x\n        type: string\n      capture_attempt'), 'optional strings')


if __name__ == '__main__':
    unittest.main()
