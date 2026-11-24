"""Contract of .github/workflows/mechanical-update.yml (#218, D19-R1 and D19-R2): verify reads, merge writes.

The contract is closed and offline. It holds the lines that the security of the mechanical merge rests on:

- the only trigger is workflow_dispatch: no pull_request, pull_request_target, push, schedule, workflow_run or
  workflow_call, so no content of a pull request starts a run;
- no job has id-token, and nothing here names a role or AWS: the workflow never touches the cloud;
- verify has only contents, pull-requests and checks in read, and **no secret** in the whole job, nor
  ``secrets: inherit``; the pull request tree is checked out only as data, in the folder ``candidate``, and no
  step runs, imports or installs anything from it; the code that runs is under ``trusted``;
- every checkout sets persist-credentials: false and no job runs a local action (``uses: ./``);
- merge runs only when MECHANICAL_UPDATE_ENABLED is exactly ``true`` and from the develop, needs verify, **does not
  check anything out**, and is the only job with FACTORY_MECHANICAL_UPDATE_PAT, once, in the environment of the
  single step that runs the executor; the executor comes from the bundle whose hash verify wrote and merge checks;
- every action is pinned by a commit SHA and is one the other workflows use.

What it does not cover: what the scripts do (build_tests/test_mechanical_update_*.py) and the real GitHub.
Standard library only; no network, no AWS, no git.
"""
from pathlib import Path
import re
import unittest

from tests.contracts.test_promote_dev_workflow import PINS, load

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / '.github/workflows/mechanical-update.yml'
TEXT = WORKFLOW.read_text(encoding='utf-8')
PAT = 'FACTORY_MECHANICAL_UPDATE_PAT'
ALLOWED_ACTIONS = ('actions/checkout', 'actions/upload-artifact', 'actions/download-artifact')
FORBIDDEN_TRIGGERS = ('pull_request', 'pull_request_target', 'push', 'schedule', 'workflow_run', 'workflow_call', 'repository_dispatch')
FORBIDDEN_TEXT = ('id-token', 'role-to-assume', 'OPERATOR_ROLE_ARN', 'AWS_', 'aws-actions', 'configure-aws-credentials',
                  'secrets: inherit', 'environment:', 'continue-on-error', 'cron', 'pull_request_target', 'uses: ./',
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
    if set((on or {}).get('workflow_dispatch', {}).get('inputs', {})) != {'pr'}:
        out.append('the only input must be pr')
    if doc.get('permissions') != {'contents': 'read'}:
        out.append('the top-level permissions must be contents: read')
    if list(doc.get('jobs', {})) != ['verify', 'merge']:
        out.append('the jobs must be verify and merge')
        return out
    verify, merge = doc['jobs']['verify'], doc['jobs']['merge']
    if verify.get('permissions') != {'contents': 'read', 'pull-requests': 'read', 'checks': 'read'}:
        out.append('verify must have contents, pull-requests and checks in read, and nothing else')
    if merge.get('permissions') != {'actions': 'read', 'contents': 'read'}:
        out.append('merge must have actions and contents in read, and nothing else')
    if merge.get('needs') != 'verify':
        out.append('merge must need verify')
    condition = merge.get('if', '')
    if "vars.MECHANICAL_UPDATE_ENABLED == 'true'" not in condition or "github.ref == 'refs/heads/develop'" not in condition \
            or "needs.verify.outputs.result == 'ELIGIBLE'" not in condition:
        out.append('merge must run only when enabled, from the develop and with an ELIGIBLE decision')
    if 'if' in verify:
        out.append('verify must not be conditional on a repository variable')
    verify_text = _job_text(text, 'verify', 'merge')
    merge_text = _job_text(text, 'merge', None)
    if 'secrets.' in verify_text or 'secrets:' in verify_text or PAT in verify_text:
        out.append('verify must not see any secret')
    if any(step.get('uses', '').startswith('actions/checkout') for step in steps(merge)):
        out.append('merge must not check anything out')
    if text.count(f'secrets.{PAT}') != 1 or merge_text.count(f'secrets.{PAT}') != 1:
        out.append('the PAT must be used once, in the merge job')
    pat_steps = [s for s in steps(merge) if PAT in str(s.get('env', ''))]
    if len(pat_steps) != 1 or 'mechanical_update_merge.py' not in pat_steps[0].get('run', ''):
        out.append('the PAT must be in the environment of the one step that runs the executor')
    if any(PAT in str(s) for s in steps(merge) if s not in pat_steps):
        out.append('the PAT must be in no other step')
    for job_name, job in (('verify', verify), ('merge', merge)):
        for step in steps(job):
            uses = step.get('uses')
            if uses:
                name, _, ref = uses.partition('@')
                if name not in ALLOWED_ACTIONS or not re.match(r'[0-9a-f]{40}( |$)', ref):
                    out.append(f'{job_name}: action {uses!r} must be one of the three, pinned by SHA')
                if name.endswith('checkout') and step.get('with', {}).get('persist-credentials') not in ('false', False):
                    out.append(f'{job_name}: every checkout must set persist-credentials: false')
    checkouts = [s for s in steps(verify) if s.get('uses', '').startswith('actions/checkout')]
    paths = {c['with'].get('path'): c['with'].get('ref') for c in checkouts}
    if set(paths) != {'trusted', 'candidate'}:
        out.append('verify must check out exactly trusted and candidate')
    elif not paths['trusted'].endswith('steps.base.outputs.sha }}') or paths['candidate'] != 'refs/pull/${{ inputs.pr }}/head':
        out.append('trusted must be the observed develop SHA and candidate the pull request head, as data')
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
    run_step = next((s for s in steps(merge) if 'mechanical_update_merge.py' in s.get('run', '')), None)
    if run_step is None or '$RUNNER_TEMP/bundle/mechanical_update_merge.py' not in run_step['run'] or 'trusted/' in run_step['run']:
        out.append('merge must run the executor from the bundle')
    check = next((s for s in steps(merge) if 'sha256sum' in s.get('run', '')), None)
    if check is None or 'needs.verify.outputs.bundle_sha256' not in str(check.get('env', '')):
        out.append('merge must check the bundle hash that verify wrote')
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

    def test_the_pat_is_in_the_merge_job_once_and_in_one_step(self):
        self.refused(self.mutated('      - name: Check the bundle is the one verify wrote\n        env:\n          EXPECTED: ${{ needs.verify.outputs.bundle_sha256 }}',
                                  f'      - name: Check the bundle is the one verify wrote\n        env:\n          {PAT}: ${{{{ secrets.{PAT} }}}}\n          EXPECTED: ${{{{ needs.verify.outputs.bundle_sha256 }}}}'), 'PAT')
        self.refused(self.mutated(f'          {PAT}: ${{{{ secrets.{PAT} }}}}\n', f'          {PAT}: ${{{{ secrets.{PAT} }}}}\n          GH_TOKEN: ${{{{ secrets.{PAT} }}}}\n'), 'PAT')

    def test_merge_does_not_check_anything_out_and_runs_only_the_bundle(self):
        step = '      - name: Download the executor bundle\n'
        checkout = ('      - name: Check out\n        uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1\n'
                    '        with:\n          persist-credentials: false\n')
        self.refused(self.mutated(step, checkout + step), 'merge must not check anything out')
        self.refused(self.mutated('"$RUNNER_TEMP/bundle/mechanical_update_merge.py"', 'trusted/pipeline/scripts/mechanical_update_merge.py'), 'from the bundle')
        self.refused(self.mutated('          [ "$found" = "$EXPECTED" ] ||', '          [ "$found" = "x" ] ||').replace('bundle_sha256', 'other'), 'bundle hash')

    def test_the_candidate_is_data_and_never_code(self):
        self.refused(self.mutated('          path: candidate\n', '          path: elsewhere\n'), 'exactly trusted and candidate')
        self.refused(self.mutated('          ref: refs/pull/${{ inputs.pr }}/head\n', '          ref: ${{ inputs.pr }}\n'), 'as data')
        self.refused(self.mutated('          ref: ${{ steps.base.outputs.sha }}\n', '          ref: develop\n'), 'as data')
        self.refused(self.mutated('python3 -B trusted/pipeline/scripts/mechanical_update_verify.py', 'python3 -B candidate/pipeline/scripts/mechanical_update_verify.py'), 'candidate folder')
        self.refused(self.mutated('--policy trusted/pipeline/mechanical-update/D19.json', '--policy candidate/pipeline/mechanical-update/D19.json'), 'candidate folder')
        self.refused(self.mutated('          path: trusted\n          persist-credentials: false', '          path: trusted'), 'persist-credentials')

    def test_no_aws_no_id_token_no_local_action_no_install(self):
        for needle in ('id-token', 'role-to-assume', 'uses: ./', 'pip install', 'secrets: inherit', 'setup-python', 'environment:'):
            with self.subTest(needle=needle):
                self.refused(self.mutated('permissions:\n  contents: read\n\nconcurrency:', f'# {needle}\npermissions:\n  contents: read\n\nconcurrency:'), 'forbidden text')

    def test_permissions_are_the_minimum(self):
        self.refused(self.mutated('      checks: read\n', '      checks: read\n      issues: write\n'), 'verify must have')
        self.refused(self.mutated('      checks: read\n', '      checks: write\n'), 'verify must have')
        self.refused(self.mutated('    permissions:\n      actions: read\n      contents: read\n', '    permissions:\n      actions: read\n      contents: read\n      packages: write\n'), 'merge must have')
        for duplicated in ('      contents: write\n',):
            self.refused(self.mutated('      checks: read\n', '      checks: read\n' + duplicated), 'unreadable')

    def test_actions_are_pinned_by_sha_and_from_the_known_three(self):
        self.refused(self.mutated('actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2', 'actions/upload-artifact@v7', 2), 'pinned by SHA')
        self.refused(self.mutated('actions/download-artifact@d3f86a106a0bac45b974a628896c90dbdf5c8093 # v4.3.0', 'someone/action@d3f86a106a0bac45b974a628896c90dbdf5c8093'), 'one of the three')

    def test_the_dispatch_is_checked_to_come_from_the_develop(self):
        self.assertIn('dispatch only from the develop', TEXT)
        self.assertIn('pr must be a number', TEXT)

    def test_the_decision_and_the_bundle_hash_travel_as_outputs_of_the_same_run(self):
        doc = load(TEXT)
        self.assertEqual(set(doc['jobs']['verify']['outputs']), {'result', 'decision_sha256', 'bundle_sha256'})
        self.assertIn('needs.verify.outputs.decision_sha256', TEXT)

    def test_the_pins_are_the_ones_the_other_workflows_use(self):
        pinned = set(re.findall(r'uses: (actions/[\w-]+@[0-9a-f]{40})', TEXT))
        self.assertTrue(pinned)
        for ref in pinned:
            self.assertIn(ref.split('@')[0], ALLOWED_ACTIONS)
        self.assertTrue(PINS)


if __name__ == '__main__':
    unittest.main()
