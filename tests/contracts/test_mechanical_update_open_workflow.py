"""Contract of .github/workflows/mechanical-update-open.yml (#218, D19-R1 and D19-R2): produce reads, open writes, record only uploads.

Closed and offline. The lines the security of the opening rests on:

- the only trigger is workflow_dispatch, with exactly the eight inputs of the contract of the #218 (the decision ZIP and the PIN
  request ZIP are two identities); no content trigger, no schedule, no workflow_run;
- id-token only in ``open``, only to assume the shared OIDC role of the pipeline, named by the repository variable FACTORY_V2_DEV_OPERATOR_ROLE_ARN; no access
  key, no ``secrets.*`` context, no account or ARN written here; no local action; every action is pinned by a commit SHA;
- ``produce`` has contents and actions in read, **no secret** and no environment; the only checkout is the trusted code; every
  script it runs is under ``trusted/`` and the request ZIP is read as data;
- ``open`` needs produce, runs only when MECHANICAL_UPDATE_ENABLED is exactly ``true``, from the develop and with a PRODUCED
  package; it declares no Environment, **uses one action only (the pinned AWS credentials step) and checks nothing out**,
  and reads the PAT from AWS Secrets Manager in the single step that runs the opener, through the wrapper; it fetches the opener, the eligibility module, the merge module and
  the policy from the protected SHA and compares each with its git object id;
- ``record`` has no secret and no environment: it only uploads the receipt that ``open`` published as an output.
"""
from pathlib import Path
import json
import re
import sys
import unittest

from tests.contracts.test_promote_dev_workflow import load

ROOT = Path(__file__).resolve().parents[2]
TEXT = (ROOT / '.github/workflows/mechanical-update-open.yml').read_text(encoding='utf-8')
PAT = 'FACTORY_MECHANICAL_UPDATE_PAT'
INPUTS = {'unit', 'key', 'decision_run', 'decision_attempt', 'decision_artifact_id', 'decision_artifact_sha256', 'request_artifact_id',
          'request_artifact_sha256'}
AWS_ACTION = 'aws-actions/configure-aws-credentials'
WRAPPER = 'mechanical_update_pat.py'
ID_SECRET = 'secrets.DEV_CONFIG_PAT_SECRET_ID'
ROLE_SECRET = 'secrets.DEV_CONFIG_ROLE'   # the masked configuration of #413; the only secret context of the job
ROLE_ENV = '${{ secrets.DEV_CONFIG_ROLE }}'
ROLE_GUARD = '${{ secrets.DEV_CONFIG_ROLE == vars.FACTORY_V2_DEV_OPERATOR_ROLE_ARN }}'
ID_ENV = '${{ secrets.DEV_CONFIG_PAT_SECRET_ID }}'   # the masked copy of the secret id: a vars context would print it in the step header of the public log
ID_GUARD = '${{ secrets.DEV_CONFIG_PAT_SECRET_ID == vars.MECHANICAL_UPDATE_PAT_SECRET_ID }}'
FORBIDDEN_TEXT = ('MECHANICAL_UPDATE_AWS_ROLE_ARN', 'pat-read', 'environment:', 'AWS_ACCESS_KEY_ID', 'AWS_SECRET_ACCESS_KEY', 'AWS_SESSION_TOKEN', 'aws-access-key-id', 'aws-secret-access-key',
                  'aws-session-token', 'arn:aws', 'secrets: inherit',
                  'continue-on-error', 'cron', 'pull_request_target', 'uses: ./', 'pip install', 'pip3 install', 'setup-python')
FORBIDDEN_TRIGGERS = ('pull_request', 'pull_request_target', 'push', 'schedule', 'workflow_run', 'workflow_call', 'repository_dispatch')


def job_text(text, job):
    start = text.index(f'\n  {job}:\n')
    ends = [text.index(f'\n  {other}:\n') for other in ('produce', 'open', 'record') if other != job and text.find(f'\n  {other}:\n') > start]
    return text[start:min(ends)] if ends else text[start:]


def problems(text):
    out = []
    try:
        # the YAML subset of the repository's reader has no flow lists: the one list (record needs produce and open) is checked as text
        doc = load(text.replace('    needs: [produce, open]\n', '    needs: produce+open\n'))
    except ValueError as exc:
        return [f'unreadable: {exc}']
    on = doc.get('on')
    if not isinstance(on, dict) or list(on) != ['workflow_dispatch']:
        out.append('the only trigger must be workflow_dispatch')
    if set((on or {}).get('workflow_dispatch', {}).get('inputs', {})) != INPUTS:
        out.append('the inputs must be exactly the eight of the contract')
    if doc.get('permissions') != {'contents': 'read'}:
        out.append('the top-level permissions must be contents: read')
    if list(doc.get('jobs', {})) != ['produce', 'open', 'record']:
        return out + ['the jobs must be produce, open and record']
    for word in FORBIDDEN_TEXT:
        if word in text:
            out.append(f'forbidden text: {word}')
    for use in re.findall(r'uses:\s*(\S+)', text):
        if not re.fullmatch(r'(actions/(checkout|upload-artifact)|aws-actions/configure-aws-credentials)@[0-9a-f]{40}', use):
            out.append(f'action not pinned by SHA or not allowed: {use}')
    produce, open_, record = (job_text(text, j) for j in ('produce', 'open', 'record'))
    jobs = doc['jobs']
    if jobs['produce'].get('permissions') != {'contents': 'read', 'actions': 'read'}:
        out.append('produce must have only contents and actions in read')
    if 'secrets.' in produce or 'environment:' in produce or 'secrets:' in produce or 'id-token' in produce or AWS_ACTION in produce or WRAPPER in produce:
        out.append('produce must not see any secret nor an environment nor the cloud identity')
    if produce.count('actions/checkout@') != 1 or 'path: trusted' not in produce or produce.count('persist-credentials: false') != 1:
        out.append('produce must check out only the trusted code, without credentials')
    if re.findall(r'python3 -B (?!trusted/)', produce):
        out.append('produce must run only scripts of the trusted folder')
    if jobs['open'].get('needs') != 'produce':
        out.append('open must need produce')
    cond = jobs['open'].get('if', '')
    if not all(part in cond for part in ("vars.MECHANICAL_UPDATE_ENABLED == 'true'", "github.ref == 'refs/heads/develop'", "needs.produce.outputs.result == 'PRODUCED'")):
        out.append('open must run only when enabled, on the develop and with a produced package')
    if 'environment' in jobs['open'] or text.count('environment:') != 0:
        out.append('open must declare no environment: it would change the OIDC subject the shared role trusts')
    if jobs['open'].get('permissions') != {'contents': 'read', 'id-token': 'write'}:
        out.append('open must have contents in read and id-token in write, and nothing else')
    if text.count('id-token') != 1 or 'id-token' not in open_:
        out.append('only the open job may have id-token, once')
    open_uses = re.findall(r'uses:\s*(\S+)', open_)
    if len(open_uses) != 1 or not re.fullmatch(re.escape(AWS_ACTION) + r'@[0-9a-f]{40}', open_uses[0]) or 'actions/checkout' in open_:
        out.append('open must use no action but the pinned AWS credentials one, nor check anything out')
    if 'role-to-assume: ' + ROLE_ENV not in open_ or 'aws-region: us-east-1' not in open_:
        out.append('the AWS step must assume only the masked configuration role, in us-east-1')
    secret_refs = re.findall(r'secrets\.[A-Za-z0-9_]+', text)
    if sorted(secret_refs) != sorted([ROLE_SECRET] * 4 + [ID_SECRET] * 3) or 'secrets.' in produce or 'secrets.' in record or PAT in open_:
        out.append('the only secret contexts are the masked role (four times) and the masked secret id (three), in the open job; the PAT comes from none and is named in no open step: the wrapper hands it to the opener')
    check_step = re.search(r'      - name: Validate the PAT configuration \(fail closed\)\n(?:.*\n)*?        env:\n(?P<env>(?:          .*\n)+?)        run: \|\n(?P<run>(?:          .*\n)+)', open_)
    expected_env = ('          MECHANICAL_UPDATE_PAT_SECRET_ID: ' + ID_ENV + '\n          FACTORY_V2_DEV_OPERATOR_ROLE_ARN: ' + ROLE_ENV
                    + '\n          DEV_CONFIG_MATCHES: ' + ROLE_GUARD + '\n          PAT_CONFIG_MATCHES: ' + ID_GUARD + '\n')
    if not check_step or check_step.group('env') != expected_env or '[ "$DEV_CONFIG_MATCHES" = true ] ||' not in check_step.group('run') \
            or '[ "$PAT_CONFIG_MATCHES" = true ] ||' not in check_step.group('run'):
        out.append('the configuration step must compare the masked role and the masked secret id with the repository variables before the check')
    opener = re.search(rf'      - name: Open the pull request of the package\n(?:.*\n)*?        env:\n          MECHANICAL_UPDATE_PAT_SECRET_ID: \$\{{\{{ secrets\.DEV_CONFIG_PAT_SECRET_ID \}}\}}\n          FACTORY_V2_DEV_OPERATOR_ROLE_ARN: \$\{{\{{ secrets\.DEV_CONFIG_ROLE \}}\}}\n', open_)
    if open_.count(WRAPPER + '" run --child-stdout "$RUNNER_TEMP/exec/open-result.json" -- \\\n            python3 -B "$RUNNER_TEMP/exec/mechanical_update_open.py"') != 1 or not opener:
        out.append('the PAT must be read once, in the step that runs the opener, through the wrapper, with the masked secret id')
    open_steps = re.split(r'(?m)^      - name: ', open_)[1:]
    if not open_steps or 'id: guard' not in open_steps[0] or any("steps.guard.outputs.enabled == 'true'" not in st.split('run:')[0].split('uses:')[0] for st in open_steps[1:]):
        out.append('every step of open after the guard must run only when the guard output says so')
    i_check, i_aws, i_run = (open_.find(x) for x in (WRAPPER + '" check-config', AWS_ACTION + '@', WRAPPER + '" run '))
    if not 0 < i_check < i_aws < i_run:
        out.append('open must validate the PAT configuration, then assume the role, then run the wrapper')
    if '"$RUNNER_TEMP/exec/mechanical_update_open.py"' not in open_ or 'trusted/' in open_:
        out.append('open must run only what it fetched from the protected SHA')
    if '[ "$got" = "$want" ]' not in open_ or 'git hash-object' not in open_ or 'contents/${f}?ref=${TRUSTED_SHA}' not in open_:
        out.append('open must compare each fetched file with its git object id')
    fetching = open_.split('Fetch the opener')[1].split('Write the package of this run')[0]
    compare, promote = fetching.find('[ "$got" = "$want" ]'), fetching.find('mv "$RUNNER_TEMP/fetched/${name}" "$RUNNER_TEMP/exec/${name}"')
    if '> "$RUNNER_TEMP/fetched/${name}"' not in fetching or '> "$RUNNER_TEMP/exec/' in fetching or not 0 <= compare < promote or 'rm -f "$RUNNER_TEMP/fetched/${name}"' not in fetching:
        out.append('open must write a fetched file to a temporary path and promote it to the executed path only after the git object id agrees (git object id)')
    for name in ('mechanical_update_open.py', 'mechanical_update_eligibility.py', 'mechanical_update_merge.py', 'mechanical_update_receipt.py', WRAPPER, 'D19.json'):
        if name not in open_.split('Write the package of this run')[0]:
            out.append(f'open must fetch {name}')
    if 'package: ${{ steps.produce.outputs.package }}' not in produce or 'PACKAGE: ${{ needs.produce.outputs.package }}' not in open_:
        out.append('the package is an output of the produce job of the same run')
    if 'trusted_sha: ${{ steps.base.outputs.sha }}' not in produce or 'TRUSTED_SHA: ${{ needs.produce.outputs.trusted_sha }}' not in open_:
        out.append('the trusted SHA is an output of the produce job')
    # a refusal before the open ends in a HOLD receipt and a failed run (never a green run without a receipt)
    refuse = produce.split('Decide whether this run may open')[-1]
    decide = refuse.split('Upload the package')[0]
    if 'trusted/pipeline/scripts/mechanical_update_receipt.py refusal' not in decide or '--enabled "$ENABLED"' not in decide \
            or 'ENABLED: ${{ vars.MECHANICAL_UPDATE_ENABLED }}' not in decide or "if: ${{ always() }}" not in decide.split('run: |')[0] \
            or 'echo "refused=false"' not in decide or 'echo "refused=true"' not in decide:
        out.append('produce must decide the refusal with the trusted receipt writer, always, from the variable of this run')
    if '${{ runner.temp }}/receipt/open-receipt.json' not in refuse.split('Upload the package')[1].split('- name:')[0] \
            or refuse.count("steps.outcome.outputs.refused != 'false'") != 1 \
            or not re.search(r"End the run in failure when the open was refused\n\s+if: \$\{\{ always\(\) && steps\.outcome\.outputs\.refused != 'false' \}\}\n\s+run: \|\n(?:.*\n)*?\s+exit 1", refuse):
        out.append('a refusal must seal its receipt in the package artifact and fail the run (default closed: anything but refused=false)')
    rcond = jobs['record'].get('if', '')
    if jobs['record'].get('needs') != 'open' or 'always()' not in rcond or '!cancelled()' not in rcond \
            or jobs['record'].get('permissions') != {'contents': 'read', 'actions': 'read'}:
        out.append('record must run after open whatever it did (not cancelled), with contents and actions in read')
    if 'OPEN_RECEIPT: ${{ needs.open.outputs.receipt }}' not in record or 'factory-v2-mechanical-update-open-package-r${RUN_ID}-a${RUN_ATTEMPT}' not in record \
            or not re.search(r"End the run in failure unless the receipt is a success\n\s+run: \|\n(?:.*\n)*?.*sys\.exit\(0 if d\['exit'\] == '0' else 1\)(?:.*\n)*?.*exit 1", record):
        out.append('record must take the receipt of open or the sealed refusal and fail the run unless it is a success')
    if '--run-meta "$RUNNER_TEMP/request/run-meta.json"' not in produce or 'actions/runs/${RUN}/attempts/${ATTEMPT}' not in produce:
        out.append('produce must read the evaluation attempt and bind the request to it')
    receipt_step = open_.split('Write the receipt that binds the key to the pull request')[-1]
    if 'mechanical_update_receipt.py" open' not in receipt_step or '--exit-code "$EXIT_CODE"' not in receipt_step or 'OPEN_RESULT_MISSING' in receipt_step \
            or '[ "$rc" -eq 0 ] || ' not in receipt_step or re.search(r'^\s+exit 0\s*$', receipt_step, re.M):
        out.append('the receipt of open comes from the fetched writer and fails the run unless it is a success')
    if 'secrets.' in record or 'environment:' in record or 'checkout' in record:
        out.append('record must see no secret, environment or checkout')
    if record.count('actions/upload-artifact@') != 1 or text.count('name: factory-v2-mechanical-update-open-receipt-r') != 1:
        out.append('record uploads the receipt once (the one step of the prefix)')
    return out


class OpenWorkflowContractTests(unittest.TestCase):
    def mutated(self, old, new, count=1):
        self.assertEqual(TEXT.count(old), count, old)
        return TEXT.replace(old, new)

    def refused(self, text, fragment):
        found = problems(text)
        self.assertTrue(any(fragment in p for p in found), (fragment, found))

    def test_the_workflow_is_the_closed_contract(self):
        self.assertEqual(problems(TEXT), [])

    def test_a_content_trigger_is_refused(self):
        for trigger in FORBIDDEN_TRIGGERS:
            with self.subTest(trigger=trigger):
                self.refused(self.mutated('on:\n  workflow_dispatch:\n', f'on:\n  {trigger}:\n    types: opened\n  workflow_dispatch:\n'), 'trigger')

    def test_the_two_zips_stay_two_identities(self):
        for name in sorted(INPUTS):
            with self.subTest(name=name):
                self.refused(self.mutated(f'      {name}:\n', f'      {name}_x:\n'), 'inputs')

    def test_open_is_off_unless_enabled_on_the_develop_with_a_produced_package(self):
        self.refused(self.mutated("vars.MECHANICAL_UPDATE_ENABLED == 'true' && github.ref == 'refs/heads/develop' && ", "github.ref == 'refs/heads/develop' && "), 'only when enabled')
        self.refused(self.mutated(" && github.ref == 'refs/heads/develop' &&", ' &&'), 'only when enabled')
        self.refused(self.mutated(" && needs.produce.outputs.result == 'PRODUCED'", ''), 'only when enabled')
        self.refused(self.mutated('    needs: produce\n', ''), 'open must need produce')

    def test_produce_has_no_secret_no_environment_and_runs_only_trusted_code(self):
        self.refused(self.mutated('          GH_TOKEN: ${{ github.token }}\n          REPO: ${{ github.repository }}\n        run: |\n          set -eu\n          sha=',
                                  f'          GH_TOKEN: ${{{{ secrets.{PAT} }}}}\n          REPO: ${{{{ github.repository }}}}\n        run: |\n          set -eu\n          sha='), 'must not see any secret')
        self.refused(self.mutated('  produce:\n    name: Produce\n', '  produce:\n    name: Produce\n    environment: factory-pat-read\n'), 'secret nor an environment')
        self.refused(self.mutated('      contents: read\n      actions: read\n    outputs:\n      result: ${{ steps.produce.outputs.result }}', '      contents: read\n      actions: read\n      id-token: write\n    outputs:\n      result: ${{ steps.produce.outputs.result }}'), 'secret nor an environment')
        self.refused(self.mutated('python3 -B trusted/pipeline/scripts/mechanical_update_produce.py', 'python3 -B candidate/pipeline/scripts/mechanical_update_produce.py'), 'trusted folder')
        self.refused(self.mutated('      actions: read\n', '      actions: write\n', 2), 'contents and actions in read')
        self.refused(self.mutated('          path: trusted\n', '          path: candidate\n'), 'only the trusted code')

    def test_the_pat_is_read_in_open_once_through_the_wrapper_from_no_secret_context(self):
        other = '          PACKAGE: ${{ needs.produce.outputs.package }}\n'
        self.refused(self.mutated(other, other + f'          {PAT}: ${{{{ secrets.X }}}}\n'), 'PAT')
        self.refused(self.mutated(other, other + f'          {PAT}: plain\n'), 'PAT')  # named in no open step, even with a plain value
        self.refused(self.mutated('  record:\n    name: Record\n', f'  record:\n    name: Record\n    env:\n      X: ${{{{ secrets.{PAT} }}}}\n'), 'PAT')
        self.refused(self.mutated('          MECHANICAL_UPDATE_PAT_SECRET_ID: ${{ secrets.DEV_CONFIG_PAT_SECRET_ID }}\n          FACTORY_V2_DEV_OPERATOR_ROLE_ARN: ${{ secrets.DEV_CONFIG_ROLE }}\n          PACKAGE_SHA256',
                                  '          MECHANICAL_UPDATE_PAT_SECRET_ID: fixed\n          FACTORY_V2_DEV_OPERATOR_ROLE_ARN: ${{ secrets.DEV_CONFIG_ROLE }}\n          PACKAGE_SHA256'), 'masked secret id')
        self.refused(self.mutated('python3 -B "$RUNNER_TEMP/exec/mechanical_update_pat.py" run --child-stdout', 'python3 -B "$RUNNER_TEMP/exec/other.py" run --child-stdout'), 'through the wrapper')

    def test_open_has_the_identity_only_in_its_own_job_and_in_the_right_order(self):
        anchor = '    timeout-minutes: 10\n    permissions:\n      contents: read\n      id-token: write\n'
        for name in ('factory-pat-read', 'factory-mechanical-update', 'production'):
            self.refused(self.mutated(anchor, f'    timeout-minutes: 10\n    environment: {name}\n    permissions:\n      contents: read\n      id-token: write\n'), 'declare no environment')
        self.refused(self.mutated('      id-token: write\n', ''), 'id-token in write')
        self.refused(self.mutated('      id-token: write\n', '      id-token: read\n'), 'id-token in write')
        self.refused(self.mutated('      contents: read\n      actions: read\n    steps:\n      - name: Collect the receipt', '      contents: read\n      actions: read\n      id-token: write\n    steps:\n      - name: Collect the receipt'), 'only the open job may have id-token')
        # the secret id reaches no step header in clear: the masked copy replaces the variable and is compared with it before anything uses it
        pid = '          MECHANICAL_UPDATE_PAT_SECRET_ID: ${{ secrets.DEV_CONFIG_PAT_SECRET_ID }}\n          FACTORY_V2_DEV_OPERATOR_ROLE_ARN: ${{ secrets.DEV_CONFIG_ROLE }}\n          DEV_CONFIG_MATCHES'
        self.refused(self.mutated(pid, pid.replace('${{ secrets.DEV_CONFIG_PAT_SECRET_ID }}', '${{ vars.MECHANICAL_UPDATE_PAT_SECRET_ID }}')), 'masked secret id')   # the header of the validation step
        pguard = '          [ "$PAT_CONFIG_MATCHES" = true ] || { echo "::error::the masked PAT secret id must match the admitted configuration"; exit 2; }\n'
        self.refused(self.mutated(pguard, ''), 'compare the masked role and the masked secret id')   # absence and divergence both end here
        self.refused(self.mutated('          PAT_CONFIG_MATCHES: ${{ secrets.DEV_CONFIG_PAT_SECRET_ID == vars.MECHANICAL_UPDATE_PAT_SECRET_ID }}\n', ''), 'compare the masked role and the masked secret id')
        self.refused(self.mutated('PAT_CONFIG_MATCHES: ${{ secrets.DEV_CONFIG_PAT_SECRET_ID == vars', 'PAT_CONFIG_MATCHES: ${{ secrets.DEV_CONFIG_PAT_SECRET_ID != vars'), 'compare the masked role and the masked secret id')
        self.refused(self.mutated('PAT_CONFIG_MATCHES: ${{ secrets.DEV_CONFIG_PAT_SECRET_ID == vars', 'PAT_CONFIG_MATCHES: ${{ vars.MECHANICAL_UPDATE_PAT_SECRET_ID == vars'), 'compare the masked role and the masked secret id')
        open_id = '          MECHANICAL_UPDATE_PAT_SECRET_ID: ${{ secrets.DEV_CONFIG_PAT_SECRET_ID }}\n          FACTORY_V2_DEV_OPERATOR_ROLE_ARN: ${{ secrets.DEV_CONFIG_ROLE }}\n          PACKAGE_SHA256'
        self.refused(self.mutated(open_id, open_id.replace('${{ secrets.DEV_CONFIG_PAT_SECRET_ID }}', '${{ vars.MECHANICAL_UPDATE_PAT_SECRET_ID }}')), 'masked secret id')   # the header of the opening step
        self.refused(self.mutated('role-to-assume: ${{ secrets.DEV_CONFIG_ROLE }}', 'role-to-assume: ${{ vars.OTHER_ROLE }}'), 'AWS step')
        self.refused(self.mutated('role-to-assume: ${{ secrets.DEV_CONFIG_ROLE }}', 'role-to-assume: ${{ vars.FACTORY_V2_DEV_OPERATOR_ROLE_ARN }}'), 'AWS step')  # the identifier would reach the log
        self.refused(self.mutated('aws-region: us-east-1', 'aws-region: us-west-2'), 'AWS step')
        self.refused(self.mutated('          role-duration-seconds: 900\n', '          role-duration-seconds: 900\n          aws-access-key-id: x\n'), 'forbidden text')
        self.refused(self.mutated('          python3 -B "$RUNNER_TEMP/exec/mechanical_update_pat.py" check-config\n', '          true\n'), 'validate the PAT configuration')
        # the masked role is compared with the repository variable before anything uses it (the #413 guard)
        guard = '          [ "$DEV_CONFIG_MATCHES" = true ] || { echo "::error::the masked DEV role must match the admitted configuration"; exit 2; }\n'
        self.refused(self.mutated(guard, ''), 'compare the masked role')
        self.refused(self.mutated('          DEV_CONFIG_MATCHES: ${{ secrets.DEV_CONFIG_ROLE == vars.FACTORY_V2_DEV_OPERATOR_ROLE_ARN }}\n', ''), 'compare the masked role')
        self.refused(self.mutated('          DEV_CONFIG_MATCHES: ${{ secrets.DEV_CONFIG_ROLE == vars.FACTORY_V2_DEV_OPERATOR_ROLE_ARN }}', '          DEV_CONFIG_MATCHES: ${{ secrets.DEV_CONFIG_ROLE != vars.FACTORY_V2_DEV_OPERATOR_ROLE_ARN }}'), 'compare the masked role')
        self.refused(self.mutated('          FACTORY_V2_DEV_OPERATOR_ROLE_ARN: ${{ secrets.DEV_CONFIG_ROLE }}\n          DEV_CONFIG_MATCHES', '          FACTORY_V2_DEV_OPERATOR_ROLE_ARN: ${{ vars.FACTORY_V2_DEV_OPERATOR_ROLE_ARN }}\n          DEV_CONFIG_MATCHES'), 'compare the masked role')
        self.refused(self.mutated("      - name: Validate the PAT configuration (fail closed)\n        if: ${{ steps.guard.outputs.enabled == 'true' }}\n", "      - name: Validate the PAT configuration (fail closed)\n"), 'guard output says so')
        self.refused(self.mutated("        id: open\n        if: ${{ steps.guard.outputs.enabled == 'true' }}\n", "        id: open\n"), 'guard output says so')

    def test_open_uses_one_pinned_action_and_checks_nothing_out(self):
        step = '      - name: Write the package of this run\n'
        checkout = ('      - name: Check out\n        uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1\n        with:\n          persist-credentials: false\n')
        self.refused(self.mutated(step, checkout + step), 'nor check anything out')
        self.refused(self.mutated('aws-actions/configure-aws-credentials@b47578312673ae6fa5b5096b330d9fbac3d116df # v4.2.1', 'aws-actions/configure-aws-credentials@v4'), 'not allowed')

    def test_open_runs_only_what_it_fetched_from_the_protected_sha_and_checks_it(self):
        self.refused(self.mutated('"$RUNNER_TEMP/exec/mechanical_update_open.py" --package', 'trusted/pipeline/scripts/mechanical_update_open.py --package'), 'fetched from the protected SHA')
        self.refused(self.mutated('[ "$got" = "$want" ]', '[ "$got" = "$got" ]'), 'git object id')
        self.refused(self.mutated('git hash-object', 'git cat-file'), 'git object id')
        self.refused(self.mutated('contents/${f}?ref=${TRUSTED_SHA}', 'contents/${f}?ref=develop'), 'git object id')
        for name in ('mechanical_update_eligibility.py', 'mechanical_update_merge.py'):
            with self.subTest(name=name):
                self.refused(self.mutated(f'pipeline/scripts/{name} ', ''), f'fetch {name}')

    def test_the_package_and_the_trusted_sha_are_outputs_of_the_same_run(self):
        self.refused(self.mutated('PACKAGE: ${{ needs.produce.outputs.package }}', 'PACKAGE: ${{ inputs.unit }}'), 'output of the produce')
        self.refused(self.mutated('      trusted_sha: ${{ steps.base.outputs.sha }}\n', ''), 'trusted SHA')

    def test_actions_are_pinned_and_known(self):
        self.refused(self.mutated('actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9', 'actions/upload-artifact@v7', 2), 'pinned')
        self.refused(self.mutated('      - name: Observe the protected base\n', '      - uses: some/action@' + '0' * 40 + '\n      - name: Observe the protected base\n'), 'not allowed')

    def test_every_refusal_before_the_open_ends_in_a_receipt_and_a_failed_run(self):
        self.refused(self.mutated("    if: ${{ always() && !cancelled() }}\n", "    if: ${{ success() }}\n"), 'whatever it did')
        self.refused(self.mutated('    needs: open\n    if: ${{ always() && !cancelled() }}', '    needs: produce\n    if: ${{ always() && !cancelled() }}'), 'whatever it did')
        self.refused(self.mutated('      contents: read\n      actions: read\n    steps:\n      - name: Collect the receipt', '      contents: read\n    steps:\n      - name: Collect the receipt'), 'whatever it did')
        self.refused(self.mutated("sys.exit(0 if d['exit'] == '0' else 1)", 'sys.exit(0)'), 'fail the run unless')
        self.refused(self.mutated('OPEN_RECEIPT: ${{ needs.open.outputs.receipt }}', 'OPEN_RECEIPT: x'), 'fail the run unless')
        self.refused(self.mutated('mechanical_update_receipt.py refusal', 'mechanical_update_receipt.py other'), 'trusted receipt writer')
        self.refused(self.mutated("        id: outcome\n        if: ${{ always() }}", "        id: outcome\n        if: ${{ success() }}"), 'trusted receipt writer')
        self.refused(self.mutated('--enabled "$ENABLED"', '--enabled true'), 'trusted receipt writer')
        self.refused(self.mutated("          retention-days: 90\n\n      - name: End the run in failure when the open was refused\n        if: ${{ always() && steps.outcome.outputs.refused != 'false' }}", "          retention-days: 90\n\n      - name: End the run in failure when the open was refused\n        if: ${{ always() && steps.outcome.outputs.refused == 'true' }}"), 'seal its receipt')
        self.refused(self.mutated('            ${{ runner.temp }}/produce-receipt.json\n            ${{ runner.temp }}/receipt/open-receipt.json\n', '            ${{ runner.temp }}/produce-receipt.json\n'), 'seal its receipt')

    def test_the_request_is_bound_to_the_evaluation_attempt(self):
        self.refused(self.mutated('--run-meta "$RUNNER_TEMP/request/run-meta.json" ', ''), 'bind the request')
        self.refused(self.mutated('actions/runs/${RUN}/attempts/${ATTEMPT}', 'actions/runs/${RUN}'), 'bind the request')

    def test_the_receipt_of_open_is_never_green_without_a_coherent_answer(self):
        self.refused(self.mutated('mechanical_update_receipt.py" open', 'mechanical_update_receipt.py" other'), 'fetched writer')
        self.refused(self.mutated('          [ "$rc" -eq 0 ] || { echo "::error::the receipt is not a success (HOLD = 2, OPEN_INCOMPLETE = 3): the run fails"; exit 1; }\n', '          exit 0\n'), 'fetched writer')
        self.refused(self.mutated('--exit-code "$EXIT_CODE"', '--exit-code 0'), 'fetched writer')

    def test_the_vocabulary_of_the_receipt_is_the_one_the_emitter_reads(self):
        import ast
        source = (ROOT / 'pipeline/scripts/cycle_runner.py').read_text()
        match = re.search(r"exits = (\{[^}]*\})", source)
        emitter = ast.literal_eval(match.group(1))
        sys.path.insert(0, str(ROOT / 'pipeline' / 'scripts'))
        import mechanical_update_receipt as receipt_mod
        self.assertEqual(receipt_mod.EXIT, emitter)
        self.assertIn("receipt') != 'mechanical-update-open'", source.replace('doc.get(\'', "doc.get('"))
        self.assertEqual(receipt_mod.RECEIPT, 'mechanical-update-open')
        doc = receipt_mod.receipt({k: 'x' for k in receipt_mod.IDENTITIES}, 'HOLD', [])
        for key in ('decision', 'request', 'pr', 'branch', 'version', 'exit', 'run_id', 'run_attempt', 'trusted_sha', 'schema_version'):
            self.assertIn(key, doc)

    def steps_of(self, job):
        return {step['name']: step for step in load(TEXT.replace('    needs: [produce, open]\n', '    needs: x\n'))['jobs'][job]['steps']}

    def test_every_script_of_the_workflow_parses(self):
        import subprocess
        for job in ('produce', 'open', 'record'):
            for name, step in self.steps_of(job).items():
                if 'run' in step:
                    with self.subTest(job=job, step=name):
                        proc = subprocess.run(['bash', '-n'], input=step['run'], capture_output=True, text=True, check=False)
                        self.assertEqual((proc.returncode, proc.stderr), (0, ''))

    def run_record(self, *, open_receipt='', sealed=None, listing='7', run='9000', attempt='1'):
        """The collect and the verdict steps of the record job, with a gh that answers from fixtures (no network)."""
        import io
        import json
        import os
        import subprocess
        import tempfile
        import zipfile
        steps = self.steps_of('record')
        collect = steps['Collect the receipt (the one of the open job, or the refusal the produce job sealed in its artifact)']['run']
        verdict = steps['End the run in failure unless the receipt is a success']['run']
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            (root / 'bin').mkdir()
            buffer = io.BytesIO()
            with zipfile.ZipFile(buffer, 'w') as archive:
                archive.writestr('package/package.json', '{}')
                if sealed is not None:
                    archive.writestr('receipt/open-receipt.json', json.dumps(sealed) + '\n')
            (root / 'zip.bin').write_bytes(buffer.getvalue())
            (root / 'bin' / 'gh').write_text('#!/bin/sh\ncase "$2" in\n  *artifacts?name=*) printf "%s" "$LISTING";;\n  *zip) cat "$ZIPFILE";;\n  *) exit 9;;\nesac\n')
            os.chmod(root / 'bin' / 'gh', 0o755)
            env = {'PATH': f"{root / 'bin'}:{os.environ['PATH']}", 'RUNNER_TEMP': str(root), 'GH_TOKEN': 't', 'REPO': 'o/r', 'RUN_ID': run, 'RUN_ATTEMPT': attempt,
                   'OPEN_RECEIPT': open_receipt, 'LISTING': listing, 'ZIPFILE': str(root / 'zip.bin')}
            first = subprocess.run(['bash', '-c', collect], env=env, capture_output=True, text=True, check=False)
            receipt = root / 'receipt' / 'open-receipt.json'
            second = None
            if first.returncode == 0:
                second = subprocess.run(['bash', '-c', verdict], env=env, capture_output=True, text=True, check=False)
            return first, second, receipt.read_text() if receipt.exists() else None

    def refusal(self, **over):
        doc = {'receipt': 'mechanical-update-open', 'result': 'HOLD', 'exit': '2', 'run_id': '9000', 'run_attempt': '1', 'reasons': []}
        doc.update(over)
        return doc

    def test_record_uploads_the_refusal_the_produce_job_sealed_and_fails_the_run(self):
        first, second, text = self.run_record(sealed=self.refusal())
        self.assertEqual(first.returncode, 0, first.stderr)
        self.assertEqual(json.loads(text)['result'], 'HOLD')
        self.assertNotEqual(second.returncode, 0)  # the run ends red, with the receipt uploaded before the verdict step

    def test_record_takes_the_receipt_of_open_first_and_a_success_ends_green(self):
        ok = json.dumps(self.refusal(result='NOOP', exit='0'))
        first, second, text = self.run_record(open_receipt=ok)
        self.assertEqual((first.returncode, second.returncode, json.loads(text)['result']), (0, 0, 'NOOP'), (first.stderr, second.stderr))
        first, second, text = self.run_record(open_receipt=json.dumps(self.refusal(result='OPEN_INCOMPLETE', exit='3')))
        self.assertEqual((first.returncode, second.returncode != 0), (0, True))

    def test_record_without_any_receipt_or_with_one_of_another_run_fails_closed(self):
        for label, kwargs in (('no artifact', {'listing': ''}), ('no receipt in the artifact', {'sealed': None}),
                              ('another run', {'sealed': self.refusal(run_id='1')}), ('another attempt', {'sealed': self.refusal(run_attempt='2')}),
                              ('not a receipt', {'sealed': {'receipt': 'other', 'exit': '2', 'run_id': '9000', 'run_attempt': '1'}}),
                              ('an exit outside the vocabulary', {'sealed': self.refusal(exit='1')})):
            with self.subTest(case=label):
                kwargs.setdefault('listing', '7')
                first, second, _ = self.run_record(**kwargs)
                self.assertNotEqual(first.returncode, 0, label)
                self.assertIsNone(second)

    def run_outcome(self, *, selection=None, produced=None, enabled='true', ref='refs/heads/develop'):
        """The outcome step of the produce job on fixtures: the trusted receipt writer is this repository's."""
        import os
        import subprocess
        import tempfile
        step = self.steps_of('produce')['Decide whether this run may open (a refusal ends in a HOLD receipt and a failed run)']
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            (root / 'request').mkdir()
            (root / 'trusted').symlink_to(ROOT)
            for file, doc in (('request/selection.json', selection), ('produce-receipt.json', produced)):
                if doc is not None:
                    (root / file).write_text(json.dumps(doc) + '\n')
            env = {'PATH': os.environ['PATH'], 'RUNNER_TEMP': str(root), 'GITHUB_OUTPUT': str(root / 'out'), 'GITHUB_STEP_SUMMARY': str(root / 'sum'),
                   'ENABLED': enabled, 'REF': ref, 'UNIT': 'nodejs22', 'KEY': 'b' * 64, 'DECISION_RUN': '77', 'DECISION_ATTEMPT': '1',
                   'DECISION_ID': '5', 'DECISION_SHA256': 'd' * 64, 'REQUEST_ID': '6', 'REQUEST_SHA256': 'e' * 64, 'RUN_ID': '9', 'RUN_ATTEMPT': '1',
                   'TRUSTED_SHA': 'a' * 40}
            proc = subprocess.run(['bash', '-c', step['run']], cwd=root, env=env, capture_output=True, text=True, check=False)
            receipt = root / 'receipt' / 'open-receipt.json'
            return proc, (root / 'out').read_text(), json.loads(receipt.read_text()) if receipt.exists() else None

    def test_the_outcome_step_refuses_every_run_that_must_not_open(self):
        selected, produced = {'result': 'REQUEST', 'reasons': []}, {'result': 'PRODUCED', 'reasons': []}
        proc, out, receipt = self.run_outcome(selection=selected, produced=produced)
        self.assertEqual((proc.returncode, out.strip(), receipt), (0, 'refused=false', None), proc.stderr)
        cases = {'not selected': ({'result': 'HOLD', 'reasons': [{'code': 'REQUEST_STALE', 'detail': ''}]}, None, 'true', 'REQUEST_STALE'),
                 'no selection at all': (None, None, 'true', 'SELECTION_NOT_READ'),
                 'production hold': (selected, {'result': 'HOLD', 'reasons': [{'code': 'GENERATOR_NOT_ELIGIBLE', 'detail': 'CVE_REGRESSION_D46_HOLD'}]}, 'true', 'GENERATOR_NOT_ELIGIBLE'),
                 'no production answer': (selected, None, 'true', 'PRODUCE_NOT_READ'),
                 'variable absent': (selected, produced, '', 'MECHANICAL_UPDATE_DISABLED'),
                 'variable not true': (selected, produced, 'false', 'MECHANICAL_UPDATE_DISABLED')}
        for label, (sel, prod, enabled, code) in cases.items():
            with self.subTest(case=label):
                proc, out, receipt = self.run_outcome(selection=sel, produced=prod, enabled=enabled)
                self.assertEqual((proc.returncode, out.strip()), (0, 'refused=true'), proc.stderr)
                self.assertEqual((receipt['result'], receipt['exit'], receipt['reasons'][0]['code'], receipt['run_id']), ('HOLD', '2', code, '9'))
        proc, out, receipt = self.run_outcome(selection=selected, produced=produced, ref='refs/heads/other')
        self.assertEqual((out.strip(), receipt['reasons'][0]['code']), ('refused=true', 'MECHANICAL_UPDATE_DISABLED'))

    def run_fetch(self, *, wrong=()):
        """The fetch step of open with a gh that serves this repository's files; ``wrong`` names the files whose announced object id is false."""
        import base64
        import os
        import subprocess
        import tempfile
        step = self.steps_of('open')['Fetch the opener, the eligibility module, the merge module and the policy from the protected SHA']
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            (root / 'bin').mkdir()
            gh = root / 'bin' / 'gh'
            lines = ['#!/bin/sh', 'path="${2#repos/o/r/contents/}"', 'path="${path%%\\?ref=*}"', 'case "$path" in']
            for rel in ('pipeline/scripts/mechanical_update_open.py', 'pipeline/scripts/mechanical_update_eligibility.py', 'pipeline/scripts/mechanical_update_merge.py',
                        'pipeline/scripts/mechanical_update_receipt.py', 'pipeline/scripts/mechanical_update_pat.py', 'pipeline/mechanical-update/D19.json'):
                data = (ROOT / rel).read_bytes()
                sha = subprocess.run(['git', 'hash-object', '--stdin'], input=data, capture_output=True, check=True).stdout.decode().strip()
                if rel.rsplit('/', 1)[1] in wrong:
                    sha = '0' * 40
                body = json.dumps({'sha': sha, 'content': base64.b64encode(data).decode()})
                lines.append(f"  {rel}) printf '%s' '{body}';;")
            lines += ['  *) exit 9;;', 'esac']
            gh.write_text('\n'.join(lines) + '\n')
            os.chmod(gh, 0o755)
            env = {'PATH': f"{root / 'bin'}:{os.environ['PATH']}", 'RUNNER_TEMP': str(root), 'GH_TOKEN': 't', 'REPO': 'o/r', 'TRUSTED_SHA': 'a' * 40}
            proc = subprocess.run(['bash', '-c', step['run']], env=env, capture_output=True, text=True, check=False)
            return proc, sorted(p.name for p in (root / 'exec').glob('*')) if (root / 'exec').exists() else []

    def test_the_fetch_puts_a_file_on_the_executed_path_only_after_its_object_id_agrees(self):
        proc, files = self.run_fetch()
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(files, ['D19.json', 'mechanical_update_eligibility.py', 'mechanical_update_merge.py', 'mechanical_update_open.py', 'mechanical_update_pat.py', 'mechanical_update_receipt.py'])
        for name in ('mechanical_update_receipt.py', 'mechanical_update_open.py', 'mechanical_update_pat.py', 'D19.json'):
            with self.subTest(refused=name):
                proc, files = self.run_fetch(wrong=(name,))
                self.assertNotEqual(proc.returncode, 0)
                self.assertNotIn(name, files)  # the refused bytes are nowhere on the path a later always() step would run
        self.refused(self.mutated('> "$RUNNER_TEMP/fetched/${name}"', '> "$RUNNER_TEMP/exec/${name}"'), 'git object id')

    def test_record_only_uploads_the_receipt(self):
        self.refused(self.mutated('    needs: open\n    if: ${{ always() && !cancelled() }}', '    if: ${{ always() && !cancelled() }}'), 'whatever it did')
        self.refused(self.mutated('          name: factory-v2-mechanical-update-open-receipt-r${{ github.run_id }}-a${{ github.run_attempt }}\n', '          name: other-r${{ github.run_id }}\n'), 'uploads the receipt once')
        self.refused(self.mutated('  record:\n    name: Record\n', '  record:\n    name: Record\n    environment: factory-pat-read\n'), 'record must')


if __name__ == '__main__':
    unittest.main()
