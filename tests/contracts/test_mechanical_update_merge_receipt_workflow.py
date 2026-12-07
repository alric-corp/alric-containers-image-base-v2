"""Contract of the receipt of mechanical-update.yml (#218): a refusal is a HOLD receipt and a failed run, never green without a receipt.

Offline: the scripts of the workflow run on fixtures, with a gh that answers from files. Nothing is merged and nothing is dispatched.
"""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import zipfile
import io

from tests.contracts.test_mechanical_update_workflow import TEXT, problems
from tests.contracts.test_promote_dev_workflow import load

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'pipeline' / 'scripts'))
sys.path.insert(0, str(ROOT / 'build_tests'))
import mechanical_update_merge as merge  # noqa: E402
import mechanical_update_merge_receipt as receipt_mod  # noqa: E402
from test_mechanical_update_eligibility import BASE, HEAD  # noqa: E402
from test_mechanical_update_merge import FakeApi, decision, run as run_merge  # noqa: E402


def steps_of(job):
    return {step['name']: step for step in load(TEXT)['jobs'][job]['steps']}


class ReceiptWorkflowTests(unittest.TestCase):
    def mutated(self, old, new, count=1):
        self.assertEqual(TEXT.count(old), count, old)
        return TEXT.replace(old, new)

    def refused(self, text, fragment):
        found = problems(text)
        self.assertTrue(any(fragment in p for p in found), (fragment, found))

    def test_the_contract_holds(self):
        self.assertEqual(problems(TEXT), [])

    def run_fetch(self, *, wrong=()):
        """The fetch step of merge with a gh that serves this repository's files; ``wrong`` names the files whose announced object id is false."""
        import base64
        step = steps_of('merge')['Fetch the executor and the policy from the protected SHA']
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            (root / 'bin').mkdir()
            gh = root / 'bin' / 'gh'
            lines = ['#!/bin/sh', 'path="${2#repos/o/r/contents/}"', 'path="${path%%\\?ref=*}"', 'case "$path" in']
            for rel in ('pipeline/scripts/mechanical_update_eligibility.py', 'pipeline/scripts/mechanical_update_merge.py',
                        'pipeline/scripts/mechanical_update_merge_receipt.py', 'pipeline/scripts/mechanical_update_pat.py', 'pipeline/mechanical-update/D19.json'):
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
        self.assertEqual(files, ['D19.json', 'mechanical_update_eligibility.py', 'mechanical_update_merge.py', 'mechanical_update_merge_receipt.py', 'mechanical_update_pat.py'])
        for name in ('mechanical_update_merge_receipt.py', 'mechanical_update_merge.py', 'mechanical_update_pat.py', 'D19.json'):
            with self.subTest(refused=name):
                proc, files = self.run_fetch(wrong=(name,))
                self.assertNotEqual(proc.returncode, 0)
                self.assertNotIn(name, files)  # the refused bytes are nowhere on the path a later always() step would run
        self.refused(self.mutated('> "$RUNNER_TEMP/fetched/${name}"', '> "$RUNNER_TEMP/exec/${name}"'), 'git object id')

    def test_every_script_parses(self):
        for job in ('verify', 'merge', 'record'):
            for name, step in steps_of(job).items():
                if 'run' in step:
                    with self.subTest(job=job, step=name):
                        proc = subprocess.run(['bash', '-n'], input=step['run'], capture_output=True, text=True, check=False)
                        self.assertEqual((proc.returncode, proc.stderr), (0, ''))

    def test_each_part_of_the_refusal_path_is_pinned(self):
        self.refused(self.mutated("        id: outcome\n        if: ${{ always() }}", "        id: outcome\n        if: ${{ success() }}"), 'trusted receipt writer')
        self.refused(self.mutated('mechanical_update_merge_receipt.py refusal', 'mechanical_update_merge_receipt.py other'), 'trusted receipt writer')
        self.refused(self.mutated('--enabled "$ENABLED"', '--enabled true'), 'trusted receipt writer')
        self.refused(self.mutated("if: ${{ always() && steps.outcome.outputs.refused != 'false' }}", "if: ${{ always() && steps.outcome.outputs.refused == 'true' }}"), 'must fail verify')
        self.refused(self.mutated('          echo "::error::the mechanical merge was refused before the executor; the HOLD receipt carries the reasons"\n          exit 1\n', '          echo refused\n'), 'must fail verify')
        self.refused(self.mutated('--out "$RUNNER_TEMP/decision/receipt/merge-receipt.json"', '--out "$RUNNER_TEMP/receipt/merge-receipt.json"'), 'trusted receipt writer')

    def test_the_merge_receipt_is_never_green_without_a_coherent_answer(self):
        self.refused(self.mutated('mechanical_update_merge_receipt.py" merge', 'mechanical_update_merge_receipt.py" other'), 'fetched writer')
        self.refused(self.mutated('--exit-code "$EXIT_CODE"', '--exit-code 0'), 'fetched writer')
        self.refused(self.mutated('          [ "$rc" -eq 0 ] || { echo "::error::the receipt is not a success (HOLD = 2, MERGED_UNVERIFIED = 3, MERGE_OUTCOME_UNKNOWN = 4): the run fails"; exit 1; }\n',
                                  '          exit 0\n'), 'fetched writer')
        self.refused(self.mutated('pipeline/scripts/mechanical_update_merge_receipt.py pipeline/scripts/mechanical_update_pat.py pipeline/mechanical-update/D19.json', 'pipeline/scripts/mechanical_update_pat.py pipeline/mechanical-update/D19.json'), 'receipt writer')

    def test_record_runs_after_merge_whatever_it_did_and_uploads_once(self):
        self.refused(self.mutated("    if: ${{ always() && !cancelled() }}\n", "    if: ${{ success() }}\n"), 'whatever it did')
        self.refused(self.mutated('      contents: read\n      actions: read\n', '      contents: read\n'), 'whatever it did')
        self.refused(self.mutated("sys.exit(0 if d['exit'] == '0' else 1)", 'sys.exit(0)'), 'fail the run unless')
        self.refused(self.mutated('MERGE_RECEIPT: ${{ needs.merge.outputs.receipt }}', 'MERGE_RECEIPT: x'), 'fail the run unless')
        self.refused(self.mutated('          name: factory-v2-mechanical-update-merge-receipt-r${{ github.run_id }}-a${{ github.run_attempt }}\n', '          name: other-r${{ github.run_id }}\n'), 'once')

    def run_outcome(self, *, decision_doc=None, sha='', enabled='true', ref='refs/heads/develop', expected=HEAD, observed=HEAD):
        step = steps_of('verify')['Decide whether this run may merge (a refusal ends in a HOLD receipt and a failed run)']
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            (root / 'decision').mkdir()
            (root / 'trusted').symlink_to(ROOT)
            if decision_doc is not None:
                (root / 'decision' / 'decision.json').write_text(json.dumps(decision_doc, indent=2, sort_keys=True) + '\n')
            if sha:
                (root / 'decision' / 'decision.sha256').write_text(sha + '\n')
            env = {'PATH': os.environ['PATH'], 'RUNNER_TEMP': str(root), 'GITHUB_OUTPUT': str(root / 'out'), 'GITHUB_STEP_SUMMARY': str(root / 'sum'), 'ENABLED': enabled,
                   'REF': ref, 'PR': '301', 'RUN_ID': '9', 'RUN_ATTEMPT': '1', 'TRUSTED_SHA': BASE, 'EXPECTED': expected, 'OBSERVED': observed}
            proc = subprocess.run(['bash', '-c', step['run']], cwd=root, env=env, capture_output=True, text=True, check=False)
            file = root / 'decision' / 'receipt' / 'merge-receipt.json'
            return proc, (root / 'out').read_text(), json.loads(file.read_text()) if file.exists() else None

    def test_the_outcome_step_refuses_every_run_that_must_not_merge(self):
        eligible = decision()
        proc, out, doc = self.run_outcome(decision_doc=eligible, sha=merge.decision_sha256(eligible))
        self.assertEqual((proc.returncode, out.strip(), doc), (0, 'refused=false', None), proc.stderr)
        cases = {'verify held': ({'decision': 'HOLD', 'reasons': [{'code': 'CHECKS_INCOMPLETE', 'detail': ''}], 'policy_sha256': 'a' * 64}, 'true', 'CHECKS_INCOMPLETE'),
                 'no decision': (None, 'true', 'DECISION_NOT_READ'),
                 'variable absent': (eligible, '', 'MECHANICAL_UPDATE_DISABLED'),
                 'variable not true': (eligible, 'false', 'MECHANICAL_UPDATE_DISABLED')}
        for label, (dec, enabled, code) in cases.items():
            with self.subTest(case=label):
                proc, out, doc = self.run_outcome(decision_doc=dec, enabled=enabled)
                self.assertEqual((proc.returncode, out.strip()), (0, 'refused=true'), proc.stderr)
                self.assertEqual((doc['result'], doc['exit'], doc['reasons'][0]['code'], doc['pr'], doc['run_id']), ('HOLD', '2', code, '301', '9'))

    def run_receipt_step(self, *, exit_code, outcome):
        step = steps_of('merge')['Write the receipt that binds the pull request to what happened']
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            (root / 'exec').mkdir()
            for script in ('mechanical_update_merge_receipt.py', 'mechanical_update_merge.py', 'mechanical_update_eligibility.py'):
                (root / 'exec' / script).write_bytes((ROOT / 'pipeline' / 'scripts' / script).read_bytes())
            (root / 'exec' / 'decision.json').write_text(json.dumps(decision()))
            env = {'PATH': os.environ['PATH'], 'RUNNER_TEMP': str(root), 'EXIT_CODE': exit_code, 'MERGE_OUTCOME': outcome, 'DECISION_SHA256': '',
                   'PR': '301', 'RUN_ID': '9', 'RUN_ATTEMPT': '1', 'TRUSTED_SHA': BASE, 'GITHUB_STEP_SUMMARY': str(root / 'sum'), 'GITHUB_OUTPUT': str(root / 'out')}
            proc = subprocess.run(['bash', '-c', step['run']], env=env, capture_output=True, text=True, check=False)
            file = root / 'receipt' / 'merge-receipt.json'
            return proc, json.loads(file.read_text()) if file.exists() else None

    def test_an_executor_that_started_and_left_no_exit_is_unknown_and_one_that_never_started_is_a_hold(self):
        for label, outcome, result, code in (('never started', 'skipped', 'HOLD', 'MERGER_NOT_RUN'), ('timed out', 'cancelled', 'MERGE_OUTCOME_UNKNOWN', 'MERGER_NO_EXIT'),
                                             ('failed hard', 'failure', 'MERGE_OUTCOME_UNKNOWN', 'MERGER_NO_EXIT')):
            with self.subTest(case=label):
                proc, doc = self.run_receipt_step(exit_code='', outcome=outcome)
                self.assertNotEqual(proc.returncode, 0)
                self.assertEqual((doc['result'], doc['reasons'][0]['code']), (result, code), proc.stderr)

    def test_the_outcome_step_names_both_heads_and_refuses_a_head_that_is_not_the_expected(self):
        moved = 'c' * 40
        cases = {'moved before the first read, no decision': dict(decision_doc=None, observed=moved, code='EXPECTED_HEAD_DIVERGED'),
                 'expected absent': dict(decision_doc=decision(), expected='', code='EXPECTED_HEAD_INVALID'),
                 'expected short': dict(decision_doc=decision(), expected='abc', code='EXPECTED_HEAD_INVALID'),
                 'the verifier saw another head': dict(decision_doc={'decision': 'HOLD', 'reasons': [{'code': 'EXPECTED_HEAD_DIVERGED', 'detail': ''}],
                                                                    'policy_sha256': 'a' * 64, 'expected_head_sha': HEAD, 'observed_head_sha': moved},
                                                       code='EXPECTED_HEAD_DIVERGED')}
        for label, spec in cases.items():
            with self.subTest(case=label):
                code = spec.pop('code')
                proc, out, doc = self.run_outcome(**spec)
                self.assertEqual((proc.returncode, out.strip(), doc['result'], doc['reasons'][0]['code'], doc['head_sha']), (0, 'refused=true', 'HOLD', code, None), proc.stderr)
                self.assertEqual(doc['schema_version'], 2)
        proc, out, doc = self.run_outcome(decision_doc=None, observed=moved)
        self.assertEqual((doc['expected_head_sha'], doc['observed_head_sha']), (HEAD, moved))

    def test_the_expected_head_reaches_the_verifier_the_outcome_and_only_from_the_input(self):
        self.assertEqual(TEXT.count('--expected-head-sha "$EXPECTED"'), 2)  # the verifier and the outcome writer
        self.assertEqual(TEXT.count('--observed-head-sha "$OBSERVED"'), 1)
        self.assertEqual(TEXT.count('EXPECTED: ${{ inputs.expected_head_sha }}'), 4)  # guard, head, verify, outcome: never inlined in a script
        self.assertNotIn('${{ inputs.expected_head_sha }}"', TEXT)
        self.assertEqual(TEXT.count('[ "$sha" = "$EXPECTED" ]'), 1)

    def test_the_receipt_step_env_and_the_executor_id_are_pinned(self):
        """P3-2 of the review of #336: the receipt reads the exit and the outcome of the step with id ``merge``, and of no other."""
        merge_steps = load(TEXT)['jobs']['merge']['steps']
        executor = [step for step in merge_steps if step.get('id') == 'merge']
        self.assertEqual(len(executor), 1)
        self.assertIn('mechanical_update_merge.py', executor[0]['run'])
        self.assertEqual(executor[0]['if'], "${{ steps.guard.outputs.enabled == 'true' }}")
        receipt_step = steps_of('merge')['Write the receipt that binds the pull request to what happened']
        self.assertEqual(receipt_step['id'], 'receipt')
        self.assertEqual(receipt_step['if'], "${{ always() && steps.guard.outputs.enabled == 'true' }}")
        self.assertEqual(receipt_step['env']['EXIT_CODE'], '${{ steps.merge.outputs.exit }}')
        self.assertEqual(receipt_step['env']['MERGE_OUTCOME'], '${{ steps.merge.outcome }}')
        self.assertIn('--exit-code "$EXIT_CODE"', receipt_step['run'])
        self.assertIn('echo "exit=${rc}" >> "$GITHUB_OUTPUT"', executor[0]['run'])

    def run_record(self, *, merge_receipt='', sealed=None, listing='7', run='9000', attempt='1'):
        steps = steps_of('record')
        collect = steps['Collect the receipt (the one of the merge job, or the refusal the verify job sealed in its artifact)']['run']
        verdict = steps['End the run in failure unless the receipt is a success']['run']
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            (root / 'bin').mkdir()
            buffer = io.BytesIO()
            with zipfile.ZipFile(buffer, 'w') as archive:
                archive.writestr('decision.json', '{}')
                if sealed is not None:
                    archive.writestr('receipt/merge-receipt.json', json.dumps(sealed) + '\n')
            (root / 'zip.bin').write_bytes(buffer.getvalue())
            (root / 'bin' / 'gh').write_text('#!/bin/sh\ncase "$2" in\n  *artifacts?name=*) printf "%s" "$LISTING";;\n  *zip) cat "$ZIPFILE";;\n  *) exit 9;;\nesac\n')
            os.chmod(root / 'bin' / 'gh', 0o755)
            env = {'PATH': f"{root / 'bin'}:{os.environ['PATH']}", 'RUNNER_TEMP': str(root), 'GH_TOKEN': 't', 'REPO': 'o/r', 'RUN_ID': run, 'RUN_ATTEMPT': attempt,
                   'MERGE_RECEIPT': merge_receipt, 'LISTING': listing, 'ZIPFILE': str(root / 'zip.bin')}
            first = subprocess.run(['bash', '-c', collect], env=env, capture_output=True, text=True, check=False)
            second = subprocess.run(['bash', '-c', verdict], env=env, capture_output=True, text=True, check=False) if first.returncode == 0 else None
            file = root / 'receipt' / 'merge-receipt.json'
            return first, second, file.read_text() if file.exists() else None

    def doc(self, **over):
        d = {'receipt': 'mechanical-update-merge', 'result': 'HOLD', 'exit': '2', 'run_id': '9000', 'run_attempt': '1', 'reasons': []}
        d.update(over)
        return d

    def test_record_uploads_the_sealed_refusal_and_fails_the_run(self):
        first, second, text = self.run_record(sealed=self.doc())
        self.assertEqual(first.returncode, 0, first.stderr)
        self.assertEqual(json.loads(text)['result'], 'HOLD')
        self.assertNotEqual(second.returncode, 0)

    def test_record_takes_the_receipt_of_merge_first_and_only_a_success_ends_green(self):
        first, second, _ = self.run_record(merge_receipt=json.dumps(self.doc(result='MERGED', exit='0')))
        self.assertEqual((first.returncode, second.returncode), (0, 0), (first.stderr, second.stderr))
        for result, code in (('MERGED_UNVERIFIED', '3'), ('MERGE_OUTCOME_UNKNOWN', '4'), ('HOLD', '2')):
            first, second, _ = self.run_record(merge_receipt=json.dumps(self.doc(result=result, exit=code)))
            self.assertEqual((first.returncode, second.returncode != 0), (0, True), result)

    def test_record_without_any_receipt_or_with_one_of_another_run_fails_closed(self):
        for label, kwargs in (('no artifact', {'listing': ''}), ('no receipt in the artifact', {'sealed': None}),
                              ('another run', {'sealed': self.doc(run_id='1')}), ('another attempt', {'sealed': self.doc(run_attempt='2')}),
                              ('not a receipt', {'sealed': {'receipt': 'mechanical-update-open', 'exit': '2', 'run_id': '9000', 'run_attempt': '1'}}),
                              ('an exit outside the vocabulary', {'sealed': self.doc(exit='1')})):
            with self.subTest(case=label):
                kwargs.setdefault('listing', '7')
                first, second, _ = self.run_record(**kwargs)
                self.assertNotEqual(first.returncode, 0, label)
                self.assertIsNone(second)

    def test_the_vocabulary_is_the_executors_and_the_exit_set_of_record_is_the_receipts(self):
        self.assertEqual(receipt_mod.EXIT, {k: str(v) for k, v in merge.EXIT.items()})
        self.assertEqual(set(receipt_mod.EXIT.values()), {'0', '2', '3', '4'})


if __name__ == '__main__':
    unittest.main()
