"""Contraprovas do recibo mechanical-update-merge (#218): as respostas reais do executor, a recusa do verify e o que nunca é sucesso."""
import io
import json
from contextlib import redirect_stdout
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'pipeline' / 'scripts'))
sys.path.insert(0, str(ROOT / 'build_tests'))
import mechanical_update_eligibility as elig  # noqa: E402
import mechanical_update_merge as merge  # noqa: E402
import mechanical_update_merge_receipt as rc  # noqa: E402
from test_mechanical_update_eligibility import BASE, HEAD  # noqa: E402
from test_mechanical_update_merge import MERGED, FakeApi, decision, run  # noqa: E402

IDS = {'pr': '301', 'run_id': '9000', 'run_attempt': '1', 'trusted_sha': BASE}


class VocabularyTests(unittest.TestCase):
    def test_the_exits_are_the_executors_in_text(self):
        self.assertEqual(rc.EXIT, {k: str(v) for k, v in merge.EXIT.items()})

    def test_every_key_is_always_present(self):
        doc = rc.receipt(IDS, 'HOLD', [])
        self.assertEqual(set(doc), {'receipt', 'schema_version', 'result', 'reasons', 'pr', 'unit', 'version', 'head_sha', 'base_sha', 'merge_commit_sha',
                                    'decision_sha256', 'exit', 'run_id', 'run_attempt', 'trusted_sha', 'expected_head_sha', 'observed_head_sha'})
        self.assertEqual((doc['receipt'], doc['schema_version'], doc['pr'], doc['merge_commit_sha']), ('mechanical-update-merge', 2, '301', None))


class RefusalTests(unittest.TestCase):
    def refusal(self, dec, enabled='true', ref='refs/heads/develop', sha='', expected=HEAD, observed=HEAD):
        return rc.refusal(IDS, decision=dec, decision_sha256=sha, enabled=enabled, ref=ref, expected=expected, observed=observed)

    def test_a_dispatch_without_a_full_expected_head_is_refused_before_anything_is_read(self):
        for bad in ('', 'abc', HEAD.upper(), HEAD[:-1], HEAD + '0', 'g' * 40, None):
            with self.subTest(expected=bad):
                doc = self.refusal(decision(), expected=bad)
                self.assertEqual((doc['result'], doc['exit'], doc['reasons'][0]['code'], doc['expected_head_sha'], doc['head_sha']), ('HOLD', '2', 'EXPECTED_HEAD_INVALID', None, None))

    def test_a_head_that_moved_before_the_first_read_is_refused_with_both_heads_and_no_decision(self):
        other = 'c' * 40
        doc = self.refusal(None, observed=other)
        self.assertEqual((doc['result'], doc['reasons'][0]['code'], doc['expected_head_sha'], doc['observed_head_sha'], doc['head_sha']),
                         ('HOLD', 'EXPECTED_HEAD_DIVERGED', HEAD, other, None))

    def test_an_eligible_decision_whose_observed_head_is_not_the_expected_is_never_let_through(self):
        dec = {**decision(), 'observed_head_sha': 'c' * 40}
        doc = self.refusal(dec)
        self.assertEqual((doc['result'], doc['reasons'][0]['code']), ('HOLD', 'EXPECTED_HEAD_DIVERGED'))

    def test_the_hold_of_the_verifier_keeps_its_reason_and_names_both_heads(self):
        dec = {'decision': 'HOLD', 'reasons': [{'code': 'EXPECTED_HEAD_DIVERGED', 'detail': 'x'}], 'policy_sha256': 'a' * 64,
               'expected_head_sha': HEAD, 'observed_head_sha': 'c' * 40}
        doc = self.refusal(dec, observed='')
        self.assertEqual((doc['reasons'][0]['code'], doc['expected_head_sha'], doc['observed_head_sha'], doc['head_sha']), ('EXPECTED_HEAD_DIVERGED', HEAD, 'c' * 40, None))

    def test_a_hold_of_verify_is_a_hold_with_its_reasons_and_no_commit(self):
        dec = {'decision': 'HOLD', 'reasons': [{'code': 'CHECKS_INCOMPLETE', 'detail': '3 de 5 check runs lidos'}], 'policy_sha256': 'a' * 64}
        doc = self.refusal(dec)
        self.assertEqual((doc['result'], doc['exit'], doc['reasons'][0]['code'], doc['merge_commit_sha'], doc['unit']), ('HOLD', '2', 'CHECKS_INCOMPLETE', None, None))

    def test_no_decision_is_a_hold(self):
        for dec in (None, {}, {'decision': 'MAYBE'}):
            self.assertEqual(self.refusal(dec)['reasons'][0]['code'], 'DECISION_NOT_READ' if dec != {'decision': 'MAYBE'} else 'DECISION_NOT_READ')

    def test_an_eligible_decision_with_the_merge_not_enabled_is_a_hold_not_a_green_run(self):
        dec = decision()
        for enabled in ('', 'false', 'True', '1'):
            with self.subTest(enabled=enabled):
                doc = self.refusal(dec, enabled=enabled)
                self.assertEqual((doc['result'], doc['reasons'][0]['code'], doc['head_sha'], doc['unit']), ('HOLD', 'MECHANICAL_UPDATE_DISABLED', HEAD, dec['unit']))
        self.assertEqual(self.refusal(dec, ref='refs/heads/other')['reasons'][0]['code'], 'MECHANICAL_UPDATE_DISABLED')

    def test_an_eligible_decision_with_the_merge_enabled_on_the_develop_writes_no_refusal(self):
        self.assertIsNone(self.refusal(decision()))


class ExecutorAnswerTests(unittest.TestCase):
    def setUp(self):
        self.dec = decision()
        self.sha = merge.decision_sha256(self.dec)

    def of(self, answer, code):
        return rc.of_the_merger(IDS, answer, code, self.dec, self.sha)

    def answer(self, api=None):
        return run(api or FakeApi(), self.dec)

    def test_the_real_answers_become_receipts_with_the_exit_of_the_executor(self):
        api = FakeApi()
        merged = self.answer(api)
        again = self.answer(api)
        for answer in (merged, again):
            doc = self.of(answer, rc.EXIT[answer['result']])
            self.assertEqual((doc['result'], doc['exit'], doc['merge_commit_sha'], doc['head_sha'], doc['base_sha'], doc['pr']),
                             (answer['result'], '0', MERGED, HEAD, BASE, '301'), doc)
            self.assertEqual((doc['unit'], doc['version'], doc['decision_sha256']), (self.dec['unit'], self.dec['new_version'], self.sha))
        held = self.answer(FakeApi(head=HEAD, base=BASE))  # an already merged FakeApi is a different run; a clean hold below
        api = FakeApi()
        api.develop = 'f' * 40
        held = self.answer(api)
        doc = self.of(held, '2')
        self.assertEqual((doc['result'], doc['exit'], doc['reasons'][0]['code'], doc['merge_commit_sha']), ('HOLD', '2', 'BASE_CHANGED', None))

    def test_an_unverified_and_an_unknown_merge_keep_their_state_and_fail_the_run(self):
        api = FakeApi()
        api.answer = {'merged': True}
        answer = self.answer(api)
        doc = self.of(answer, '3')
        self.assertEqual((doc['result'], doc['exit'], doc['merge_commit_sha']), ('MERGED_UNVERIFIED', '3', None))
        api = FakeApi()
        api.answer = {'message': 'ok'}
        answer = self.answer(api)
        doc = self.of(answer, '4')
        self.assertEqual((doc['result'], doc['exit']), ('MERGE_OUTCOME_UNKNOWN', '4'))

    def test_a_missing_answer_after_the_executor_ran_is_never_a_green_run(self):
        for code in ('0', '2', '3', '4', '1', '137'):
            with self.subTest(exit=code):
                doc = self.of(None, code)
                self.assertEqual((doc['result'], doc['exit'], doc['reasons'][0]['code']), ('MERGE_OUTCOME_UNKNOWN', '4', 'MERGE_RESULT_MISSING'))

    def test_an_executor_that_started_and_left_no_exit_is_unknown_even_with_an_answer(self):
        for answer in (None, self.answer()):
            with self.subTest(answer=bool(answer)):
                doc = self.of(answer, rc.NO_EXIT)
                self.assertEqual((doc['result'], doc['exit'], doc['reasons'][0]['code']), ('MERGE_OUTCOME_UNKNOWN', '4', 'MERGER_NO_EXIT'))
                self.assertIsNone(doc['merge_commit_sha'])

    def test_a_merged_answer_whose_decision_carries_no_head_base_or_digest_is_never_green(self):
        good = self.answer()
        blank = {**good, 'head_sha': None, 'base_sha': None, 'decision_sha256': None}
        for label, dec, sha in (('null on both sides', {'decision': 'ELIGIBLE'}, None), ('digest absent on both', decision(), None)):
            with self.subTest(case=label):
                doc = rc.of_the_merger(IDS, blank if dec == {'decision': 'ELIGIBLE'} else {**good, 'decision_sha256': None}, '0', dec, sha)
                self.assertEqual((doc['result'], doc['exit']), ('MERGE_OUTCOME_UNKNOWN', '4'), doc)

    def test_a_null_head_or_base_on_both_sides_is_no_agreement_even_with_a_valid_digest(self):
        good = self.answer()
        for key in ('head_sha', 'base_sha'):
            with self.subTest(key=key):
                dec = {**decision(), key: None}
                doc = rc.of_the_merger(IDS, {**good, key: None, 'decision_sha256': 'a' * 64}, '0', dec, 'a' * 64)
                self.assertEqual((doc['result'], doc['exit']), ('MERGE_OUTCOME_UNKNOWN', '4'), doc)

    def test_a_merged_answer_whose_decision_expected_head_is_not_the_head_is_never_green(self):
        good = self.answer()
        for key in ('expected_head_sha', 'observed_head_sha'):
            with self.subTest(key=key):
                dec = {**self.dec, key: 'c' * 40}
                doc = rc.of_the_merger(IDS, good, '0', dec, self.sha)
                self.assertEqual((doc['result'], doc['exit']), ('MERGE_OUTCOME_UNKNOWN', '4'), doc)

    def test_the_pr_of_a_merged_answer_must_be_a_whole_number_not_its_text(self):
        """P3-1 of the review of #336: '301' says the same as 301 in text, and is still not what the executor answers."""
        good = self.answer()
        for label, pr in (('text', '301'), ('float', 301.0), ('text with space', ' 301'), ('missing', None)):
            with self.subTest(pr=label):
                doc = rc.of_the_merger(IDS, {**good, 'pr': pr}, '0', self.dec, self.sha)
                self.assertEqual((doc['result'], doc['exit']), ('MERGE_OUTCOME_UNKNOWN', '4'), doc)
        self.assertEqual(rc.of_the_merger(IDS, good, '0', self.dec, self.sha)['result'], 'MERGED')

    def test_an_executor_that_never_ran_is_a_hold_because_nothing_could_have_been_written(self):
        doc = self.of(None, '')
        self.assertEqual((doc['result'], doc['exit'], doc['reasons'][0]['code']), ('HOLD', '2', 'MERGER_NOT_RUN'))

    def test_an_answer_that_disagrees_with_its_exit_or_the_decision_is_unknown(self):
        good = self.answer()
        for label, answer, code in (('exit', good, '2'), ('exit 3', good, '3'), ('hold with exit 0', {'result': 'HOLD', 'reasons': []}, '0'),
                                    ('unknown result', {'result': 'SURPRISE'}, '0'),
                                    ('another pr', {**good, 'pr': 999}, '0'), ('no commit', {**good, 'merge_commit_sha': None}, '0'),
                                    ('short commit', {**good, 'merge_commit_sha': 'abc'}, '0'), ('another head', {**good, 'head_sha': 'c' * 40}, '0'),
                                    ('another base', {**good, 'base_sha': 'c' * 40}, '0'), ('another decision', {**good, 'decision_sha256': 'b' * 64}, '0'),
                                    ('bool pr', {**good, 'pr': True}, '0')):
            with self.subTest(case=label):
                doc = self.of(answer, code)
                self.assertEqual((doc['result'], doc['exit']), ('MERGE_OUTCOME_UNKNOWN', '4'), doc)
                self.assertIsNone(doc['merge_commit_sha'])


class CliTests(unittest.TestCase):
    def args(self, root, mode, *extra):
        return [mode, '--pr', '301', '--run-id', '9000', '--run-attempt', '1', '--trusted-sha', BASE, '--decision', str(root / 'decision.json'),
                '--decision-sha256', '', '--out', str(root / 'merge-receipt.json'), *extra]

    def call(self, argv):
        sink = io.StringIO()
        with redirect_stdout(sink):
            code = rc.main(argv)
        return code, sink.getvalue()

    def test_the_commands_write_the_receipt_and_exit_by_it(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            dec = decision()
            (root / 'decision.json').write_text(json.dumps(dec, indent=2, sort_keys=True) + '\n')  # a decision is a whole document, not a line
            extra = ['--enabled', 'true', '--ref', 'refs/heads/develop', '--expected-head-sha', HEAD, '--observed-head-sha', HEAD]
            code, out = self.call(self.args(root, 'refusal', *extra))
            self.assertEqual((code, json.loads(out)), (0, {'refused': False}))
            self.assertFalse((root / 'merge-receipt.json').exists())
            code, _ = self.call(self.args(root, 'refusal', '--enabled', '', '--ref', 'refs/heads/develop', '--expected-head-sha', HEAD))
            self.assertEqual((code, json.loads((root / 'merge-receipt.json').read_text())['result']), (1, 'HOLD'))
            code, _ = self.call(self.args(root, 'refusal', *extra[:4]))  # no expected head at all: refused, even with an eligible decision
            self.assertEqual((code, json.loads((root / 'merge-receipt.json').read_text())['reasons'][0]['code']), (1, 'EXPECTED_HEAD_INVALID'))
            sha = merge.decision_sha256(dec)
            (root / 'result.json').write_text(json.dumps(run(FakeApi(), dec)) + '\n')
            argv = self.args(root, 'merge', '--result', str(root / 'result.json'), '--exit-code', '0')
            argv[argv.index('--decision-sha256') + 1] = sha
            code, _ = self.call(argv)
            self.assertEqual((code, json.loads((root / 'merge-receipt.json').read_text())['result']), (0, 'MERGED'))
            argv[argv.index('--exit-code') + 1] = ''
            code, _ = self.call(argv)
            self.assertEqual((code, json.loads((root / 'merge-receipt.json').read_text())['result']), (1, 'HOLD'))


if __name__ == '__main__':
    unittest.main()
