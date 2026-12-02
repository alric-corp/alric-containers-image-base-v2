"""Contraprovas do recibo mechanical-update-open (#218): a recusa antes do open, a resposta do abridor e o que nunca é sucesso do run."""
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
import mechanical_update_open as opener  # noqa: E402
import mechanical_update_receipt as rc  # noqa: E402
from test_mechanical_update_eligibility import BASE, POLICY  # noqa: E402
from test_mechanical_update_open import CTX, FakeApi, digest, make_package  # noqa: E402

IDS = {'unit': 'nodejs24', 'key': 'b' * 64, 'decision_run': '77', 'decision_attempt': '1', 'decision_artifact_id': '555',
       'decision_artifact_sha256': 'd' * 64, 'request_artifact_id': '556', 'request_artifact_sha256': 'e' * 64, 'run_id': '9000', 'run_attempt': '1',
       'trusted_sha': BASE}
SELECTED = {'result': 'REQUEST', 'reasons': []}
PRODUCED = {'result': 'PRODUCED', 'reasons': []}


def exit_of(result):
    return rc.EXIT[result['result']]


class RefusalTests(unittest.TestCase):
    def refusal(self, selection=SELECTED, produced=PRODUCED, enabled='true', ref='refs/heads/develop'):
        return rc.refusal(IDS, selection=selection, produced=produced, enabled=enabled, ref=ref)

    def assertHold(self, doc, code):
        self.assertIsNotNone(doc)
        self.assertEqual((doc['receipt'], doc['result'], doc['exit'], doc['version'], doc['pr'], doc['branch']), ('mechanical-update-open', 'HOLD', '2', None, None, None))
        self.assertEqual([r['code'] for r in doc['reasons']], [code], doc)
        self.assertEqual((doc['unit'], doc['key'], doc['run_id'], doc['run_attempt']), (IDS['unit'], IDS['key'], '9000', '1'))
        self.assertEqual(doc['decision'], {'run': '77', 'attempt': '1', 'artifact_id': '555', 'artifact_sha256': 'd' * 64})
        self.assertEqual(doc['request'], {'artifact_id': '556', 'artifact_sha256': 'e' * 64})

    def test_a_request_that_was_not_selected_is_a_hold_with_its_own_reasons(self):
        doc = self.refusal(selection={'result': 'HOLD', 'reasons': [{'code': 'REQUEST_STALE', 'detail': 'a base pina 24.1.5'}]})
        self.assertHold(doc, 'REQUEST_STALE')
        self.assertEqual(doc['reasons'][0]['detail'], 'a base pina 24.1.5')

    def test_a_selection_that_left_no_answer_is_a_hold(self):
        self.assertHold(self.refusal(selection=None), 'SELECTION_NOT_READ')

    def test_a_production_hold_is_a_hold_and_the_d46_regression_keeps_its_reason(self):
        doc = self.refusal(produced={'result': 'HOLD', 'reasons': [{'code': 'GENERATOR_NOT_ELIGIBLE', 'detail': 'CVE_REGRESSION_D46_HOLD'}]})
        self.assertHold(doc, 'GENERATOR_NOT_ELIGIBLE')
        self.assertEqual(doc['reasons'][0]['detail'], 'CVE_REGRESSION_D46_HOLD')
        self.assertHold(self.refusal(produced=None), 'PRODUCE_NOT_READ')
        self.assertHold(self.refusal(produced={'result': 'PRODUCED_X'}), 'PRODUCE_NOT_READ')

    def test_a_produced_package_with_the_open_not_enabled_is_a_hold_not_a_green_run(self):
        for enabled in ('', 'false', 'True', 'true ', '1'):
            with self.subTest(enabled=enabled):
                self.assertHold(self.refusal(enabled=enabled), 'MECHANICAL_UPDATE_DISABLED')
        self.assertHold(self.refusal(ref='refs/heads/other'), 'MECHANICAL_UPDATE_DISABLED')

    def test_a_produced_package_with_the_open_enabled_on_the_develop_writes_no_refusal(self):
        self.assertIsNone(self.refusal())

    def test_reasons_that_do_not_fit_the_closed_shape_become_one_reason(self):
        doc = self.refusal(selection={'result': 'HOLD', 'reasons': [{'code': 'lower case', 'detail': 'x'}, 'text', {'code': 'OK_CODE', 'detail': 5}]})
        self.assertEqual(doc['reasons'], [{'code': 'OK_CODE', 'detail': ''}])
        doc = self.refusal(selection={'result': 'HOLD', 'reasons': ['text']})
        self.assertEqual([r['code'] for r in doc['reasons']], ['SELECTION_NOT_READ'])
        long = self.refusal(selection={'result': 'HOLD', 'reasons': [{'code': 'X', 'detail': 'y' * 1000}]})
        self.assertEqual(len(long['reasons'][0]['detail']), rc.DETAIL_LIMIT)


class OpenerAnswerTests(unittest.TestCase):
    def of(self, answer, code):
        return rc.of_the_opener(IDS, answer, code)

    def real(self, api=None, package=None):
        package = package or make_package()
        return opener.execute_open(package, POLICY, api or FakeApi(), expected_package_sha256=digest(package), run_context=CTX)

    def test_the_real_answers_of_the_opener_become_receipts_with_the_exit_of_the_emitter(self):
        for label, answer in (('OPENED', self.real()), ('NOOP', self.real(FakeApi(current='24.1.1'))),
                              ('HOLD', self.real(FakeApi(current='24.1.9'))), ('EXISTING', None)):
            if label == 'EXISTING':
                api = FakeApi()
                self.real(api)
                answer = self.real(api)
            with self.subTest(result=label):
                self.assertEqual(answer['result'], label, answer)
                doc = self.of(answer, rc.EXIT[label])
                self.assertEqual((doc['result'], doc['exit']), (label, rc.EXIT[label]), doc)
                if label in ('OPENED', 'EXISTING'):
                    self.assertTrue(isinstance(doc['pr'], int) and len(doc['head_sha']) == 40 and doc['branch'] == 'mechanical/nodejs24-24.1.1')
                if label == 'NOOP':
                    self.assertEqual((doc['pr'], doc['head_sha'], doc['version']), (None, None, '24.1.1'))
                    self.assertEqual(doc['base_sha'], doc['trusted_sha'])

    def test_a_real_open_incomplete_keeps_the_uncertain_state(self):
        api = FakeApi()
        api.fail['create_pull'] = RuntimeError('boom')
        answer = self.real(api)
        self.assertEqual(answer['result'], 'OPEN_INCOMPLETE', answer)
        doc = self.of(answer, '3')
        self.assertEqual((doc['result'], doc['exit']), ('OPEN_INCOMPLETE', '3'))
        self.assertEqual(doc['branch'], 'mechanical/nodejs24-24.1.1')

    def test_a_missing_answer_after_the_opener_ran_is_never_a_green_run(self):
        for code in ('0', '2', '3', '1', '137'):
            with self.subTest(exit=code):
                doc = self.of(None, code)
                self.assertEqual((doc['result'], doc['exit']), ('OPEN_INCOMPLETE', '3'))
                self.assertEqual(doc['reasons'][0]['code'], 'OPEN_RESULT_MISSING')

    def test_an_opener_that_never_ran_is_a_hold_because_nothing_could_have_been_written(self):
        doc = self.of(None, '')
        self.assertEqual((doc['result'], doc['exit'], doc['reasons'][0]['code']), ('HOLD', '2', 'OPENER_NOT_RUN'))

    def test_an_answer_that_disagrees_with_its_exit_is_open_incomplete(self):
        answer = self.real()
        for code in ('2', '3', '1', ''.join(['0', '0'])):
            with self.subTest(exit=code):
                doc = self.of(answer, code)
                self.assertEqual((doc['result'], doc['exit'], doc['reasons'][0]['code']), ('OPEN_INCOMPLETE', '3', 'OPEN_RESULT_INCOHERENT'))
        self.assertEqual(self.of({'result': 'HOLD', 'reasons': []}, '0')['result'], 'OPEN_INCOMPLETE')
        self.assertEqual(self.of({'result': 'SURPRISE'}, '0')['result'], 'OPEN_INCOMPLETE')

    def test_a_success_that_misses_what_the_emitter_requires_is_open_incomplete(self):
        good = self.real()
        for label, change in (('no pr', {'pr': None}), ('bool pr', {'pr': True}), ('no head', {'head_sha': None}), ('short head', {'head_sha': 'abc'}),
                              ('no version', {'version': None}), ('no digest', {'package_sha256': 'x'}), ('other base', {'base_sha': 'a' * 40})):
            with self.subTest(case=label):
                doc = self.of({**good, **change}, '0')
                self.assertEqual((doc['result'], doc['exit']), ('OPEN_INCOMPLETE', '3'), doc)
        noop = self.real(FakeApi(current='24.1.1'))
        self.assertEqual(self.of({**noop, 'pr': 5}, '0')['result'], 'OPEN_INCOMPLETE')  # a NOOP never carries a pull request

    def test_a_success_needs_the_branch_of_its_unit_and_version(self):
        good = self.real()
        noop = self.real(FakeApi(current='24.1.1'))
        self.assertEqual(self.of(good, '0')['branch'], 'mechanical/nodejs24-24.1.1')
        for label, answer in (('opened without the branch', {k: v for k, v in good.items() if k != 'branch'}), ('opened with another version', {**good, 'branch': 'mechanical/nodejs24-24.1.2'}),
                              ('opened with another unit', {**good, 'branch': 'mechanical/nodejs22-24.1.1'}), ('opened with a free branch', {**good, 'branch': 'main'}),
                              ('noop without the branch', {k: v for k, v in noop.items() if k != 'branch'}), ('noop with a null branch', {**noop, 'branch': None}),
                              ('noop with another version', {**noop, 'branch': 'mechanical/nodejs24-24.1.9'})):
            with self.subTest(case=label):
                doc = self.of(answer, '0')
                self.assertEqual((doc['result'], doc['exit']), ('OPEN_INCOMPLETE', '3'), doc)
                self.assertIn(doc['branch'], (None, 'mechanical/nodejs24-24.1.1'))  # a branch that is not the unit/version one is never carried

    def test_a_hold_may_carry_no_branch_but_never_another_one(self):
        held = self.real(FakeApi(current='24.1.9'))
        self.assertEqual(self.of(held, '2')['result'], 'HOLD')
        self.assertEqual(self.of({**held, 'branch': None}, '2')['result'], 'HOLD')
        doc = self.of({**held, 'branch': 'mechanical/nodejs24-24.1.2'}, '2')
        self.assertEqual((doc['result'], doc['branch']), ('OPEN_INCOMPLETE', None))

    def test_a_hold_with_a_pull_request_is_not_hidden(self):
        doc = self.of({'result': 'OPEN_INCOMPLETE', 'reasons': [{'code': 'BASE_ADVANCED_AFTER_WRITE', 'detail': ''}], 'pr': 7, 'branch': 'mechanical/nodejs24-24.1.1'}, '3')
        self.assertEqual((doc['pr'], doc['result']), (7, 'OPEN_INCOMPLETE'))


class CliTests(unittest.TestCase):
    def args(self, root, mode, *extra):
        out = ['--unit', IDS['unit'], '--key', IDS['key'], '--decision-run', '77', '--decision-attempt', '1', '--decision-artifact-id', '555',
               '--decision-artifact-sha256', 'd' * 64, '--request-artifact-id', '556', '--request-artifact-sha256', 'e' * 64, '--run-id', '9000',
               '--run-attempt', '1', '--trusted-sha', BASE, '--out', str(root / 'open-receipt.json')]
        return [mode, *out, *extra]

    def call(self, argv):
        sink = io.StringIO()
        with redirect_stdout(sink):
            code = rc.main(argv)
        return code, sink.getvalue()

    def test_the_refusal_command_writes_a_failing_receipt_and_stays_silent_when_the_open_may_go_on(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            (root / 'selection.json').write_text(json.dumps({'result': 'HOLD', 'reasons': [{'code': 'REQUEST_STALE', 'detail': 'x'}]}) + '\n')
            (root / 'produced.json').write_text('')
            extra = ['--selection', str(root / 'selection.json'), '--produced', str(root / 'produced.json'), '--enabled', 'true', '--ref', 'refs/heads/develop']
            code, _ = self.call(self.args(root, 'refusal', *extra))
            self.assertEqual(code, 1)
            self.assertEqual(json.loads((root / 'open-receipt.json').read_text())['result'], 'HOLD')
            (root / 'open-receipt.json').unlink()
            (root / 'selection.json').write_text(json.dumps(SELECTED) + '\n')
            (root / 'produced.json').write_text('text\n' + json.dumps(PRODUCED) + '\n')
            code, out = self.call(self.args(root, 'refusal', *extra))
            self.assertEqual((code, json.loads(out)), (0, {'refused': False}))
            self.assertFalse((root / 'open-receipt.json').exists())

    def test_the_open_command_exits_zero_only_for_a_success(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            package = make_package()
            answer = opener.execute_open(package, POLICY, FakeApi(current='24.1.1'), expected_package_sha256=digest(package), run_context=CTX)
            (root / 'open-result.json').write_text(json.dumps(answer) + '\n')
            code, _ = self.call(self.args(root, 'open', '--result', str(root / 'open-result.json'), '--exit-code', '0'))
            self.assertEqual((code, json.loads((root / 'open-receipt.json').read_text())['result']), (0, 'NOOP'))
            code, _ = self.call(self.args(root, 'open', '--result', str(root / 'absent.json'), '--exit-code', '0'))
            self.assertEqual((code, json.loads((root / 'open-receipt.json').read_text())['result']), (1, 'OPEN_INCOMPLETE'))
            code, _ = self.call(self.args(root, 'open', '--result', str(root / 'open-result.json'), '--exit-code', ''))
            self.assertEqual((code, json.loads((root / 'open-receipt.json').read_text())['result']), (1, 'HOLD'))


if __name__ == '__main__':
    unittest.main()
