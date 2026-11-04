"""SL-05, the failed destination gate (KI-33 amendment at 86fe0cf4, §5.2, §6 and §7.4).

The cases are the fixtures of ``tests/fixtures/health/gates``: F-6, H-6 and the edges B-01 to B-36,
generated from the real use cases of the base with synthetic gates blocks (see their manifest). Each
edge test checks the column "Com o SL-05" of §7.4. The rule tests then change one field of a fixture
report at a time, for each of the six checks of §6, so that every check has a case that only it
decides. Offline: no network, no AWS.
"""
from dataclasses import replace
import hashlib
import json
import unittest

from distroless_factory.adapters.health_classification import (
    DEV_CHECKS, Invocation, Observation, Read, Result, classify, render,
)
from distroless_factory.adapters.health_contract import (
    ContractRefused, Deadline, Outcome, SIGNALS, Severity, Source, load_contract,
)
from distroless_factory.lifecycle.identity import OperationId
from distroless_factory.lifecycle.model import Environment
from tests.unit.adapters.test_health_fixtures import FIXTURES, contract, contract_bytes, observation_of, scenario

GATES = FIXTURES / 'gates'
VERSIONING, POLICY, REPOSITORIES = DEV_CHECKS
HEALTH_OP = OperationId.parse('op-promote-r9000-a1')
R101 = 'factory/v1@r101-a1'
F, I, V = Outcome.FAILURE, Outcome.INCONCLUSIVE, Outcome.VISIBLE
# Findings every reading carries; the edge tests compare the others.
FIXED = {'SA-03', 'SM-01', 'SD-01', 'SD-02', 'SD-03'}
CASES = ('F-6', 'H-6', *(f'B-{number:02d}' for number in range(1, 37)))


def gates_scenario(name):
    """A gates scenario; an overlay names a ``base`` (a gates or a slice 1 scenario) and replaces its keys."""
    value = json.loads((GATES / 'scenarios' / f'{name}.json').read_text(encoding='ascii'))
    if 'base' not in value:
        return value
    base = value.pop('base')
    merged = gates_scenario(base) if (GATES / 'scenarios' / f'{base}.json').exists() else scenario(base)
    merged.update(value)
    return merged


def gates_observation(name, **changes):
    value = gates_scenario(name)
    value.update(changes)
    return observation_of(value)


def read(observation_, **changes):
    return classify(contract(), replace(observation_, **changes))


def body(document):
    return (json.dumps(document, sort_keys=True, indent=2, ensure_ascii=True, allow_nan=False) + '\n').encode('ascii')


def document_of(entry):
    return json.loads((FIXTURES / entry['report']).read_bytes())


def signals(report):
    return {(item.signal, item.outcome, item.subject) for item in report.findings
            if item.signal not in FIXED and not (item.signal == 'SC-04' and item.outcome is V)}


def sl05(report):
    return sorted((item.subject, dict(item.detail)['report']) for item in report.findings if item.signal == 'SL-05')


def sh04(report):
    return {item.subject: dict(item.detail) for item in report.findings if item.signal == 'SH-04'}


class FixtureTests(unittest.TestCase):
    """The gates fixtures: provenance, SHA-256 and the CL-09 byte format."""

    def test_the_manifest_names_every_file_with_its_sha256(self):
        manifest = json.loads((GATES / 'manifest.json').read_text(encoding='ascii'))
        self.assertEqual(manifest['base'], '46a6475f2cbda2f8e4f0ddc957f0dc1910abc126')
        self.assertTrue(manifest['specification'].startswith('86fe0cf4879bd1fffb12698af066e4f86238d512:'))
        files = sorted(str(path.relative_to(FIXTURES)) for path in GATES.rglob('*.json')
                       if path.name != 'manifest.json')
        self.assertEqual(sorted(manifest['files']), files)
        for name, digest in manifest['files'].items():
            with self.subTest(file=name):
                self.assertEqual(hashlib.sha256((FIXTURES / name).read_bytes()).hexdigest(), digest)

    def test_every_case_decodes_and_every_report_is_referenced(self):
        self.assertEqual(sorted(path.name[:-5] for path in (GATES / 'scenarios').glob('*.json')), sorted(CASES))
        referenced = set()
        for name in CASES:
            with self.subTest(case=name):
                self.assertIsInstance(gates_observation(name), Observation)
                value = gates_scenario(name)
                for entry in [value['plan'], value['inspect'], *value['writes'].values()]:
                    referenced.add(entry['report'])
        own = {f'gates/reports/{path.name}' for path in (GATES / 'reports').glob('*.json')}
        self.assertEqual({item for item in referenced if item.startswith('gates/')}, own)
        for name in sorted(own):
            with self.subTest(report=name):
                raw = (FIXTURES / name).read_bytes()
                self.assertEqual(raw, body(json.loads(raw)))  # CL-09 §9.1

    def test_the_process_agrees_with_the_report_except_where_the_edge_says(self):
        # B-17 is the one edge whose process returned another code than the document (check 5).
        for name in CASES:
            value = gates_scenario(name)
            for entry in [value['plan'], *value['writes'].values()]:
                document = document_of(entry)
                with self.subTest(case=name, report=entry['report']):
                    expected = (0 if name == 'B-17' and entry is value['plan'] else document['exit_code'])
                    self.assertEqual(entry['exit_code'], expected)


class ScenarioTests(unittest.TestCase):
    """F-6 and H-6 of §7.1: the H-3 arrangement with one check FAILED, and the control."""

    def test_f6_a_failed_check_is_a_failure(self):
        value = gates_scenario('F-6')
        plan = document_of(value['plan'])
        self.assertEqual((plan['plan']['status'], plan['exit_code'], plan['outcome']), ('EXECUTABLE', 1, 'DECLINED'))
        self.assertEqual(document_of(value['inspect'])['exit_code'], 0)
        report = classify(contract(), gates_observation('F-6'))
        self.assertIs(report.result, Result.FAILURE)
        self.assertEqual(signals(report), {('SL-05', F, VERSIONING), ('SL-01', V, R101)})
        item = next(item for item in report.findings if item.signal == 'SL-05')
        self.assertEqual((item.severity, item.deadline, item.detail),
                         (Severity.HIGH, Deadline.BEFORE_NEXT_WINDOW, (('report', 'plan'),)))
        events = [event for event in report.events if event.signal == 'SL-05']
        self.assertEqual([(event.subject, event.owner, event.severity) for event in events],
                         [(VERSIONING, 'TomasAlric', Severity.HIGH)])
        self.assertEqual(report.gates, 'FAILED')

    def test_h6_the_control_is_the_result_of_h3(self):
        value = gates_scenario('H-6')
        self.assertEqual(document_of(value['plan'])['exit_code'], 0)
        h6 = classify(contract(), gates_observation('H-6'))
        h3 = classify(contract(), observation_of(scenario('H-3')))
        self.assertIs(h6.result, Result.HEALTHY)
        self.assertEqual(signals(h6), signals(h3))
        self.assertNotIn('SL-05', {item.signal for item in h6.findings})

    def test_the_failed_check_detail_is_never_copied(self):
        # The check detail is free text of the report (CL-09 §6.3): the finding names the check only.
        text = render(classify(contract(), gates_observation('F-6'))).decode('ascii')
        self.assertNotIn('Suspended', text)
        self.assertIn(VERSIONING, text)


class EdgeTests(unittest.TestCase):
    """§7.4, the column "Com o SL-05", one edge at a time."""

    def edge(self, name, result, findings=(), incomplete=None, more=()):
        report = classify(contract(), gates_observation(name))
        self.assertIs(report.result, result, name)
        self.assertEqual(sl05(report), sorted(findings), name)
        if incomplete is not None:
            self.assertEqual({subject: detail['reading'] for subject, detail in sh04(report).items()}, incomplete,
                             name)
        for item in more:
            self.assertIn(item, signals(report), name)
        return report

    def test_b01_to_b03_each_failed_check_is_one_finding(self):
        self.edge('B-01', Result.FAILURE, [(POLICY, 'plan')], {})
        self.edge('B-02', Result.FAILURE, [(REPOSITORIES, 'plan')], {})
        self.edge('B-03', Result.FAILURE, [(VERSIONING, 'plan'), (POLICY, 'plan')], {})

    def test_b04_a_failure_and_a_check_not_concluded_are_both_listed(self):
        self.edge('B-04', Result.FAILURE, [(VERSIONING, 'plan')], {f'plan:gates:{REPOSITORIES}': 'INDETERMINATE'})

    def test_b05_a_check_of_another_backend_counts_as_the_others(self):
        self.edge('B-05', Result.FAILURE, [('verifier-synthetic', 'plan')], {})

    def test_b06_a_check_not_concluded_alone_is_inconclusive(self):
        report = self.edge('B-06', Result.INCONCLUSIVE, [], {f'plan:gates:{POLICY}': 'INDETERMINATE'})
        self.assertEqual(report.gates, 'NOT_CONCLUDED')

    def test_b07_to_b23_a_report_outside_the_checks_is_indeterminate(self):
        for number in range(7, 24):
            name = f'B-{number:02d}'
            with self.subTest(edge=name):
                report = self.edge(name, Result.INCONCLUSIVE, [], {'plan': 'INDETERMINATE'})
                self.assertIsNone(report.plan_status)

    def test_b24_a_plan_before_the_last_write_is_not_current(self):
        report = self.edge('B-24', Result.INCONCLUSIVE, [], {'plan:gates': 'INDETERMINATE'})
        self.assertEqual(sh04(report)['plan:gates']['gates'], 'superseded')
        # The clock does not decide: the old plan is inside the reading, and the write is after it by step.
        value = gates_scenario('B-24')
        plan = document_of(value['plan'])
        self.assertLessEqual(value['started_at'], plan['provenance']['started_at'])
        self.assertLess(value['plan']['step'], value['writes'][str(HEALTH_OP)]['step'])

    def test_b25_with_the_plan_of_the_reading_the_old_one_is_not_consumed(self):
        self.edge('B-25', Result.HEALTHY, [], {})
        b24, b25 = gates_scenario('B-24'), gates_scenario('B-25')
        self.assertEqual({key: value for key, value in b24.items() if key not in ('plan', 'scenario', 'story')},
                         {key: value for key, value in b25.items() if key not in ('plan', 'scenario', 'story')})

    def test_b26_known_states_never_neutralise_sl05(self):
        # Every decision reason of SL-03 is in known[] of the reference contract: still a FAILURE.
        report = self.edge('B-26', Result.FAILURE, [(VERSIONING, 'plan')])
        self.assertNotIn('SL-05', {item.signal for item in report.findings if item.outcome is Outcome.KNOWN})
        self.assertEqual(len(report.known), 0)
        # And known[] cannot hold the gate: the contract that tries it is refused at load (R-1, SM-02).
        for reason in ('SL-05', VERSIONING, 'GATES'):
            document = json.loads(contract_bytes())
            document['known'].append({'reason': reason, 'owner': 'TomasAlric', 'motive': 'gate failure accepted'})
            with self.subTest(reason=reason), self.assertRaises(ContractRefused) as caught:
                load_contract(json.dumps(document, ensure_ascii=False, indent=2).encode('utf-8'))
            self.assertEqual(caught.exception.event.signal, 'SM-02')

    def test_b27_the_failure_prevails_and_the_incomplete_reading_is_listed(self):
        self.edge('B-27', Result.FAILURE, [(VERSIONING, 'plan')], {'stable:java21': 'UNAVAILABLE'})

    def test_b28_b29_without_gates_sl05_does_not_apply(self):
        for name, base in (('B-28', 'H-1'), ('B-29', 'F-3')):
            with self.subTest(edge=name):
                report = classify(contract(), gates_observation(name))
                expected = classify(contract(), observation_of(scenario(base)))
                self.assertIs(report.result, expected.result)
                self.assertEqual(signals(report), signals(expected))
                self.assertEqual(report.gates, 'NOT_RUN')
                self.assertEqual(sl05(report), [])

    def test_b30_one_finding_per_report_after_a_refused_promote(self):
        op = 'op-promote-r201-a1'
        report = self.edge('B-30', Result.FAILURE, [(VERSIONING, 'plan'), (VERSIONING, f'write-report:{op}')],
                           more=[('SL-04', F, f'{op}/{unit}') for unit in ('go1-26', 'python3-13', 'python3-14')])
        # R-4: the two findings name the same check, so they are one event of the day.
        self.assertEqual([event.subject for event in report.events if event.signal == 'SL-05'], [VERSIONING])

    def test_b31_a_repair_refused_by_the_gates(self):
        report = self.edge('B-31', Result.FAILURE, [(VERSIONING, 'write-report:op-promote-r202-a1')], {})
        self.assertEqual(report.plan_status, 'NOTHING_TO_DO')
        self.assertNotIn('SA-01', {item.signal for item in report.findings})

    def test_b32_b35_an_interrupted_promote_keeps_sl05_and_sa01_apart(self):
        for name, op, code in (('B-32', 'op-promote-r444-a1', 3), ('B-35', 'op-promote-r447-a1', 70)):
            with self.subTest(edge=name):
                report = self.edge(name, Result.FAILURE, [(VERSIONING, f'write-report:{op}')], {},
                                   more=[('SA-01', F, op)])
                sa01 = next(item for item in report.findings if item.signal == 'SA-01')
                self.assertEqual(dict(sa01.detail), {'exit_code': code})

    def test_b33_b34_the_controls_are_sa01_only(self):
        for name, op in (('B-33', 'op-promote-r445-a1'), ('B-34', 'op-promote-r446-a1')):
            with self.subTest(edge=name):
                self.edge(name, Result.FAILURE, [], {}, more=[('SA-01', F, op)])

    def test_b36_exit_1_with_ended_is_a_contradiction(self):
        report = self.edge('B-36', Result.INCONCLUSIVE, [], {'write-report:op-promote-r448-a1': 'INDETERMINATE'})
        self.assertNotIn('SA-01', {item.signal for item in report.findings})


def edited_plan(name, change, process=None):
    """The plan invocation of a gates case with its report changed; the process returned the new code."""
    value = gates_scenario(name)
    entry = value['plan']
    document = document_of(entry)
    change(document)
    return Invocation(entry['step'], OperationId.parse(entry['op_id']),
                      document['exit_code'] if process is None else process, Read.of(body(document)))


def edited_write(name, op, change=lambda document: None, *, process=None, step=None, op_id=None):
    value = gates_scenario(name)
    entry = value['writes'][op]
    document = document_of(entry)
    change(document)
    return Invocation(entry['step'] if step is None else step, OperationId.parse(op if op_id is None else op_id),
                      document['exit_code'] if process is None else process, Read.of(body(document)))


def with_plan(name, change, process=None):
    return read(gates_observation(name), plan=edited_plan(name, change, process))


def with_write(name, op, change=lambda document: None, **options):
    write = edited_write(name, op, change, **options)
    return read(gates_observation(name), writes={write.op_id: write})


def indeterminate_plan(report):
    return report.result is Result.INCONCLUSIVE and {'plan'} <= set(sh04(report)) and sl05(report) == []


def indeterminate_write(report, op):
    return f'write-report:{op}' in sh04(report) and sl05(report) == []


B32_OP, B30_OP, B31_OP = 'op-promote-r444-a1', 'op-promote-r201-a1', 'op-promote-r202-a1'


class FormTests(unittest.TestCase):
    """Check 1: record, schema and command; ``passed``; each check; no repeat; the DEV checks."""

    def test_each_check_needs_its_four_keys_and_their_types(self):
        cases = {
            'missing detail': lambda c: c.pop('detail'),
            'extra key': lambda c: c.update(severity='high'),
            'empty name': lambda c: c.update(check=''),
            'name not text': lambda c: c.update(check=['records-bucket-versioning']),
            'detail not text': lambda c: c.update(detail=None),
            'permission not text': lambda c: c.update(permission=1),
            'result not text': lambda c: c.update(result=['FAILED']),
            'result lowercase': lambda c: c.update(result='failed'),
            'result unknown': lambda c: c.update(result='SKIPPED'),
        }
        for name, change in cases.items():
            with self.subTest(case=name):
                self.assertTrue(indeterminate_plan(with_plan('F-6', lambda d: change(d['gates']['checks'][0]))))

    def test_the_gates_block_has_its_shape(self):
        for name, change in {'checks not a list': lambda d: d['gates'].update(checks={}),
                             'a check not an object': lambda d: d['gates']['checks'].append('x'),
                             'gates extra key': lambda d: d['gates'].update(order=[]),
                             'gates not an object': lambda d: d.update(gates=[])}.items():
            with self.subTest(case=name):
                self.assertTrue(indeterminate_plan(with_plan('F-6', change)))

    def test_every_dev_check_is_required(self):
        for missing in DEV_CHECKS:
            def change(document, missing=missing):
                checks = [item for item in document['gates']['checks'] if item['check'] != missing]
                document['gates']['checks'] = checks
                failed = any(item['result'] == 'FAILED' for item in checks)
                document['gates']['passed'] = False if failed else True
                document.update(exit_code=1 if failed else 0, outcome='DECLINED' if failed else 'DONE')
            with self.subTest(missing=missing):
                self.assertTrue(indeterminate_plan(with_plan('F-6', change)))

    def test_a_check_twice_even_with_different_results(self):
        def change(document):
            document['gates']['checks'].append(dict(document['gates']['checks'][1], result='FAILED'))
        self.assertTrue(indeterminate_plan(with_plan('F-6', change)))

    def test_the_form_binds_the_write_reports_too(self):
        report = with_write('B-32', B32_OP, lambda d: d['gates']['checks'].pop())
        self.assertTrue(indeterminate_write(report, B32_OP))
        self.assertNotIn('SA-01', {item.signal for item in report.findings})


class AggregateTests(unittest.TestCase):
    """Check 2: ``passed`` is CL-09 §6.2 of the checks; the exit code is CL-09 §8 of ``passed``."""

    def test_passed_must_be_the_aggregation_of_the_checks(self):
        for name, (results, passed, code) in {
                'true with NOT_CONCLUDED': (('PASSED', 'NOT_CONCLUDED', 'PASSED'), True, 0),
                'false with NOT_CONCLUDED only': (('PASSED', 'NOT_CONCLUDED', 'PASSED'), False, 1),
                'null with every PASSED': (('PASSED', 'PASSED', 'PASSED'), None, 3),
                'true with FAILED and NOT_CONCLUDED': (('FAILED', 'NOT_CONCLUDED', 'PASSED'), True, 0),
                'null with FAILED and NOT_CONCLUDED': (('FAILED', 'NOT_CONCLUDED', 'PASSED'), None, 3)}.items():
            def change(document, results=results, passed=passed, code=code):
                for item, result in zip(document['gates']['checks'], results):
                    item['result'] = result
                document['gates']['passed'] = passed
                document.update(exit_code=code, outcome={0: 'DONE', 1: 'DECLINED', 3: 'NOT_CONCLUDED'}[code])
            with self.subTest(case=name):
                self.assertTrue(indeterminate_plan(with_plan('F-6', change)))

    def test_failed_with_not_concluded_is_false_and_both_are_listed(self):
        def change(document):
            document['gates']['checks'][1]['result'] = 'NOT_CONCLUDED'
        report = with_plan('F-6', change)
        self.assertIs(report.result, Result.FAILURE)
        self.assertEqual(sl05(report), [(VERSIONING, 'plan')])
        self.assertEqual(set(sh04(report)), {f'plan:gates:{POLICY}'})

    def test_the_plan_exit_code_of_each_passed(self):
        for passed, code in ((False, 0), (False, 3), (False, 70), (None, 1)):
            def change(document, passed=passed, code=code):
                if passed is None:
                    document['gates']['checks'][0]['result'] = 'NOT_CONCLUDED'
                document['gates']['passed'] = passed
                document.update(exit_code=code, outcome={0: 'DONE', 1: 'DECLINED', 3: 'NOT_CONCLUDED',
                                                         70: 'DEFECT'}[code])
            with self.subTest(passed=passed, exit_code=code):
                self.assertTrue(indeterminate_plan(with_plan('F-6', change)))

    def test_a_plan_that_is_not_executable_never_carries_checks(self):
        failed = document_of(gates_scenario('F-6')['plan'])['gates']
        report = with_plan('B-29', lambda d: d.update(gates=failed))  # F-3: BLOCKED, exit 1
        self.assertEqual(sh04(report)['plan']['reading'], 'INDETERMINATE')
        self.assertEqual(sl05(report), [])

    def promote(self, attempt, cause, outcomes, code, *, error=None, passed=False, plan_status='EXECUTABLE'):
        def change(document):
            if passed is None:
                document['gates']['checks'][0]['result'] = 'NOT_CONCLUDED'
            document['gates']['passed'] = passed
            document['execution']['attempt'], document['execution']['cause'] = attempt, cause
            for unit, outcome in zip(document['execution']['units'], outcomes):
                unit['outcome'] = outcome
            document.update(exit_code=code, outcome={0: 'DONE', 1: 'DECLINED', 3: 'NOT_CONCLUDED', 70: 'DEFECT'}[code],
                            error=error)
            document['plan']['status'] = plan_status
            if plan_status != 'EXECUTABLE':
                document['plan']['release'] = None
        return with_write('B-32', B32_OP, change)

    def test_the_promote_with_false_after_the_checks(self):
        refused = ('REFUSED',) * 3
        for name, (attempt, cause, outcomes, code) in {
                'all REFUSED, exit 1': ('CONCLUDED', None, refused, 1),
                'ENDED OPERATION_INCOMPLETE, exit 3': ('ENDED', 'OPERATION_INCOMPLETE', ('NOT_STARTED',) * 3, 3),
                'ENDED OPERATION_REUSED, exit 3': ('ENDED', 'OPERATION_REUSED', ('NOT_STARTED',) * 3, 3),
                'ENDED STALE_PLAN, exit 3': ('ENDED', 'STALE_PLAN', ('NOT_STARTED',) * 3, 3),
                'ENDED PORT_ERROR, exit 3': ('ENDED', 'PORT_ERROR', ('NOT_STARTED',) * 3, 3),
                'ENDED INVALID_RECORD, exit 3': ('ENDED', 'INVALID_RECORD', ('NOT_STARTED',) * 3, 3)}.items():
            with self.subTest(case=name):
                report = self.promote(attempt, cause, outcomes, code)
                self.assertEqual(sl05(report), [(VERSIONING, f'write-report:{B32_OP}')])
                self.assertEqual('SA-01' in {item.signal for item in report.findings}, code == 3)

    def test_the_promote_with_false_outside_the_table(self):
        for name, (attempt, cause, outcomes, code, error) in {
                'ENDED with exit 1 (B-36)': ('ENDED', 'PORT_ERROR', ('NOT_STARTED',) * 3, 1, None),
                'INVALID_CONTEXT with false': ('ENDED', 'INVALID_CONTEXT', ('NOT_STARTED',) * 3, 3, None),
                'a unit PROMOTED': ('CONCLUDED', None, ('PROMOTED', 'REFUSED', 'REFUSED'), 1, None),
                'a unit FAILED': ('CONCLUDED', None, ('FAILED', 'REFUSED', 'REFUSED'), 1, None),
                'a unit UNRESOLVED': ('CONCLUDED', None, ('UNRESOLVED', 'REFUSED', 'REFUSED'), 3, None),
                'all REFUSED with exit 0': ('CONCLUDED', None, ('REFUSED',) * 3, 0, None),
                'all REFUSED with exit 3': ('CONCLUDED', None, ('REFUSED',) * 3, 3, None),
                'ENDED with exit 0': ('ENDED', 'STALE_PLAN', ('NOT_STARTED',) * 3, 0, None),
                'exit 70 without DEFECT': ('ENDED', 'PORT_ERROR', ('NOT_STARTED',) * 3, 70,
                                           {'kind': 'PLAN', 'type': None, 'detail': 'x'})}.items():
            with self.subTest(case=name):
                self.assertTrue(indeterminate_write(self.promote(attempt, cause, outcomes, code, error=error), B32_OP))

    def test_the_promote_with_null_is_invalid_context_with_exit_3(self):
        report = self.promote('ENDED', 'INVALID_CONTEXT', ('NOT_STARTED',) * 3, 3, passed=None)
        self.assertEqual(sl05(report), [])
        self.assertIn(f'write-report:{B32_OP}:gates:{VERSIONING}', sh04(report))
        for cause, code in (('PORT_ERROR', 3), ('INVALID_CONTEXT', 1)):
            with self.subTest(cause=cause, exit_code=code):
                self.assertTrue(indeterminate_write(
                    self.promote('ENDED', cause, ('NOT_STARTED',) * 3, code, passed=None), B32_OP))

    def test_the_promote_runs_the_checks_only_after_an_executable_plan(self):
        report = self.promote('ENDED', 'PORT_ERROR', ('NOT_STARTED',) * 3, 3, plan_status='NOTHING_TO_DO')
        self.assertTrue(indeterminate_write(report, B32_OP))

    def test_the_repair_refused_by_the_gates(self):
        def repair(passed, code, kind='GATES'):
            def change(document):
                if passed is None:
                    document['gates']['checks'][0]['result'] = 'NOT_CONCLUDED'
                document['gates']['passed'] = passed
                document.update(exit_code=code, outcome={1: 'DECLINED', 3: 'NOT_CONCLUDED'}[code],
                                error={'kind': kind, 'type': None, 'detail': 'destination gates'})
            return with_write('B-31', B31_OP, change)
        self.assertEqual(sl05(repair(False, 1)), [(VERSIONING, f'write-report:{B31_OP}')])
        self.assertIn(f'write-report:{B31_OP}:gates:{VERSIONING}', sh04(repair(None, 3)))
        for passed, code, kind in ((False, 3, 'GATES'), (None, 1, 'GATES'), (False, 1, 'RECONCILE')):
            with self.subTest(passed=passed, exit_code=code, kind=kind):
                self.assertTrue(indeterminate_write(repair(passed, code, kind), B31_OP))


class EnvironmentTests(unittest.TestCase):
    """Check 3: the destination environment, and a MATCH preflight whenever the checks ran."""

    def test_a_report_with_checks_needs_a_match_preflight(self):
        for value in ('MISMATCH', 'NOT_CONCLUDED', None):
            with self.subTest(preflight=value):
                report = with_plan('F-6', lambda d, v=value: d['preflight'].update(result=v))
                self.assertTrue(indeterminate_plan(report))
        self.assertTrue(indeterminate_plan(with_plan('F-6', lambda d: d.update(preflight=None))))
        report = with_write('B-32', B32_OP, lambda d: d['preflight'].update(result='MISMATCH'))
        self.assertTrue(indeterminate_write(report, B32_OP))

    def test_a_refused_preflight_without_checks_stays_unavailable(self):
        # §6 table: a plan refused before the checks keeps the class of §4.2.
        def change(document):
            document.update(plan=None, gates=None, exit_code=2, outcome='INVALID_INVOCATION',
                            error={'kind': 'PREFLIGHT', 'type': 'PreflightRefused', 'detail': 'x'})
            document['preflight']['result'] = 'MISMATCH'
        report = with_plan('F-6', change)
        self.assertEqual(sh04(report)['plan']['reading'], 'UNAVAILABLE')

    def test_checks_without_a_configuration_are_refused(self):
        # The refused repair has no plan, execution or reconciliation block: only its checks need the
        # validated configuration of the destination.
        report = with_write('B-31', B31_OP, lambda d: d.update(configuration=None))
        self.assertTrue(indeterminate_write(report, B31_OP))


class DestinationTests(unittest.TestCase):
    """Check 4: the configuration file of the destination, by its SHA-256."""

    def test_another_configuration_file(self):
        other = hashlib.sha256(b'another destination').hexdigest()
        for value in (other, None, ''):
            with self.subTest(config_sha256=value):
                self.assertTrue(indeterminate_plan(
                    with_plan('F-6', lambda d, v=value: d['provenance'].update(config_sha256=v))))
        report = with_write('B-32', B32_OP, lambda d: d['provenance'].update(config_sha256=other))
        self.assertTrue(indeterminate_write(report, B32_OP))

    def test_the_observation_decides_which_destination(self):
        report = read(gates_observation('F-6'), config_sha256=hashlib.sha256(b'another destination').hexdigest())
        self.assertTrue(indeterminate_plan(report))

    def test_the_observation_needs_a_sha256(self):
        for value in ('', 'A' * 64, 'f' * 63, None):
            with self.subTest(value=value), self.assertRaises((TypeError, ValueError)):
                replace(gates_observation('F-6'), config_sha256=value)


class InvocationTests(unittest.TestCase):
    """Check 5: one document of the invocation, with the op_id passed and the code returned."""

    def test_the_process_exit_code(self):
        for code in (0, 3, 70, 2, -9):
            with self.subTest(process=code):
                self.assertTrue(indeterminate_plan(with_plan('F-6', lambda d: None, process=code)))
        report = with_write('B-32', B32_OP, process=1)
        self.assertTrue(indeterminate_write(report, B32_OP))

    def test_the_op_id_passed(self):
        plan = gates_observation('F-6').plan
        report = read(gates_observation('F-6'), plan=replace(plan, op_id=OperationId.parse('op-promote-r9001-a1')))
        self.assertTrue(indeterminate_plan(report))
        other = 'op-promote-r999-a1'
        moved = edited_write('B-32', B32_OP, op_id=other)
        report = read(gates_observation('B-32'), writes={OperationId.parse(other): moved})
        self.assertTrue(indeterminate_write(report, other))

    def test_the_standard_output_is_one_document(self):
        raw = (FIXTURES / gates_scenario('F-6')['plan']['report']).read_bytes()
        plan = gates_observation('F-6').plan
        for name, value in (('two documents', raw + raw), ('empty', b''), ('summary before', b'plan DEV\n' + raw)):
            with self.subTest(case=name):
                report = read(gates_observation('F-6'), plan=replace(plan, report=Read.of(value)))
                self.assertTrue(indeterminate_plan(report))

    def test_invocations_are_checked_values(self):
        for build in (lambda: Invocation(-1, HEALTH_OP, 0, Read.of(b'')),
                      lambda: Invocation(True, HEALTH_OP, 0, Read.of(b'')),
                      lambda: Invocation(0, 'op-promote-r9000-a1', 0, Read.of(b'')),
                      lambda: Invocation(0, HEALTH_OP, '0', Read.of(b'')),
                      lambda: Invocation(0, HEALTH_OP, 0, b'')):
            with self.assertRaises((TypeError, ValueError)):
                build()
        base = gates_observation('B-32')
        with self.assertRaises(ValueError):  # a write under the key of another op_id
            replace(base, writes={HEALTH_OP: base.writes[OperationId.parse(B32_OP)]})
        with self.assertRaises(ValueError):  # two invocations in one step
            replace(base, plan=replace(base.plan, step=0))


class CurrentTests(unittest.TestCase):
    """Check 6: no write of the factory after the report, by the order of the job, never the clock."""

    def test_a_write_after_the_report_supersedes_its_gates(self):
        base = gates_observation('B-30')
        write = base.writes[OperationId.parse(B30_OP)]
        report = read(base, writes={write.op_id: replace(write, step=2)})
        self.assertEqual(sl05(report), [(VERSIONING, f'write-report:{B30_OP}')])
        self.assertEqual(sh04(report)['plan:gates'], {'reading': 'INDETERMINATE', 'gates': 'superseded'})
        self.assertEqual(report.plan_status, 'EXECUTABLE')

    def test_a_later_write_supersedes_an_earlier_write(self):
        base = gates_observation('B-30')
        first = base.writes[OperationId.parse(B30_OP)]
        repair = edited_write('B-31', B31_OP, step=1)
        report = read(base, writes={first.op_id: first, repair.op_id: repair}, plan=replace(base.plan, step=2))
        # The refused promote (step 0) is followed by the refused repair (step 1): only the repair counts.
        self.assertEqual(sl05(report), [(VERSIONING, 'plan'), (VERSIONING, f'write-report:{B31_OP}')])
        self.assertIn(f'write-report:{B30_OP}:gates', sh04(report))

    def test_the_order_is_the_step_not_the_clock(self):
        # B-30 with the promote stamped after the plan by the clock: still before it in the job.
        base = gates_observation('B-30')
        write = edited_write('B-30', B30_OP, lambda d: d['provenance'].update(
            started_at='2026-10-20T00:00:00.000000Z', finished_at='2026-10-20T00:00:01.000000Z'))
        report = read(base, writes={write.op_id: write})
        self.assertEqual(len(sl05(report)), 2)

    def test_a_write_whose_report_is_unreadable_still_supersedes(self):
        # The step is the job's, so a write it ran supersedes even when its report cannot be read.
        base = gates_observation('F-6')
        write = Invocation(1, B30_OP_ID, 1, Read.indeterminate())
        report = read(base, writes={write.op_id: write})
        self.assertEqual(sl05(report), [])
        self.assertEqual(set(sh04(report)), {'plan:gates', f'write-report:{B30_OP}'})


B30_OP_ID = OperationId.parse(B30_OP)


class RelationTests(unittest.TestCase):
    """§6, "Relação com os três estados": never HEALTHY, not composite, never known."""

    def test_sl05_does_not_need_a_coherent_observation(self):
        coherent = classify(contract(), gates_observation('F-6'))
        outside = read(gates_observation('F-6'), coherent=False)
        self.assertEqual(sl05(coherent), sl05(outside))
        item = next(item for item in outside.findings if item.signal == 'SL-05')
        self.assertEqual((item.outcome, item.severity, item.deadline), (F, Severity.HIGH, Deadline.BEFORE_NEXT_WINDOW))

    def test_no_failed_check_with_valid_evidence_is_healthy(self):
        # Every case with a FAILED check that passes the six checks is a FAILURE.
        for name in CASES:
            report = classify(contract(), gates_observation(name))
            with self.subTest(case=name):
                if sl05(report):
                    self.assertIs(report.result, Result.FAILURE)
                if report.result is Result.HEALTHY:
                    self.assertEqual(sl05(report), [])

    def test_a_check_name_with_a_credential_shape_is_withheld(self):
        name = 'verifier-ghp_SYNTHETICMARKER0123'

        def change(document):
            document['gates']['checks'].append({'check': name, 'detail': 'x', 'permission': 'x', 'result': 'FAILED'})
        report = with_plan('F-6', change)
        withheld = 'withheld:sha256:' + hashlib.sha256(name.encode('utf-8')).hexdigest()
        self.assertIn((withheld, 'plan'), sl05(report))
        self.assertNotIn('ghp_', render(report).decode('ascii'))


class ContractTests(unittest.TestCase):
    """SL-05 in the contract: its source, and the reference row of §5.2."""

    def test_sl05_reads_the_gates(self):
        self.assertIs(SIGNALS['SL-05'], Source.GATES)
        spec = contract().signal('SL-05')
        self.assertEqual((spec.source, spec.severity, spec.ack_deadline, spec.owner),
                         (Source.GATES, Severity.HIGH, Deadline.BEFORE_NEXT_WINDOW, 'TomasAlric'))

    def test_a_contract_without_sl05_is_refused(self):
        document = json.loads(contract_bytes())
        document['signals'] = [item for item in document['signals'] if item['id'] != 'SL-05']
        with self.assertRaises(ContractRefused) as caught:
            load_contract(json.dumps(document, ensure_ascii=False, indent=2).encode('utf-8'))
        self.assertIn('SL-05: the signal is missing; every §5.2 signal needs an owner (R-1)',
                      caught.exception.problems)

    def test_sl05_from_another_source_is_refused(self):
        document = json.loads(contract_bytes())
        next(item for item in document['signals'] if item['id'] == 'SL-05')['source'] = 'cli-report:plan'
        with self.assertRaises(ContractRefused):
            load_contract(json.dumps(document, ensure_ascii=False, indent=2).encode('utf-8'))

    def test_hom_has_no_contracted_checks(self):
        # CL-09 §6 contracts only DEV; the contract of this slice covers DEV only (N-07).
        self.assertEqual(contract().environments, (Environment.DEV,))


if __name__ == '__main__':
    unittest.main()
