"""SL-05, the failed destination gate (KI-33 amendment at 86fe0cf4, §5.2, §6 and §7.4).

The cases are the fixtures of ``tests/fixtures/health/gates``: F-6, H-6 and the edges B-01 to B-36,
generated from the real use cases of the base with synthetic gates blocks (see their manifest). Each
edge test checks the column "Com o SL-05" of §7.4. The rule tests then change one field of a fixture
report at a time, for each of the six checks of §6, so that every check has a case that only it
decides. The correction of F1 of the review of 56d9fdc6 adds two cases, B-33.saida-1 and
B-33.defeito, and the tests of check 2 with the three checks PASSED: the promote by the whole
CL-09 §8.3 table and §8.5, the repair by §8.4, and ``error`` in each. Offline: no network, no AWS.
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
from tests.unit.adapters.test_health_fixtures import (
    FIXTURES, SCENARIOS, contract, contract_bytes, observation_of, scenario,
)

GATES = FIXTURES / 'gates'
VERSIONING, POLICY, REPOSITORIES = DEV_CHECKS
HEALTH_OP = OperationId.parse('op-promote-r9000-a1')
R101 = 'factory/v1@r101-a1'
F, I, V = Outcome.FAILURE, Outcome.INCONCLUSIVE, Outcome.VISIBLE
# Findings every reading carries; the edge tests compare the others.
FIXED = {'SA-03', 'SM-01', 'SD-01', 'SD-02', 'SD-03'}
F1_CASES = ('B-33.saida-1', 'B-33.defeito')  # F1 of the review of 56d9fdc6, check 2 with PASSED
CASES = ('F-6', 'H-6', *(f'B-{number:02d}' for number in range(1, 37)), *F1_CASES)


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

    def test_b23_is_schema_2_without_its_verifier_section(self):
        # §7.4 as amended: B-23 is the F-6 plan with ``schema_version`` 2 and the keys of 1. The version picks
        # the keys (CL-09 §9.10 at 879b339f): the same document with ``verifier`` null reads as F-6, and with
        # ``schema_version`` 3 it is still refused.
        document = document_of(gates_scenario('B-23')['plan'])
        self.assertEqual((document['schema_version'], 'verifier' in document), (2, False))
        b23 = gates_observation('B-23')
        two = read(b23, plan=replace(b23.plan, report=Read.of(body(dict(document, verifier=None)))))
        self.assertIs(two.result, Result.FAILURE)
        self.assertEqual(signals(two), signals(classify(contract(), gates_observation('F-6'))))
        three = read(b23, plan=replace(b23.plan, report=Read.of(body(dict(document, schema_version=3,
                                                                              verifier=None)))))
        self.assertIs(three.result, Result.INCONCLUSIVE)
        self.assertEqual(sh04(three)['plan']['reading'], 'INDETERMINATE')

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


OUTCOME_OF = {0: 'DONE', 1: 'DECLINED', 2: 'INVALID_INVOCATION', 3: 'NOT_CONCLUDED', 70: 'DEFECT'}  # CL-09 §8.1
CODES = tuple(OUTCOME_OF)
DEFECT = {'kind': 'DEFECT', 'type': 'RuntimeError', 'detail': 'synthetic'}
B33_OP, DEFECT_OP, R200_OP, REPAIR_OP = ('op-promote-r445-a1', 'op-promote-r449-a1', 'op-promote-r200-a1',
                                         'op-promote-r9000-a1')
RULE_1 = ('PROMOTED_UNVERIFIED', 'PROMOTED_INCOMPLETE', 'INCOMPLETE', 'INDETERMINATE', 'CONFLICT', 'V1_HOLD')


def any_scenario(name):
    """A gates case, or a slice 1 scenario (H-1, F-1 and F-2 consume a promote with the checks PASSED)."""
    return gates_scenario(name) if (GATES / 'scenarios' / f'{name}.json').exists() else scenario(name)


def write_read(name, op, change=lambda document: None):
    """The reading of ``name`` with the report of its write ``op`` changed; the process returned the new code."""
    value = any_scenario(name)
    entry = value['writes'][op]
    document = document_of(entry)
    change(document)
    write = Invocation(entry['step'], OperationId.parse(op), document['exit_code'], Read.of(body(document)))
    return read(observation_of(value), writes={write.op_id: write})


def recoded(code, error=None, then=lambda document: None):
    def change(document):
        then(document)
        document.update(exit_code=code, outcome=OUTCOME_OF[code], error=error)
    return change


def from_write(report, op):
    """The findings the write report ``op`` gives besides SL-05: SA-01 of its exit code and SL-04 of its
    units. SH-01 of an ``op/unit`` comes from the inspect, not from this report."""
    return {(item.signal, item.outcome, item.subject) for item in report.findings
            if item.signal in ('SA-01', 'SL-04') and (item.subject == op or item.subject.startswith(f'{op}/'))}


def sa01(report, op):
    """The exit code SA-01 takes from the write ``op``, or None when there is no SA-01 for it."""
    codes = [dict(item.detail)['exit_code'] for item in report.findings
             if item.signal == 'SA-01' and item.subject == op]
    return codes[0] if codes else None


class ConsistencyCase(unittest.TestCase):

    def assert_accepted(self, report, op, code):
        """The report is evidence: no SH-04 for it, and SA-01 takes its exit code when it is 3 or 70."""
        self.assertNotIn(f'write-report:{op}', sh04(report))
        self.assertEqual(sa01(report, op), code if code in (3, 70) else None)

    def assert_refused(self, report, op):
        """The refusal of ``writes``: INDETERMINATE as a whole, SH-04, and no value of it used (KI-33 §6)."""
        self.assertEqual(sh04(report).get(f'write-report:{op}'), {'reading': 'INDETERMINATE'})
        self.assertEqual(from_write(report, op), set())
        self.assertEqual(sl05(report), [])
        self.assertIsNot(report.result, Result.HEALTHY)


class PassedPromoteTests(ConsistencyCase):
    """F1 of the review of 56d9fdc6: with the three checks PASSED, a promote is held to check 2 of
    KI-33 §6 like one with false or null: the whole CL-09 §8.3 table, 70 with DEFECT (§8.5), and no
    other ``error`` (§9.2)."""

    def test_f1_the_counterexample_of_the_review_is_inconclusive(self):
        report = classify(contract(), gates_observation('B-33.saida-1'))
        self.assertIs(report.result, Result.INCONCLUSIVE)
        self.assert_refused(report, B33_OP)
        # The case is the construction of the review: B-33 with only exit_code and outcome changed,
        # the process returning 1, and every other reading of B-33.
        b33, altered = gates_scenario('B-33'), gates_scenario('B-33.saida-1')
        before, after = document_of(b33['writes'][B33_OP]), document_of(altered['writes'][B33_OP])
        self.assertEqual({key for key in before if before[key] != after[key]}, {'exit_code', 'outcome'})
        self.assertEqual((after['exit_code'], after['outcome'], altered['writes'][B33_OP]['exit_code']),
                         (1, 'DECLINED', 1))
        self.assertEqual({key: value for key, value in b33.items() if key not in ('scenario', 'story', 'writes')},
                         {key: value for key, value in altered.items() if key not in ('scenario', 'story', 'writes')})

    def test_f1_b36_and_the_intact_b33_keep_their_results(self):
        b36 = classify(contract(), gates_observation('B-36'))
        self.assertIs(b36.result, Result.INCONCLUSIVE)
        self.assert_refused(b36, 'op-promote-r448-a1')
        b33 = classify(contract(), gates_observation('B-33'))
        self.assertIs(b33.result, Result.FAILURE)
        self.assertEqual(from_write(b33, B33_OP), {('SA-01', F, B33_OP)})
        self.assertEqual(sl05(b33), [])

    def test_the_valid_controls_with_the_checks_passed(self):
        # Concluded with exit 0, a confirmed refusal with 1, ENDED with 3, DEFECT with 70.
        for name, op, code, result, found in (
                ('H-1', R200_OP, 0, Result.HEALTHY, set()),
                ('F-1', R200_OP, 1, Result.FAILURE, {('SL-04', F, f'{R200_OP}/python3-13')}),
                ('F-2', R200_OP, 3, Result.FAILURE, {('SA-01', F, R200_OP)}),
                ('B-33', B33_OP, 3, Result.FAILURE, {('SA-01', F, B33_OP)}),
                ('B-33.defeito', DEFECT_OP, 70, Result.FAILURE, {('SA-01', F, DEFECT_OP)})):
            with self.subTest(case=name):
                entry = any_scenario(name)['writes'][op]
                document = document_of(entry)
                self.assertEqual((document['exit_code'], entry['exit_code'], document['gates']['passed']),
                                 (code, code, True))
                report = classify(contract(), observation_of(any_scenario(name)))
                self.assertIs(report.result, result)
                self.assert_accepted(report, op, code)
                self.assertEqual(from_write(report, op), found)
                self.assertEqual(sl05(report), [])

    def test_every_other_exit_of_a_valid_control_is_refused(self):
        for name, op, code in (('H-1', R200_OP, 0), ('F-1', R200_OP, 1), ('F-2', R200_OP, 3),
                               ('B-33', B33_OP, 3), ('B-33.defeito', DEFECT_OP, 70)):
            for other in CODES:
                if other == code:
                    continue
                with self.subTest(case=name, exit_code=other):
                    self.assert_refused(write_read(name, op, recoded(other)), op)

    def test_exit_70_with_defect_is_accepted_after_any_execution(self):
        # CL-09 §8.5: another exception, with the blocks already computed; SA-01 takes the 70.
        for name, op in (('H-1', R200_OP), ('F-1', R200_OP), ('F-2', R200_OP), ('B-33', B33_OP)):
            with self.subTest(case=name):
                self.assert_accepted(write_read(name, op, recoded(70, DEFECT)), op, 70)

    def test_the_whole_execution_table_with_passed(self):
        rows = [('CONCLUDED', None, ('PROMOTED',) * 3, 0),
                ('CONCLUDED', None, ('PROMOTED', 'REFUSED', 'PROMOTED'), 1),
                ('CONCLUDED', None, ('PROMOTED', 'FAILED', 'REFUSED'), 1),
                ('CONCLUDED', None, ('PROMOTED', 'UNRESOLVED', 'REFUSED'), 3),
                ('CONCLUDED', None, ('PROMOTED', 'NOT_STARTED', 'PROMOTED'), 3),
                *(('ENDED', cause, ('PROMOTED', 'UNRESOLVED', 'NOT_STARTED'), 3)
                  for cause in ('OPERATION_INCOMPLETE', 'OPERATION_REUSED', 'STALE_PLAN', 'PORT_ERROR',
                                'INVALID_RECORD')),
                ('CONCLUDED', 'PORT_ERROR', ('PROMOTED',) * 3, 70),
                ('ENDED', None, ('NOT_STARTED',) * 3, 70)]
        for attempt, cause, outcomes, code in rows:
            def execution(document, attempt=attempt, cause=cause, outcomes=outcomes):
                document['execution']['attempt'], document['execution']['cause'] = attempt, cause
                for unit, outcome in zip(document['execution']['units'], outcomes):
                    unit['outcome'] = outcome
            for other in CODES:
                # The code of the row, with DEFECT where it is 70; every other code without an error.
                error = DEFECT if other == code == 70 else None
                with self.subTest(attempt=attempt, cause=cause, outcomes=outcomes, exit_code=other):
                    report = write_read('B-33', B33_OP, recoded(other, error, execution))
                    if other == code:
                        self.assert_accepted(report, B33_OP, other)
                    else:
                        self.assert_refused(report, B33_OP)
            with self.subTest(attempt=attempt, cause=cause, outcomes=outcomes, exit_code='70 with DEFECT'):
                self.assert_accepted(write_read('B-33', B33_OP, recoded(70, DEFECT, execution)), B33_OP, 70)

    def test_invalid_context_with_passed_is_refused(self):
        def change(document):
            document['execution']['cause'] = 'INVALID_CONTEXT'  # the CLI gives it only with null (CL-09 §8.3)
        self.assert_refused(write_read('B-33', B33_OP, change), B33_OP)

    def test_an_error_outside_exit_70_is_refused(self):
        for kind in ('DEFECT', 'PLAN', 'GATES', 'RECONCILE'):
            error = {'kind': kind, 'type': None, 'detail': 'x'}
            with self.subTest(kind=kind):
                self.assert_refused(write_read('H-1', R200_OP, recoded(0, error)), R200_OP)
                self.assert_refused(write_read('B-33', B33_OP, recoded(3, error)), B33_OP)
                self.assert_refused(write_read('B-32', B32_OP, recoded(3, error)), B32_OP)  # false as well

    def test_passed_needs_an_executable_plan_and_an_execution(self):
        def not_executable(document):
            document['plan']['status'], document['plan']['release'] = 'NOTHING_TO_DO', None
        self.assert_refused(write_read('B-33', B33_OP, not_executable), B33_OP)
        self.assert_refused(write_read('B-33', B33_OP, lambda document: document.update(execution=None)), B33_OP)
        self.assert_refused(write_read('B-33.defeito', DEFECT_OP, lambda document: document.update(plan=None)),
                            DEFECT_OP)


class PassedRepairTests(ConsistencyCase):
    """Check 2 for a repair with the checks PASSED, the one of B-24 and B-25: CL-09 §8.4 over its
    reconciliation, rule 2 first, a ValueError of the use case as 3 with RECONCILE (§7.4), 70 with
    DEFECT (§8.5), and no other ``error``. The units are synthetic edits of that real repair."""

    @staticmethod
    def units(*entries):
        def change(document):
            units = document['reconciliation']['operations'][0]['units']
            for unit, (classification, repaired, unconfirmed) in zip(units, entries):
                unit.update(classification=classification, repaired=list(repaired), unconfirmed=list(unconfirmed))
        return change

    def test_the_repair_of_b25_is_a_valid_control(self):
        document = document_of(gates_scenario('B-25')['writes'][REPAIR_OP])
        self.assertEqual((document['command'], document['exit_code'], document['gates']['passed']),
                         ('reconcile', 0, True))
        report = classify(contract(), gates_observation('B-25'))
        self.assert_accepted(report, REPAIR_OP, 0)
        self.assertIs(report.result, Result.HEALTHY)

    def test_the_rules_of_cl09_8_4(self):
        none = ()
        complete = ('COMPLETE', none, none)
        rows = [((complete,) * 3, 0),
                ((complete, ('FAILED', none, none), complete), 1),
                ((complete, ('NOT_STARTED', none, none), complete), 0),
                *(((complete, (cls, none, none), complete), 3) for cls in RULE_1),
                ((('FAILED', none, none), ('INDETERMINATE', none, none), complete), 3),
                ((complete, ('COMPLETE', ('event',), none), complete), 3),
                ((('FAILED', none, ('hold:go1-26',)), complete, complete), 3)]
        for entries, code in rows:
            for other in CODES:
                with self.subTest(units=entries, exit_code=other):
                    report = write_read('B-25', REPAIR_OP, recoded(other, then=self.units(*entries)))
                    if other == code:
                        self.assert_accepted(report, REPAIR_OP, other)
                    else:
                        self.assert_refused(report, REPAIR_OP)

    def test_no_operation_is_rule_4(self):
        def empty(document):
            document['reconciliation']['operations'] = []
        for other in CODES:
            with self.subTest(exit_code=other):
                report = write_read('B-25', REPAIR_OP, recoded(other, then=empty))
                if other == 0:
                    self.assert_accepted(report, REPAIR_OP, 0)
                else:
                    self.assert_refused(report, REPAIR_OP)

    def test_a_value_error_of_the_use_case_and_a_defect(self):
        reconcile = {'kind': 'RECONCILE', 'type': 'ValueError', 'detail': 'x'}
        def without(document):
            document['reconciliation'] = None
        for code, error, then, accepted in (
                (3, reconcile, without, True), (1, reconcile, without, False), (0, None, without, False),
                (3, None, without, False), (3, reconcile, lambda document: None, False),
                (70, DEFECT, without, True), (70, DEFECT, lambda document: None, True),
                (70, None, lambda document: None, False), (70, reconcile, without, False)):
            with self.subTest(exit_code=code, error=error and error['kind'], reconciliation=then is not without):
                report = write_read('B-25', REPAIR_OP, recoded(code, error, then))
                if accepted:
                    self.assert_accepted(report, REPAIR_OP, code)
                else:
                    self.assert_refused(report, REPAIR_OP)

    def test_an_error_with_a_reconciliation_is_refused(self):
        for kind in ('GATES', 'RECONCILE', 'PLAN', 'DEFECT'):
            with self.subTest(kind=kind):
                report = write_read('B-25', REPAIR_OP, recoded(0, {'kind': kind, 'type': None, 'detail': 'x'}))
                self.assert_refused(report, REPAIR_OP)
        # The refusal of CL-09 §6.2 needs false or null: with true, GATES with 1 is a contradiction.
        def gates_refusal(document):
            document['reconciliation'] = None
        report = write_read('B-25', REPAIR_OP, recoded(1, {'kind': 'GATES', 'type': None, 'detail': 'x'},
                                                       gates_refusal))
        self.assert_refused(report, REPAIR_OP)

    def test_the_reconciliation_is_the_one_asked(self):
        def mode(document):
            document['reconciliation']['mode'] = 'inspect'
        def operation(document):
            document['reconciliation']['operation'] = 'op-promote-r201-a1'
        for change in (mode, operation):
            with self.subTest(change=change.__name__):
                self.assert_refused(write_read('B-25', REPAIR_OP, change), REPAIR_OP)

    def test_the_writes_of_a_unit_are_lists_of_texts(self):
        # Exit 3 is the code rule 2 gives to a unit with a write, so only the form decides here.
        def repaired(value):
            def change(document):
                document['reconciliation']['operations'][0]['units'][0]['repaired'] = value
            return recoded(3, then=change)
        for value in ('event', [1], None):
            with self.subTest(repaired=value):
                self.assert_refused(write_read('B-25', REPAIR_OP, repaired(value)), REPAIR_OP)
        self.assert_accepted(write_read('B-25', REPAIR_OP, repaired(['event'])), REPAIR_OP, 3)


class PassedPlanTests(unittest.TestCase):
    """Check 2 for a plan with checks: §8.2 already binds the exit code with every ``passed``; the
    ``error`` is null, since only plan_promotion failing fills it, and then there is no plan (CL-09 §7.4)."""

    def test_a_plan_with_checks_and_an_error_is_refused(self):
        for name, code in (('H-6', 0), ('F-6', 1)):
            for kind in ('DEFECT', 'PLAN', 'GATES'):
                with self.subTest(case=name, kind=kind):
                    report = with_plan(name, lambda document, kind=kind: document.update(
                        error={'kind': kind, 'type': None, 'detail': 'x'}))
                    self.assertTrue(indeterminate_plan(report))
        self.assertIs(classify(contract(), gates_observation('H-6')).result, Result.HEALTHY)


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
