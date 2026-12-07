"""Rules of the three-state classification (KI-33 §4, §5.2, §6, §11.1), KI-34 slice 1.

Each test starts from a scenario fixture and changes one reading, so every rule is checked against
the same data the §7 scenarios use. A changed CLI report is re-serialized in the CL-09 §9.1 format.
A changed plan or write is an ``Invocation`` whose process returned the exit code of the changed
report, as the CLI does; the SL-05 tests set the two apart on purpose (test_health_gates).
"""
from dataclasses import replace
from datetime import timedelta
import hashlib
import json
import unittest

from distroless_factory.adapters.health_classification import (
    ArtifactEntry, CatalogReading, Invocation, Listing, Observation, Page, Read, ReadClass, Result, RunStatus,
    WorkflowRun, WorkflowState, Written, classify, confirm_written, render,
)
from distroless_factory.adapters.health_contract import Deadline, Outcome, Severity, credential_shape
from distroless_factory.lifecycle.identity import OperationId, ProducerIdentity, ReleaseId, ReleaseRef, UnitId
from distroless_factory.lifecycle.model import (
    ArtifactState, Environment, PromotionPolicy, StableObservation, TerminalReceipt, TerminalStatus,
)
from distroless_factory.lifecycle.ports import AccessDenied, Indeterminate, PortError, RecordConflict, RecordIntegrityError
from tests.unit.adapters.test_health_fixtures import (
    FIXTURES, SCENARIO_NAMES, contract, instant, observation, scenario,
)

OP = OperationId.parse('op-promote-r200-a1')
GO, PY13 = UnitId('go1-26'), UnitId('python3-13')
R100 = 'factory/v1@r100-a1'


def body(document):
    return (json.dumps(document, sort_keys=True, indent=2, ensure_ascii=True, allow_nan=False) + '\n').encode('ascii')


def report_of(name, part):
    return json.loads((FIXTURES / scenario(name)[part]['report']).read_bytes())


def edited(name, part, change):
    document = report_of(name, part)
    change(document)
    if part == 'plan':
        return planned(name, Read.of(body(document)), document['exit_code'])
    return Read.of(body(document))


def planned(name, report, exit_code=None):
    """The plan invocation of a scenario with another report: same step and op_id; the process returned
    ``exit_code``, or the scenario's when the report is not a document."""
    entry = scenario(name)['plan']
    return Invocation(entry['step'], OperationId.parse(entry['op_id']),
                      entry['exit_code'] if exit_code is None else exit_code, report)


def invoked(document, op_id=OP, step=0):
    """A write invocation whose process returned the exit code of its report."""
    return Invocation(step, op_id, document['exit_code'], Read.of(body(document)))


def with_writes(observation_, writes):
    """The observation reading ``writes`` before its plan, the job order of A-5."""
    last = max((item.step for item in writes.values()), default=-1)
    return replace(observation_, writes=writes, plan=replace(observation_.plan, step=last + 1))


def read(observation_, **changes):
    return classify(contract(), replace(observation_, **changes))


def found(report):
    return {(item.signal, item.outcome, item.subject) for item in report.findings}


def sh04(report):
    return {item.subject: dict(item.detail)['reading'] for item in report.findings if item.signal == 'SH-04'}


def no_plan(document, exit_code, kind, kind_type):
    document.update(plan=None, gates=None, exit_code=exit_code,
                    outcome={2: 'INVALID_INVOCATION', 3: 'NOT_CONCLUDED', 70: 'DEFECT'}[exit_code],
                    error={'kind': kind, 'type': kind_type, 'detail': 'x'})


# CL-09 schema 2 (§9.2, §9.8 to §9.10 at 879b339f). The values are those of the example of §9.7.
COSIGN = {'executed': '2.4.1', 'pinned': '2.4.1', 'source': 'RUNNING_TOOL'}
TRIVY = {'executed': '0.58.0', 'pinned': '0.58.0', 'source': 'RUNNING_TOOL'}
DATABASE = {'digest': None, 'downloaded_at': '2026-10-19T11:00:00.000000Z', 'source': 'RUNNING_TOOL',
            'updated_at': '2026-10-19T08:00:00.000000Z', 'version': '2'}
UNREAD = {'digest': None, 'downloaded_at': None, 'source': 'NOT_DETERMINED', 'updated_at': None, 'version': None}


def evidence(cause=None, cosign=COSIGN, trivy=TRIVY, database=DATABASE):
    return {'cause': cause, 'cosign': dict(cosign), 'trivy': dict(trivy), 'vulnerability_db': dict(database)}


def verified(document, channel='PROVIDED', failed=None):
    """``document`` in schema 2, with one call of ``verify`` per image of its plan's release, in order: TRUST and
    SCAN PASSED, except the gate ``failed`` names for an artifact, ``{artifact: (gate, detail)}``."""
    failed = failed or {}
    calls = []
    for sequence, image in enumerate(document['plan']['release']['images'], start=1):
        gates = [{'detail': None, 'gate': 'TRUST', 'status': 'PASSED'},
                 {'detail': None, 'gate': 'SCAN', 'status': 'PASSED'}]
        if image['artifact'] in failed:
            gate, detail = failed[image['artifact']]
            gates[('TRUST', 'SCAN').index(gate)].update(status='FAILED', detail=detail)
        calls.append({'environment': document['environment'], 'evidence': evidence() if channel == 'PROVIDED' else None,
                      'gates': gates, 'image': dict(image), 'op_id': document['op_id'],
                      'result': 'FAILED' if image['artifact'] in failed else 'PASSED', 'sequence': sequence})
    return dict(document, schema_version=2, verifier={'calls': calls, 'channel': channel})


def refused(document):
    """The refusal of the barrier (CL-09 §9.9, item 6): the second call refused, exit 70 with DEFECT, no execution."""
    two = verified(document)
    first, second = two['verifier']['calls'][:2]
    first.update(evidence=None)
    second.update(result='DEFECT', gates=[], evidence=None)
    two.update(exit_code=70, outcome='DEFECT', execution=None,
               error={'kind': 'DEFECT', 'type': 'VerifierEvidenceError', 'detail': 'C-6'},
               verifier={'calls': [first, second], 'channel': 'REFUSED'})
    return two


class ReadTests(unittest.TestCase):
    def test_port_errors_map_to_the_classes_of_section_4(self):
        self.assertIs(Read.failed(AccessDenied('x')).status, ReadClass.UNAVAILABLE)
        self.assertIs(Read.failed(Indeterminate('x')).status, ReadClass.INDETERMINATE)
        self.assertIs(Read.failed(RecordIntegrityError('x')).status, ReadClass.CONFLICT)
        self.assertIs(Read.failed(RecordConflict('x')).status, ReadClass.CONFLICT)
        self.assertIs(Read.failed(PortError('x')).status, ReadClass.INDETERMINATE)

    def test_only_port_errors_are_readings(self):
        for error in (ValueError('x'), TypeError('x'), KeyError('x')):
            with self.assertRaises(TypeError):
                Read.failed(error)

    def test_a_failed_read_carries_no_value(self):
        with self.assertRaises(ValueError):
            Read(ReadClass.UNAVAILABLE, b'body')


class ReportShapeTests(unittest.TestCase):
    """A report that is not a CL-09 §9 document of the expected reading is INDETERMINATE."""

    def assert_plan_indeterminate(self, plan):
        report = read(observation('H-3'), plan=plan)
        self.assertEqual(sh04(report), {'plan': 'INDETERMINATE'})
        self.assertIs(report.result, Result.INCONCLUSIVE)
        self.assertIsNone(report.plan_status)

    def test_malformed_plan_reports(self):
        raw = report_of('H-3', 'plan')
        text = body(raw)
        cases = {
            'not bytes': planned('H-3', Read.of(text.decode('ascii'))),
            'not ASCII': planned('H-3', Read.of(text.replace(b'"window": null',
                                                             '"window": "janéla"'.encode('utf-8')))),
            'duplicate key': planned('H-3', Read.of(text.replace(b'{\n', b'{\n  "record": "operation-report",\n', 1))),
            'NaN': planned('H-3', Read.of(text.replace(b'"schema_version": 1', b'"schema_version": NaN'))),
            'document is a list': planned('H-3', Read.of(b'[1, 2]\n')),
            'NaN in schema two': planned('H-3', Read.of(body(dict(raw, schema_version=2, verifier=None)).replace(
                b'"schema_version": 2', b'"schema_version": NaN'))),
            'not JSON': planned('H-3', Read.of(text[:-20])),
        }
        changes = {
            'missing top field': lambda d: d.pop('window'),
            'extra top field': lambda d: d.update(trace='x'),
            'record': lambda d: d.update(record='plan-report'),
            'schema boolean': lambda d: d.update(schema_version=True),
            # CL-09 §9.10: the version picks the keys, and no version is taken for another by tolerance.
            'schema two without verifier': lambda d: d.update(schema_version=2),
            'schema one with verifier': lambda d: d.update(verifier=None),
            'schema boolean with verifier': lambda d: d.update(schema_version=True, verifier=None),
            'schema three': lambda d: d.update(schema_version=3, verifier=None),
            'schema zero': lambda d: d.update(schema_version=0),
            'schema two as text': lambda d: d.update(schema_version='2', verifier=None),
            'schema two as a float': lambda d: d.update(schema_version=2.0, verifier=None),
            'schema missing': lambda d: d.pop('schema_version'),
            'plan with a verifier section': lambda d: d.update(schema_version=2,
                                                               verifier={'calls': [], 'channel': 'PROVIDED'}),
            'exit and outcome disagree': lambda d: d.update(outcome='DECLINED'),
            'exit and status disagree': lambda d: d.update(exit_code=1, outcome='DECLINED'),
            'unknown exit code': lambda d: d.update(exit_code=4, outcome='DONE'),
            'environment': lambda d: d.update(environment='HOM'),
            'configuration environment': lambda d: d['configuration'].update(environment='HOM'),
            'argument environment': lambda d: d['provenance']['arguments'].update(environment='HOM'),
            'plan environment': lambda d: d['plan'].update(environment='HOM'),
            'recovery op_id': lambda d: (d.update(op_id='op-recover-r9000-a1'),
                                         d['provenance']['arguments'].update(op_id='op-recover-r9000-a1')),
            'op_id differs from the argument': lambda d: d.update(op_id='op-promote-r9001-a1'),
            'started before the reading': lambda d: d['provenance'].update(started_at='2026-10-19T11:00:00.000000Z'),
            'finished after the reading': lambda d: d['provenance'].update(finished_at='2026-10-20T12:00:00.000000Z'),
            'instant format': lambda d: d['provenance'].update(started_at='2026-10-19T12:00:00Z'),
            'impossible instant': lambda d: d['plan'].update(now='2026-13-45T12:00:00.000000Z'),
            'plan field missing': lambda d: d['plan'].pop('history'),
            'unknown block reason': lambda d: d['plan']['decisions'][0]['reasons'].append('LATE'),
            'malformed release ref': lambda d: d['plan']['release']['ref'].update(release_id='100'),
            'executable without release': lambda d: d['plan'].update(release=None),
            'unknown plan status': lambda d: d['plan'].update(status='READY'),
            'gates not boolean': lambda d: d['gates'].update(passed='yes'),
            'gates as the integer 1': lambda d: d['gates'].update(passed=1),
            'plan for a requested release': lambda d: d['provenance']['arguments'].update(
                release='factory/v1@r101-a1'),
            'plan block with requested': lambda d: d['plan'].update(requested=d['plan']['release']['ref']),
            'plan with resume': lambda d: d['provenance']['arguments'].update(resume=True),
            'plan block op_id differs': lambda d: d['plan'].update(op_id='op-promote-r9001-a1'),
            'unit decision of HOM': lambda d: d['plan']['units'][0]['decision'].update(environment='HOM'),
            'concluded plan without configuration': lambda d: d.update(configuration=None),
        }
        for name, change in changes.items():
            cases[name] = edited('H-3', 'plan', change)
        cases['inspect report as plan'] = planned(
            'H-3', Read.of((FIXTURES / scenario('H-3')['inspect']['report']).read_bytes()))
        for name, plan in cases.items():
            with self.subTest(case=name):
                self.assert_plan_indeterminate(plan)

    def test_malformed_inspect_reports(self):
        changes = {
            'mode repair': lambda d: d['provenance']['arguments'].update(mode='repair'),
            'with --operation': lambda d: d['provenance']['arguments'].update(operation='op-promote-r200-a1'),
            'block operation': lambda d: d['reconciliation'].update(operation='op-promote-r200-a1'),
            'block mode': lambda d: d['reconciliation'].update(mode='repair'),
            'exit lower than the classes': lambda d: d.update(exit_code=0, outcome='DONE'),
            'unknown class': lambda d: d['reconciliation']['operations'][0]['units'][0].update(classification='OPEN'),
            'unit field missing': lambda d: d['reconciliation']['operations'][0]['units'][0].pop('evidence'),
            'command': lambda d: (d.update(command='plan'), d['provenance']['arguments'].update(command='plan')),
            'schema two without verifier': lambda d: d.update(schema_version=2),
            'inspect with a verifier section': lambda d: d.update(schema_version=2,
                                                                  verifier={'calls': [], 'channel': 'PROVIDED'}),
        }
        for name, change in changes.items():
            with self.subTest(case=name):
                report = read(observation('F-2'), inspect=edited('F-2', 'inspect', change))
                self.assertEqual(sh04(report)['inspect'], 'INDETERMINATE')
                self.assertNotIn('SH-01', {item.signal for item in report.findings})


class NotConcludedTests(unittest.TestCase):
    def test_plan_without_result(self):
        cases = {
            (2, 'PREFLIGHT', 'PreflightRefused'): 'UNAVAILABLE',
            (2, 'CONFIGURATION', 'ConfigurationError'): 'INDETERMINATE',
            (70, 'DEFECT', 'TypeError'): 'INDETERMINATE',
            (3, 'PLAN', 'AccessDenied'): 'UNAVAILABLE',
            (3, 'PLAN', 'Indeterminate'): 'INDETERMINATE',
            (3, 'PLAN', 'ValueError'): 'INDETERMINATE',
        }
        for (exit_code, kind, kind_type), expected in cases.items():
            with self.subTest(exit_code=exit_code, kind=kind, type=kind_type):
                plan = edited('H-3', 'plan', lambda d: no_plan(d, exit_code, kind, kind_type))
                report = read(observation('H-3'), plan=plan)
                self.assertEqual(sh04(report), {'plan': expected})
                self.assertIs(report.result, Result.INCONCLUSIVE)

    def test_an_integrity_error_of_the_plan_is_sh03(self):
        for kind_type in ('RecordIntegrityError', 'RecordConflict'):
            plan = edited('H-3', 'plan', lambda d: no_plan(d, 3, 'PLAN', kind_type))
            report = read(observation('H-3'), plan=plan)
            self.assertIn(('SH-03', Outcome.FAILURE, 'plan'), found(report))
            self.assertIs(report.result, Result.FAILURE)

    def test_inspect_without_result(self):
        def change(document):
            document.update(reconciliation=None, exit_code=3, outcome='NOT_CONCLUDED',
                            error={'kind': 'RECONCILE', 'type': 'ValueError', 'detail': 'x'})
        report = read(observation('H-1'), inspect=edited('H-1', 'inspect', change))
        self.assertEqual(sh04(report), {'inspect': 'INDETERMINATE'})

    def test_a_report_that_could_not_be_fetched(self):
        for status in (ReadClass.UNAVAILABLE, ReadClass.INDETERMINATE):
            base = observation('H-1')
            report = read(base, plan=replace(base.plan, report=Read(status)), inspect=Read(status))
            self.assertEqual(sh04(report), {'plan': status.value, 'inspect': status.value})


class GatesTests(unittest.TestCase):
    """The gates of the plan in slice 1, and what SL-05 changed (KI-33 amendment at 86fe0cf4). Both ids
    are kept so that every test of the base is still discovered; test_health_gates has the SL-05 rules."""

    @staticmethod
    def one_check(result, passed, exit_code):
        def change(document):
            document['gates']['checks'][0]['result'] = result
            document['gates']['passed'] = passed
            document.update(exit_code=exit_code, outcome={1: 'DECLINED', 3: 'NOT_CONCLUDED'}[exit_code])
        return edited('H-3', 'plan', change)

    def test_executable_plan_with_checks_not_concluded(self):
        # A check NOT_CONCLUDED and no FAILED: passed null, exit 3 (CL-09 §6.2, §8.2). Slice 1 listed
        # 'plan:gates'; SL-05 lists the check that did not conclude, by name (KI-33 §6).
        report = read(observation('H-3'), plan=self.one_check('NOT_CONCLUDED', None, 3))
        self.assertEqual((report.plan_status, report.gates), ('EXECUTABLE', 'NOT_CONCLUDED'))
        self.assertEqual(sh04(report), {'plan:gates:records-bucket-versioning': 'INDETERMINATE'})
        self.assertNotIn('SL-05', {item.signal for item in report.findings})
        self.assertIs(report.result, Result.INCONCLUSIVE)

    def test_executable_plan_with_checks_failed_is_visible_and_has_no_signal(self):
        # Slice 1 kept this case HEALTHY: §5.2 of 1e018a93 had no signal for a failed check, and the
        # review of slice 1 declared the gap. The name stays so the base id is still discovered; with
        # the SL-05 of the amendment the FAILED check is a signal, and the reading is a FAILURE (F-6).
        report = read(observation('H-3'), plan=self.one_check('FAILED', False, 1))
        self.assertEqual(report.gates, 'FAILED')
        self.assertIn(('SL-05', Outcome.FAILURE, 'records-bucket-versioning'), found(report))
        self.assertIs(report.result, Result.FAILURE)


class PlanSignalTests(unittest.TestCase):
    def blocked(self, reasons):
        def change(document):
            for decision in document['plan']['decisions']:
                if decision['status'] == 'BLOCKED':
                    decision['reasons'] = reasons
        return edited('F-3', 'plan', change)

    def test_fact_reasons_are_sl02(self):
        for reason in ('WATERMARK_AHEAD', 'PRODUCER_ORDER_UNDEFINED'):
            with self.subTest(reason=reason):
                report = read(observation('F-3'), plan=self.blocked([reason]))
                item = next(item for item in report.findings if item.signal == 'SL-02')
                self.assertEqual((item.outcome, item.subject, item.severity),
                                 (Outcome.FAILURE, f'{R100}:{reason}', Severity.HIGH))

    def test_decision_reasons_are_known_states(self):
        report = read(observation('F-3'), plan=self.blocked(['APPROVAL_MISSING', 'QUARANTINED']))
        self.assertNotIn('SL-02', {item.signal for item in report.findings})
        self.assertEqual([(item.reason.value, item.subject) for item in report.known],
                         [('APPROVAL_MISSING', R100), ('QUARANTINED', R100)])

    def test_reasons_without_signal(self):
        report = read(observation('F-3'), plan=self.blocked(['UNIT_HELD', 'NOT_REQUESTED']))
        self.assertNotIn('SL-02', {item.signal for item in report.findings})
        self.assertEqual(report.known, ())

    def test_ambiguous_plan(self):
        plan = edited('H-3', 'plan', lambda d: (d.update(exit_code=1, outcome='DECLINED', gates=None),
                                                d['plan'].update(status='AMBIGUOUS', release=None)))
        report = read(observation('H-3'), plan=plan)
        self.assertIn(('SL-02', Outcome.FAILURE, 'AMBIGUOUS'), found(report))

    def test_disabled_plan_is_a_known_decision(self):
        plan = edited('H-3', 'plan', lambda d: (d.update(exit_code=1, outcome='DECLINED', gates=None),
                                                d['plan'].update(status='DISABLED', release=None, decisions=[],
                                                                 units=[])))
        report = read(observation('H-3'), plan=plan)
        self.assertEqual([(item.reason.value, item.subject) for item in report.known], [('POLICY_DISABLED', 'DEV')])
        self.assertIn(('SL-03', Outcome.KNOWN, 'DEV'), found(report))
        self.assertIs(report.result, Result.HEALTHY)

    def test_unit_outside_the_scope_of_an_executable_plan_is_known(self):
        def change(document):
            unit = next(item for item in document['plan']['units'] if item['unit'] == 'python3-13')
            unit['decision'].update(status='BLOCKED', reasons=['OUTSIDE_POLICY_SCOPE'])
        report = read(observation('H-3'), plan=edited('H-3', 'plan', change))
        self.assertEqual([(item.reason.value, item.subject) for item in report.known],
                         [('OUTSIDE_POLICY_SCOPE', 'python3-13')])

    def test_only_the_newest_release_decides_a_blocked_plan(self):
        def change(document):
            decisions = document['plan']['decisions']
            older = dict(decisions[0])
            older.update(release=dict(decisions[0]['release'], release_id='r98-a1'), status='BLOCKED',
                         reasons=['WATERMARK_AHEAD'])
            for decision in decisions:
                if decision['status'] == 'BLOCKED':
                    decision['reasons'] = ['QUARANTINED']
            decisions.insert(0, older)
        report = read(observation('F-3'), plan=edited('F-3', 'plan', change))
        self.assertNotIn('SL-02', {item.signal for item in report.findings})


class InspectSignalTests(unittest.TestCase):
    def inspect(self, cls, exit_code, op_id='op-promote-r200-a1'):
        def change(document):
            operation = document['reconciliation']['operations'][0]
            operation['op_id'] = op_id
            for unit in operation['units']:
                unit['classification'] = cls
            document.update(exit_code=exit_code, outcome={0: 'DONE', 1: 'DECLINED', 3: 'NOT_CONCLUDED'}[exit_code])
        return edited('F-2', 'inspect', change)

    def test_v1_hold_is_critical(self):
        report = read(observation('F-2'), inspect=self.inspect('V1_HOLD', 3, op_id=None))
        items = {(item.outcome, item.subject, item.severity) for item in report.findings if item.signal == 'SH-02'}
        self.assertIn((Outcome.FAILURE, 'python3-13', Severity.CRITICAL), items)

    def test_conflict_needs_a_coherent_observation(self):
        coherent = read(observation('F-2'), inspect=self.inspect('CONFLICT', 3))
        self.assertIn(('SH-03', Outcome.FAILURE, f'{OP}/python3-13'), found(coherent))
        outside = read(observation('F-2'), inspect=self.inspect('CONFLICT', 3), coherent=False)
        item = next(item for item in outside.findings if item.signal == 'SH-03')
        self.assertEqual((item.outcome, item.severity, item.deadline),
                         (Outcome.INCONCLUSIVE, Severity.MEDIUM, Deadline.COHERENT_CONFIRMATION))

    def test_indeterminate_class_is_sh04(self):
        report = read(observation('F-2'), inspect=self.inspect('INDETERMINATE', 3))
        self.assertEqual(sh04(report)[f'inspect:{OP}/python3-13'], 'INDETERMINATE')

    def test_failed_class_is_an_open_hold(self):
        report = read(observation('F-2'), inspect=self.inspect('FAILED', 1))
        self.assertIn(('SH-01', Outcome.FAILURE, f'{OP}/python3-13'), found(report))

    def run_status(self, value):
        base = observation('F-2')
        return read(base, actions=replace(base.actions, run_status=value))

    def test_run_status_rules_of_sh01(self):
        started = instant(scenario('F-2')['started_at'])
        inspect_started = started + timedelta(seconds=1)
        subject = f'{OP}/python3-13'
        cases = {
            'completed before the inspect': ({OP: Read.of(RunStatus(OP, 'completed', started))}, Outcome.FAILURE),
            'completed at the inspect start': ({OP: Read.of(RunStatus(OP, 'completed', inspect_started))},
                                               Outcome.FAILURE),
            'completed after the inspect began': ({OP: Read.of(RunStatus(OP, 'completed',
                                                                         inspect_started + timedelta(seconds=1)))},
                                                  Outcome.INCONCLUSIVE),
            'in progress before': ({OP: Read.of(RunStatus(OP, 'in_progress', started))}, Outcome.IN_PROGRESS),
            'in progress after': ({OP: Read.of(RunStatus(OP, 'in_progress', inspect_started + timedelta(minutes=1)))},
                                  Outcome.IN_PROGRESS),
            'not read': ({}, Outcome.FAILURE),
        }
        for name, (value, outcome) in cases.items():
            with self.subTest(case=name):
                report = self.run_status(value)
                self.assertEqual({item.outcome for item in report.findings
                                  if item.signal == 'SH-01' and item.subject == subject}, {outcome})

    def test_a_status_that_does_not_conclude_is_sh04_and_the_hold_fails(self):
        started = instant(scenario('F-2')['started_at'])
        other = OperationId.parse('op-promote-r201-a1')
        for name, value, reading in (('unavailable', Read.unavailable(), 'UNAVAILABLE'),
                                     ('null status', Read.of(RunStatus(OP, None, started)), 'INDETERMINATE'),
                                     ('another op_id', Read.of(RunStatus(other, 'completed', started)), 'INDETERMINATE'),
                                     ('not a status', Read.of('completed'), 'INDETERMINATE'),
                                     ('absent', Read.of(None), 'INDETERMINATE')):
            with self.subTest(case=name):
                report = self.run_status({OP: value})
                self.assertEqual(sh04(report)[f'run-status:{OP}'], reading)
                self.assertIn(('SH-01', Outcome.FAILURE, f'{OP}/python3-13'), found(report))


class CoherenceTests(unittest.TestCase):
    """§6: coherence is asserted by the caller and withdrawn when a consumed write overlaps the reading."""

    def write(self, start, end):
        document = json.loads((FIXTURES / 'reports' / 'H-1.promote.json').read_bytes())
        document['provenance'].update(started_at=start, finished_at=end)
        return {OP: invoked(document)}

    def test_an_overlapping_write_withdraws_coherence(self):
        base = observation('F-3')
        report = read(with_writes(base, self.write('2026-10-19T13:30:00.500000Z', '2026-10-19T13:30:01.500000Z')))
        self.assertEqual((report.coherent_claimed, report.coherent), (True, False))
        self.assertIn(('SC-01', Outcome.INCONCLUSIVE, 'go1-26'), found(report))
        self.assertIs(report.result, Result.INCONCLUSIVE)

    def test_a_write_that_ended_before_keeps_coherence(self):
        report = read(with_writes(observation('F-3'), self.write('2026-10-19T13:00:00.000000Z',
                                                                 '2026-10-19T13:00:01.000000Z')))
        self.assertTrue(report.coherent)
        self.assertIn(('SC-01', Outcome.FAILURE, 'go1-26'), found(report))

    def test_an_unreadable_write_report_withdraws_coherence(self):
        report = read(with_writes(observation('F-3'), {OP: Invocation(0, OP, 3, Read.indeterminate())}))
        self.assertFalse(report.coherent)
        self.assertEqual(sh04(report)[f'write-report:{OP}'], 'INDETERMINATE')

    def test_a_write_report_under_another_op_id_is_refused(self):
        other = OperationId.parse('op-promote-r201-a1')
        write = self.write('2026-10-19T13:00:00.000000Z', '2026-10-19T13:00:01.000000Z')[OP]
        report = read(with_writes(observation('F-3'), {other: replace(write, op_id=other)}))
        self.assertEqual(sh04(report)[f'write-report:{other}'], 'INDETERMINATE')

    def test_a_repair_that_did_not_conclude_is_sa01(self):
        # Exit 3 by rule 1 of CL-09 §8.4: one unit INDETERMINATE. With no operation the rule 4 code is
        # 0, and that report is refused by check 2 of KI-33 §6 (the repair carries the gates of H-1).
        document = json.loads((FIXTURES / 'reports' / 'H-1.promote.json').read_bytes())
        unit = {'classification': 'INDETERMINATE', 'detail': '', 'evidence': None, 'repaired': [],
                'unconfirmed': [], 'unit': 'go1-26'}
        document.update(command='reconcile', exit_code=3, outcome='NOT_CONCLUDED', execution=None, plan=None,
                        reconciliation={'mode': 'repair', 'operation': None, 'operations': [
                            {'op_id': str(OP), 'release': None, 'units': [unit]}]})
        document['provenance']['arguments'].update(command='reconcile', mode='repair')
        report = read(with_writes(observation('H-1'), {OP: invoked(document)}))
        self.assertIn(('SA-01', Outcome.FAILURE, str(OP)), found(report))

    def test_a_plan_report_is_not_a_write_report(self):
        report = read(with_writes(observation('H-1'), {OP: invoked(report_of('H-1', 'plan'))}))
        self.assertEqual(sh04(report)[f'write-report:{OP}'], 'INDETERMINATE')


def call(document, index=0):
    return document['verifier']['calls'][index]


def not_read(pinned):
    return {'executed': None, 'pinned': pinned, 'source': 'NOT_DETERMINED'}


class SchemaTwoTests(unittest.TestCase):
    """CL-09 schema 2 dispatched by version (KI-33 §6, check 1, as amended; CL-09 §9.8 to §9.10 at 879b339f).

    A schema 2 report with a well-formed ``verifier`` section reads as the same report in schema 1: the
    section gives no signal. A section outside the form of §9.8, outside its minimal coherence with the
    report, with the channel ``NOT_PROVIDED``, null in a ``promote`` that ended 0, 1 or 3 (CL-09 L857 and §7.4,
    owner decision on #97) or 2 with ``RELEASE`` (§7.3, owner decision on #103), or with a blank ``detail`` in a
    FAILED gate (``strip()``, as ``GateResult`` and the 6c, #103) makes the report INDETERMINATE."""

    def promote(self, name):
        return json.loads((FIXTURES / 'reports' / f'{name}.promote.json').read_bytes())

    def classified(self, name, document):
        return read(with_writes(observation(name), {OP: invoked(document)}))

    def assert_read(self, name, one, two):
        report = self.classified(name, two)
        self.assertNotIn(f'write-report:{OP}', sh04(report))
        self.assertEqual(render(report), render(self.classified(name, one)))

    def assert_refused(self, name, document):
        report = self.classified(name, document)
        self.assertEqual(sh04(report)[f'write-report:{OP}'], 'INDETERMINATE')
        self.assertNotIn('SA-01', {item.signal for item in report.findings})

    def test_plan_and_inspect_read_as_in_schema_one(self):
        plan = report_of('H-3', 'plan')
        one = read(observation('H-3'), plan=planned('H-3', Read.of(body(plan))))
        two = read(observation('H-3'), plan=planned('H-3', Read.of(body(dict(plan, schema_version=2, verifier=None)))))
        self.assertIs(two.result, Result.HEALTHY)
        self.assertEqual(render(two), render(one))
        inspect = report_of('F-2', 'inspect')
        one = read(observation('F-2'), inspect=Read.of(body(inspect)))
        two = read(observation('F-2'), inspect=Read.of(body(dict(inspect, schema_version=2, verifier=None))))
        self.assertNotIn('inspect', sh04(two))
        self.assertEqual(render(two), render(one))

    def test_a_promote_reads_as_in_schema_one(self):
        cases = {
            'H-1': verified(self.promote('H-1')),
            'F-1': verified(self.promote('F-1'), failed={'python3-13': ('SCAN', 'critical finding')}),
            'F-2': verified(self.promote('F-2')),
        }
        for name, two in cases.items():
            with self.subTest(scenario=name):
                self.assert_read(name, self.promote(name), two)

    def test_the_refusal_of_the_barrier_reads_as_any_other_defect(self):
        # CL-09 §9.9, item 6: exit 70 as another exception of §8.5, so SA-01 reads it (KI-33 §5.2).
        two = refused(self.promote('H-1'))
        report = self.classified('H-1', two)
        self.assertIn(('SA-01', Outcome.FAILURE, str(OP)), found(report))
        one = dict(two, schema_version=1, error=dict(two['error'], type='RuntimeError'))
        del one['verifier']
        self.assert_read('H-1', one, two)

    def test_a_promote_without_the_evidence_channel_has_no_signal_in_this_cut(self):
        # CL-09 §9.9, item 7: exit 2 with CONFIGURATION before any port, ``verifier`` null. The report is read
        # and gives no signal; that signal is a later item of KI-33 and KI-34 (owner decision on #49, item 7).
        two = dict(self.promote('H-1'), schema_version=2, verifier=None, exit_code=2, outcome='INVALID_INVOCATION',
                   plan=None, gates=None, execution=None,
                   error={'kind': 'CONFIGURATION', 'type': 'ConfigurationError', 'detail': 'x'})
        report = self.classified('H-1', two)
        self.assertNotIn(f'write-report:{OP}', sh04(report))
        self.assertNotIn('SA-01', {item.signal for item in report.findings})

    def assert_null_refused(self, name, exit_code):
        # CL-09 L857 and §7.4 at 879b339f: a promote calls ``compose`` before ``plan_promotion``, so its exits 0, 1
        # and 3 come after the composition, where the section is an object (owner decision on #97).
        one = self.promote(name)
        self.assertEqual((one['command'], one['exit_code']), ('promote', exit_code))
        self.assert_read(name, one, verified(one))
        self.assert_refused(name, dict(one, schema_version=2, verifier=None))

    def test_a_promote_that_ended_0_without_its_section_is_refused(self):
        self.assert_null_refused('H-1', 0)

    def test_a_promote_that_ended_1_without_its_section_is_refused(self):
        self.assert_null_refused('F-1', 1)

    def test_a_promote_that_ended_3_without_its_section_is_refused(self):
        self.assert_null_refused('F-2', 3)

    def test_a_promote_whose_plan_did_not_conclude_without_its_section_is_refused(self):
        # CL-09 §7.4: exit 3 with PLAN comes from ``plan_promotion``, after ``compose``, with no plan and no call.
        one = self.promote('H-1')
        no_plan(one, 3, 'PLAN', 'PortError')
        one.update(execution=None)
        self.assert_read('H-1', one, dict(one, schema_version=2, verifier={'calls': [], 'channel': 'PROVIDED'}))
        self.assert_refused('H-1', dict(one, schema_version=2, verifier=None))

    def test_plan_and_inspect_of_every_scenario_read_a_null_section(self):
        # The rule binds only the promote: ``plan`` and ``reconcile`` never call ``verify`` (CL-09 L857), at any exit.
        for name in SCENARIO_NAMES:
            plan, inspect = report_of(name, 'plan'), report_of(name, 'inspect')
            with self.subTest(scenario=name, part='plan', exit_code=plan['exit_code']):
                one = read(observation(name), plan=planned(name, Read.of(body(plan))))
                two = read(observation(name), plan=planned(name, Read.of(body(dict(plan, schema_version=2,
                                                                                     verifier=None)))))
                self.assertEqual(render(two), render(one))
            with self.subTest(scenario=name, part='inspect', exit_code=inspect['exit_code']):
                one = read(observation(name), inspect=Read.of(body(inspect)))
                two = read(observation(name), inspect=Read.of(body(dict(inspect, schema_version=2, verifier=None))))
                self.assertEqual(render(two), render(one))

    def test_a_promote_that_ended_2_with_release_without_its_section_is_refused(self):
        # CL-09 §7.3 (L570): the release is resolved after the composition, so a promote that ended 2 with RELEASE
        # (§8.5, L657) has its section as an object (L857); null there is refused (owner decision on #103).
        for name in ('H-1', 'F-1', 'F-2'):
            with self.subTest(scenario=name):
                one = self.promote(name)
                no_plan(one, 2, 'RELEASE', None)
                one.update(execution=None)
                self.assert_read(name, one, dict(one, schema_version=2, verifier={'calls': [], 'channel': 'PROVIDED'}))
                self.assert_refused(name, dict(one, schema_version=2, verifier=None))

    def test_a_null_section_before_the_composition_or_at_70_reads_as_before(self):
        # Declared limit: a promote that ended 2 before the composition existed (CONFIGURATION or PREFLIGHT, before
        # step 8 of §4.2) has a null section (L857), and a 70 may come before or after the composition (§8.5); the
        # exit alone does not say which. Their null section is read as before. (Was ..._outside_exits_0_1_and_3_...)
        configuration = self.promote('H-1')
        no_plan(configuration, 2, 'CONFIGURATION', 'ConfigurationError')
        configuration.update(execution=None)
        preflight = self.promote('H-1')
        no_plan(preflight, 2, 'PREFLIGHT', 'PreflightRefused')
        preflight.update(execution=None, preflight=dict(preflight['preflight'], result='MISMATCH'))
        after = refused(self.promote('H-1'))
        after.update(verifier=None, error=dict(after['error'], type='RuntimeError'))
        before = self.promote('H-1')
        no_plan(before, 70, 'DEFECT', 'RuntimeError')
        before.update(execution=None, configuration=None, preflight=None)
        for case, two in {'2 with CONFIGURATION': configuration, '2 with PREFLIGHT': preflight,
                          '70 after the composition': after, '70 before the composition': before}.items():
            with self.subTest(case=case):
                two = dict(two, schema_version=2, verifier=None)
                one = {key: value for key, value in two.items() if key != 'verifier'}
                self.assert_read('H-1', dict(one, schema_version=1), two)

    def test_a_failed_gate_with_a_blank_detail_is_refused(self):
        # GateResult requires non-blank text in FAILED (lifecycle.model._text: ``strip() != ''``), as the 6c does
        # (owner decision on #103). The rule is str.strip(), so a Unicode space is blank too.
        blanks = {'empty': '', 'a space': ' ', 'a tab': '\t', 'a newline': '\n', 'a mix': ' \t\r\n\x0b\x0c ',
                  'a no-break space': '\xa0', 'an ideographic space': '\u3000'}
        for gate in ('TRUST', 'SCAN'):
            for name, blank in blanks.items():
                with self.subTest(gate=gate, detail=name):
                    self.assert_refused('F-1', verified(self.promote('F-1'), failed={'python3-13': (gate, blank)}))

    def test_a_failed_gate_with_text_reads_as_before(self):
        for gate in ('TRUST', 'SCAN'):
            for detail in ('critical finding', '  critical finding\n', '\xa0x\xa0', '.'):
                with self.subTest(gate=gate, detail=detail):
                    two = verified(self.promote('F-1'), failed={'python3-13': (gate, detail)})
                    self.assert_read('F-1', self.promote('F-1'), two)

    def test_a_passed_gate_with_any_detail_is_refused_as_before(self):
        # Only FAILED carries a detail; a PASSED gate with text, blank or empty, is refused before and after #103.
        for detail in ('ok', ' ', ''):
            with self.subTest(detail=repr(detail)):
                two = verified(self.promote('F-1'))
                call(two)['gates'][0].update(detail=detail)
                self.assert_refused('F-1', two)

    def test_not_provided_is_indeterminate(self):
        # CL-09 §9.9, item 7: only the injected stand-in has no channel, and the absence of evidence is never
        # success (owner decision on #49, item 7).
        for calls in ('one per image', 'none'):
            with self.subTest(calls=calls):
                two = verified(self.promote('H-1'), channel='NOT_PROVIDED')
                if calls == 'none':
                    two['verifier']['calls'] = []
                self.assert_refused('H-1', two)

    def test_every_form_of_section_9_8_is_read(self):
        def last(document, result, gates=None, **values):
            # The third call ends the verification, as an exception of ``verify`` does (CL-09 §9.8).
            document['verifier']['calls'] = document['verifier']['calls'][:3]
            call(document, 2).update(result=result, gates=[] if gates is None else gates, evidence=evidence(**values))

        def unread(cause):
            return lambda d: last(d, 'INDETERMINATE', cause=cause, cosign=not_read('2.4.1'),
                                  trivy=not_read('0.58.0'), database=UNREAD)

        failed = [{'detail': 'image not found', 'gate': 'TRUST', 'status': 'FAILED'},
                  {'detail': 'image not found', 'gate': 'SCAN', 'status': 'FAILED'}]
        scan_failed = [{'detail': None, 'gate': 'TRUST', 'status': 'PASSED'},
                       {'detail': 'critical finding', 'gate': 'SCAN', 'status': 'FAILED'}]
        cases = {
            'gates in the order SCAN, TRUST': lambda d: call(d)['gates'].reverse(),  # §9.9, item 8
            'no call': lambda d: d['verifier'].update(calls=[]),
            'the same image twice': lambda d: call(d, 1).update(image=dict(call(d)['image'])),
            **{f'INDETERMINATE, {cause}': unread(cause) for cause in (
                'INFRASTRUCTURE', 'TOOL_ABSENT', 'DB_UNIDENTIFIED', 'OUTPUT_UNREADABLE')},
            'a tool not read and its pin unknown': lambda d: last(d, 'INDETERMINATE', cause='TOOL_ABSENT',
                                                                  cosign=not_read(None)),
            'a tool read and different from its pin': lambda d: last(
                d, 'INDETERMINATE', cause='TOOL_VERSION_DIFFERS',
                trivy={'executed': '0.59.0', 'pinned': '0.58.0', 'source': 'RUNNING_TOOL'}),
            'the base not determined, SCAN FAILED': lambda d: last(d, 'FAILED', scan_failed, database=UNREAD),
            'the base not determined, a date read': lambda d: last(
                d, 'FAILED', scan_failed, database=dict(UNREAD, downloaded_at='2026-10-19T11:00:00.000000Z')),
            'the base digest read': lambda d: call(d)['evidence']['vulnerability_db'].update(
                digest='sha256:' + '0' * 64),
            'the image absent: two FAILED and nothing run': lambda d: last(
                d, 'FAILED', failed, cosign=not_read('2.4.1'), trivy=not_read('0.58.0'), database=UNREAD),
            **{f'{result}, no gates': lambda d, result=result: last(
                d, result, cosign=not_read('2.4.1'), trivy=not_read('0.58.0'), database=UNREAD)
               for result in ('ACCESS_DENIED', 'STOPPED', 'DEFECT')},
        }
        for name, change in cases.items():
            with self.subTest(case=name):
                two = verified(self.promote('F-2'))
                change(two)
                self.assert_read('F-2', self.promote('F-2'), two)

    def test_the_calls_are_not_bound_to_the_execution_or_to_the_gates(self):
        # Declared limit (owner decision on #49, item 7): the form only. Whether each call agrees with the units
        # of ``execution`` and whether the evidence sustains each gate (C-6 (a) and (b)) are the barrier's,
        # CL-09 §9.9, item 5. Here H-1 promoted every unit, and the third call says FAILED.
        two = verified(self.promote('H-1'), failed={'python3-13': ('TRUST', 'TRUST refused.')})
        call(two, 3).update(evidence=evidence(cosign=not_read('2.4.1')))
        self.assert_read('H-1', self.promote('H-1'), two)

    def test_x16_the_scan_counts_of_the_evidence_are_optional_and_closed(self):
        # CL-14 §9.5: reports written before the counts (no key) and after (null or the counts) read the same;
        # a malformed section is refused, never read as absent.
        severities = dict.fromkeys(('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN', 'OTHER'), 0)
        classes = dict.fromkeys(('ANUNCIADA_INSTALAVEL', 'ANUNCIADA_NAO_INSTALAVEL', 'ANUNCIADA_SEM_PROVA',
                                 'SEM_CORRECAO', 'EXCECAO_VIGENTE'), 0)
        good = {'classes': dict(classes, SEM_CORRECAO=2), 'secrets': 0, 'severities': dict(severities, LOW=2)}
        for name, scan in (('absent', None), ('null', 'null'), ('counts', good)):
            with self.subTest(accepted=name):
                two = verified(self.promote('H-1'))
                if scan == 'null':
                    call(two)['evidence']['scan'] = None
                elif scan is not None:
                    call(two)['evidence']['scan'] = scan
                self.assert_read('H-1', self.promote('H-1'), two)
        bad = {
            'a count as a text': dict(good, secrets='0'),
            'a count as a boolean': dict(good, secrets=True),
            'a negative count': dict(good, classes=dict(classes, SEM_CORRECAO=-1)),
            'a boolean count in a class': dict(good, classes=dict(classes, SEM_CORRECAO=True)),
            'a text count in a severity': dict(good, severities=dict(severities, LOW='2')),
            'a class missing': dict(good, classes={k: v for k, v in classes.items() if k != 'SEM_CORRECAO'}),
            'a class of another name': dict(good, classes=dict(classes, NOVA=0)),
            'a severity missing': dict(good, severities={k: v for k, v in severities.items() if k != 'LOW'}),
            'a key more': dict(good, findings=[]),
            'a key less': {key: value for key, value in good.items() if key != 'secrets'},
            'a list': [],
        }
        for name, scan in bad.items():
            with self.subTest(refused=name):
                two = verified(self.promote('H-1'))
                call(two)['evidence']['scan'] = scan
                self.assert_refused('H-1', two)

    def test_x16_the_evidence_with_a_scan_stays_closed_to_other_keys(self):
        # A valid ``scan`` beside an unknown key of the evidence itself is refused: the closed key set of the
        # evidence must not grow with whatever the report carries (the keys outside ``scan``, not inside it).
        severities = dict.fromkeys(('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN', 'OTHER'), 0)
        classes = dict.fromkeys(('ANUNCIADA_INSTALAVEL', 'ANUNCIADA_NAO_INSTALAVEL', 'ANUNCIADA_SEM_PROVA',
                                 'SEM_CORRECAO', 'EXCECAO_VIGENTE'), 0)
        good = {'classes': classes, 'secrets': 0, 'severities': severities}
        for name, scan in (('counts', good), ('null', None)):
            for key, extra in (('findings', []), ('note', 'x'), ('scans', good)):
                with self.subTest(scan=name, extra=key):
                    two = verified(self.promote('H-1'))
                    call(two)['evidence']['scan'] = scan
                    call(two)['evidence'][key] = extra
                    self.assert_refused('H-1', two)

    def test_malformed_verifier_sections(self):
        def gates(document, *items):
            call(document)['gates'] = [dict(item) for item in items]

        trust = {'detail': None, 'gate': 'TRUST', 'status': 'PASSED'}
        scan = {'detail': None, 'gate': 'SCAN', 'status': 'PASSED'}
        cases = {
            'section not an object': lambda d: d.update(verifier=[]),
            'section without calls': lambda d: d['verifier'].pop('calls'),
            'section with another key': lambda d: d['verifier'].update(order='x'),
            'unknown channel': lambda d: d['verifier'].update(channel='ABSENT'),
            'unknown channel without evidence': lambda d: (d['verifier'].update(channel='ABSENT'),
                                                           [item.update(evidence=None)
                                                            for item in d['verifier']['calls']]),
            'channel in lower case': lambda d: d['verifier'].update(channel='provided'),
            'channel null': lambda d: d['verifier'].update(channel=None),
            'calls not a list': lambda d: d['verifier'].update(calls={}),
            'call not an object': lambda d: d['verifier']['calls'].append('x'),
            'call without image': lambda d: call(d).pop('image'),
            'call with another key': lambda d: call(d).update(attempt=1),
            'sequence from zero': lambda d: [item.update(sequence=item['sequence'] - 1)
                                             for item in d['verifier']['calls']],
            'sequence out of order': lambda d: (call(d).update(sequence=2), call(d, 1).update(sequence=1)),
            'sequence boolean': lambda d: call(d).update(sequence=True),
            'sequence as text': lambda d: call(d).update(sequence='1'),
            'call of HOM': lambda d: call(d).update(environment='HOM'),
            'call of another operation': lambda d: call(d).update(op_id='op-promote-r201-a1'),
            'image without build tag': lambda d: call(d)['image'].pop('build_tag'),
            'image as a repository URI': lambda d: call(d).update(
                image='registry/image-base-go1-26@sha256:' + 'a' * 64),
            'image outside the catalog': lambda d: call(d)['image'].update(artifact='nodejs'),
            'image digest malformed': lambda d: call(d)['image'].update(digest='sha256:xyz'),
            'image build tag malformed': lambda d: call(d)['image'].update(build_tag='latest'),
            'unknown result': lambda d: call(d).update(result='ERROR'),
            'unknown result without gates': lambda d: call(d).update(result='ERROR', gates=[]),
            'result in lower case': lambda d: call(d).update(result='passed'),
            'PASSED with TRUST only': lambda d: gates(d, trust),
            'PASSED with TRUST twice': lambda d: gates(d, trust, trust),
            'PASSED with a third gate': lambda d: gates(d, trust, scan, scan),
            'PASSED with no gate': lambda d: gates(d),
            'unknown gate': lambda d: gates(d, trust, dict(scan, gate='SIGN')),
            'unknown gate status': lambda d: gates(d, trust, dict(scan, status='SKIPPED')),
            'gate without detail': lambda d: call(d)['gates'][0].pop('detail'),
            'PASSED gate with a detail': lambda d: gates(d, dict(trust, detail='ok'), scan),
            'FAILED gate without detail': lambda d: (gates(d, dict(trust, status='FAILED'), scan),
                                                     call(d).update(result='FAILED')),
            'FAILED gate with an empty detail': lambda d: (gates(d, dict(trust, status='FAILED', detail=''), scan),
                                                           call(d).update(result='FAILED')),
            'PASSED with a FAILED gate': lambda d: gates(d, dict(trust, status='FAILED', detail='x'), scan),
            'FAILED with both gates PASSED': lambda d: call(d).update(result='FAILED'),
            'DEFECT with gates': lambda d: call(d).update(result='DEFECT'),
            'INDETERMINATE with gates': lambda d: call(d).update(
                result='INDETERMINATE', evidence=evidence(cause='INFRASTRUCTURE')),
            'evidence null with PROVIDED': lambda d: call(d).update(evidence=None),
            'evidence without trivy': lambda d: call(d)['evidence'].pop('trivy'),
            'evidence with another tool': lambda d: call(d)['evidence'].update(grype=dict(TRIVY)),
            'a cause with PASSED': lambda d: call(d)['evidence'].update(cause='INFRASTRUCTURE'),
            'INDETERMINATE without a cause': lambda d: call(d).update(result='INDETERMINATE', gates=[]),
            'unknown cause': lambda d: call(d).update(result='INDETERMINATE', gates=[],
                                                      evidence=evidence(cause='TIMEOUT')),
            'unknown tool source': lambda d: call(d)['evidence']['cosign'].update(source='CONFIGURATION'),
            'tool without its pin key': lambda d: call(d)['evidence']['cosign'].pop('pinned'),
            'a tool read without the version': lambda d: call(d)['evidence']['cosign'].update(executed=None),
            'a tool read without the pin': lambda d: call(d)['evidence']['cosign'].update(pinned=None),
            'a tool read with neither version': lambda d: call(d)['evidence']['cosign'].update(executed=None,
                                                                                               pinned=None),
            'a tool not read with a version': lambda d: call(d)['evidence']['cosign'].update(source='NOT_DETERMINED'),
            'a version with a space': lambda d: call(d)['evidence']['cosign'].update(executed='2.4 1', pinned='2.4 1'),
            'a version of 65 characters': lambda d: call(d)['evidence']['trivy'].update(executed='9' * 65,
                                                                                        pinned='9' * 65),
            'a version as a number': lambda d: call(d)['evidence']['trivy'].update(executed=2, pinned=2),
            'read and different from the pin, PASSED': lambda d: call(d)['evidence']['cosign'].update(executed='2.4.2'),
            'read and different from the pin, another cause': lambda d: call(d).update(
                result='INDETERMINATE', gates=[], evidence=evidence(
                    cause='INFRASTRUCTURE', cosign={'executed': '2.4.2', 'pinned': '2.4.1', 'source': 'RUNNING_TOOL'})),
            'unknown base source': lambda d: call(d)['evidence']['vulnerability_db'].update(source='CACHE'),
            'unknown base source without version': lambda d: call(d)['evidence']['vulnerability_db'].update(
                source='CACHE', version=None),
            'base version with a space': lambda d: call(d)['evidence']['vulnerability_db'].update(version='v 2'),
            'base without digest key': lambda d: call(d)['evidence']['vulnerability_db'].pop('digest'),
            'base read without the version': lambda d: call(d)['evidence']['vulnerability_db'].update(version=None),
            'base not determined with a version': lambda d: call(d)['evidence']['vulnerability_db'].update(
                source='NOT_DETERMINED'),
            'base instant without microseconds': lambda d: call(d)['evidence']['vulnerability_db'].update(
                updated_at='2026-10-19T08:00:00Z'),
            'base instant in nanoseconds': lambda d: call(d)['evidence']['vulnerability_db'].update(
                updated_at='2026-10-19T08:00:00.000000000Z'),
            'base instant impossible': lambda d: call(d)['evidence']['vulnerability_db'].update(
                downloaded_at='2026-13-45T08:00:00.000000Z'),
            'base instant as a number': lambda d: call(d)['evidence']['vulnerability_db'].update(downloaded_at=0),
            'base digest empty': lambda d: call(d)['evidence']['vulnerability_db'].update(digest=''),
            'base digest as a number': lambda d: call(d)['evidence']['vulnerability_db'].update(digest=1),
        }
        for name, change in cases.items():
            with self.subTest(case=name):
                two = verified(self.promote('H-1'))
                change(two)
                self.assert_refused('H-1', two)

    def test_refused_if_and_only_if_the_report_is_the_refusal_of_the_barrier(self):
        def last_passed(document):
            first, second = document['verifier']['calls']
            document['verifier']['calls'] = [dict(second, sequence=1),
                                             dict(first, sequence=2)]

        def barrier_error(document):
            document.update(exit_code=70, outcome='DEFECT', execution=None,
                            error={'kind': 'DEFECT', 'type': 'VerifierEvidenceError', 'detail': 'C-6'})

        h1 = self.promote('H-1')
        cases = {
            'another exception': lambda d: d['error'].update(type='RuntimeError'),
            'with an execution': lambda d: d.update(execution=h1['execution']),
            'the refused call not last': last_passed,
            'no call': lambda d: d['verifier'].update(calls=[]),
            'the refused call with gates': lambda d: call(d, 1).update(gates=call(verified(h1), 1)['gates']),
            'a call with evidence': lambda d: call(d).update(evidence=evidence()),
            'the barrier exception with PROVIDED': lambda d: (d.update(verified(h1)), barrier_error(d)),
            'the barrier exception without a section': lambda d: d.update(verifier=None),
        }
        for name, change in cases.items():
            with self.subTest(case=name):
                two = refused(self.promote('H-1'))
                change(two)
                self.assert_refused('H-1', two)


class CatalogEdgeTests(unittest.TestCase):
    def catalog(self, name='H-1', **changes):
        base = observation(name)
        return read(base, catalog=replace(base.catalog, **changes))

    def test_values_bound_to_another_artifact_or_environment(self):
        base = observation('H-1').catalog
        state = base.states['go1-26'].value
        cases = {
            'state of another artifact': dict(states=dict(base.states, **{'go1-26-dev': Read.of(state)})),
            'state of HOM': dict(states=dict(base.states, **{'go1-26': Read.of(replace(state, environment=Environment.HOM))})),
            'stable of HOM': dict(stable=dict(base.stable, **{'go1-26': Read.of(StableObservation(
                Environment.HOM, 'go1-26', base.stable['go1-26'].value.digest))})),
            'stable of another artifact': dict(stable=dict(base.stable, **{'go1-26-dev': base.stable['go1-26']})),
            'not a state': dict(states=dict(base.states, **{'go1-26': Read.of('state')})),
        }
        for name, change in cases.items():
            with self.subTest(case=name):
                report = self.catalog(**change)
                self.assertIn('INDETERMINATE', sh04(report).values())
                self.assertIs(report.result, Result.INCONCLUSIVE)

    def test_history_bound_to_another_unit(self):
        base = observation('H-1').catalog
        report = self.catalog(histories={**base.histories, PY13: base.histories[GO]})
        self.assertEqual(sh04(report)['receipts:python3-13'], 'INDETERMINATE')

    def test_integrity_errors(self):
        base = observation('H-1').catalog
        state = self.catalog(states=dict(base.states, **{'go1-26': Read.conflict()}))
        self.assertIn(('SH-03', Outcome.FAILURE, 'state:go1-26'), found(state))
        stable = self.catalog(stable=dict(base.stable, **{'go1-26': Read.conflict()}))
        self.assertIn(('SC-03', Outcome.FAILURE, 'stable:go1-26'), found(stable))
        self.assertEqual(dict(stable.catalog)['go1-26'], 'ARCHIVED')
        history = self.catalog(histories={**base.histories, GO: Read.conflict()})
        self.assertIn(('SH-03', Outcome.FAILURE, 'receipts:go1-26'), found(history))
        for report in (state, stable, history):
            self.assertIs(report.result, Result.FAILURE)

    def test_a_state_without_release_behind_a_promoted_receipt_is_a_regression(self):
        base = observation('H-1').catalog
        state = replace(base.states['go1-26'].value, current=None, digest=None)
        stable = Read.of(StableObservation(Environment.DEV, 'go1-26', None))
        report = self.catalog(states=dict(base.states, **{'go1-26': Read.of(state)}),
                              stable=dict(base.stable, **{'go1-26': stable}))
        self.assertIn(('SH-05', Outcome.FAILURE, 'go1-26'), found(report))

    def test_receipts_of_another_producer_cannot_be_ordered(self):
        base = observation('H-1').catalog
        receipt = base.histories[GO].value[0]
        other = ReleaseRef(ProducerIdentity('factory/v2', 101, 10), receipt.release.release_id)
        foreign = TerminalReceipt(GO, OperationId.parse('op-promote-r201-a1'), Environment.DEV, other,
                                  TerminalStatus.PROMOTED, receipt.completed_at, receipt.digests)
        report = self.catalog(histories={**base.histories, GO: Read.of((receipt, foreign))})
        self.assertEqual(sh04(report)['order:go1-26'], 'INDETERMINATE')

    def test_an_artifact_without_class_is_a_defect_of_the_reading(self):
        base = observation('H-1').catalog
        states = {key: value for key, value in base.states.items() if key != 'python3-13'}
        report = self.catalog(states=states)
        self.assertEqual(dict(report.catalog)['python3-13'], 'MISSING')
        self.assertIn(('SC-04', Outcome.INCONCLUSIVE, 'python3-13'), found(report))
        self.assertIs(report.result, Result.INCONCLUSIVE)
        self.assertEqual(report.events, (), 'SC-04 is informational: visible, never an alert')

    def test_a_reading_outside_the_catalog_is_refused(self):
        base = observation('H-1').catalog
        with self.assertRaises(ValueError):
            CatalogReading((GO,), base.states, {}, {})


class PrecedenceTests(unittest.TestCase):
    """§6: a failure proven by valid readings prevails over an incomplete reading, and the report
    lists both. Each signal reads only what it compares (§5.2): SC-03 the stable; SC-01 the state
    and the stable; SH-05 the state and the receipts; SC-02 the state with the stable or the
    receipts. No incomplete reading becomes a failure by itself. (Review F1 on 173df04.)"""

    INCOMPLETE = {'unavailable': Read.unavailable(), 'indeterminate': Read.indeterminate(), 'missing': None}

    def catalog(self, name='H-1', states=None, stable=None, histories=None):
        base = observation(name)
        catalog = base.catalog

        def merged(current, changes):
            result = dict(current)
            for key, value in (changes or {}).items():
                if value is None:
                    result.pop(key, None)
                else:
                    result[key] = value
            return result
        return read(base, catalog=replace(catalog, states=merged(catalog.states, states),
                                          stable=merged(catalog.stable, stable),
                                          histories=merged(catalog.histories, histories)))

    def event_of(self, report, signal, subject):
        return next(item for item in report.events if item.signal == signal and item.subject == subject)

    def test_an_archived_stable_prevails_over_the_state_reading(self):
        control = self.catalog(stable={'go1-26': Read.conflict()})
        self.assertIs(control.result, Result.FAILURE)
        self.assertNotIn('state:go1-26', sh04(control))
        for kind, state in self.INCOMPLETE.items():
            with self.subTest(state=kind):
                report = self.catalog(states={'go1-26': state}, stable={'go1-26': Read.conflict()})
                self.assertIs(report.result, Result.FAILURE)
                self.assertIn(('SC-03', Outcome.FAILURE, 'stable:go1-26'), found(report))
                event = self.event_of(report, 'SC-03', 'stable:go1-26')
                self.assertEqual((event.severity, event.deadline), (Severity.CRITICAL, Deadline.IMMEDIATE))
                self.assertEqual(dict(report.catalog)['go1-26'], 'ARCHIVED')
                if state is None:
                    item = next(item for item in report.findings if item.signal == 'SC-04' and item.subject == 'go1-26')
                    self.assertEqual((item.outcome, dict(item.detail)), (Outcome.INCONCLUSIVE,
                                                                         {'reading': 'missing', 'missing': 'state'}))
                else:
                    self.assertEqual(sh04(report)['state:go1-26'], state.status.value)

    def test_an_archived_stable_needs_no_coherent_observation(self):
        base = observation('H-1')
        report = read(base, coherent=False, catalog=replace(base.catalog, states=dict(
            base.catalog.states, **{'go1-26': Read.unavailable()}), stable=dict(base.catalog.stable, **{
                'go1-26': Read.conflict()})))
        self.assertIn(('SC-03', Outcome.FAILURE, 'stable:go1-26'), found(report))
        self.assertIs(report.result, Result.FAILURE)

    def test_a_divergence_does_not_need_the_receipts(self):
        diverged = Read.of(StableObservation(Environment.DEV, 'go1-26', 'sha256:' + 'f' * 64))
        control = self.catalog(stable={'go1-26': diverged})
        self.assertIn(('SC-01', Outcome.FAILURE, 'go1-26'), found(control))
        for kind, history in (('unavailable', Read.unavailable()), ('indeterminate', Read.indeterminate()),
                              ('missing', None)):
            with self.subTest(receipts=kind):
                report = self.catalog(stable={'go1-26': diverged}, histories={GO: history})
                self.assertIs(report.result, Result.FAILURE)
                self.assertIn(('SC-01', Outcome.FAILURE, 'go1-26'), found(report))
                event = self.event_of(report, 'SC-01', 'go1-26')
                self.assertEqual((event.severity, event.deadline), (Severity.CRITICAL, Deadline.IMMEDIATE))
                self.assertEqual(dict(report.catalog)['go1-26'], 'DIVERGED')
                self.assertEqual(sh04(report)['receipts:go1-26'],
                                 'INDETERMINATE' if history is None else history.status.value)

    def test_a_regression_does_not_need_the_stable(self):
        control = self.catalog('F-4')
        self.assertIn(('SH-05', Outcome.FAILURE, 'go1-26'), found(control))
        for kind, stable in (('unavailable', Read.unavailable()), ('indeterminate', Read.indeterminate()),
                             ('missing', None), ('archived', Read.conflict())):
            with self.subTest(stable=kind):
                report = self.catalog('F-4', stable={'go1-26': stable})
                self.assertIs(report.result, Result.FAILURE)
                self.assertIn(('SH-05', Outcome.FAILURE, 'go1-26'), found(report))
                self.assertEqual(dict(report.catalog)['go1-26'], 'ARCHIVED' if kind == 'archived' else 'REGRESSION')
                if kind == 'archived':
                    self.assertIn(('SC-03', Outcome.FAILURE, 'stable:go1-26'), found(report))
                elif stable is not None:
                    self.assertEqual(sh04(report)['stable:go1-26'], stable.status.value)

    def test_an_absent_state_is_contradicted_by_either_reading(self):
        control = self.catalog('F-5')
        item = next(item for item in control.findings if item.signal == 'SC-02')
        self.assertEqual((item.subject, dict(item.detail)), ('go1-26', {'stable': True, 'promoted_receipt': True}))
        by_receipt = self.catalog('F-5', stable={'go1-26': Read.unavailable()})
        by_stable = self.catalog('F-5', histories={GO: Read.unavailable()})
        for report, detail in ((by_receipt, {'stable': 'UNAVAILABLE', 'promoted_receipt': True}),
                               (by_stable, {'stable': True, 'promoted_receipt': 'UNAVAILABLE'})):
            with self.subTest(detail=detail):
                item = next(item for item in report.findings if item.signal == 'SC-02')
                self.assertEqual((item.outcome, item.subject, dict(item.detail)), (Outcome.FAILURE, 'go1-26', detail))
                self.assertEqual(dict(report.catalog)['go1-26'], 'ABSENT_CONTRADICTORY')
                self.assertIs(report.result, Result.FAILURE)
        neither = self.catalog('F-5', stable={'go1-26': Read.unavailable()}, histories={GO: Read.unavailable()})
        self.assertNotIn('SC-02', {item.signal for item in neither.findings})
        self.assertEqual(dict(neither.catalog)['go1-26'], 'UNAVAILABLE')

    def test_a_state_conflict_prevails_over_a_missing_stable(self):
        report = self.catalog(states={'go1-26': Read.conflict()}, stable={'go1-26': None})
        self.assertIn(('SH-03', Outcome.FAILURE, 'state:go1-26'), found(report))
        self.assertIn(('SC-04', Outcome.INCONCLUSIVE, 'go1-26'), found(report))
        self.assertEqual(dict(report.catalog)['go1-26'], 'CONFLICT')
        self.assertIs(report.result, Result.FAILURE)

    def test_a_divergence_and_a_regression_are_both_reported(self):
        base = observation('F-4').catalog
        stable = {name: Read.of(StableObservation(Environment.DEV, name, 'sha256:' + 'e' * 64))
                  for name in ('go1-26', 'go1-26-dev')}
        report = self.catalog('F-4', stable=stable)
        for name in ('go1-26', 'go1-26-dev'):
            self.assertIn(('SC-01', Outcome.FAILURE, name), found(report))
            self.assertIn(('SH-05', Outcome.FAILURE, name), found(report))
            self.assertEqual(dict(report.catalog)[name], 'DIVERGED')
        self.assertEqual(base.states['go1-26'].value.held, False)

    def test_no_incomplete_reading_is_a_failure_by_itself(self):
        base = observation('H-1').catalog
        cases = [('state', name) for name in base.states] + [('stable', name) for name in base.stable]
        cases += [('histories', unit) for unit in base.histories]
        for part, key in cases:
            for kind, value in self.INCOMPLETE.items():
                with self.subTest(part=part, key=str(key), kind=kind):
                    report = self.catalog(**{'states' if part == 'state' else part: {key: value}})
                    self.assertIs(report.result, Result.INCONCLUSIVE)
                    self.assertNotIn(Outcome.FAILURE, {item.outcome for item in report.findings})
                    listed = sh04(report)
                    if part == 'histories':
                        self.assertIn(f'receipts:{key}', listed)
                    elif value is None:
                        self.assertIn(('SC-04', Outcome.INCONCLUSIVE, key), found(report))
                    else:
                        self.assertEqual(listed[f'{part}:{key}'], value.status.value)


class AgeTests(unittest.TestCase):
    """SL-01 (D-KI33-7 (b)): the age since the end of the soak, visible and never an alert (§8)."""

    def age(self, name='H-5', **changes):
        base = observation(name)
        return read(base, catalog=replace(base.catalog, **changes))

    def test_the_age_follows_the_current_policy(self):
        # KI-33 §8: eligible for 240 h with soak 0; the policy moves to a soak of 24 h: 216 h.
        policy = observation('H-5').catalog.policy.value
        report = self.age(policy=Read.of(replace(policy, soak=timedelta(hours=24))))
        item = next(item for item in report.findings if item.signal == 'SL-01')
        self.assertEqual(dict(item.detail)['age_seconds'], 216 * 3600)
        self.assertIs(report.result, Result.HEALTHY)
        self.assertEqual(report.events, ())

    def test_readings_that_do_not_give_the_age(self):
        base = observation('H-5').catalog
        approval, policy = base.approval.value, base.policy.value
        other = ReleaseRef(approval.release.producer, ReleaseId.parse('r101-a1'))
        cases = {
            'approval not read': (dict(approval=None), 'approval', 'INDETERMINATE'),
            'approval unavailable': (dict(approval=Read.unavailable()), 'approval', 'UNAVAILABLE'),
            'approval absent': (dict(approval=Read.of(None)), 'approval', 'INDETERMINATE'),
            'approval of another release': (dict(approval=Read.of(replace(approval, release=other))), 'approval',
                                            'INDETERMINATE'),
            'approval of HOM': (dict(approval=Read.of(replace(approval, environment=Environment.HOM))), 'approval',
                                'INDETERMINATE'),
            'policy not read': (dict(policy=None), 'policy', 'INDETERMINATE'),
            'policy indeterminate': (dict(policy=Read.indeterminate()), 'policy', 'INDETERMINATE'),
            'policy disabled': (dict(policy=Read.of(replace(policy, enabled=False))), 'approval', 'INDETERMINATE'),
            'policy of HOM': (dict(policy=Read.of(PromotionPolicy(Environment.HOM, True, policy.units,
                                                                  timedelta(hours=6)))), 'policy', 'INDETERMINATE'),
            'soak not ended': (dict(policy=Read.of(replace(policy, soak=timedelta(hours=241)))), 'approval',
                               'INDETERMINATE'),
        }
        for name, (change, subject, reading) in cases.items():
            with self.subTest(case=name):
                report = self.age(**change)
                self.assertEqual(sh04(report).get(subject), reading)
                self.assertNotIn('SL-01', {item.signal for item in report.findings})
                self.assertIs(report.result, Result.INCONCLUSIVE)


class ActionsTests(unittest.TestCase):
    def actions(self, name='H-1', **changes):
        base = observation(name)
        return read(base, actions=replace(base.actions, **changes))

    def artifacts(self, *entries):
        return {OP: Listing((Page(tuple(entries), len(entries), False),))}

    def test_completed_run_without_report_is_sa02(self):
        report = self.actions(artifacts=self.artifacts(ArtifactEntry(7, 'logs', False)))
        self.assertIn(('SA-02', Outcome.FAILURE, str(OP)), found(report))
        self.assertIs(report.result, Result.FAILURE)

    def test_expired_report_is_the_retention_input_not_sa02(self):
        report = self.actions(artifacts=self.artifacts(ArtifactEntry(1, 'operation-report', True)))
        self.assertIn(('SD-03', Outcome.NOT_APPLICABLE, str(OP)), found(report))
        self.assertNotIn('SA-02', {item.signal for item in report.findings})
        self.assertIs(report.result, Result.HEALTHY)

    def runs(self, *items):
        return Listing((Page(tuple(items), len(items), False),), True)

    def test_stopped_write_runs_are_sa05(self):
        for conclusion in ('cancelled', 'timed_out'):
            with self.subTest(conclusion=conclusion):
                report = self.actions(runs=self.runs(WorkflowRun(OP, 'completed', conclusion)))
                self.assertIn(('SA-05', Outcome.FAILURE, str(OP)), found(report))

    def test_a_run_without_status_is_sh04(self):
        report = self.actions(runs=self.runs(WorkflowRun(OP, None, None)))
        self.assertEqual(sh04(report)[f'actions:run:{OP}'], 'INDETERMINATE')

    def test_a_running_write_needs_no_report_yet(self):
        report = self.actions(runs=self.runs(WorkflowRun(OP, 'in_progress', None)), artifacts={})
        self.assertIs(report.result, Result.HEALTHY)

    def workflows(self, state):
        return Listing((Page((WorkflowState('.github/workflows/promote-dev.yml', state),), 1, False),))

    def test_disabled_workflows_are_sa04(self):
        for state in ('disabled_manually', 'disabled_inactivity', 'disabled_fork'):
            with self.subTest(state=state):
                report = self.actions(workflows=self.workflows(state))
                self.assertIn(('SA-04', Outcome.FAILURE, '.github/workflows/promote-dev.yml'), found(report))

    def test_other_workflow_states(self):
        self.assertIs(self.actions(workflows=self.workflows('deleted')).result, Result.HEALTHY)
        report = self.actions(workflows=self.workflows('paused'))
        self.assertEqual(sh04(report)['actions:workflow:.github/workflows/promote-dev.yml'], 'INDETERMINATE')

    def test_listings_of_another_type_are_indeterminate(self):
        wrong = Listing((Page((ArtifactEntry(1, 'x', False),), 1, False),))
        self.assertEqual(sh04(self.actions(runs=wrong))['actions:runs'], 'INDETERMINATE')
        self.assertEqual(sh04(self.actions(workflows=wrong))['actions:workflows'], 'INDETERMINATE')


class EventTests(unittest.TestCase):
    def shifted(self, name, delta):
        base = observation(name)
        def move(item):
            reading = item.report if isinstance(item, Invocation) else item
            document = json.loads(reading.value)
            for key in ('started_at', 'finished_at'):
                document['provenance'][key] = (instant(document['provenance'][key]) + delta).strftime(
                    '%Y-%m-%dT%H:%M:%S.%fZ')
            moved = Read.of(body(document))
            return replace(item, report=moved) if isinstance(item, Invocation) else moved
        return replace(base, started_at=base.started_at + delta, finished_at=base.finished_at + delta,
                       plan=move(base.plan), inspect=move(base.inspect))

    def test_one_event_per_signal_subject_and_day(self):
        same = classify(contract(), self.shifted('F-3', timedelta(hours=2)))
        other = classify(contract(), self.shifted('F-3', timedelta(days=1)))
        first = classify(contract(), observation('F-3'))
        self.assertEqual([event.event_id for event in same.events], [event.event_id for event in first.events])
        self.assertTrue(set(event.event_id for event in other.events).isdisjoint(
            event.event_id for event in first.events))

    def test_inconclusive_events_take_the_sh04_severity(self):
        report = classify(contract(), observation('I-6'))
        for event in report.events:
            self.assertEqual((event.outcome, event.severity, event.deadline),
                             (Outcome.INCONCLUSIVE, Severity.MEDIUM, Deadline.COHERENT_CONFIRMATION))
        reading = classify(contract(), observation('I-1'))
        for event in reading.events:
            self.assertEqual((event.signal, event.severity, event.deadline), ('SH-04', Severity.MEDIUM,
                                                                              Deadline.REVIEW_CYCLE))

    def test_known_states_and_visible_signals_are_never_events(self):
        for name in ('H-4.em-quarentena', 'H-4', 'I-3.com-status'):
            self.assertEqual(classify(contract(), observation(name)).events, ())


class ConfirmationTests(unittest.TestCase):
    def setUp(self):
        self.healthy = classify(contract(), observation('H-1'))
        self.failure = classify(contract(), observation('F-3'))
        self.inconclusive = classify(contract(), observation('I-1'))

    def test_identical_read_back_confirms(self):
        confirmation = confirm_written(self.healthy, Read.of(render(self.healthy)))
        self.assertEqual((confirmation.written, confirmation.result), (Written.CONFIRMED, Result.HEALTHY))
        self.assertEqual(confirmation.report_sha256, hashlib.sha256(render(self.healthy)).hexdigest())

    def test_a_report_not_written_or_not_read_back_is_never_healthy(self):
        written = render(self.healthy)
        for name, read_back in (('different byte', Read.of(written[:-1] + b' ')),
                                ('text, not bytes', Read.of(written.decode('ascii'))),
                                ('absent', Read.of(None)), ('unavailable', Read.unavailable()),
                                ('indeterminate', Read.indeterminate())):
            with self.subTest(case=name):
                confirmation = confirm_written(self.healthy, read_back)
                self.assertEqual((confirmation.written, confirmation.result),
                                 (Written.INDETERMINATE, Result.INCONCLUSIVE))

    def test_a_known_failure_prevails(self):
        self.assertIs(confirm_written(self.failure, Read.unavailable()).result, Result.FAILURE)
        self.assertIs(confirm_written(self.inconclusive, Read.unavailable()).result, Result.INCONCLUSIVE)


class SecretTests(unittest.TestCase):
    PLANTED = ('arn:aws:sts::210987654321:assumed-role/planted-role/planted-session',
               'AKIAPLANTEDEXAMPLE01', 'ghp_plantedtoken0123456789', 'https://planted.example/x?X-Amz-Signature=1')

    def test_no_text_of_a_reading_reaches_the_health_report(self):
        arn, key, token, url = self.PLANTED
        plan = edited('I-2', 'plan', lambda d: (d['error'].update(detail=f'{arn} {key}'),
                                                d['provenance'].update(caller_arn=arn, operator=token)))
        inspect = edited('F-2', 'inspect', lambda d: d['reconciliation']['operations'][0]['units'][0].update(
            detail=f'{arn} {url}'))
        promote = json.loads((FIXTURES / 'reports' / 'F-2.promote.json').read_bytes())
        for unit in promote['execution']['units']:
            unit['reasons'] = [token, url]
        promote['preflight']['observed'].update(arn=arn, user_id=key)
        promote['configuration'].update(role_arn=arn)
        base = observation('F-2')
        state = base.catalog.states['python3-13'].value
        held = replace(state, hold=replace(state.hold, detail=f'{arn} {token}'))
        catalog = replace(base.catalog, states=dict(base.catalog.states, **{'python3-13': Read.of(held)}))
        for observation_ in (replace(base, inspect=inspect, writes={OP: invoked(promote)}, catalog=catalog),
                             replace(observation('I-2'), plan=plan)):
            text = render(classify(contract(), observation_)).decode('ascii')
            for secret in self.PLANTED:
                self.assertNotIn(secret, text)
            for fragment in ('arn:', 'AKIA', 'ghp_', '://', 'planted'):
                self.assertNotIn(fragment, text)

    def test_no_free_text_is_copied_even_without_a_credential_shape(self):
        # The withheld form of §11.1 covers only the shapes of credential_shape. The free texts of a
        # reading never reach the report at all, so a text without those shapes is checked apart.
        marker = 'syntheticfreetextmarker'
        plan = edited('I-2', 'plan', lambda d: (d['error'].update(detail=marker),
                                                d['provenance'].update(operator=marker)))
        inspect = edited('F-2', 'inspect', lambda d: d['reconciliation']['operations'][0]['units'][0].update(
            detail=marker))
        promote = json.loads((FIXTURES / 'reports' / 'F-2.promote.json').read_bytes())
        for unit in promote['execution']['units']:
            unit['reasons'] = [marker]
        base = observation('F-2')
        state = base.catalog.states['python3-13'].value
        held = replace(state, hold=replace(state.hold, detail=marker))
        catalog = replace(base.catalog, states=dict(base.catalog.states, **{'python3-13': Read.of(held)}))
        for observation_ in (replace(base, inspect=inspect, writes={OP: invoked(promote)}, catalog=catalog),
                             replace(observation('I-2'), plan=plan)):
            self.assertNotIn(marker, render(classify(contract(), observation_)).decode('ascii'))


class IdentifierDisclosureTests(unittest.TestCase):
    """§11.1 for the identifiers that reach the report (review F3 on 173df04). A workflow path, a
    run status and the repository of a release pass their character patterns with a token prefix.
    The finding stays, and its subject or detail is withheld: ``withheld:sha256:`` and the SHA-256
    of the text. Synthetic markers only; none is a credential."""

    PATHS = ('ghp_SYNTHETICMARKER0123', 'github_pat_SYNTHETICMARKER', 'AKIASYNTHETICMARKER1',
             'x-amz-synthetic-marker', 'gho_SYNTHETICMARKER', 'ghs_SYNTHETICMARKER')
    STATUSES = ('ghs_syntheticmarker', 'ghu_syntheticmarker', 'github_pat_syntheticmarker')

    @staticmethod
    def withheld(text):
        return 'withheld:sha256:' + hashlib.sha256(text.encode('utf-8')).hexdigest()

    def assert_never_copied(self, report, *markers):
        text = render(report).decode('ascii')
        for marker in markers:
            self.assertNotIn(marker, text)
        strings, pending = [], [json.loads(text)]
        while pending:
            item = pending.pop()
            if isinstance(item, dict):
                pending.extend(item.keys())
                pending.extend(item.values())
            elif isinstance(item, list):
                pending.extend(item)
            elif isinstance(item, str):
                strings.append(item)
        self.assertEqual([item for item in strings if credential_shape(item)], [])

    def workflows(self, *states):
        return Listing((Page(tuple(WorkflowState(path, state) for path, state in states), len(states), False),))

    def with_workflows(self, *states):
        base = observation('H-1')
        return read(base, actions=replace(base.actions, workflows=self.workflows(*states)))

    def test_a_disabled_workflow_with_a_token_shape_still_fails_without_its_path(self):
        for marker in self.PATHS:
            path = f'.github/workflows/{marker}.yml'
            with self.subTest(marker=marker):
                report = self.with_workflows((path, 'disabled_manually'))
                self.assertIn(('SA-04', Outcome.FAILURE, self.withheld(path)), found(report))
                self.assertIs(report.result, Result.FAILURE)
                event = next(item for item in report.events if item.signal == 'SA-04')
                self.assertEqual(event.subject, self.withheld(path))
                self.assert_never_copied(report, marker, path)

    def test_an_unknown_state_of_such_a_workflow_is_withheld_too(self):
        path = '.github/workflows/ghp_SYNTHETICMARKER0123.yml'
        report = self.with_workflows((path, 'paused'))
        self.assertEqual(sh04(report)[self.withheld(f'actions:workflow:{path}')], 'INDETERMINATE')
        self.assert_never_copied(report, 'ghp_SYNTHETICMARKER0123')

    def test_a_withheld_subject_is_stable_and_distinct(self):
        first, second = (f'.github/workflows/{marker}.yml' for marker in self.PATHS[:2])
        one = self.with_workflows((first, 'disabled_manually'), (second, 'disabled_fork'))
        again = self.with_workflows((first, 'disabled_manually'), (second, 'disabled_fork'))
        ids = [item.event_id for item in one.events if item.signal == 'SA-04']
        self.assertEqual(len(set(ids)), 2)
        self.assertEqual(ids, [item.event_id for item in again.events if item.signal == 'SA-04'])

    def test_a_run_status_with_a_token_shape_is_withheld_in_the_hold(self):
        base = observation('I-3.com-status')
        (op_id, current), = base.actions.run_status.items()
        for status in self.STATUSES:
            with self.subTest(status=status):
                run_status = {op_id: Read.of(replace(current.value, status=status))}
                report = read(base, actions=replace(base.actions, run_status=run_status))
                item = next(item for item in report.findings if item.signal == 'SH-01')
                self.assertEqual((item.outcome, dict(item.detail)['run']), (Outcome.FAILURE, self.withheld(status)))
                self.assert_never_copied(report, status)

    def test_a_release_repository_with_a_token_shape_is_withheld(self):
        marker = 'factory/ghp_SYNTHETICMARKER0123'

        def change(document):
            for decision in document['plan']['decisions']:
                if decision['status'] == 'BLOCKED':
                    decision['reasons'] = ['STABLE_DIVERGED', 'QUARANTINED']
            pending = [document['plan']]
            while pending:
                item = pending.pop()
                for key, value in list(item.items() if isinstance(item, dict) else enumerate(item)):
                    if key == 'repository' and value == 'factory/v1':
                        item[key] = marker
                    elif isinstance(value, (dict, list)):
                        pending.append(value)
        report = read(observation('F-3'), plan=edited('F-3', 'plan', change))
        ref = f'{marker}@r100-a1'
        self.assertIn(('SL-02', Outcome.FAILURE, self.withheld(f'{ref}:STABLE_DIVERGED')), found(report))
        self.assertIn(('SL-03', Outcome.KNOWN, self.withheld(ref)), found(report))
        self.assertEqual([(item.reason.value, item.subject) for item in report.known],
                         [('QUARANTINED', self.withheld(ref))])
        self.assert_never_copied(report, 'ghp_SYNTHETICMARKER0123')

    def test_readable_identifiers_stay_as_they_are(self):
        path = '.github/workflows/promote-dev.yml'
        report = self.with_workflows((path, 'disabled_manually'))
        self.assertIn(('SA-04', Outcome.FAILURE, path), found(report))
        base = observation('I-3.com-status')
        (op_id, current), = base.actions.run_status.items()
        held = read(base, actions=replace(base.actions, run_status={op_id: Read.of(replace(current.value,
                                                                                          status='completed'))}))
        self.assertEqual(dict(next(item for item in held.findings if item.signal == 'SH-01').detail)['run'], 'completed')
        blocked = read(observation('F-3'))
        self.assertIn(('SL-02', Outcome.FAILURE, f'{R100}:STABLE_DIVERGED'), found(blocked))

    def test_no_scenario_report_holds_a_credential_shape(self):
        for name in SCENARIO_NAMES:
            with self.subTest(scenario=name):
                self.assert_never_copied(classify(contract(), observation(name)))

    def test_refused_values_are_not_repeated_in_diagnostics(self):
        marker = 'ghp_SYNTHETICMARKER0123'
        for build in (lambda: WorkflowState(f'.github/workflows/{marker} x.yml', 'active'),
                      lambda: WorkflowState('.github/workflows/promote-dev.yml', marker),
                      lambda: RunStatus(OP, marker, instant('2026-10-19T12:00:00.000000Z'))):
            with self.assertRaises(ValueError) as caught:
                build()
            self.assertNotIn(marker, str(caught.exception))


class ObservationTests(unittest.TestCase):
    def test_observation_fields_are_checked(self):
        base = observation('H-1')
        for change in (dict(started_at=base.finished_at + timedelta(seconds=1)),
                       dict(started_at=base.started_at.replace(tzinfo=None)),
                       dict(coherent=1), dict(plan=b'report'), dict(catalog={}), dict(writes={'op': Read.of(b'')})):
            with self.subTest(change=sorted(change)), self.assertRaises((TypeError, ValueError)):
                replace(base, **change)

    def test_a_destination_outside_the_contract_is_refused(self):
        with self.assertRaises(ValueError):
            classify(contract(), replace(observation('H-1'), environment=Environment.HOM))

    def test_typed_values_check_their_fields(self):
        for build in (lambda: WorkflowRun('op-promote-r1-a1', 'completed', None),
                      lambda: WorkflowRun(OP, 'Completed!', None),
                      lambda: RunStatus(OP, 'completed', instant('2026-10-19T12:00:00.000000Z').replace(tzinfo=None)),
                      lambda: ArtifactEntry(0, 'x', False), lambda: ArtifactEntry(1, '', False),
                      lambda: WorkflowState('a b', 'active'), lambda: WorkflowState('x.yml', None)):
            with self.assertRaises((TypeError, ValueError)):
                build()

    def test_states_of_the_scenarios_are_artifact_states(self):
        self.assertIsInstance(observation('H-1').catalog.states['go1-26'].value, ArtifactState)
        self.assertIsInstance(observation('H-1'), Observation)


if __name__ == '__main__':
    unittest.main()
