"""The scenarios of KI-33 §7.1 as tests (KI-34 slice 1): three states per destination and signals.

Each scenario reads its fixture: CL-09 §9 reports and injected readings, generated once from the
real use cases of the base over the KI-06 arrangement. Each test checks the ``plan`` and
``inspect`` columns of the §7.1 table against the reports, then the result and the signals of the
classification. The alerting and visible findings are compared exactly; the findings that every
reading carries (SA-03, SM-01, SD-01 to SD-03 and the SC-04 summary) are checked once, apart.
"""
from dataclasses import fields, replace
import copy
import json
import unittest

from distroless_factory.adapters.health_classification import (
    ActionsReading, CatalogReading, Observation, Read, Result, classify, render,
)
from distroless_factory.adapters.health_contract import Deadline, Destination, Outcome, Severity
from tests.unit.adapters.test_health_fixtures import FIXTURES, SCENARIO_NAMES, contract, observation, scenario

OP = 'op-promote-r200-a1'
R100, R101 = 'factory/v1@r100-a1', 'factory/v1@r101-a1'
FIXED = {'SA-03', 'SM-01', 'SD-01', 'SD-02', 'SD-03'}
F, I, V, P = Outcome.FAILURE, Outcome.INCONCLUSIVE, Outcome.VISIBLE, Outcome.IN_PROGRESS
# (plan status, plan exit, inspect exit) of the §7.1 table; None: no plan.
TABLE = {
    'H-1': ('NOTHING_TO_DO', 0, 0), 'H-2': ('NOTHING_TO_DO', 0, 0), 'H-3': ('EXECUTABLE', 0, 0),
    'F-1': ('EXECUTABLE', 0, 0), 'F-2': ('EXECUTABLE', 0, 3), 'F-3': ('BLOCKED', 1, 0), 'F-4': ('EXECUTABLE', 0, 0),
    'F-5': ('BLOCKED', 1, 0), 'I-1': (None, 3, 3), 'I-2': (None, 3, 0), 'I-3.com-status': ('EXECUTABLE', 0, 3),
    'I-3.sem-status': ('EXECUTABLE', 0, 3), 'H-4': ('EXECUTABLE', 0, 0), 'H-5': ('EXECUTABLE', 0, 0),
    'I-4': ('EXECUTABLE', 0, 0), 'I-5': ('EXECUTABLE', 0, 0), 'I-6': ('BLOCKED', 1, 0),
}
# The secrets the reports and readings carry and the health report must never repeat (§11.1).
SECRETS = ('123456789012', 'arn:', 'example-operator', 'AROA', 'github-r9000', 'example-records', '/checkout',
           'config_sha256', 'caller_arn', '://')


def signals(report):
    return {(item.signal, item.outcome, item.subject) for item in report.findings
            if item.signal not in FIXED and not (item.signal == 'SC-04' and item.outcome is V)}


def finding(report, signal, subject):
    return next(item for item in report.findings if item.signal == signal and item.subject == subject)


class ScenarioTests(unittest.TestCase):
    def setUp(self):
        self.contract = contract()

    def read(self, name, **changes):
        return classify(self.contract, observation(name, **changes))

    def check(self, name, result, expected):
        report = self.read(name)
        if name in TABLE:
            status, plan_exit, inspect_exit = TABLE[name]
            value = scenario(name)
            exits = [json.loads((FIXTURES / value[key]['report']).read_bytes())['exit_code'] for key in ('plan', 'inspect')]
            self.assertEqual(exits, [plan_exit, inspect_exit], 'the plan and inspect columns of §7.1')
            self.assertEqual(report.plan_status, status)
        self.assertIs(report.result, result)
        self.assertEqual(signals(report), expected)
        return report

    def test_h1_healthy_after_a_promotion(self):
        self.check('H-1', Result.HEALTHY, set())

    def test_h2_healthy_ten_days_later(self):
        # A V1-like stable_age proxy would alarm here (241 h); the reading does not read it (§8).
        self.check('H-2', Result.HEALTHY, set())

    def test_h3_eligible_release_shows_its_age_without_alerting(self):
        report = self.check('H-3', Result.HEALTHY, {('SL-01', V, R101)})
        self.assertEqual(dict(finding(report, 'SL-01', R101).detail)['age_seconds'], 7 * 3600)
        self.assertEqual(report.events, ())

    def test_f1_local_refusal_only_from_the_promote_report(self):
        report = self.check('F-1', Result.FAILURE, {('SL-04', F, f'{OP}/python3-13'), ('SL-01', V, R100)})
        self.assertIs(finding(report, 'SL-04', f'{OP}/python3-13').severity, Severity.MEDIUM)
        # §7.2 item 2: the same reading without the promote report is HEALTHY (CL-05A §8 L286).
        self.check('F-1.sem-relatorio', Result.HEALTHY, {('SL-01', V, R100)})

    def test_f2_open_hold_of_an_ended_run(self):
        # SH-01 of the table; SA-01 also fires, because the reading consumes the promote report,
        # which ended with exit 3 (§5.2).
        report = self.check('F-2', Result.FAILURE, {('SA-01', F, OP), ('SH-01', F, f'{OP}/python3-13'),
                                                    ('SL-01', V, R100)})
        self.assertEqual(dict(finding(report, 'SH-01', f'{OP}/python3-13').detail)['class'], 'PROMOTED_INCOMPLETE')
        self.assertEqual(dict(report.catalog)['python3-13'], 'HELD')

    def test_f3_stable_rewritten_by_a_foreign_writer(self):
        report = self.check('F-3', Result.FAILURE, {('SL-02', F, f'{R100}:STABLE_DIVERGED'), ('SC-01', F, 'go1-26')})
        for signal, subject in (('SC-01', 'go1-26'), ('SL-02', f'{R100}:STABLE_DIVERGED')):
            self.assertIs(finding(report, signal, subject).severity, Severity.CRITICAL)
            self.assertIs(finding(report, signal, subject).deadline, Deadline.IMMEDIATE)

    def test_f4_coherent_regression_seen_only_by_sh05(self):
        # §7.2 item 1: plan and inspect exit 0; only the newest PROMOTED receipt shows the regression.
        report = self.check('F-4', Result.FAILURE, {('SH-05', F, 'go1-26'), ('SH-05', F, 'go1-26-dev'),
                                                    ('SL-01', V, R100)})
        self.assertEqual(dict(finding(report, 'SH-05', 'go1-26').detail),
                         {'receipt_release': 'r100-a1', 'state_release': 'r99-a1'})

    def test_f5_deleted_state_with_a_promoted_receipt(self):
        report = self.check('F-5', Result.FAILURE, {('SL-02', F, f'{R100}:STABLE_DIVERGED'), ('SC-02', F, 'go1-26')})
        self.assertEqual(dict(report.catalog)['go1-26'], 'ABSENT_CONTRADICTORY')

    def test_i1_state_read_indeterminate(self):
        report = self.check('I-1', Result.INCONCLUSIVE, {('SH-04', I, 'plan'), ('SH-04', I, 'inspect:python3-14'),
                                                         ('SH-04', I, 'state:python3-14')})
        self.assertEqual({dict(item.detail)['reading'] for item in report.findings if item.signal == 'SH-04'},
                         {'INDETERMINATE'})

    def test_i2_stable_unavailable_while_inspect_exits_zero(self):
        # §7.2 item 3: inspect exits 0; only the plan and the catalog show the missing read.
        report = self.check('I-2', Result.INCONCLUSIVE, {('SH-04', I, 'plan'), ('SH-04', I, 'stable:go1-26-dev')})
        self.assertEqual({dict(item.detail)['reading'] for item in report.findings if item.signal == 'SH-04'},
                         {'UNAVAILABLE'})
        self.assertEqual(dict(report.catalog)['go1-26-dev'], 'UNAVAILABLE')

    def test_i3_open_hold_during_the_write_needs_the_run_status(self):
        self.check('I-3.com-status', Result.HEALTHY, {('SH-01', P, f'{OP}/python3-13'), ('SL-01', V, R100)})
        self.check('I-3.sem-status', Result.FAILURE, {('SH-01', F, f'{OP}/python3-13'), ('SL-01', V, R100)})

    def test_h4_and_h5_give_the_same_reading_for_different_waits(self):
        # §7.2 item 7 and §8: 240 h since the end of the soak in both; the eligible wait was 0 h in H-4.
        h4 = self.check('H-4', Result.HEALTHY, {('SL-01', V, R100)})
        h5 = self.check('H-5', Result.HEALTHY, {('SL-01', V, R100)})
        self.assertEqual(dict(finding(h4, 'SL-01', R100).detail)['age_seconds'], 240 * 3600)
        self.assertEqual((h4.result, h4.findings, h4.catalog, h4.events), (h5.result, h5.findings, h5.catalog, h5.events))

    def test_h4_quarantine_is_a_known_state_with_owner_and_motive(self):
        report = self.check('H-4.em-quarentena', Result.HEALTHY, {('SL-03', Outcome.KNOWN, R100)})
        self.assertEqual([(item.reason.value, item.subject, item.owner) for item in report.known],
                         [('QUARANTINED', R100, 'TomasAlric')])
        self.assertTrue(report.known[0].motive)
        self.assertEqual(report.events, ())

    def test_i4_legitimate_promotion_between_state_and_stable(self):
        # The §7.1 row lists SC-01 to confirm. The receipts of go1-26 were also read after the
        # promotion, so the state (r99) precedes the newest PROMOTED receipt (r100): the SH-05
        # criterion of §5.2 holds as well, and outside the serialization it is to confirm too.
        # SH-05 compares the state with the receipts only, so SC-01 no longer hides it (§6, F1).
        report = self.check('I-4', Result.INCONCLUSIVE, {('SC-01', I, 'go1-26'), ('SH-05', I, 'go1-26'),
                                                         ('SL-01', V, R100)})
        for signal in ('SC-01', 'SH-05'):
            item = finding(report, signal, 'go1-26')
            self.assertEqual((item.severity, item.deadline), (Severity.MEDIUM, Deadline.COHERENT_CONFIRMATION))
        self.check('I-4.confirmacao', Result.HEALTHY, set())

    def test_i5_legitimate_promotion_between_stable_and_receipts(self):
        self.check('I-5', Result.INCONCLUSIVE, {('SH-05', I, 'go1-26'), ('SL-01', V, R100)})
        self.check('I-5.confirmacao', Result.HEALTHY, set())

    def test_i6_foreign_rewrite_read_outside_then_confirmed(self):
        self.check('I-6', Result.INCONCLUSIVE, {('SL-02', I, f'{R100}:STABLE_DIVERGED'), ('SC-01', I, 'go1-26')})
        report = self.check('I-6.confirmacao', Result.FAILURE, {('SL-02', F, f'{R100}:STABLE_DIVERGED'),
                                                                ('SC-01', F, 'go1-26')})
        self.assertIs(finding(report, 'SC-01', 'go1-26').severity, Severity.CRITICAL)

    def test_every_scenario_has_a_test(self):
        tested = set(TABLE) | {'F-1.sem-relatorio', 'H-4.em-quarentena', 'I-4.confirmacao', 'I-5.confirmacao',
                               'I-6.confirmacao'}
        self.assertEqual(tested, set(SCENARIO_NAMES))


class EveryReadingTests(unittest.TestCase):
    def setUp(self):
        self.contract = contract()
        self.reports = {name: classify(self.contract, observation(name)) for name in SCENARIO_NAMES}

    def test_fixed_findings_of_this_slice(self):
        for name, report in self.reports.items():
            with self.subTest(scenario=name):
                fixed = {(item.signal, item.outcome) for item in report.findings if item.signal in FIXED
                         and item.subject == 'DEV'}
                self.assertEqual(fixed, {('SA-03', Outcome.NOT_APPLICABLE), ('SM-01', Outcome.EXTERNAL),
                                         ('SD-01', Outcome.NOT_APPLICABLE), ('SD-02', Outcome.NOT_APPLICABLE),
                                         ('SD-03', Outcome.NOT_APPLICABLE)})

    def test_every_artifact_of_the_catalog_has_a_class(self):
        # SC-04: 24 artifacts, none without class.
        for name, report in self.reports.items():
            with self.subTest(scenario=name):
                self.assertEqual(len(report.catalog), 24)
                self.assertNotIn('MISSING', dict(report.catalog).values())
                summary = next(item for item in report.findings if item.signal == 'SC-04' and item.subject == 'DEV')
                self.assertEqual(sum(count for _, count in summary.detail), 24)

    def test_known_states_are_sl03_findings_and_never_events(self):
        report = self.reports['H-4.em-quarentena']
        item = next(item for item in report.findings if item.signal == 'SL-03')
        self.assertEqual((item.outcome, item.severity, item.deadline, dict(item.detail)),
                         (Outcome.KNOWN, Severity.INFORMATIONAL, Deadline.NONE_BY_DATE, {'reason': 'QUARANTINED'}))
        self.assertEqual(report.events, ())

    def test_events_carry_owner_destination_and_a_stable_id(self):
        for name, report in self.reports.items():
            alerts = [item for item in report.findings if item.outcome in (F, I)
                      and item.severity is not Severity.INFORMATIONAL]
            with self.subTest(scenario=name):
                self.assertEqual(len(report.events), len({(item.signal, item.subject) for item in alerts}))
                for event in report.events:
                    self.assertEqual(event.owner, 'TomasAlric')
                    self.assertEqual(event.destination,
                                     Destination('github-issue', 'alric-corp/alric-containers-image-base-v2'))
                    self.assertEqual(event.date, report.started_at.date())
        again = classify(self.contract, observation('F-3'))
        self.assertEqual([event.event_id for event in again.events],
                         [event.event_id for event in self.reports['F-3'].events])

    def test_healthy_only_where_the_table_says_so(self):
        self.assertEqual({name for name, report in self.reports.items() if report.result is Result.HEALTHY},
                         {'H-1', 'H-2', 'H-3', 'F-1.sem-relatorio', 'I-3.com-status', 'H-4.em-quarentena', 'H-4',
                          'H-5', 'I-4.confirmacao', 'I-5.confirmacao'})

    def test_the_health_report_carries_no_credential_arn_or_url(self):
        # The reports carry an account, role and session ARN, a caller ARN and paths (§11.1).
        for name, report in self.reports.items():
            text = render(report).decode('ascii')
            with self.subTest(scenario=name):
                for secret in SECRETS:
                    self.assertNotIn(secret, text)

    def test_the_classification_does_not_change_its_inputs(self):
        for name in SCENARIO_NAMES:
            value = observation(name)
            before = copy.deepcopy(value)
            classify(self.contract, value)
            with self.subTest(scenario=name):
                self.assertEqual(value, before)

    def test_the_same_scenario_renders_the_same_bytes(self):
        for name in SCENARIO_NAMES:
            with self.subTest(scenario=name):
                self.assertEqual(render(classify(self.contract, observation(name))), render(self.reports[name]))


class StableAgeTests(unittest.TestCase):
    """§8: the age of stable is not read, and alone it never gives HEALTHY."""

    def test_no_input_carries_a_stable_age(self):
        names = {item.name for kind in (Observation, CatalogReading, ActionsReading) for item in fields(kind)}
        self.assertFalse({name for name in names if 'age' in name}, names)

    def test_an_old_stable_is_healthy_and_a_fresh_rewrite_fails(self):
        # H-2: stable unchanged for 241 h, HEALTHY. F-3: stable rewritten 30 minutes ago, FAILURE.
        self.assertIs(classify(contract(), observation('H-2')).result, Result.HEALTHY)
        self.assertIs(classify(contract(), observation('F-3')).result, Result.FAILURE)

    def test_without_concluded_readings_there_is_no_healthy(self):
        # Every reading of H-1 left out in turn: never HEALTHY, even with the same stable.
        base = observation('H-1')
        cases = [replace(base, plan=replace(base.plan, report=Read.indeterminate())),
                 replace(base, inspect=Read.unavailable()),
                 replace(base, catalog=replace(base.catalog, states={})),
                 replace(base, catalog=replace(base.catalog, stable={})),
                 replace(base, catalog=replace(base.catalog, histories={})),
                 replace(base, actions=replace(base.actions, runs=Read.unavailable())),
                 replace(base, actions=replace(base.actions, workflows=Read.indeterminate())),
                 replace(base, actions=replace(base.actions, artifacts={}))]
        for case in cases:
            with self.subTest(case=case):
                self.assertIs(classify(contract(), case).result, Result.INCONCLUSIVE)


class AlternativeCTests(unittest.TestCase):
    """D-KI33-5 (c): without AWS, SH-05 and SC-01 to SC-04 show as [ND] (KI-33 §10)."""

    def read(self, name):
        return classify(contract(), replace(observation(name), catalog=None))

    def test_catalog_signals_are_not_available(self):
        report = self.read('H-1')
        self.assertFalse(report.catalog_read)
        self.assertEqual({item.signal for item in report.findings if item.outcome is Outcome.NOT_AVAILABLE},
                         {'SH-05', 'SC-01', 'SC-02', 'SC-03', 'SC-04'})
        self.assertEqual(report.catalog, ())

    def test_the_age_needs_the_ports_and_is_not_available(self):
        # D-KI33-7 (b) reads approval and policy by the ports, which (c) does not have.
        report = self.read('H-3')
        self.assertIn(('SL-01', Outcome.NOT_AVAILABLE, R101), {(i.signal, i.outcome, i.subject) for i in report.findings})

    def test_the_plan_still_sees_a_divergence_that_blocks_it(self):
        self.assertIs(self.read('F-3').result, Result.FAILURE)

    def test_alternative_c_loses_the_coherent_regression_of_f4(self):
        # The loss KI-33 §10 declares for (c): with plan and inspect at 0, nothing sees SH-05.
        report = self.read('F-4')
        self.assertIs(report.result, Result.HEALTHY)
        self.assertIn(('SH-05', Outcome.NOT_AVAILABLE, 'DEV'), {(i.signal, i.outcome, i.subject) for i in report.findings})


if __name__ == '__main__':
    unittest.main()
