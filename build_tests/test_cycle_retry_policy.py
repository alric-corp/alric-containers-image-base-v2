"""Cycle retry policy (#235): classification, decisions, limits, idempotency and unit isolation.

Everything is synthetic and offline: values, op_ids and states are invented here. Nothing reads or
writes a service. The interrupted-execution proofs run a tiny harness defined in this file over the
pure functions and an in-memory destination; the real wiring is a later item.
"""
import importlib.util
from pathlib import Path
import unittest

_SCRIPT = Path(__file__).resolve().parents[1] / 'pipeline/scripts/cycle_retry_policy.py'
spec = importlib.util.spec_from_file_location('cycle_retry_policy', _SCRIPT)
rp = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rp)

LIMITS = rp.RetryLimits(max_attempts=3, max_duration_seconds=600, backoff_base_seconds=10,
                        backoff_max_seconds=60, max_active_units=2)
T0 = 1000.0


def fail(code, effect=rp.EFFECT_NONE):
    return rp.Outcome(False, False, rp.Failure(code, effect))


def state(attempts=1, held=False):
    return rp.AttemptState(attempts, T0, held)


class LimitsTest(unittest.TestCase):
    def test_defaults_are_valid(self):
        self.assertEqual(rp.DEFAULT_LIMITS.max_active_units, 1)

    def test_each_bad_value_is_refused(self):
        bad = [dict(max_attempts=0), dict(max_attempts=True), dict(max_attempts=1.5),
               dict(max_attempts=rp.MAX_ATTEMPTS_CEILING + 1),
               dict(max_duration_seconds=rp.MAX_DURATION_CEILING + 1), dict(max_duration_seconds=0),
               dict(backoff_base_seconds=0), dict(backoff_base_seconds=100, backoff_max_seconds=99),
               dict(max_active_units=0), dict(max_active_units=rp.MAX_ACTIVE_UNITS_CEILING + 1),
               dict(max_active_units='2')]
        for kwargs in bad:
            with self.subTest(kwargs), self.assertRaises(ValueError):
                rp.RetryLimits(**kwargs)

    def test_ceilings_themselves_are_accepted(self):
        rp.RetryLimits(max_attempts=rp.MAX_ATTEMPTS_CEILING, max_duration_seconds=rp.MAX_DURATION_CEILING,
                       max_active_units=rp.MAX_ACTIVE_UNITS_CEILING)

    def test_backoff_doubles_and_caps(self):
        self.assertEqual([rp.backoff_seconds(LIMITS, n) for n in (1, 2, 3, 4, 5, 1000)],
                         [10, 20, 40, 60, 60, 60])
        for bad in (0, -1, True, 1.0):
            with self.assertRaises(ValueError):
                rp.backoff_seconds(LIMITS, bad)


class ClassifyTest(unittest.TestCase):
    def test_table(self):
        cases = [(('THROTTLED', rp.EFFECT_NONE), rp.TRANSIENT),
                 (('THROTTLED', rp.EFFECT_UNKNOWN), rp.REMEDIABLE),
                 (('TIMEOUT', rp.EFFECT_PARTIAL), rp.REMEDIABLE),
                 (('STALE_PLAN', rp.EFFECT_NONE), rp.REMEDIABLE),
                 (('ACCESS_DENIED', rp.EFFECT_NONE), rp.PERMANENT),
                 (('ACCESS_DENIED', rp.EFFECT_UNKNOWN), rp.PERMANENT),
                 (('LEASE_FENCED', rp.EFFECT_NONE), rp.PERMANENT),
                 (('SOMETHING_NEW', rp.EFFECT_NONE), rp.UNKNOWN)]
        for (code, effect), expected in cases:
            with self.subTest(code=code, effect=effect):
                self.assertEqual(rp.classify_failure(rp.Failure(code, effect)), expected)

    def test_bad_inputs_are_unknown_never_transient(self):
        for failure in (None, 'TIMEOUT', rp.Failure(None), rp.Failure(5), rp.Failure('timeout')):
            self.assertEqual(rp.classify_failure(failure), rp.UNKNOWN)
        self.assertEqual(rp.classify_failure(rp.Failure('TIMEOUT', 'bogus')), rp.REMEDIABLE)

    def test_tables_are_disjoint(self):
        sets = [set(rp.TRANSIENT_CODES), set(rp.REMEDIABLE_CODES), set(rp.PERMANENT_CODES)]
        for i in range(3):
            for j in range(i + 1, 3):
                self.assertFalse(sets[i] & sets[j])


class DecideTest(unittest.TestCase):
    def test_pass_needs_the_read_back(self):
        self.assertEqual(rp.decide(rp.Outcome(True, True), state(), LIMITS, T0).outcome, rp.PASS)
        unconfirmed = rp.decide(rp.Outcome(True, False), state(), LIMITS, T0)
        self.assertEqual((unconfirmed.outcome, unconfirmed.action), (rp.REMEDIATE, 'RECONCILE'))
        self.assertNotEqual(rp.decide(rp.Outcome(1, True), state(), LIMITS, T0).outcome, rp.PASS)

    def test_unknown_state_is_never_success(self):
        for outcome in (rp.Outcome(False), fail('SOMETHING_NEW'), rp.Outcome(None, True),
                        rp.Outcome(True, True, rp.Failure('TIMEOUT'))):
            self.assertEqual(rp.decide(outcome, state(), LIMITS, T0).outcome, rp.HOLD)

    def test_transient_without_effect_retries_with_backoff(self):
        decision = rp.decide(fail('TIMEOUT'), state(2), LIMITS, T0 + 5)
        self.assertEqual((decision.outcome, decision.delay_seconds, decision.not_before, decision.action),
                         (rp.RETRY, 20, T0 + 25, 'RERUN_SAME_OP_ID'))

    def test_transient_with_unknown_effect_reconciles_instead_of_rerunning(self):
        for effect in (rp.EFFECT_UNKNOWN, rp.EFFECT_PARTIAL):
            decision = rp.decide(fail('TIMEOUT', effect), state(), LIMITS, T0)
            self.assertEqual((decision.outcome, decision.action), (rp.REMEDIATE, 'RECONCILE'))

    def test_remediation_actions(self):
        self.assertEqual(rp.decide(fail('STALE_PLAN'), state(), LIMITS, T0).action, 'REPLAN')
        self.assertEqual(rp.decide(fail('EVIDENCE_MISSING'), state(), LIMITS, T0).action, 'REPRODUCE_EVIDENCE')

    def test_permanent_and_unknown_hold_at_once(self):
        for code in sorted(rp.PERMANENT_CODES):
            decision = rp.decide(fail(code), state(), LIMITS, T0)
            self.assertEqual((decision.outcome, decision.reason), (rp.HOLD, code))
        self.assertEqual(rp.decide(fail('NEW'), state(), LIMITS, T0).reason, 'UNKNOWN_CAUSE')

    def test_attempt_limit_edge(self):
        self.assertEqual(rp.decide(fail('TIMEOUT'), state(2), LIMITS, T0).outcome, rp.RETRY)
        last = rp.decide(fail('TIMEOUT'), state(3), LIMITS, T0)
        self.assertEqual((last.outcome, last.reason), (rp.HOLD, 'MAX_ATTEMPTS'))
        self.assertEqual(rp.decide(fail('STALE_PLAN'), state(3), LIMITS, T0).reason, 'MAX_ATTEMPTS')

    def test_duration_limit_edges(self):
        self.assertEqual(rp.decide(fail('STALE_PLAN'), state(), LIMITS, T0 + 599).outcome, rp.REMEDIATE)
        self.assertEqual(rp.decide(fail('STALE_PLAN'), state(), LIMITS, T0 + 600).reason, 'MAX_DURATION')
        # the backoff itself would cross the limit: 10 s after 590 s is 600 s
        self.assertEqual(rp.decide(fail('TIMEOUT'), state(), LIMITS, T0 + 589).outcome, rp.RETRY)
        self.assertEqual(rp.decide(fail('TIMEOUT'), state(), LIMITS, T0 + 590).reason, 'MAX_DURATION_BEFORE_NEXT')

    def test_hold_is_sticky(self):
        self.assertEqual(rp.decide(rp.Outcome(True, True), state(held=True), LIMITS, T0).reason, 'ALREADY_HELD')

    def test_malformed_input_holds(self):
        self.assertEqual(rp.decide('ok', state(), LIMITS, T0).reason, 'MALFORMED_INPUT')
        self.assertEqual(rp.decide(fail('TIMEOUT'), state(0), LIMITS, T0).reason, 'MALFORMED_INPUT')
        self.assertEqual(rp.decide(fail('TIMEOUT'), state(True), LIMITS, T0).reason, 'MALFORMED_INPUT')

    def test_decision_is_deterministic(self):
        runs = {rp.decide(fail('TIMEOUT'), state(2), LIMITS, T0 + 3) for _ in range(5)}
        self.assertEqual(len(runs), 1)


REQ = rp.WriteRequest('op-1', 'S0', 'S1')


class WriteDecisionTest(unittest.TestCase):
    def test_table(self):
        known = lambda s: rp.Observed(s, True)
        started = rp.OperationRecord(REQ, rp.STARTED)
        done = rp.OperationRecord(REQ, rp.DONE)
        cases = [((REQ, None, known('S0')), rp.WRITE),
                 ((REQ, started, known('S0')), rp.WRITE),
                 ((REQ, None, known('S1')), rp.SKIP_ALREADY_APPLIED),
                 ((REQ, started, known('S1')), rp.SKIP_ALREADY_APPLIED),
                 ((REQ, done, known('S1')), rp.SKIP_ALREADY_APPLIED),
                 ((REQ, done, known('S0')), rp.REFUSE_STALE),
                 ((REQ, None, known('S9')), rp.REFUSE_STALE),
                 ((REQ, started, known('S9')), rp.REFUSE_STALE),
                 ((REQ, None, rp.Observed(None, False)), rp.HOLD_UNKNOWN),
                 ((REQ, None, rp.Observed('S0', False)), rp.HOLD_UNKNOWN),
                 ((REQ, None, rp.Observed(None, True)), rp.HOLD_UNKNOWN),
                 ((REQ, rp.OperationRecord(rp.WriteRequest('op-1', 'S0', 'S2'), rp.STARTED), known('S0')),
                  rp.REFUSE_REUSED),
                 ((rp.WriteRequest('bad id', 'S0', 'S1'), None, known('S0')), rp.HOLD_UNKNOWN)]
        for args, expected in cases:
            with self.subTest(args=args):
                self.assertEqual(rp.decide_write(*args).action, expected)

    def test_reconcile_classes(self):
        started = rp.OperationRecord(REQ, rp.STARTED)
        self.assertEqual(rp.reconcile(REQ, started, rp.Observed('S1', True)), rp.COMPLETED)
        self.assertEqual(rp.reconcile(REQ, started, rp.Observed('S0', True)), rp.NOT_APPLIED)
        self.assertEqual(rp.reconcile(REQ, started, rp.Observed('S7', True)), rp.DIVERGED)
        self.assertEqual(rp.reconcile(REQ, started, rp.Observed(None, False)), rp.INDETERMINATE)
        self.assertEqual(rp.reconcile(REQ, None, rp.Observed('S0', True)), rp.NOTHING_PENDING)


class Harness:
    """Executes one logical write with the pure decisions. ``crash_after`` stops the process at a
    named point, as a lost runner would (nothing after it runs)."""

    def __init__(self, state='S0'):
        self.destination = state
        self.write_count = 0
        self.ledger = {}

    def run(self, request, crash_after=None):
        observed = rp.Observed(self.destination, True)
        decision = rp.decide_write(request, self.ledger.get(request.op_id), observed)
        if decision.action == rp.SKIP_ALREADY_APPLIED:
            self.ledger[request.op_id] = rp.OperationRecord(request, rp.DONE)
            return decision.action
        if decision.action != rp.WRITE:
            return decision.action
        self.ledger[request.op_id] = rp.OperationRecord(request, rp.STARTED)
        if crash_after == 'before_write':
            raise SystemExit('lost runner')
        self.destination = request.target
        self.write_count += 1
        if crash_after == 'after_write':
            raise SystemExit('lost runner')
        self.ledger[request.op_id] = rp.OperationRecord(request, rp.DONE)
        return decision.action


class InterruptionTest(unittest.TestCase):
    def interrupted(self, point):
        harness = Harness()
        with self.assertRaises(SystemExit):
            harness.run(REQ, crash_after=point)
        return harness

    def test_crash_after_write_does_not_duplicate_on_recovery(self):
        harness = self.interrupted('after_write')
        self.assertEqual(harness.write_count, 1)
        self.assertEqual(rp.reconcile(REQ, harness.ledger['op-1'], rp.Observed(harness.destination, True)),
                         rp.COMPLETED)
        self.assertEqual(harness.run(REQ), rp.SKIP_ALREADY_APPLIED)
        self.assertEqual((harness.write_count, harness.ledger['op-1'].status), (1, rp.DONE))

    def test_crash_before_write_is_redone_exactly_once(self):
        harness = self.interrupted('before_write')
        self.assertEqual(harness.write_count, 0)
        self.assertEqual(harness.run(REQ), rp.WRITE)
        self.assertEqual(harness.run(REQ), rp.SKIP_ALREADY_APPLIED)
        self.assertEqual(harness.write_count, 1)

    def test_repeated_crashes_still_write_once(self):
        harness = Harness()
        for point in ('before_write', 'before_write', 'after_write', 'after_write', None, None):
            try:
                harness.run(REQ, crash_after=point)
            except SystemExit:
                pass
        self.assertEqual((harness.destination, harness.write_count), ('S1', 1))
        self.assertEqual(harness.ledger['op-1'].status, rp.DONE)

    def test_destination_moved_by_someone_else_is_not_overwritten(self):
        harness = self.interrupted('before_write')
        harness.destination = 'S9'
        self.assertEqual(harness.run(REQ), rp.REFUSE_STALE)
        self.assertEqual((harness.destination, harness.write_count), ('S9', 0))


class IsolationTest(unittest.TestCase):
    def decisions(self):
        return {'a': rp.Decision(rp.PASS, 'CONFIRMED'),
                'b': rp.Decision(rp.HOLD, 'ACCESS_DENIED'),
                'c': rp.Decision(rp.RETRY, 'TIMEOUT', rp.TRANSIENT, 'RERUN_SAME_OP_ID', 10, T0 + 10),
                'd': rp.Decision(rp.REMEDIATE, 'STALE_PLAN', rp.REMEDIABLE, 'REPLAN', 0, T0),
                'e': rp.Decision(rp.REMEDIATE, 'STATE_DRIFT', rp.REMEDIABLE, 'RECONCILE', 0, T0),
                'f': rp.Decision(rp.REMEDIATE, 'STATE_DRIFT', rp.REMEDIABLE, 'RECONCILE', 0, T0)}

    def test_hold_of_one_unit_does_not_block_the_others(self):
        plan = rp.plan_units(self.decisions(), LIMITS, T0)
        self.assertEqual((plan.done, plan.held), (('a',), ('b',)))
        self.assertEqual((plan.runnable, plan.waiting, plan.deferred), (('d', 'e'), ('c',), ('f',)))

    def test_waiting_unit_runs_once_not_before_has_come(self):
        self.assertIn('c', rp.plan_units(self.decisions(), LIMITS, T0 + 10).runnable + rp.plan_units(
            self.decisions(), LIMITS, T0 + 10).deferred)
        self.assertEqual(rp.plan_units(self.decisions(), LIMITS, T0 + 9).waiting, ('c',))

    def test_concurrency_limit_is_respected(self):
        one = rp.RetryLimits(max_active_units=1)
        plan = rp.plan_units(self.decisions(), one, T0)
        self.assertEqual(len(plan.runnable), 1)
        self.assertEqual(set(plan.runnable) | set(plan.deferred), {'d', 'e', 'f'})

    def test_all_held_still_returns(self):
        plan = rp.plan_units({'x': rp.Decision(rp.HOLD, 'X')}, LIMITS, T0)
        self.assertEqual((plan.held, plan.runnable), (('x',), ()))


if __name__ == '__main__':
    unittest.main()
