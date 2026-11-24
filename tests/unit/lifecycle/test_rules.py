"""Behavioral lifecycle tests, with explicit KI-02 scenario identities.

Port exceptions are deliberately injected as values: rules must propagate them,
without importing the ports, reporting absence, or claiming a terminal result.
"""
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from itertools import permutations
import unittest

from distroless_factory.catalog.model import SelectionError
from distroless_factory.lifecycle.identity import (
    BuildTag, OperationId, ProducerIdentity, ProducerOrderUndefined, ReleaseId, ReleaseRef, UnitId,
)
from distroless_factory.lifecycle.model import (
    Approval, ArtifactState, BlockReason, DerivedEvidence, Eligibility, Environment, EvidenceKind,
    Gate, GateResult, GateStatus, Hold, HoldCause, ImageCandidate, Operation, OperationPhase,
    PromotionPolicy, Release, StableObservation, TerminalStatus, UnitObservation,
    V1PromotionReceipt, Watermark,
)
from distroless_factory.lifecycle.ports import AccessDenied, Indeterminate, RecordConflict, RecordIntegrityError
from distroless_factory.lifecycle.rules import (
    aggregate_ready, evaluate, evaluate_units, execution_units, holds_for, next_phase,
    receipt_for_failure, receipt_from_read_back, recovery_target, select,
    states_after_failure, states_after_success,
)


NOW = datetime(2026, 10, 19, 12, tzinfo=timezone.utc)
PRODUCER = ProducerIdentity('factory/v1', 100, 10)
OTHER = ProducerIdentity('factory/v2', 101, 10)
GO, PY = UnitId('go1-26'), UnitId('python3-14')


def digest(number):
    return f'sha256:{number:064x}'


def release(run=100, units=(GO,), producer=PRODUCER, attempt=1):
    ref = ReleaseRef(producer, ReleaseId.parse(f'r{run}-a{attempt}'))
    tag = BuildTag('191026-1200', ref.release_id)
    return Release(ref, 'a' * 40, tuple(
        ImageCandidate(name, digest(run * 100 + unit.position * 2 + member), tag)
        for unit in units for member, name in enumerate(unit.unit.members)))


def observations(candidate, environment=Environment.DEV, *, current=None, held=(), mark=None,
                 confirmed=False):
    return tuple(UnitObservation(
        unit, environment,
        tuple(ArtifactState(environment, name, current.ref if current else None,
                            current.image(name).digest if current else None,
                            Watermark(mark.ref) if mark else None,
                            Hold(HoldCause.POST_RECOVERY, 'Operator pause.') if unit in held else None)
              for name in unit.unit.members),
        tuple(StableObservation(environment, name,
                                candidate.image(name).digest if confirmed else
                                current.image(name).digest if current else None)
              for name in unit.unit.members),
    ) for unit in candidate.units)


def policy(candidate, environment=Environment.DEV, **changes):
    result = PromotionPolicy(environment, True, candidate.units, environment.minimum_soak)
    return replace(result, **changes)


def approval(candidate, environment=Environment.DEV, *, age=timedelta(hours=7)):
    return Approval(candidate.ref, environment, NOW - age)


def operation(candidate, environment=Environment.DEV, *, recovery=False, attempt=1, units=None):
    op_id = OperationId.parse(f'op-{"recover" if recovery else "promote"}-r200-a{attempt}')
    return Operation(op_id, environment, candidate.ref, candidate.units if units is None else units,
                     'Known bad release.' if recovery else '')


def gates(candidate, *, failed=()):
    return tuple(GateResult(gate, image.artifact, image.digest,
                            GateStatus.FAILED if image.artifact in failed else GateStatus.PASSED,
                            'Rejected digest.' if image.artifact in failed else '')
                 for image in candidate.images for gate in Gate)


def event(receipt, kind=None):
    return DerivedEvidence(receipt.evidence if kind is None else kind, receipt.unit, receipt.op_id,
                           receipt.environment, receipt.release, NOW)


class RuleCase(unittest.TestCase):
    def evaluate(self, candidate, *, environment=Environment.DEV, observed=None, admitted=True,
                 rules=None, **changes):
        values = dict(approval=approval(candidate, environment) if admitted else None,
                      observations=observations(candidate, environment) if observed is None else observed,
                      policy=policy(candidate, environment) if rules is None else rules,
                      producers=(PRODUCER, OTHER), quarantined=frozenset(), now=NOW)
        values.update(changes)
        return evaluate(candidate, **values)

    def decisions(self, candidate, *, environment=Environment.DEV, observed=None, **changes):
        values = dict(approval=approval(candidate, environment),
                      observations=observations(candidate, environment) if observed is None else observed,
                      policy=policy(candidate, environment), producers=(PRODUCER, OTHER),
                      quarantined=frozenset(), now=NOW)
        values.update(changes)
        return evaluate_units(candidate, **values)

    def promoted(self, candidate, op=None, unit=GO):
        op = operation(candidate) if op is None else op
        read_back = tuple(StableObservation(op.environment, name, candidate.image(name).digest)
                          for name in unit.unit.members)
        return receipt_from_read_back(op, candidate, unit, read_back, NOW)

    def failure(self, candidate, op=None, unit=GO):
        return receipt_for_failure(operation(candidate) if op is None else op, candidate,
                                   unit, OperationPhase.REGISTRY_WRITE, 'Second tag failed.', NOW)


class EligibilityRulesTests(RuleCase):
    def test_lc_01_newer_waiting_candidate_does_not_hide_eligible_candidate(self):
        # The soak of six hours is set by the policy of the case: no environment has a floor (D51, #233).
        older, newer = release(100), release(101)
        old = self.evaluate(older, environment=Environment.HOM,
                            rules=policy(older, Environment.HOM, soak=timedelta(hours=6)))
        new = self.evaluate(newer, environment=Environment.HOM,
                            rules=policy(newer, Environment.HOM, soak=timedelta(hours=6)),
                            approval=approval(newer, Environment.HOM, age=timedelta(hours=5)))
        for order in permutations((old, new)):
            chosen = select(order)
            self.assertEqual([item.release for item in chosen if item.status is Eligibility.ELIGIBLE],
                             [older.ref])
            self.assertEqual(chosen[1].status, Eligibility.WAITING)

    def test_lc_02_hom_soak_uses_approval_and_exact_six_hour_boundary(self):
        # A policy may still set a soak. Six hours here are of the policy, no longer a floor (D51, #233).
        candidate = release()
        six = policy(candidate, Environment.HOM, soak=timedelta(hours=6))
        admitted = approval(candidate, Environment.HOM, age=timedelta(hours=6))
        before = self.evaluate(candidate, environment=Environment.HOM, approval=admitted, rules=six,
                               now=NOW - timedelta(microseconds=1))
        self.assertEqual(before.status, Eligibility.WAITING)
        self.assertEqual(before.ready_at, NOW)
        self.assertEqual(self.evaluate(candidate, environment=Environment.HOM, approval=admitted,
                                       rules=six).status, Eligibility.ELIGIBLE)
        self.assertEqual(policy(candidate, Environment.HOM, soak=timedelta(hours=5)).soak, timedelta(hours=5))

    def test_lc_02_a_soak_of_zero_is_no_wait_in_either_environment(self):
        # D51 (#233): with no soak a release is eligible at the very instant of its approval, and an
        # approval after ``now`` is refused as an input, so no instant is left in which it would wait.
        candidate = release()
        for environment in Environment:
            self.assertEqual(policy(candidate, environment).soak, timedelta(0))
            for age in (timedelta(0), timedelta(microseconds=1), timedelta(hours=5), timedelta(days=400)):
                with self.subTest(environment=environment, age=age):
                    decision = self.evaluate(candidate, environment=environment,
                                             approval=approval(candidate, environment, age=age))
                    self.assertEqual((decision.status, decision.ready_at), (Eligibility.ELIGIBLE, None))
            with self.subTest(environment=environment, age='future'), self.assertRaises(ValueError):
                self.evaluate(candidate, environment=environment,
                              approval=approval(candidate, environment, age=timedelta(microseconds=-1)))

    def test_lc_04_partial_pair_wrong_producer_and_approval_identity_are_rejected(self):
        candidate = release()
        with self.assertRaises(SelectionError):
            replace(candidate, images=candidate.images[:1])
        self.assertEqual(self.evaluate(candidate, producers=(OTHER,)).reasons,
                         (BlockReason.PRODUCER_NOT_ACCEPTED,))
        with self.assertRaises(ValueError):
            self.evaluate(candidate, approval=approval(release(101)))

    def test_lc_05_recovery_hold_and_watermark_are_independent_blocks(self):
        candidate = release()
        observed = observations(candidate, held=(GO,), mark=release(101))
        self.assertEqual(self.evaluate(candidate, observed=observed).reasons,
                         (BlockReason.UNIT_HELD, BlockReason.WATERMARK_AHEAD))
        resumed = self.evaluate(candidate, observed=observed, resume=True, requested=candidate.ref)
        self.assertEqual(resumed.reasons, (BlockReason.WATERMARK_AHEAD,))

    def test_lc_06_current_requires_recorded_and_observed_complete_pair(self):
        candidate = release()
        observed = observations(candidate, current=candidate, mark=candidate)
        result = self.evaluate(candidate, observed=observed)
        self.assertEqual(result.status, Eligibility.CURRENT)
        self.assertFalse(any(item.status is Eligibility.ELIGIBLE for item in select((result,))))

    def test_lc_08_policy_cannot_trim_an_immutable_release(self):
        candidate = release(units=(GO, PY))
        result = self.evaluate(candidate, rules=policy(candidate, units=(GO,)))
        self.assertEqual(result.reasons, (BlockReason.OUTSIDE_POLICY_SCOPE,))
        self.assertEqual(candidate.units, (GO, PY))

    def test_lc_09_dev_soak_uses_validation_timestamp_and_keeps_watermark(self):
        candidate = release()
        rules = policy(candidate, soak=timedelta(hours=2))
        admitted = approval(candidate, age=timedelta(hours=2))
        self.assertEqual(self.evaluate(candidate, rules=rules, approval=admitted,
                                       now=NOW - timedelta(microseconds=1)).status, Eligibility.WAITING)
        self.assertEqual(self.evaluate(candidate, rules=rules, approval=admitted).status,
                         Eligibility.ELIGIBLE)
        self.assertEqual(self.evaluate(candidate, rules=rules, approval=admitted,
                                       observed=observations(candidate, mark=release(101))).reasons,
                         (BlockReason.WATERMARK_AHEAD,))

    def test_lc_24_absent_approval_never_authorizes(self):
        self.assertEqual(self.evaluate(release(), admitted=False).reasons, (BlockReason.APPROVAL_MISSING,))

    def test_lc_27_quarantine_of_either_member_blocks_the_complete_unit(self):
        candidate = release()
        for image in candidate.images:
            with self.subTest(artifact=image.artifact):
                self.assertEqual(self.evaluate(candidate, quarantined=frozenset({image.digest})).reasons,
                                 (BlockReason.QUARANTINED,))

    def test_lc_28_corrupted_record_aborts_instead_of_returning_a_partial_decision(self):
        candidate = release(units=(GO, PY))
        for broken in (RecordIntegrityError('Invalid sidecar.'), Indeterminate('Incomplete listing.')):
            with self.subTest(error=type(broken).__name__), self.assertRaises(type(broken)):
                self.decisions(candidate, observed=(observations(candidate)[0], broken))

    def test_lc_30_explicit_completed_release_is_current_and_not_executable(self):
        candidate = release()
        decisions = self.decisions(candidate, observed=observations(candidate, current=candidate),
                                   requested=candidate.ref)
        self.assertEqual(decisions[0][1].status, Eligibility.CURRENT)
        self.assertEqual(execution_units(operation(candidate), candidate, decisions, gates(candidate),
                                        global_gates_passed=True), ())

    def test_lc_31_stable_changed_outside_factory_blocks_before_holds(self):
        candidate = release()
        previous = release(99)
        observed = observations(candidate, current=previous)
        corrupt = replace(observed[0], stable=(replace(observed[0].stable[0], digest=digest(999)),
                                              observed[0].stable[1]))
        self.assertEqual(self.evaluate(candidate, observed=(corrupt,)).reasons,
                         (BlockReason.STABLE_DIVERGED,))
        self.assertTrue(all(state.hold is None for state in corrupt.states))

    def test_lc_41_resume_requires_explicit_release_and_keeps_other_guards(self):
        candidate = release()
        observed = observations(candidate, held=(GO,))
        with self.assertRaises(ValueError):
            self.evaluate(candidate, observed=observed, resume=True)
        self.assertEqual(self.evaluate(candidate, observed=observed, resume=True,
                                       requested=candidate.ref).status, Eligibility.ELIGIBLE)
        self.assertEqual(self.evaluate(candidate, observed=observed, resume=True,
                                       requested=release(101).ref).reasons, (BlockReason.NOT_REQUESTED,))

    def test_lc_42_disabled_policy_never_authorizes_units(self):
        candidate = release(units=(GO, PY))
        decisions = self.decisions(candidate, policy=policy(candidate, enabled=False))
        self.assertTrue(all(item.reasons == (BlockReason.POLICY_DISABLED,) for _, item in decisions))
        self.assertEqual(execution_units(operation(candidate), candidate, decisions, gates(candidate),
                                        global_gates_passed=True), ())

    def test_lc_43_release_and_operation_identities_cannot_be_substituted(self):
        candidate = release()
        with self.assertRaises(TypeError):
            self.evaluate(candidate, requested=operation(candidate).op_id)
        with self.assertRaises(ValueError):
            receipt_for_failure(operation(release(101)), candidate, GO,
                                OperationPhase.GATES, 'Failed.', NOW)

    def test_a2_12_cross_producer_watermark_is_blocked_without_comparing_runs(self):
        candidate = release()
        foreign = release(1, producer=OTHER)
        result = self.evaluate(candidate, observed=observations(candidate, mark=foreign))
        self.assertEqual(result.reasons, (BlockReason.PRODUCER_ORDER_UNDEFINED,))
        with self.assertRaises(ProducerOrderUndefined):
            Watermark(foreign.ref).advanced_to(candidate.ref)

    def test_reasons_are_complete_ordered_and_independent_of_observation_permutation(self):
        candidate = release(units=(GO, PY))
        observed = observations(candidate, held=(GO,), mark=release(101, units=(GO, PY)))
        expected = (BlockReason.POLICY_DISABLED, BlockReason.PRODUCER_NOT_ACCEPTED,
                    BlockReason.NOT_REQUESTED, BlockReason.OUTSIDE_POLICY_SCOPE,
                    BlockReason.APPROVAL_MISSING, BlockReason.QUARANTINED,
                    BlockReason.UNIT_HELD, BlockReason.WATERMARK_AHEAD)
        for order in permutations(observed):
            result = self.evaluate(candidate, observed=order, admitted=False, producers=(),
                                   requested=release(99).ref, rules=policy(candidate, enabled=False, units=(PY,)),
                                   quarantined=frozenset({candidate.images[0].digest}))
            self.assertEqual(result.reasons, expected)

    def test_selection_marks_older_eligible_not_selected_and_keeps_producers_separate(self):
        candidates = (release(100), release(101), release(1, producer=OTHER))
        decisions = tuple(self.evaluate(item) for item in candidates)
        expected = select(decisions)
        self.assertEqual([item.status for item in expected],
                         [Eligibility.NOT_SELECTED, Eligibility.ELIGIBLE, Eligibility.ELIGIBLE])
        for order in permutations(decisions):
            self.assertEqual(select(order), expected)
        with self.assertRaises(ValueError):
            select((decisions[0], decisions[0]))

    def test_future_and_naive_time_wrong_environment_and_missing_observations_abort(self):
        candidate = release(units=(GO, PY))
        for changes in (dict(now=NOW.replace(tzinfo=None)),
                        dict(approval=approval(candidate, age=timedelta(seconds=-1))),
                        dict(approval=approval(candidate, Environment.HOM)),
                        dict(observed=observations(candidate)[:1]),
                        dict(observed=observations(candidate) * 2)):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                self.evaluate(candidate, **changes)

    def test_recorded_release_cannot_change_its_immutable_digest(self):
        candidate = release()
        observed = observations(candidate, current=candidate)
        changed = replace(observed[0], states=(replace(observed[0].states[0], digest=digest(777)),
                                              observed[0].states[1]))
        with self.assertRaises(ValueError):
            self.decisions(candidate, observed=(changed,))

    def test_known_current_or_pending_newer_build_blocks_legacy_state_without_watermark(self):
        candidate = release()
        newer = release(101)
        self.assertEqual(self.evaluate(candidate, observed=observations(candidate, current=newer)).reasons,
                         (BlockReason.WATERMARK_AHEAD,))
        observed = observations(candidate)[0]
        pending = Hold(HoldCause.INCOMPLETE_OPERATION, 'Previous write interrupted.', newer.ref)
        observed = replace(observed, states=tuple(replace(state, hold=pending) for state in observed.states))
        self.assertEqual(self.evaluate(candidate, observed=(observed,), resume=True,
                                       requested=candidate.ref).reasons, (BlockReason.WATERMARK_AHEAD,))

    def test_build_attempt_is_ordered_within_its_producer(self):
        first, rerun = release(attempt=1), release(attempt=2)
        decisions = select((self.evaluate(rerun), self.evaluate(first)))
        self.assertEqual(tuple(item.status for item in decisions),
                         (Eligibility.NOT_SELECTED, Eligibility.ELIGIBLE))


class IsolationRulesTests(RuleCase):
    def test_lc_45_c1_local_hold_is_reachable_through_selection_and_full_operation(self):
        candidate = release(units=(GO, PY))
        for environment in Environment:
            observed = observations(candidate, environment, held=(PY,))
            # V1 blocked the whole manifest. V2 DEV must reach the independent
            # unit through the public selection chain; HOM remains global.
            decision = self.evaluate(candidate, environment=environment, observed=observed)
            self.assertEqual(decision.status,
                             Eligibility.ELIGIBLE if environment is Environment.DEV else Eligibility.BLOCKED)
            selected = select((decision,))
            self.assertEqual(tuple(item.release for item in selected if item.status is Eligibility.ELIGIBLE),
                             (candidate.ref,) if environment is Environment.DEV else ())
            op = operation(candidate, environment)
            self.assertEqual(op.units, candidate.units)
            assessed = self.decisions(candidate, environment=environment, observed=observed)
            expected = (Eligibility.ELIGIBLE, Eligibility.BLOCKED) if environment is Environment.DEV else (
                Eligibility.BLOCKED, Eligibility.BLOCKED)
            self.assertEqual(tuple(item.status for _, item in assessed), expected)
            self.assertEqual(execution_units(op, candidate, assessed, gates(candidate),
                                            global_gates_passed=True),
                             (GO,) if environment is Environment.DEV else ())
            self.assertTrue(observed[1].held)
            self.assertEqual(candidate.units, (GO, PY))

    def test_lc_46_c2_local_watermark_is_reachable_through_selection_and_full_operation(self):
        candidate = release(units=(GO, PY))
        observed = observations(candidate)
        marked = observations(candidate, mark=release(101, units=(GO, PY)))
        observed = (observed[0], marked[1])
        decision = self.evaluate(candidate, observed=observed)
        self.assertEqual(decision.status, Eligibility.ELIGIBLE)
        self.assertEqual(select((decision,)), (decision,))
        op = operation(candidate)
        self.assertEqual(op.units, candidate.units)
        assessed = self.decisions(candidate, observed=observed)
        self.assertEqual(assessed[0][1].status, Eligibility.ELIGIBLE)
        self.assertEqual(assessed[1][1].reasons, (BlockReason.WATERMARK_AHEAD,))
        self.assertEqual(execution_units(op, candidate, assessed, gates(candidate),
                                        global_gates_passed=True), (GO,))

    def test_lc_47_policy_never_trims_release_in_dev_or_hom(self):
        candidate = release(units=(GO, PY))
        for environment in Environment:
            scoped = policy(candidate, environment, units=(GO,))
            self.assertEqual(self.evaluate(candidate, environment=environment, rules=scoped).reasons,
                             (BlockReason.OUTSIDE_POLICY_SCOPE,))
            assessed = self.decisions(candidate, environment=environment, policy=scoped)
            for _, decision in assessed:
                self.assertEqual(decision.status, Eligibility.BLOCKED)
                self.assertEqual(decision.reasons, (BlockReason.OUTSIDE_POLICY_SCOPE,))
                self.assertEqual(select((decision,)), (decision,))
            self.assertEqual(execution_units(operation(candidate, environment), candidate,
                                            assessed, gates(candidate), global_gates_passed=True), ())
        with self.assertRaises(ValueError):
            execution_units(operation(candidate, Environment.HOM, units=(GO,)), candidate,
                            self.decisions(candidate, environment=Environment.HOM),
                            gates(release(units=(GO,))), global_gates_passed=True)
        self.assertEqual(len(candidate.images), 4)

    def test_lc_48_v1_all_unit_hold_vs_v2_failure_does_not_poison_other_unit(self):
        candidate = release(units=(GO, PY))
        op = operation(candidate)
        observed = observations(candidate)
        failed_states = states_after_failure(op, observed[1], 'Local write failed.', release=candidate)
        self.assertTrue(all(state.held for state in failed_states))
        self.assertTrue(all(not state.held for state in observed[0].states))
        updated = (observed[0], replace(observed[1], states=failed_states))
        assessed = self.decisions(candidate, observed=updated)
        self.assertEqual(execution_units(op, candidate, assessed, gates(candidate),
                                        global_gates_passed=True), (GO,))

    def test_lc_49_missing_evidence_or_partial_policy_never_authorizes_a_subset(self):
        candidate = release(units=(GO, PY))
        # V1 may build a separately declared complete subset. Never silently trim
        # an existing release on missing evidence; v2 must preserve that invariant.
        with self.assertRaises(ValueError):
            self.decisions(candidate, observed=observations(candidate)[:1])
        blocked = self.decisions(candidate, policy=policy(candidate, units=(GO,)))
        self.assertTrue(all(decision.status is Eligibility.BLOCKED for _, decision in blocked))
        self.assertTrue(all(decision.reasons == (BlockReason.OUTSIDE_POLICY_SCOPE,)
                            for _, decision in blocked))
        self.assertEqual(execution_units(operation(candidate), candidate, blocked, gates(candidate),
                                        global_gates_passed=True), ())
        # With the whole release authorized, a proven local failure may isolate
        # Python. The release and approval remain intact and Go stays a pair.
        self.assertEqual(execution_units(operation(candidate), candidate, self.decisions(candidate),
                                        gates(candidate, failed=PY.unit.members),
                                        global_gates_passed=True), (GO,))
        self.assertEqual(candidate.units, (GO, PY))
        with self.assertRaises(SelectionError):
            replace(candidate, images=(candidate.images[0], candidate.images[-1]))

    def test_a2_13_global_failure_stops_every_unit_local_failure_only_dev_unit(self):
        candidate = release(units=(GO, PY))
        for environment in Environment:
            op = operation(candidate, environment)
            assessed = self.decisions(candidate, environment=environment)
            self.assertEqual(execution_units(op, candidate, assessed, gates(candidate),
                                            global_gates_passed=False), ())
            allowed = execution_units(op, candidate, assessed,
                                      gates(candidate, failed=PY.unit.members), global_gates_passed=True)
            self.assertEqual(allowed, (GO,) if environment is Environment.DEV else ())

    def test_missing_duplicate_or_wrong_digest_gate_aborts_all_units(self):
        candidate = release(units=(GO, PY))
        complete = gates(candidate)
        for results in (complete[:-1], complete + (complete[0],),
                        (replace(complete[0], digest=digest(999)), *complete[1:]),
                        (*complete[:-1], Indeterminate('Scan did not conclude.'))):
            with self.subTest(results=results), self.assertRaises((ValueError, Indeterminate)):
                execution_units(operation(candidate), candidate, self.decisions(candidate), results,
                                global_gates_passed=True)

    def test_global_block_on_one_supplied_decision_cannot_be_localized(self):
        candidate = release(units=(GO, PY))
        decisions = self.decisions(candidate)
        for reason in (BlockReason.POLICY_DISABLED, BlockReason.PRODUCER_NOT_ACCEPTED,
                       BlockReason.NOT_REQUESTED, BlockReason.OUTSIDE_POLICY_SCOPE,
                       BlockReason.APPROVAL_MISSING):
            blocked = replace(decisions[1][1], status=Eligibility.BLOCKED, reasons=(reason,))
            with self.subTest(reason=reason):
                self.assertEqual(execution_units(operation(candidate), candidate,
                                                (decisions[0], (PY, blocked)), gates(candidate),
                                                global_gates_passed=True), ())

    def test_promote_rejects_arbitrary_subset_in_every_operation_api(self):
        candidate = release(units=(GO, PY))
        for environment in Environment:
            assessed = self.decisions(candidate, environment=environment)
            self.assertTrue(all(item.status is Eligibility.ELIGIBLE for _, item in assessed))
            for unit in candidate.units:
                partial = operation(candidate, environment, units=(unit,))
                observed = observations(candidate, environment, confirmed=True)[candidate.units.index(unit)]
                receipt = self.promoted(candidate, operation(candidate, environment), unit)
                scoped_gates = tuple(result for result in gates(candidate) if result.artifact in unit.unit.members)
                calls = (
                    lambda: execution_units(partial, candidate, assessed, scoped_gates,
                                            global_gates_passed=True),
                    lambda: receipt_from_read_back(partial, candidate, unit, observed.stable, NOW),
                    lambda: receipt_for_failure(partial, candidate, unit, OperationPhase.GATES, 'Failed.', NOW),
                    lambda: states_after_success(partial, candidate, observed,
                                                 receipt=receipt, evidence=(event(receipt),)),
                    lambda: holds_for(partial, observed, release=candidate),
                    lambda: states_after_failure(partial, observed, 'Failed.', release=candidate),
                    lambda: next_phase(partial, OperationPhase.HOLDS, release=candidate, confirmed=True),
                )
                for index, call in enumerate(calls):
                    with self.subTest(environment=environment, unit=unit, api=index), self.assertRaises(ValueError):
                        call()

    def test_c1b_later_release_advances_go_without_clearing_failed_python_hold(self):
        previous = release(101, units=(GO, PY))
        before = observations(previous)
        failed_op = operation(previous)
        failed_receipt = self.failure(previous, failed_op, PY)
        held_python = states_after_failure(failed_op, before[1], failed_receipt.detail, release=previous)
        candidate = release(102, units=(GO, PY))
        fresh = observations(candidate)
        observed = (fresh[0], replace(fresh[1], states=held_python))
        decision = self.evaluate(candidate, observed=observed)
        self.assertEqual(decision.status, Eligibility.ELIGIBLE)
        self.assertEqual(select((decision,)), (decision,))
        op = replace(operation(candidate), op_id=OperationId.parse('op-promote-r201-a1'))
        self.assertEqual(op.units, (GO, PY))
        assessed = self.decisions(candidate, observed=observed)
        self.assertEqual(assessed[1][1].reasons, (BlockReason.UNIT_HELD,))
        self.assertEqual(execution_units(op, candidate, assessed, gates(candidate), global_gates_passed=True,
                                        previous_receipts=(failed_receipt,)), (GO,))
        go_observed = observations(candidate, confirmed=True)[0]
        go_receipt = self.promoted(candidate, op)
        go_states = states_after_success(op, candidate, go_observed, receipt=go_receipt,
                                         evidence=(event(go_receipt),))
        after = (replace(go_observed, states=go_states), observed[1])
        self.assertEqual(after[1].states, held_python)
        self.assertTrue(all(state.hold.pending == previous.ref and state.hold.operation == failed_op.op_id
                            for state in after[1].states))
        self.assertFalse(aggregate_ready(candidate, Environment.DEV, (go_receipt,), after,
                                         (event(go_receipt),)))

    def test_no_eligible_unit_is_not_selectable_and_cannot_execute(self):
        candidate = release(units=(GO, PY))
        for environment in Environment:
            for observed in (observations(candidate, environment, held=(GO, PY)),
                             observations(candidate, environment, current=candidate)):
                with self.subTest(environment=environment, observed=observed):
                    decision = self.evaluate(candidate, environment=environment, observed=observed)
                    self.assertNotEqual(decision.status, Eligibility.ELIGIBLE)
                    self.assertFalse(any(item.status is Eligibility.ELIGIBLE for item in select((decision,))))
                    self.assertEqual(execution_units(operation(candidate, environment), candidate,
                                                    self.decisions(candidate, environment=environment,
                                                                   observed=observed),
                                                    gates(candidate), global_gates_passed=True), ())

    def test_local_hold_never_bypasses_global_authorization_or_soak(self):
        candidate = release(units=(GO, PY))
        observed = observations(candidate, held=(PY,))
        overrides = (
            dict(rules=policy(candidate, enabled=False)),
            dict(rules=policy(candidate, units=(GO,))),
            dict(admitted=False),
            dict(producers=()),
            dict(requested=release(99).ref),
        )
        for changes in overrides:
            with self.subTest(changes=changes):
                decision = self.evaluate(candidate, observed=observed, **changes)
                self.assertEqual(decision.status, Eligibility.BLOCKED)
                self.assertFalse(any(item.status is Eligibility.ELIGIBLE for item in select((decision,))))
        rules = policy(candidate, soak=timedelta(hours=8))
        decision = self.evaluate(candidate, observed=observed, rules=rules)
        self.assertEqual(decision.status, Eligibility.WAITING)
        self.assertEqual(decision.ready_at, NOW + timedelta(hours=1))
        self.assertEqual(execution_units(operation(candidate), candidate,
                                        self.decisions(candidate, observed=observed, policy=rules),
                                        gates(candidate), global_gates_passed=True), ())

    def test_local_selection_is_deterministic_per_producer_and_observation_order(self):
        candidates = (release(100, units=(GO, PY)), release(101, units=(GO, PY)),
                      release(1, units=(GO, PY), producer=OTHER))
        decisions = []
        for candidate in candidates:
            observed = observations(candidate, held=(PY,))
            assessed = tuple(self.evaluate(candidate, observed=order) for order in permutations(observed))
            self.assertEqual(assessed[0], assessed[1])
            self.assertEqual(assessed[0].status, Eligibility.ELIGIBLE)
            decisions.append(assessed[0])
        expected = select(tuple(decisions))
        self.assertEqual(tuple(item.status for item in expected),
                         (Eligibility.NOT_SELECTED, Eligibility.ELIGIBLE, Eligibility.ELIGIBLE))
        for order in permutations(decisions):
            self.assertEqual(select(order), expected)

    def test_partial_policy_is_global_for_all_apis_and_observation_permutations(self):
        candidate = release(units=(GO, PY))
        for environment in Environment:
            for scope in ((), (GO,), (PY,)):
                scoped = policy(candidate, environment, units=scope)
                for observed in permutations(observations(candidate, environment)):
                    with self.subTest(environment=environment, scope=scope, observed=observed):
                        global_decision = self.evaluate(candidate, environment=environment,
                                                        rules=scoped, observed=observed)
                        self.assertEqual(global_decision.status, Eligibility.BLOCKED)
                        self.assertEqual(global_decision.reasons, (BlockReason.OUTSIDE_POLICY_SCOPE,))
                        assessed = self.decisions(candidate, environment=environment,
                                                  policy=scoped, observed=observed)
                        self.assertEqual(tuple(item for _, item in assessed),
                                         (global_decision, global_decision))
                        for _, decision in assessed:
                            self.assertEqual(select((decision,)), (global_decision,))
                        self.assertEqual(execution_units(operation(candidate, environment), candidate,
                                                        assessed, gates(candidate),
                                                        global_gates_passed=True), ())

    def test_partial_policy_cannot_be_bypassed_by_current_soak_or_manual_resume(self):
        candidate = release(units=(GO, PY))
        for environment in Environment:
            scoped = policy(candidate, environment, units=(GO,), soak=timedelta(hours=6))
            admitted = approval(candidate, environment, age=timedelta(0))
            for changes in (dict(observed=observations(candidate, environment, current=candidate)),
                            dict(approval=admitted),
                            dict(observed=observations(candidate, environment, held=(PY,)),
                                 resume=True, requested=candidate.ref)):
                with self.subTest(environment=environment, changes=changes):
                    result = self.decisions(candidate, environment=environment, policy=scoped, **changes)
                    self.assertTrue(all(item.status is Eligibility.BLOCKED
                                        and item.reasons == (BlockReason.OUTSIDE_POLICY_SCOPE,)
                                        for _, item in result))

    def test_newer_outside_policy_release_cannot_displace_authorized_candidate(self):
        older, newer = release(100), release(101, units=(GO, PY))
        scoped = policy(older)
        eligible = self.evaluate(older, rules=scoped)
        blocked = self.evaluate(newer, rules=scoped)
        self.assertEqual(blocked.reasons, (BlockReason.OUTSIDE_POLICY_SCOPE,))
        for order in permutations((eligible, blocked)):
            selected = select(order)
            self.assertEqual(tuple(item.release for item in selected if item.status is Eligibility.ELIGIBLE),
                             (older.ref,))
        for _, decision in self.decisions(newer, policy=scoped):
            selected = select((eligible, decision))
            self.assertEqual(tuple(item.release for item in selected if item.status is Eligibility.ELIGIBLE),
                             (older.ref,))

    def test_local_gate_failure_never_splits_runtime_dev_pair(self):
        candidate = release(units=(GO, PY))
        for failed_member in GO.unit.members:
            for environment in Environment:
                with self.subTest(failed_member=failed_member, environment=environment):
                    allowed = execution_units(operation(candidate, environment), candidate,
                                              self.decisions(candidate, environment=environment),
                                              gates(candidate, failed=(failed_member,)),
                                              global_gates_passed=True)
                    self.assertEqual(allowed, (PY,) if environment is Environment.DEV else ())
        with self.assertRaises(ValueError):
            operation(candidate, units=('go1-26',))

    def test_isolated_dev_success_does_not_authorize_incomplete_release_aggregate(self):
        candidate = release(units=(GO, PY))
        op = operation(candidate)
        allowed = execution_units(op, candidate, self.decisions(candidate),
                                  gates(candidate, failed=PY.unit.members), global_gates_passed=True)
        self.assertEqual(allowed, (GO,))
        succeeded = self.promoted(candidate, op)
        confirmed = observations(candidate, current=candidate, confirmed=True)
        pending = observations(candidate)
        observed = (confirmed[0], pending[1])
        self.assertFalse(aggregate_ready(candidate, Environment.DEV, (succeeded,), observed,
                                         (event(succeeded),)))
        failed = self.failure(candidate, op, PY)
        self.assertFalse(aggregate_ready(candidate, Environment.DEV, (succeeded, failed), observed,
                                         (event(succeeded), event(failed))))
        self.assertEqual(candidate.units, (GO, PY))

    def test_terminal_success_requires_reconciliation_instead_of_reexecuting_same_operation(self):
        candidate = release()
        receipt = self.promoted(candidate)
        self.assertEqual(execution_units(operation(candidate), candidate, self.decisions(candidate),
                                        gates(candidate), global_gates_passed=True,
                                        previous_receipts=(receipt,)), ())

    def test_gate_and_global_confirmation_errors_propagate_without_safe_local_failure(self):
        candidate = release(units=(GO, PY))
        for error in (AccessDenied('Denied.'), RecordConflict('Conflict.'), Indeterminate('Timeout.')):
            with self.subTest(error=error), self.assertRaises(type(error)) as caught:
                execution_units(operation(candidate), candidate, self.decisions(candidate), gates(candidate),
                                global_gates_passed=error)
            self.assertIs(caught.exception, error)


class TransitionContextTests(RuleCase):
    def helper_calls(self, op, candidate, observed):
        return (
            ('holds_for', lambda: holds_for(op, observed, release=candidate)),
            ('states_after_failure', lambda: states_after_failure(op, observed, 'Interrupted.', release=candidate)),
            ('next_phase', lambda: next_phase(op, OperationPhase.HOLDS, release=candidate, confirmed=True)),
        )

    def test_helpers_accept_complete_single_unit_and_multi_unit_promotions(self):
        for environment in Environment:
            for units in ((GO,), (GO, PY)):
                candidate = release(units=units)
                op = operation(candidate, environment)
                for observed in observations(candidate, environment):
                    for name, call in self.helper_calls(op, candidate, observed):
                        with self.subTest(environment=environment, units=units, unit=observed.unit, helper=name):
                            result = call()
                            if name == 'next_phase':
                                self.assertEqual(result, OperationPhase.REGISTRY_WRITE)
                            else:
                                self.assertIsInstance(result, tuple)
                                self.assertEqual(tuple(state.artifact for state in result), observed.unit.unit.members)
                                cause = (HoldCause.WRITE_IN_PROGRESS if name == 'holds_for'
                                         else HoldCause.INCOMPLETE_OPERATION)
                                detail = 'Stable write in progress.' if name == 'holds_for' else 'Interrupted.'
                                for original, proposed in zip(observed.states, result):
                                    self.assertEqual(proposed, replace(original, hold=Hold(cause, detail,
                                                                                        candidate.ref, op.op_id)))
                                self.assertFalse(observed.held)

    def test_helpers_reject_context_with_different_release_identity(self):
        candidate = release(units=(GO, PY))
        op = operation(candidate)
        for incompatible in (release(101, units=candidate.units),
                             release(units=candidate.units, producer=OTHER)):
            for name, call in self.helper_calls(op, incompatible, observations(candidate)[0]):
                with self.subTest(context=incompatible.ref, helper=name), self.assertRaises(ValueError):
                    call()

    def test_helpers_require_release_by_keyword_without_a_default(self):
        candidate = release()
        op, observed = operation(candidate), observations(candidate)[0]
        calls = (
            lambda: holds_for(op, observed),
            lambda: states_after_failure(op, observed, 'Interrupted.'),
            lambda: next_phase(op, OperationPhase.HOLDS, confirmed=True),
            lambda: holds_for(op, observed, candidate),
            lambda: states_after_failure(op, observed, 'Interrupted.', candidate),
            lambda: next_phase(op, OperationPhase.HOLDS, candidate, confirmed=True),
        )
        for index, call in enumerate(calls):
            with self.subTest(call=index), self.assertRaises(TypeError):
                call()

    def test_helpers_refuse_none_wrong_context_types_and_propagate_port_errors(self):
        candidate = release()
        op, observed = operation(candidate), observations(candidate)[0]
        for invalid in (None, candidate.ref, 'r100-a1'):
            for name, call in self.helper_calls(op, invalid, observed):
                with self.subTest(context=invalid, helper=name), self.assertRaises(TypeError):
                    call()
        for error in (AccessDenied('Denied.'), Indeterminate('Unknown release.'),
                      RecordConflict('Conflicting record.'), RecordIntegrityError('Invalid release.')):
            for name, call in self.helper_calls(op, error, observed):
                with self.subTest(error=error, helper=name), self.assertRaises(type(error)) as caught:
                    call()
                self.assertIs(caught.exception, error)

    def test_dev_recovery_helpers_validate_complete_subsets_without_granting_execution(self):
        candidate = release(units=(GO, PY))
        for unit, observed in zip(candidate.units, observations(candidate)):
            op = operation(candidate, recovery=True, units=(unit,))
            for name, call in self.helper_calls(op, candidate, observed):
                with self.subTest(unit=unit, helper=name):
                    result = call()
                    if name == 'next_phase':
                        self.assertEqual(result, OperationPhase.REGISTRY_WRITE)
                    else:
                        self.assertTrue(all(state.hold.pending == candidate.ref
                                            and state.hold.operation == op.op_id for state in result))
            with self.assertRaises(ValueError):
                execution_units(op, candidate, self.decisions(candidate), gates(candidate), global_gates_passed=True)

    def test_hom_recovery_helpers_still_reject_partial_scope(self):
        candidate = release(units=(GO, PY))
        for unit, observed in zip(candidate.units, observations(candidate, Environment.HOM)):
            op = operation(candidate, Environment.HOM, recovery=True, units=(unit,))
            for name, call in self.helper_calls(op, candidate, observed):
                with self.subTest(unit=unit, helper=name), self.assertRaises(ValueError):
                    call()

    def test_dev_recovery_helpers_reject_units_outside_release(self):
        candidate = release()
        op = operation(candidate, recovery=True, units=(PY,))
        observed = observations(release(units=(GO, PY)))[1]
        for name, call in self.helper_calls(op, candidate, observed):
            with self.subTest(helper=name), self.assertRaises(ValueError):
                call()

    def test_hold_helpers_preserve_observation_scope_and_environment_checks(self):
        candidate = release()
        op = operation(candidate)
        for observed in (observations(candidate, Environment.HOM)[0],
                         observations(release(units=(GO, PY)))[1]):
            for name, call in self.helper_calls(op, candidate, observed)[:2]:
                with self.subTest(observed=observed, helper=name), self.assertRaises(ValueError):
                    call()

    def test_next_phase_preserves_copy_and_confirmation_checks_after_context_validation(self):
        candidate = release(units=(GO, PY))
        op = operation(candidate)
        with self.assertRaises(ValueError):
            next_phase(op, OperationPhase.COPY, release=candidate, confirmed=True)
        for unconfirmed in (None, 0, 1, 'true'):
            with self.subTest(confirmed=unconfirmed), self.assertRaises(ValueError):
                next_phase(op, OperationPhase.HOLDS, release=candidate, confirmed=unconfirmed)
        self.assertEqual(next_phase(op, OperationPhase.HOLDS, release=candidate, confirmed=False),
                         OperationPhase.HOLDS)
        error = Indeterminate('Hold confirmation unknown.')
        with self.assertRaises(Indeterminate) as caught:
            next_phase(op, OperationPhase.HOLDS, release=candidate, confirmed=error)
        self.assertIs(caught.exception, error)
        for unit in candidate.units:
            with self.subTest(unit=unit), self.assertRaises(ValueError):
                next_phase(operation(candidate, units=(unit,)), OperationPhase.HOLDS,
                           release=candidate, confirmed=False)


class TransitionRulesTests(RuleCase):
    def test_lc_10_second_tag_failure_holds_both_without_success(self):
        candidate = release()
        observed = observations(candidate)[0]
        proposed = states_after_failure(operation(candidate), observed, 'Second tag failed.', release=candidate)
        self.assertEqual(tuple(state.artifact for state in proposed), GO.unit.members)
        self.assertTrue(all(state.hold.cause is HoldCause.INCOMPLETE_OPERATION for state in proposed))
        self.assertEqual(self.failure(candidate).status, TerminalStatus.FAILED)

    def test_lc_11_holds_cover_every_member_before_registry_phase(self):
        candidate = release()
        observed = observations(candidate)[0]
        proposed = holds_for(operation(candidate), observed, release=candidate)
        self.assertEqual(len(proposed), 2)
        self.assertTrue(all(state.hold.cause is HoldCause.WRITE_IN_PROGRESS for state in proposed))
        self.assertEqual(next_phase(operation(candidate), OperationPhase.HOLDS, release=candidate, confirmed=False),
                         OperationPhase.HOLDS)
        self.assertEqual(next_phase(operation(candidate), OperationPhase.HOLDS, release=candidate, confirmed=True),
                         OperationPhase.REGISTRY_WRITE)
        self.assertFalse(observed.held)

    def test_lc_12_final_readback_mismatch_never_proposes_promoted(self):
        candidate = release()
        read_back = observations(candidate, confirmed=True)[0].stable
        for bad in (read_back[:1], (read_back[0], replace(read_back[1], digest=digest(777)))):
            with self.subTest(read_back=bad), self.assertRaises(ValueError):
                receipt_from_read_back(operation(candidate), candidate, GO, bad, NOW)

    def test_lc_13_recovery_preserves_newest_watermark_and_holds(self):
        candidate, newer = release(100), release(102)
        op = operation(candidate, recovery=True)
        observed = observations(candidate, current=newer, mark=newer, confirmed=True)[0]
        receipt = self.promoted(candidate, op)
        result = states_after_success(op, candidate, observed, receipt=receipt, evidence=(event(receipt),))
        self.assertTrue(all(state.watermark.release == newer.ref for state in result))
        self.assertTrue(all(state.current == candidate.ref and state.hold.cause is HoldCause.POST_RECOVERY
                            for state in result))

    def test_lc_32_ambiguous_readback_keeps_holds_without_terminal(self):
        candidate = release()
        error = Indeterminate('Ambiguous stable.')
        with self.assertRaises(Indeterminate) as caught:
            receipt_from_read_back(operation(candidate), candidate, GO, error, NOW)
        self.assertIs(caught.exception, error)
        states = states_after_failure(operation(candidate), observations(candidate)[0], 'Read-back unknown.',
                                      release=candidate)
        self.assertTrue(all(state.held for state in states))

    def test_lc_33_first_member_written_interruption_never_creates_partial_success(self):
        candidate = release()
        partial = (StableObservation(Environment.DEV, GO.unit.members[0], candidate.images[0].digest),
                   StableObservation(Environment.DEV, GO.unit.members[1], None))
        with self.assertRaises(ValueError):
            receipt_from_read_back(operation(candidate), candidate, GO, partial, NOW)
        self.assertTrue(all(state.held for state in holds_for(operation(candidate), observations(candidate)[0],
                                                             release=candidate)))

    def test_lc_34_metadata_failure_reholds_pair_without_rewriting_terminal(self):
        candidate = release()
        op = operation(candidate)
        receipt = self.promoted(candidate)
        states = states_after_failure(op, observations(candidate, confirmed=True)[0], 'State write failed.',
                                      release=candidate)
        self.assertTrue(all(state.held for state in states))
        self.assertEqual(receipt.status, TerminalStatus.PROMOTED)
        with self.assertRaises(ValueError):
            receipt_for_failure(op, candidate, GO, OperationPhase.EVIDENCE, 'State write failed.', NOW)

    def test_lc_35_readback_errors_never_become_confirmed_absence(self):
        candidate = release()
        for error in (AccessDenied('Denied.'), RecordConflict('Conflict.'),
                      RecordIntegrityError('Invalid response.'), Indeterminate('Timeout.')):
            with self.subTest(error=type(error).__name__), self.assertRaises(type(error)) as caught:
                receipt_from_read_back(operation(candidate), candidate, GO, (error,), NOW)
            self.assertIs(caught.exception, error)

    def test_lc_40_successful_recovery_retains_post_recovery_pause(self):
        candidate = release()
        op = operation(candidate, recovery=True)
        receipt = self.promoted(candidate, op)
        result = states_after_success(op, candidate, observations(candidate, confirmed=True)[0],
                                      receipt=receipt, evidence=(event(receipt),))
        self.assertTrue(all(state.hold.detail == op.reason for state in result))
        observed = replace(observations(candidate, confirmed=True)[0], states=result)
        self.assertEqual(self.evaluate(candidate, observed=(observed,)).reasons, (BlockReason.UNIT_HELD,))

    def test_a2_05_second_hold_unconfirmed_never_advances_to_registry(self):
        candidate = release()
        op = operation(candidate)
        proposed = holds_for(op, observations(candidate)[0], release=candidate)
        self.assertEqual(len(proposed), 2)
        self.assertEqual(next_phase(op, OperationPhase.HOLDS, release=candidate, confirmed=False), OperationPhase.HOLDS)
        with self.assertRaises(Indeterminate):
            next_phase(op, OperationPhase.HOLDS, release=candidate, confirmed=Indeterminate('Second hold unknown.'))

    def test_a2_06_failure_after_first_registry_write_is_failed_for_whole_pair(self):
        candidate = release()
        receipt = self.failure(candidate)
        self.assertEqual(receipt.failed_phase, OperationPhase.REGISTRY_WRITE)
        self.assertEqual(receipt.digests, ())
        self.assertTrue(all(state.held for state in states_after_failure(
            operation(candidate), observations(candidate)[0], receipt.detail, release=candidate)))

    def test_a2_07_absent_member_readback_never_confirms_candidate(self):
        candidate = release()
        observed = observations(candidate)[0]
        with self.assertRaises(ValueError):
            receipt_from_read_back(operation(candidate), candidate, GO, observed.stable, NOW)
        failed = receipt_for_failure(operation(candidate), candidate, GO,
                                     OperationPhase.READ_BACK, 'Digest mismatch.', NOW)
        self.assertEqual(failed.status, TerminalStatus.FAILED)

    def test_a2_08_receipt_persistence_unknown_cannot_clear_holds(self):
        candidate = release()
        op = operation(candidate)
        observed = observations(candidate, confirmed=True)[0]
        with self.assertRaises(Indeterminate):
            states_after_success(op, candidate, observed, receipt=Indeterminate('Lost response.'), evidence=())
        with self.assertRaises(ValueError):
            receipt_for_failure(op, candidate, GO, OperationPhase.RECEIPT, 'Receipt unknown.', NOW)
        self.assertTrue(all(state.held for state in states_after_failure(op, observed, 'Reconcile receipt.',
                                                                       release=candidate)))

    def test_a2_09_internal_retry_preserves_terminal_content_and_timestamp(self):
        candidate = release()
        op = operation(candidate)
        receipt = self.promoted(candidate)
        read_back = observations(candidate, confirmed=True)[0].stable
        self.assertEqual(receipt_from_read_back(op, candidate, GO, read_back, NOW + timedelta(hours=1),
                                               existing=receipt), receipt)
        failed = self.failure(candidate)
        self.assertEqual(receipt_for_failure(op, candidate, GO, failed.failed_phase, failed.detail,
                                             NOW + timedelta(hours=1), existing=failed), failed)
        self.assertEqual(holds_for(op, observations(candidate)[0], release=candidate),
                         holds_for(op, observations(candidate)[0], release=candidate))

    def test_a2_20_failed_is_never_reopened_by_same_op_or_promote_rerun(self):
        candidate = release()
        failed = self.failure(candidate)
        with self.assertRaises(ValueError):
            receipt_from_read_back(operation(candidate), candidate, GO,
                                   observations(candidate, confirmed=True)[0].stable, NOW, existing=failed)
        rerun = operation(candidate, attempt=2)
        self.assertNotEqual(rerun.op_id, failed.op_id)
        self.assertEqual(execution_units(rerun, candidate, self.decisions(candidate), gates(candidate),
                                        global_gates_passed=True, previous_receipts=(failed,)), ())
        self.assertNotEqual(operation(candidate, recovery=True).op_id, failed.op_id)

    def test_success_requires_read_back_receipt_and_matching_terminal_evidence(self):
        candidate = release()
        op = operation(candidate)
        receipt = self.promoted(candidate)
        observed = observations(candidate, confirmed=True)[0]
        for evidence in ((), (event(receipt, EvidenceKind.STARTED),), (event(receipt, EvidenceKind.FAILED),)):
            with self.subTest(evidence=evidence), self.assertRaises(ValueError):
                states_after_success(op, candidate, observed, receipt=receipt, evidence=evidence)
        result = states_after_success(op, candidate, observed, receipt=receipt, evidence=(event(receipt),))
        self.assertTrue(all(not state.held and state.current == candidate.ref for state in result))
        self.assertTrue(all(state.watermark == Watermark(candidate.ref) for state in result))

    def test_cross_producer_success_and_recovery_cannot_advance_watermark(self):
        candidate = release()
        foreign = release(producer=OTHER)
        for recover in (False, True):
            op = operation(candidate, recovery=recover)
            receipt = self.promoted(candidate, op)
            with self.subTest(recover=recover), self.assertRaises(ProducerOrderUndefined):
                states_after_success(op, candidate, observations(candidate, mark=foreign, confirmed=True)[0],
                                     receipt=receipt, evidence=(event(receipt),))

    def test_phase_order_skips_dev_copy_and_receipt_unknown_cannot_advance(self):
        candidate = release()
        for environment in Environment:
            op = operation(candidate, environment)
            phases = [OperationPhase.GATES]
            while (phase := next_phase(op, phases[-1], release=candidate, confirmed=True)) is not None:
                phases.append(phase)
            expected = ['GATES', 'HOLDS', 'REGISTRY_WRITE', 'READ_BACK', 'RECEIPT', 'EVIDENCE']
            if environment is Environment.HOM:
                expected.insert(1, 'COPY')
            self.assertEqual([item.value for item in phases], expected)
            with self.assertRaises(Indeterminate):
                next_phase(op, OperationPhase.RECEIPT, release=candidate, confirmed=Indeterminate('Unknown receipt.'))


class RecoveryRulesTests(RuleCase):
    def aggregate(self, candidate):
        return V1PromotionReceipt(candidate.ref, digest(999),
                                  tuple((image.artifact, image.digest) for image in candidate.images))

    def test_lc_15_historical_recovery_requires_successful_hom_aggregate(self):
        candidate = release()
        self.assertIsNone(recovery_target(candidate, GO, Environment.HOM, historical_v1=True,
                                          manifest_digest=digest(999)))
        target = self.aggregate(candidate)
        self.assertEqual(recovery_target(candidate, GO, Environment.HOM, v1_promotions=(target,),
                                         historical_v1=True, manifest_digest=digest(999)), target)

    def test_lc_37_receipt_for_other_content_is_not_a_recovery_target(self):
        candidate = release()
        wrong = replace(self.aggregate(candidate), digests=((GO.unit.members[0], digest(888)),
                                                            (GO.unit.members[1], digest(889))))
        with self.assertRaises(ValueError):
            recovery_target(candidate, GO, Environment.HOM, v1_promotions=(wrong,),
                            historical_v1=True, manifest_digest=digest(999))
        with self.assertRaises(ValueError):
            recovery_target(candidate, GO, Environment.HOM, v1_promotions=(self.aggregate(candidate),),
                            historical_v1=True, manifest_digest=digest(998))

    def test_lc_39_recovery_operation_requires_nonblank_reason(self):
        candidate = release()
        with self.assertRaises(ValueError):
            replace(operation(candidate, recovery=True), reason=' ')
        self.assertTrue(operation(candidate, recovery=True).reason)

    def test_a2_15_v1_aggregate_remains_authoritative_without_v2_receipt(self):
        candidate = release(units=(GO, PY))
        target = self.aggregate(candidate)
        self.assertEqual(recovery_target(candidate, PY, Environment.HOM, v1_promotions=(target,),
                                         historical_v1=True, manifest_digest=digest(999)), target)
        # The explicit version, not the presence/absence of a sidecar, selects v1.
        self.assertIsNone(recovery_target(candidate, PY, Environment.HOM, v1_promotions=(target,)))

    def test_a2_16_v2_target_requires_exact_promoted_unit_receipt_without_authorizing_partial_hom(self):
        candidate = release(units=(GO, PY))
        op = operation(candidate, Environment.HOM)
        receipt = self.promoted(candidate, op, PY)
        self.assertEqual(recovery_target(candidate, PY, Environment.HOM, receipts=(receipt,)), receipt)
        failed = self.failure(candidate, op, PY)
        self.assertIsNone(recovery_target(candidate, PY, Environment.HOM, receipts=(failed,)))
        with self.assertRaises(ValueError):
            execution_units(operation(candidate, Environment.HOM, recovery=True, units=(PY,)), candidate,
                            self.decisions(candidate, environment=Environment.HOM), gates(candidate),
                            global_gates_passed=True)

    def test_a2_17_v2_aggregate_needs_complete_simultaneous_current_proof(self):
        candidate = release(units=(GO, PY))
        op = operation(candidate, Environment.HOM)
        receipts = tuple(self.promoted(candidate, op, unit) for unit in candidate.units)
        observed = observations(candidate, Environment.HOM, current=candidate, confirmed=True)
        evidence = tuple(event(item) for item in receipts)
        self.assertTrue(aggregate_ready(candidate, Environment.HOM, receipts, observed, evidence))
        self.assertFalse(aggregate_ready(candidate, Environment.HOM, receipts[:1], observed, evidence[:1]))
        self.assertFalse(aggregate_ready(candidate, Environment.HOM, receipts, observed, ()))
        drifted = (observed[0], replace(observed[1], stable=(replace(observed[1].stable[0], digest=digest(77)),
                                                             *observed[1].stable[1:])))
        self.assertFalse(aggregate_ready(candidate, Environment.HOM, receipts, drifted, evidence))
        self.assertFalse(aggregate_ready(candidate, Environment.HOM, receipts,
                                         observations(candidate, Environment.HOM, current=candidate,
                                                      held=(PY,), confirmed=True), evidence))

    def test_complete_current_aggregate_does_not_require_identical_operation_ids(self):
        candidate = release(units=(GO, PY))
        for environment in Environment:
            first = operation(candidate, environment)
            second = replace(first, op_id=OperationId.parse('op-promote-r201-a1'))
            receipts = (self.promoted(candidate, first, GO), self.promoted(candidate, second, PY))
            self.assertNotEqual(receipts[0].op_id, receipts[1].op_id)
            self.assertTrue(aggregate_ready(candidate, environment, receipts,
                                            observations(candidate, environment, current=candidate,
                                                         confirmed=True), tuple(event(item) for item in receipts)))

    def test_ambiguous_v2_operation_history_needs_explicit_id_not_guessed_order(self):
        candidate = release()
        first = self.promoted(candidate)
        second = self.promoted(candidate, operation(candidate, attempt=2))
        with self.assertRaises(ValueError):
            recovery_target(candidate, GO, Environment.DEV, receipts=(second, first))
        self.assertEqual(recovery_target(candidate, GO, Environment.DEV, receipts=(second, first),
                                         op_id=first.op_id), first)
        with self.assertRaises(ValueError):
            recovery_target(candidate, GO, Environment.DEV, receipts=(first, self.failure(candidate)))

    def test_recovery_history_wrong_scope_corrupt_content_and_unknown_results_abort(self):
        candidate = release()
        for history in ((self.promoted(candidate, operation(candidate, Environment.HOM)),),
                        (replace(self.promoted(candidate), digests=(('go1-26', digest(1)),
                                                                   ('go1-26-dev', digest(2)))),)):
            with self.subTest(history=history), self.assertRaises(ValueError):
                recovery_target(candidate, GO, Environment.DEV, receipts=history)
        with self.assertRaises(Indeterminate):
            recovery_target(candidate, GO, Environment.DEV, receipts=Indeterminate('History incomplete.'))


if __name__ == '__main__':
    unittest.main()
