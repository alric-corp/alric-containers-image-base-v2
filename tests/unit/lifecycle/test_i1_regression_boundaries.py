"""Permanent effects boundaries missing from the I1 acceptance tests.

References are CL-05A at aba2095: sections 3, 4, 5.1-5.3 and 7 (P1),
plus N4b of the CL-05B supplement. Diagnostic refinements are not frozen here.

Successful manual re-promotion after PROMOTED with pending metadata is probed
separately: the contract defines generic resume and forbids repair without G2,
but does not explicitly settle that combination. These tests protect the
established refusals without approving that additional authorization path.
"""
import unittest
from unittest.mock import patch

from distroless_factory.lifecycle import rules
from distroless_factory.lifecycle.identity import OperationId
from distroless_factory.lifecycle.model import (
    ArtifactState, Operation, OperationPhase, StableObservation,
    TerminalStatus, Watermark,
)
from distroless_factory.lifecycle.ports import Indeterminate
from distroless_factory.lifecycle.usecases import (
    Attempt, PlanStatus, ReconcileMode, UnitOutcome,
    execute_promotion, plan_promotion, reconcile_operation,
)
from tests.unit.lifecycle.usecase_fakes import (
    DEV, GO, HOM, NOW, OP, OTHER, PY, WRITES, World, context, release,
)

NEW_OP = OperationId.parse('op-promote-r201-a1')


class I1RegressionBoundaryTests(unittest.TestCase):
    def setUp(self):
        self.world = World()
        self.candidate = self.world.publish(release(100), environments=(DEV, HOM))

    def failed_receipt(self, environment=DEV):
        operation = Operation(OP, environment, self.candidate.ref, self.candidate.units)
        return rules.receipt_for_failure(operation, self.candidate, GO,
                                         OperationPhase.READ_BACK, 'Confirmed mismatch.', NOW)

    def assert_pair_held_and_python_not_started(self, report):
        self.assertEqual(report.attempt, Attempt.ENDED)
        self.assertIsNotNone(report.cause)
        self.assertEqual(report.unit(PY).outcome, UnitOutcome.NOT_STARTED)
        self.assertFalse(report.aggregate_ready)
        for name in GO.unit.members:
            state = self.world.state(name)
            self.assertTrue(state.held)
            self.assertEqual((state.hold.operation, state.hold.pending), (OP, self.candidate.ref))
        self.assertIsNone(self.world.state('python3-14'))
        self.assertFalse(self.world.written('python3-14'))

    def test_history_from_another_environment_never_produces_an_executable_plan(self):
        """CL-05A section 3: history must bind the requested unit and environment."""
        for target, foreign in ((DEV, HOM), (HOM, DEV)):
            with self.subTest(environment=target):
                self.world.misfiled[:] = [(target, GO, self.failed_receipt(foreign))]
                with self.assertRaises(ValueError):
                    plan_promotion(self.world.ports, target, NEW_OP)
                self.assertIn(('TerminalReceipts.history', target, GO), self.world.calls)
                self.assertEqual(self.world.writes(), [])

    def test_invalid_read_back_record_stops_inside_the_unit_without_releasing_holds(self):
        """CL-05A sections 2 and 5.1: invalid facts stop the whole attempt."""
        plan = plan_promotion(self.world.ports, DEV, OP)
        read_stable = self.world.ports.registry.read_stable

        def wrong_environment_after_write(environment, name):
            observed = read_stable(environment, name)
            if name == 'go1-26-dev' and self.world.written(name):
                return StableObservation(HOM, name, observed.digest)
            return observed

        # Return a well-typed record with a wrong binding through the existing fake.
        with patch.object(self.world.ports.registry, 'read_stable',
                          side_effect=wrong_environment_after_write):
            report = execute_promotion(self.world.ports, plan, context())

        self.assert_pair_held_and_python_not_started(report)
        self.assertEqual(self.world.receipts, {})
        self.assertEqual(self.world.events, {})
        self.assertNotIn('TerminalReceipts.create', self.world.names())
        self.assertTrue(all(call[1].held for call in self.world.writes() if call[0] == 'UnitStates.write'))

    def test_divergent_existing_receipt_is_preserved_without_another_terminal(self):
        """CL-05A section 5.2 and N4b: existing authority is never overwritten."""
        plan = plan_promotion(self.world.ports, DEV, OP)
        existing = self.failed_receipt()
        read_receipt = self.world.ports.receipts.read

        def conflicting_receipt_after_admission(environment, unit, op_id):
            if (environment is DEV and unit == GO and op_id == OP
                    and self.world.written('go1-26-dev')):
                self.world.receipts[environment, unit, op_id] = existing
            return read_receipt(environment, unit, op_id)

        # Defensive late-record injection, not a model of a valid concurrent writer
        # under G1. No fake interface or production implementation is changed.
        with patch.object(self.world.ports.receipts, 'read',
                          side_effect=conflicting_receipt_after_admission):
            report = execute_promotion(self.world.ports, plan, context())

        self.assert_pair_held_and_python_not_started(report)
        self.assertEqual(self.world.receipts, {(DEV, GO, OP): existing})
        self.assertEqual(self.world.events, {})
        self.assertNotIn('TerminalReceipts.create', self.world.names())
        self.assertNotIn('TerminalReceipts.record', self.world.names())
        self.assertTrue(all(call[1].held for call in self.world.writes() if call[0] == 'UnitStates.write'))

    def assert_failed_repair_preserves_recorded_state(self):
        receipt = self.failed_receipt()
        self.world.receipts[DEV, GO, OP] = receipt
        states, stable = dict(self.world.states), dict(self.world.stable)
        receipts, events = dict(self.world.receipts), dict(self.world.events)

        result = reconcile_operation(self.world.ports, DEV, op_id=OP,
                                     mode=ReconcileMode.REPAIR, context=context())

        # The diagnostic class/detail may be refined; the protected facts may not.
        self.assertEqual(result[0].unit(GO).repaired, ())
        self.assertEqual(self.world.writes(), [])
        self.assertEqual(self.world.states, states)
        self.assertEqual(self.world.stable, stable)
        self.assertEqual(self.world.receipts, receipts)
        self.assertEqual(self.world.events, events)

    def test_failed_repair_preserves_a_newer_watermark_without_current(self):
        """CL-05A section 5.3: an old FAILED cannot re-hold a state that advanced."""
        newer = release(101)
        for name in GO.unit.members:
            self.world.states[DEV, name] = ArtifactState(DEV, name, watermark=Watermark(newer.ref))
        self.assertTrue(all(state.current is None for state in self.world.states.values()))
        self.assert_failed_repair_preserves_recorded_state()

    def test_failed_repair_preserves_foreign_current_or_watermark_without_ordering(self):
        """CL-05A sections 1 and 5.3: foreign producers have no established order."""
        foreign = release(1, producer=OTHER)
        for source in ('current', 'watermark'):
            with self.subTest(source=source):
                self.world.states.clear()
                self.world.stable.clear()
                for name in GO.unit.members:
                    if source == 'current':
                        image = foreign.image(name)
                        state = ArtifactState(DEV, name, foreign.ref, image.digest)
                        self.world.stable[DEV, name] = image.digest
                    else:
                        state = ArtifactState(DEV, name, watermark=Watermark(foreign.ref))
                    self.world.states[DEV, name] = state
                self.assert_failed_repair_preserves_recorded_state()

    def test_manual_resume_keeps_the_failed_retry_veto(self):
        """CL-05A section 5.2 and P1 baseline: resume does not reopen FAILED."""
        world = World()
        candidate = world.publish(release(100, units=(GO,)))
        world.lost_writes = {'go1-26-dev'}
        original = execute_promotion(world.ports, plan_promotion(world.ports, DEV, OP), context())
        failed = original.unit(GO).receipt
        self.assertEqual(failed.status, TerminalStatus.FAILED)
        states, receipts = dict(world.states), dict(world.receipts)
        world.lost_writes.clear()
        mark = len(world.calls)

        plan = plan_promotion(world.ports, DEV, NEW_OP, requested=candidate.ref, resume=True)
        report = execute_promotion(world.ports, plan, context(op_id=NEW_OP))

        self.assertIn(failed, report.replan.history)
        self.assertEqual(report.promoted, ())
        self.assertEqual([call for call in world.calls[mark:] if call[0] in WRITES], [])
        self.assertEqual(world.states, states)
        self.assertEqual(world.receipts, receipts)
        self.assertNotIn((DEV, GO, NEW_OP), world.receipts)


class PendingPromotedOperationBoundaryTests(unittest.TestCase):
    """Only established refusals around PROMOTED with pending metadata are fixed."""

    def setUp(self):
        self.world = World()
        self.candidate = self.world.publish(release(100, units=(GO,)))
        # The derived event persisted, but its reply was lost. The receipt is
        # authoritative; whether the old event persisted cannot authorize a retry.
        self.world.fail('TerminalReceipts.record', Indeterminate('Event response lost.'), after=True)
        self.original_plan = plan_promotion(self.world.ports, DEV, OP)
        original = execute_promotion(self.world.ports, self.original_plan, context())
        self.assertEqual(original.unit(GO).receipt.status, TerminalStatus.PROMOTED)
        self.assertTrue(all(self.world.state(name).held for name in GO.unit.members))
        self.assertTrue(all(self.world.stable[DEV, name] == self.candidate.image(name).digest
                            for name in GO.unit.members))
        self.states = dict(self.world.states)
        self.receipts = dict(self.world.receipts)
        self.events = dict(self.world.events)
        self.mark = len(self.world.writes())

    def assert_old_operation_untouched(self):
        self.assertEqual(self.world.writes()[self.mark:], [])
        self.assertEqual(self.world.states, self.states)
        self.assertEqual(self.world.receipts, self.receipts)
        self.assertEqual(self.world.events, self.events)

    def test_scheduled_or_merely_requested_promotion_still_respects_pending_holds(self):
        """CO-02 section 6; CL-05A section 3: an old receipt is not resume authority."""
        for options in ({}, {'requested': self.candidate.ref}):
            with self.subTest(options=options):
                plan = plan_promotion(self.world.ports, DEV, NEW_OP, **options)
                self.assertEqual(plan.status, PlanStatus.BLOCKED)
                self.assertIsNone(plan.operation)
                self.assert_old_operation_untouched()

    def test_original_operation_cannot_replay_effects_after_promoted(self):
        """CL-05A section 3 and N4b: a used op_id never resumes promotion."""
        mark = len(self.world.calls)
        report = execute_promotion(self.world.ports, self.original_plan, context())
        self.assertEqual(report.attempt, Attempt.ENDED)
        self.assertIsNotNone(report.cause)
        self.assertEqual(report.unit(GO).outcome, UnitOutcome.NOT_STARTED)
        self.assertNotIn('ArtifactVerifier.verify', [call[0] for call in self.world.calls[mark:]])
        self.assert_old_operation_untouched()

    def test_resume_does_not_use_old_promoted_as_current_approval(self):
        """CL-05A sections 1-3: resume retains global approval requirements."""
        del self.world.approvals[self.candidate.ref, DEV]
        plan = plan_promotion(self.world.ports, DEV, NEW_OP,
                              requested=self.candidate.ref, resume=True)
        self.assertEqual(plan.status, PlanStatus.BLOCKED)
        self.assertIsNone(plan.operation)
        self.assert_old_operation_untouched()


if __name__ == '__main__':
    unittest.main()
