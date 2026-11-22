"""Whole-release G3/G4 barriers, including interruption after the first observable side effect."""
from dataclasses import replace
import unittest
from unittest.mock import Mock

from distroless_factory.lifecycle.hom_promotion import (
    PromotionHold, RecordsView, execute_hom, verify_gates,
)
from distroless_factory.lifecycle.model import Environment, GateStatus, Operation
from distroless_factory.lifecycle.ports import AccessDenied, Indeterminate
from tests.unit.lifecycle.usecase_fakes import DEV, HOM, OP, World, release


class HomPromotionTests(unittest.TestCase):
    def setUp(self):
        self.world = World()
        self.release = self.world.publish(release(), environments=(DEV, HOM))
        p = self.world.ports
        self.view = RecordsView(p.states, p.receipts, p.registry)
        self.operation = Operation(OP, HOM, self.release.ref, self.release.units)
        self.copy = Mock()
        self.bind = Mock()

    def execute(self, bound=False):
        p = self.world.ports
        return execute_hom(self.operation, self.release, writer=self.view, reader=self.view,
                           policies=p.policies, approval=self.world.approvals.get((self.release.ref, HOM)),
                           clock=p.clock, copy_and_verify=self.copy, previously_bound=bound, bind_plan=self.bind)

    def test_every_hold_and_readback_precedes_first_terminal_receipt(self):
        got = self.execute()
        self.assertEqual(len(got), len(self.release.units))
        names = self.world.names()
        first_write = names.index('ImageRegistry.write_stable')
        first_receipt = names.index('TerminalReceipts.create')
        self.assertEqual(names[:first_write].count('UnitStates.write'), len(self.release.images))
        last_write = max(i for i, n in enumerate(names) if n == 'ImageRegistry.write_stable')
        self.assertEqual(names[last_write:first_receipt].count('ImageRegistry.read_stable'), len(self.release.images))
        self.assertEqual(self.view.proven(self.release, HOM, (OP,) * len(got)), got)
        self.world.calls.clear()
        self.assertEqual(self.execute(bound=True), got)
        self.assertEqual(self.world.writes(), [])
        self.copy.assert_called_with(read_only=True)

    def test_missing_approval_and_disabled_policy_have_no_copy(self):
        self.world.approvals.pop((self.release.ref, HOM))
        with self.assertRaisesRegex(PromotionHold, 'APPROVAL_MISSING'):
            self.execute()
        self.copy.assert_not_called()
        self.world.policy[HOM] = replace(self.world.policy[HOM], enabled=False)
        with self.assertRaisesRegex(PromotionHold, 'POLICY_DISABLED'):
            self.execute()
        self.assertFalse(self.world.writes())

    def test_partial_copy_does_not_admit_any_unit(self):
        self.copy.side_effect = Indeterminate('partial upload')
        with self.assertRaises(Indeterminate):
            self.execute()
        self.assertFalse(self.world.writes())

    def test_last_member_divergence_is_a_barrier_to_every_receipt(self):
        self.world.lost_writes.add(self.release.images[-1].artifact)
        with self.assertRaises((PromotionHold, ValueError)):
            self.execute()
        self.assertEqual(self.world.receipts, {})
        self.assertTrue(all(self.world.state(i.artifact, HOM).held for i in self.release.images))
        self.world.lost_writes.clear()
        self.assertEqual(len(self.execute(bound=True)), len(self.release.units))

    def test_failure_after_first_receipt_resumes_identical_receipt_without_marking_release_done(self):
        self.world.fail('TerminalReceipts.create', Indeterminate('lost response'), after=True)
        with self.assertRaises(Indeterminate):
            self.execute()
        first = next(iter(self.world.receipts.values()))
        self.assertTrue(all(self.world.state(i.artifact, HOM).held for i in self.release.images))
        self.assertIn(first, self.execute(bound=True))

    def test_access_denied_readback_never_becomes_absence(self):
        self.world.fail('TerminalReceipts.read', AccessDenied('denied'))
        with self.assertRaises(AccessDenied):
            self.execute()
        self.assertFalse(self.world.writes())

    def test_missing_or_wrong_environment_dev_receipts(self):
        self.execute()
        with self.assertRaisesRegex(PromotionHold, 'missing'):
            self.view.proven(self.release, DEV, (OP,) * len(self.release.units))
        with self.assertRaisesRegex(PromotionHold, 'missing'):
            self.view.proven(self.release, HOM, ())

    def test_gate_result_must_cover_exact_artifact_and_digest(self):
        image = self.release.images[0]
        good = self.world.ports.verifier.verify(DEV, self.release.ref.producer, image)
        for results in ((), good[:1], (good[0], good[0]), (replace(good[0], digest='sha256:' + '1'*64), good[1])):
            with self.subTest(results=results):
                with self.assertRaises(PromotionHold):
                    verify_gates(Mock(verify=Mock(return_value=results)), DEV, self.release)
