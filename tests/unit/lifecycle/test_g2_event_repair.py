"""G2.2A: REPAIR writes the missing terminal event of a PROMOTED receipt (G2 §5.1).

Every expected event is built here from the receipt fields, never by the code under
test, and the fake only returns what was stored. The call log shows each write. Nothing
here proves S3, ECR, real pagination, permissions, retention or operational exclusion.
"""
from dataclasses import replace
import unittest
from unittest.mock import patch

from distroless_factory.lifecycle import rules
from distroless_factory.lifecycle.identity import UnitId
from distroless_factory.lifecycle.model import (
    ArtifactState, DerivedEvidence, EvidenceKind, Hold, HoldCause, Operation, OperationPhase, StableObservation,
    Watermark,
)
from distroless_factory.lifecycle.ports import AccessDenied, CreateOutcome, Indeterminate, RecordConflict
from distroless_factory.lifecycle.usecases import (
    EvidenceVerdict, ReconcileClass, ReconcileMode, execute_promotion, plan_promotion, reconcile_operation,
)
from tests.unit.lifecycle.test_g2_evidence import REPAIRER, EvidenceCase
from tests.unit.lifecycle.usecase_fakes import DEV, GO, NOW, OP, OTHER, PY, WRITES, context, digest, release

COMPLETED = EvidenceKind.COMPLETED
CONSISTENT, ABSENT, CONTRADICTORY = EvidenceVerdict.CONSISTENT, EvidenceVerdict.ABSENT, EvidenceVerdict.CONTRADICTORY
JAVA, NODE = UnitId('java21'), UnitId('nodejs24')
RECORD, EVIDENCE = 'TerminalReceipts.record', 'TerminalReceipts.evidence'


class EventRepairCase(EvidenceCase):
    def expected(self, receipt):
        """The deterministic event of CL-05A §4, from the receipt fields alone."""
        return DerivedEvidence(COMPLETED, receipt.unit, receipt.op_id, receipt.environment, receipt.release,
                               receipt.completed_at)

    def held(self, unit=GO):
        """A PROMOTED receipt bound to its release and a confirming stable, with the holds of the
        operation still in place, as an interrupted run leaves them; no event."""
        read_back = tuple(StableObservation(DEV, name, self.r100.image(name).digest) for name in unit.unit.members)
        receipt = rules.receipt_from_read_back(self.operation, self.r100, unit, read_back, NOW)
        self.world.receipts[DEV, unit, OP] = receipt
        self.hold(unit)
        self.world.stable.update({(DEV, item.artifact): item.digest for item in read_back})
        return receipt

    def repair(self, op_id=OP):
        """One REPAIR call: its result, the write calls it made and every call it made."""
        mark = len(self.world.calls)
        result = reconcile_operation(self.world.ports, DEV, op_id=op_id, mode=ReconcileMode.REPAIR,
                                     context=REPAIRER)[0]
        calls = self.world.calls[mark:]
        return result, [call for call in calls if call[0] in WRITES], calls

    def assert_only_the_event_changed(self, before, receipt):
        states, stable, receipts, events, stray = before
        self.assertEqual((self.world.states, self.world.stable, self.world.receipts, self.world.stray_events),
                         (states, stable, receipts, stray))
        self.assertEqual(self.world.events, {**events, (DEV, receipt.unit, OP, COMPLETED): self.expected(receipt)})


class EventRepairTests(EventRepairCase):
    def test_missing_event_under_own_holds_adds_only_the_record(self):
        receipt = self.held()
        before = self.snapshot()
        result, writes, calls = self.repair()
        item = result.unit(GO)
        self.assertEqual(writes, [(RECORD, self.expected(receipt))])
        self.assertEqual((item.classification, item.evidence, item.repaired, item.unconfirmed),
                         (ReconcileClass.PROMOTED_INCOMPLETE, CONSISTENT, ('event',), ()))
        self.assertIn('The holds stay', item.detail)
        # One complete read, the single write, then one complete re-read of the same key.
        self.assertEqual([call for call in calls if call[0] == RECORD or call[:3] == (EVIDENCE, DEV, GO)],
                         [(EVIDENCE, DEV, GO, OP), (RECORD, self.expected(receipt)), (EVIDENCE, DEV, GO, OP)])
        self.assert_only_the_event_changed(before, receipt)
        for name in GO.unit.members:
            self.assertEqual((self.world.state(name).hold.operation, self.world.state(name).hold.cause),
                             (OP, HoldCause.WRITE_IN_PROGRESS))

    def test_missing_event_with_final_states_is_written_confirmed_and_complete(self):
        receipt = self.promoted()
        before = self.snapshot()
        result, writes, calls = self.repair()
        item = result.unit(GO)
        self.assertEqual(writes, [(RECORD, self.expected(receipt))])
        self.assertEqual((item.classification, item.evidence, item.repaired, item.unconfirmed),
                         (ReconcileClass.COMPLETE, CONSISTENT, ('event',), ()))
        self.assertEqual([call for call in calls if call[0] == RECORD or call[:3] == (EVIDENCE, DEV, GO)],
                         [(EVIDENCE, DEV, GO, OP), (RECORD, self.expected(receipt)), (EVIDENCE, DEV, GO, OP)])
        self.assert_only_the_event_changed(before, receipt)
        # The event comes from the receipt, never from the clock or the repairer's own operation.
        self.assertNotIn('Clock.now', [call[0] for call in calls])
        self.assertNotEqual(REPAIRER.op_id, OP)
        self.assertEqual(self.judged(self.inspect()), (ReconcileClass.COMPLETE, CONSISTENT))

    def test_an_identical_event_already_stored_is_never_written_again(self):
        for arrange, expected in ((self.held, ReconcileClass.PROMOTED_INCOMPLETE),
                                  (self.promoted, ReconcileClass.COMPLETE)):
            with self.subTest(states=arrange.__name__):
                self.reset()
                receipt = arrange()
                self.store(self.expected(receipt))
                result, writes, calls = self.repair()
                self.assertEqual(writes, [])
                self.assertNotIn(RECORD, [call[0] for call in calls])
                self.assertEqual((self.judged(result), result.unit(GO).repaired), ((expected, CONSISTENT), ()))

    def test_a_contradicting_event_is_never_replaced(self):
        for arrange in (self.held, self.promoted):
            contradictions = {
                'FAILED event': lambda receipt: self.event(EvidenceKind.FAILED, at=receipt.completed_at),
                'other recorded_at': lambda receipt: replace(self.expected(receipt), recorded_at=NOW.replace(hour=13)),
                'other release': lambda receipt: replace(self.expected(receipt), release=release(101).ref),
            }
            for name, contradiction in contradictions.items():
                with self.subTest(states=arrange.__name__, event=name):
                    self.reset()
                    receipt = arrange()
                    stored = contradiction(receipt)
                    self.store(stored)
                    result, writes, _ = self.repair()
                    self.assertEqual(writes, [])
                    self.assertEqual(self.judged(result), (ReconcileClass.CONFLICT, CONTRADICTORY))
                    self.assertEqual(self.world.events, {(DEV, GO, OP, stored.kind): stored})

    def test_no_event_is_written_without_a_promoted_receipt(self):
        self.hold(GO)
        result, writes, _ = self.repair()
        self.assertEqual((self.judged(result), writes), ((ReconcileClass.INCOMPLETE, ABSENT), []))
        # A FAILED receipt keeps only the I1 conservative holds, never an event of any kind.
        self.reset()
        self.failed()
        result, writes, _ = self.repair()
        self.assertEqual(self.judged(result), (ReconcileClass.FAILED, ABSENT))
        self.assertEqual([call[0] for call in writes], ['UnitStates.write'] * 2)
        self.assertEqual(self.world.events, {})

    def test_a_receipt_diverging_from_its_release_blocks_the_repair_even_under_own_holds(self):
        runtime, dev = GO.unit.members
        for held in (True, False):
            with self.subTest(own_holds=held):
                self.reset()
                self.diverging(((runtime, digest(999_000)), (dev, self.r100.image(dev).digest)), held=held)
                result, writes, _ = self.repair()
                self.assertEqual((self.judged(result), writes), ((ReconcileClass.CONFLICT, ABSENT), []))

    def test_diverging_or_unreadable_stable_never_authorizes_the_repair(self):
        def diverge():
            self.world.stable[DEV, 'go1-26-dev'] = digest(7)
        cases = {
            'held, stable diverges': (self.held, diverge, ReconcileClass.PROMOTED_INCOMPLETE),
            'final, stable diverges': (self.promoted, diverge, ReconcileClass.CONFLICT),
            'held, stable unreadable': (self.held, lambda: self.world.fail(
                'ImageRegistry.read_stable', Indeterminate('No answer.'),
                when=lambda environment, name: name == 'go1-26-dev'), ReconcileClass.INDETERMINATE),
            'final, stable denied': (self.promoted, lambda: self.world.fail(
                'ImageRegistry.read_stable', AccessDenied('Denied.'),
                when=lambda environment, name: name == 'go1-26-dev'), ReconcileClass.INDETERMINATE),
        }
        for name, (arrange, disturb, expected) in cases.items():
            with self.subTest(case=name):
                self.reset()
                arrange()
                disturb()
                result, writes, calls = self.repair()
                self.assertEqual((self.judged(result), writes), ((expected, ABSENT), []))
                self.assertNotIn(RECORD, [call[0] for call in calls])

    def test_foreign_holds_later_states_or_unorderable_producers_block_the_repair(self):
        newer, foreign = release(101), release(1, producer=OTHER)
        runtime, dev = GO.unit.members
        cases = {
            'foreign hold': (self.held, lambda: self.world.states.update({(DEV, dev): ArtifactState(
                DEV, dev, hold=Hold(HoldCause.POST_RECOVERY, 'Operator pause.'))}), ReconcileClass.PROMOTED_INCOMPLETE),
            'member neither held nor final': (self.held, lambda: self.world.states.update(
                {(DEV, dev): ArtifactState(DEV, dev)}), ReconcileClass.PROMOTED_INCOMPLETE),
            'held member with a foreign watermark': (self.held, lambda: self.world.states.update(
                {(DEV, runtime): replace(self.world.state(runtime), watermark=Watermark(foreign.ref))}),
                ReconcileClass.PROMOTED_INCOMPLETE),
            'final member with a newer watermark': (self.promoted, lambda: self.world.states.update(
                {(DEV, dev): replace(self.world.state(dev), watermark=Watermark(newer.ref))}),
                ReconcileClass.PROMOTED_UNVERIFIED),
            'later current release': (self.promoted, lambda: self.world.current(self.world.publish(newer), units=(GO,)),
                                      ReconcileClass.CONFLICT),
        }
        for name, (arrange, disturb, expected) in cases.items():
            with self.subTest(case=name):
                self.reset()
                arrange()
                disturb()
                before = self.snapshot()
                result, writes, _ = self.repair()
                self.assertEqual((self.judged(result), writes), ((expected, ABSENT), []))
                self.assertEqual(self.snapshot(), before)

    def test_record_failing_before_or_after_its_effect_is_reported_honestly(self):
        cases = {
            'Indeterminate before the effect': (Indeterminate('Timeout.'), False,
                                                (ReconcileClass.PROMOTED_UNVERIFIED, ABSENT), (), ('event',)),
            'response lost after the effect': (Indeterminate('Response lost.'), True,
                                               (ReconcileClass.COMPLETE, CONSISTENT), ('event',), ()),
            'AccessDenied': (AccessDenied('Denied.'), False,
                             (ReconcileClass.PROMOTED_UNVERIFIED, ABSENT), (), ('event',)),
            'RecordConflict': (RecordConflict('Different content.'), False,
                               (ReconcileClass.CONFLICT, ABSENT), (), ('event',)),
        }
        for name, (error, after, judged, repaired, unconfirmed) in cases.items():
            with self.subTest(case=name):
                self.reset()
                receipt = self.promoted()
                self.world.fail(RECORD, error, after=after)
                result, writes, _ = self.repair()
                item = result.unit(GO)
                # One write, never retried; the cause is kept and the effect is only what the re-read shows.
                self.assertEqual(writes, [(RECORD, self.expected(receipt))])
                self.assertEqual((self.judged(result), item.repaired, item.unconfirmed),
                                 (judged, repaired, unconfirmed))
                self.assertIn(f'record raised {type(error).__name__}: {error}', item.detail)
                self.assertEqual(self.world.events, {(DEV, GO, OP, COMPLETED): self.expected(receipt)} if after else {})

    def test_a_write_answer_never_verifies_the_repair_without_the_confirmation_read(self):
        def contradicted(record):
            def answer(event):
                # Defensive late-record injection after the write, not a model of a valid writer under G1.
                outcome = record(event)
                self.world.stray_events.append(((DEV, GO, OP, EvidenceKind.FAILED), DerivedEvidence(
                    EvidenceKind.FAILED, GO, OP, DEV, self.r100.ref, event.recorded_at)))
                return outcome
            return answer

        def already_stored(record):
            def answer(event):
                self.store(event)
                return CreateOutcome.ALREADY_PRESENT
            return answer

        cases = {
            'CREATED, then a contradicting record': (contradicted, None, (ReconcileClass.CONFLICT, CONTRADICTORY),
                                                     ('event',)),
            'CREATED, then the read does not conclude': (lambda record: record, Indeterminate('No answer.'),
                                                         (ReconcileClass.INDETERMINATE, None), ('event',)),
            'ALREADY_PRESENT, yet nothing stored': (lambda record: lambda event: CreateOutcome.ALREADY_PRESENT,
                                                    None, (ReconcileClass.CONFLICT, ABSENT), ()),
            'ALREADY_PRESENT with the identical event': (already_stored, None,
                                                         (ReconcileClass.COMPLETE, CONSISTENT), ()),
        }
        for name, (answer, reread, judged, repaired) in cases.items():
            with self.subTest(case=name):
                self.reset()
                receipts = self.world.ports.receipts
                self.promoted()
                if reread is not None:
                    self.world.fail(EVIDENCE, reread,
                                    when=lambda environment, unit, op_id: RECORD in self.world.names())
                with patch.object(receipts, 'record', side_effect=answer(receipts.record)) as written:
                    result, _, calls = self.repair()
                item = result.unit(GO)
                self.assertEqual(written.call_count, 1)
                self.assertEqual((self.judged(result), item.repaired, item.unconfirmed), (judged, repaired, ()))
                self.assertEqual([call for call in calls if call[0] == EVIDENCE and call[2] == GO],
                                 [(EVIDENCE, DEV, GO, OP)] * 2)
                # Only CREATED confirmed by a CONSISTENT re-read lets the call go on repairing.
                self.assertIn('Repairs stop in this invocation', item.detail)

    def test_a_failed_repair_keeps_earlier_effects_and_starts_no_other(self):
        wide = self.world.publish(release(110, units=(GO, JAVA, NODE, PY)))
        operation = Operation(OP, DEV, wide.ref, wide.units)
        receipts = {}
        for unit in (GO, JAVA, NODE):
            read_back = tuple(StableObservation(DEV, name, wide.image(name).digest) for name in unit.unit.members)
            receipts[unit] = self.world.receipts[DEV, unit, OP] = rules.receipt_from_read_back(
                operation, wide, unit, read_back, NOW)
        self.world.current(wide, units=(GO, JAVA, NODE))
        self.world.receipts[DEV, PY, OP] = rules.receipt_for_failure(
            operation, wide, PY, OperationPhase.READ_BACK, 'Diverged.', NOW)
        self.world.fail(RECORD, Indeterminate('Timeout.'), when=lambda event: event.unit == JAVA)
        result, writes, _ = self.repair()
        # GO is repaired and stays reported; JAVA fails; NODE and the FAILED re-hold of PY never start.
        self.assertEqual(writes, [(RECORD, self.expected(receipts[GO])), (RECORD, self.expected(receipts[JAVA]))])
        go, java, node, python = (result.unit(unit) for unit in (GO, JAVA, NODE, PY))
        self.assertEqual((go.classification, go.repaired), (ReconcileClass.COMPLETE, ('event',)))
        self.assertEqual((java.classification, java.evidence, java.unconfirmed),
                         (ReconcileClass.PROMOTED_UNVERIFIED, ABSENT, ('event',)))
        self.assertEqual((node.classification, node.evidence, node.repaired),
                         (ReconcileClass.PROMOTED_UNVERIFIED, ABSENT, ()))
        self.assertEqual((python.classification, python.repaired), (ReconcileClass.FAILED, ()))
        for item in (node, python):
            self.assertIn('repairs stopped earlier in this invocation', item.detail)
        self.assertEqual(set(self.world.events), {(DEV, GO, OP, COMPLETED)})

    def test_a_second_invocation_is_idempotent(self):
        for arrange, expected in ((self.held, ReconcileClass.PROMOTED_INCOMPLETE),
                                  (self.promoted, ReconcileClass.COMPLETE)):
            with self.subTest(states=arrange.__name__):
                self.reset()
                receipt = arrange()
                _, writes, _ = self.repair()
                self.assertEqual(writes, [(RECORD, self.expected(receipt))])
                before = self.snapshot()
                result, writes, calls = self.repair()
                self.assertEqual((writes, self.snapshot()), ([], before))
                self.assertEqual((self.judged(result), result.unit(GO).repaired), ((expected, CONSISTENT), ()))
                self.assertFalse({'ImageRegistry.write_stable', 'ImageRegistry.copy_image', 'TerminalReceipts.create',
                                  'ArtifactVerifier.verify'} & {call[0] for call in calls})

    def test_inspection_writes_nothing_in_every_repairable_arrangement(self):
        arrangements = {
            'own holds': (self.held, ReconcileClass.PROMOTED_INCOMPLETE),
            'final states': (self.promoted, ReconcileClass.PROMOTED_UNVERIFIED),
            'final states and an agreeing STARTED': (
                lambda: (self.promoted(), self.store(self.event(EvidenceKind.STARTED))),
                ReconcileClass.PROMOTED_UNVERIFIED),
            'a record that would fail': (lambda: (self.promoted(), self.world.fail(RECORD, Indeterminate('x.'))),
                                         ReconcileClass.PROMOTED_UNVERIFIED),
        }
        for name, (arrange, expected) in arrangements.items():
            with self.subTest(arrangement=name):
                self.reset()
                arrange()
                self.assertEqual(self.judged(self.inspect()), (expected, ABSENT))
                self.assertNotIn(RECORD, self.world.names())

    def test_execution_and_the_failed_re_hold_are_unchanged(self):
        report = execute_promotion(self.world.ports, plan_promotion(self.world.ports, DEV, OP), context())
        self.assertEqual(report.promoted, (GO, PY))
        self.assertEqual([call[1].unit for call in self.world.writes() if call[0] == RECORD], [GO, PY])
        result, writes, _ = self.repair()
        self.assertEqual(writes, [])
        self.assertEqual({self.judged(result, unit) for unit in (GO, PY)}, {(ReconcileClass.COMPLETE, CONSISTENT)})
        # The I1 FAILED re-hold writes only its conservative holds of the operation.
        self.reset()
        self.failed()
        result, writes, _ = self.repair()
        self.assertEqual([call[0] for call in writes], ['UnitStates.write'] * 2)
        self.assertTrue(all(call[1].held and call[1].hold.operation == OP for call in writes))
        self.assertEqual(result.unit(GO).repaired, ('hold:go1-26', 'hold:go1-26-dev'))


if __name__ == '__main__':
    unittest.main()
