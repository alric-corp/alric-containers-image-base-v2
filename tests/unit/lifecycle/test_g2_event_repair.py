"""G2.2A: REPAIR writes the missing terminal event of a PROMOTED receipt (G2 §5.1).

Every expected event is built here from the receipt fields, never by the code under
test, and the fake only returns what was stored. The call log shows each write. The
POST_RECOVERY guard (F1 of the targeted review of 5128a48) and the stop of the call,
made explicit after that review, have their own classes. Nothing here proves S3, ECR,
real pagination, permissions, retention or operational exclusion.
"""
from dataclasses import replace
import unittest
from unittest.mock import patch

from distroless_factory.lifecycle import rules
from distroless_factory.lifecycle.identity import UnitId
from distroless_factory.lifecycle.model import (
    ArtifactState, DerivedEvidence, EvidenceKind, Hold, HoldCause, Operation, OperationPhase, StableObservation,
    TerminalReceipt, TerminalStatus, UnitObservation, Watermark,
)
from distroless_factory.lifecycle.ports import AccessDenied, CreateOutcome, Indeterminate, RecordConflict
from distroless_factory.lifecycle.usecases import (
    EvidenceVerdict, ReconcileClass, ReconcileMode, execute_promotion, plan_promotion, reconcile_operation,
)
from tests.unit.lifecycle.test_g2_evidence import OP2, REPAIRER, EvidenceCase
from tests.unit.lifecycle.usecase_fakes import DEV, GO, HOM, NOW, OP, OTHER, PY, WRITES, context, digest, release

COMPLETED = EvidenceKind.COMPLETED
CONSISTENT, ABSENT, CONTRADICTORY = EvidenceVerdict.CONSISTENT, EvidenceVerdict.ABSENT, EvidenceVerdict.CONTRADICTORY
JAVA, NODE = UnitId('java21'), UnitId('nodejs24')
RECORD, EVIDENCE, STATE = 'TerminalReceipts.record', 'TerminalReceipts.evidence', 'UnitStates.write'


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

    def wide(self, promoted=(GO, JAVA, NODE), failed=(PY,)):
        """Release r110 with GO, JAVA, NODE and PY, in canonical order. Each unit in ``promoted`` has
        its PROMOTED receipt, final states and stable, and no event; each in ``failed`` a FAILED
        receipt whose holds vanished. Every receipt is the first and only one under its key."""
        wide = self.world.publish(release(110, units=(GO, JAVA, NODE, PY)))
        operation = Operation(OP, DEV, wide.ref, wide.units)
        receipts = {}
        for unit in promoted:
            read_back = tuple(StableObservation(DEV, name, wide.image(name).digest) for name in unit.unit.members)
            receipts[unit] = self.world.receipts[DEV, unit, OP] = rules.receipt_from_read_back(
                operation, wide, unit, read_back, NOW)
        self.world.current(wide, units=promoted)
        for unit in failed:
            receipts[unit] = self.world.receipts[DEV, unit, OP] = rules.receipt_for_failure(
                operation, wide, unit, OperationPhase.READ_BACK, 'Diverged.', NOW)
        return wide, receipts

    def repair(self, op_id=OP):
        """One REPAIR call: its result, the write calls it made and every call it made."""
        mark = len(self.world.calls)
        result = reconcile_operation(self.world.ports, DEV, op_id=op_id, mode=ReconcileMode.REPAIR,
                                     context=REPAIRER)[0]
        calls = self.world.calls[mark:]
        return result, [call for call in calls if call[0] in WRITES], calls

    def targets(self, writes):
        """Each write call as (method, unit of a record or artifact of a state)."""
        return [(call[0], call[1].unit if call[0] == RECORD else call[1].artifact) for call in writes]

    def assert_only_the_event_changed(self, before, receipt):
        states, stable, receipts, events, stray = before
        self.assertEqual((self.world.states, self.world.stable, self.world.receipts, self.world.stray_events),
                         (states, stable, receipts, stray))
        self.assertEqual(self.world.events, {**events, (DEV, receipt.unit, OP, COMPLETED): self.expected(receipt)})

    def assert_continued(self, result, writes, first=()):
        """Over ``wide``: JAVA and NODE record their events and PY gets its conservative hold."""
        # PY's members: the pair here; one member in test_g2_state_finalization, which runs over the pre-#122 catalog.
        self.assertEqual(self.targets(writes), [*first, (RECORD, JAVA), (RECORD, NODE),
                                                *((STATE, name) for name in PY.unit.members)])
        for unit in (JAVA, NODE):
            self.assertEqual((self.judged(result, unit), result.unit(unit).repaired),
                             ((ReconcileClass.COMPLETE, CONSISTENT), ('event',)))
        self.assertEqual((self.judged(result, PY), result.unit(PY).repaired),
                         ((ReconcileClass.FAILED, ABSENT), tuple(f'hold:{name}' for name in PY.unit.members)))
        self.assertEqual([item.unit for item in result.units if 'stopped earlier' in item.detail], [])

    def assert_stopped(self, result, writes, calls, by=GO, first=()):
        """Over ``wide``: the units after ``by`` are read and classified, none is repaired, and each
        report names the stop; the conservative protection of PY is reported as deferred."""
        self.assertEqual(self.targets(writes), list(first))
        after = [unit for unit in (JAVA, NODE) if unit.position > by.position]
        self.assertLessEqual({(EVIDENCE, DEV, unit, OP) for unit in (*after, PY)}, set(calls))
        cause = f'repairs stopped earlier in this invocation ({by} of {OP}: '
        for unit in after:
            item = result.unit(unit)
            self.assertEqual((item.classification, item.evidence, item.repaired, item.unconfirmed),
                             (ReconcileClass.PROMOTED_UNVERIFIED, ABSENT, (), ()))
            self.assertIn(f'The missing event is not repaired: {cause}', item.detail)
        python = result.unit(PY)
        self.assertEqual((python.classification, python.evidence, python.repaired, python.unconfirmed),
                         (ReconcileClass.FAILED, ABSENT, (), ()))
        self.assertIn(f'The conservative re-hold of {", ".join(PY.unit.members)} is deferred: {cause}', python.detail)
        for name in PY.unit.members:
            self.assertIsNone(self.world.state(name))


class PostRecoveryGuardTests(EventRepairCase):
    """F1 of the targeted review of 5128a48 (G2 §5.1, precondition 5): a POST_RECOVERY pause blocks
    the event repair even when its hold names this operation and its release. Started from the
    reviewer's reproduction: INSPECT keeps the output of G2.1, and REPAIR reports the pause."""

    def paused(self, members, *, final_member=None):
        receipt = self.held()  # first and only terminal receipt in this arrangement
        older = release(99)
        for name in GO.unit.members:
            state = self.world.state(name)
            if name == final_member:
                state = ArtifactState(DEV, name, self.r100.ref, self.r100.image(name).digest,
                                      Watermark(self.r100.ref))
            else:
                # Legitimate historical fields under a hold are not final-state fields.
                state = replace(state, current=older.ref, digest=older.image(name).digest,
                                watermark=Watermark(older.ref))
                if name in members:
                    state = replace(state, hold=replace(state.hold, cause=HoldCause.POST_RECOVERY,
                                                       detail='Operator pause after recovery.'))
            self.world.states[DEV, name] = state
        return receipt

    def assert_paused(self, members, *, final_member=None):
        for mode in ReconcileMode:
            with self.subTest(mode=mode, members=members, final_member=final_member):
                self.reset()
                self.paused(members, final_member=final_member)
                before, mark = self.snapshot(), len(self.world.calls)
                result = reconcile_operation(self.world.ports, DEV, op_id=OP, mode=mode,
                                             context=REPAIRER if mode is ReconcileMode.REPAIR else None)[0]
                item = result.unit(GO)
                # No write call: no record, no hold removed or converted; receipt, states, stable and events kept.
                self.assertEqual([call for call in self.world.calls[mark:] if call[0] in WRITES], [])
                self.assertEqual(self.snapshot(), before)
                self.assertEqual([self.world.state(name).hold.cause for name in members],
                                 [HoldCause.POST_RECOVERY] * len(members))
                self.assertEqual((self.judged(result), item.repaired, item.unconfirmed),
                                 ((ReconcileClass.PROMOTED_INCOMPLETE, ABSENT), (), ()))
                if mode is ReconcileMode.REPAIR:
                    self.assertIn(f'The missing event is not repaired: a POST_RECOVERY pause holds '
                                  f'{", ".join(members)}.', item.detail)
                else:
                    self.assertNotIn('not repaired', item.detail)

    def test_only_runtime_post_recovery_blocks_record_in_both_modes(self):
        self.assert_paused((GO.unit.members[0],))

    def test_only_dev_post_recovery_blocks_record_in_both_modes(self):
        self.assert_paused((GO.unit.members[1],))

    def test_both_members_post_recovery_block_record_in_both_modes(self):
        self.assert_paused(GO.unit.members)

    def test_final_member_and_post_recovery_member_block_record_in_both_modes(self):
        self.assert_paused((GO.unit.members[1],), final_member=GO.unit.members[0])

    def test_write_in_progress_with_historical_fields_still_allows_event_repair(self):
        for mode in ReconcileMode:
            with self.subTest(mode=mode):
                self.reset()
                receipt = self.paused(())  # both holds stay WRITE_IN_PROGRESS
                before = self.snapshot()
                if mode is ReconcileMode.INSPECT:
                    self.assertEqual(self.judged(self.inspect()), (ReconcileClass.PROMOTED_INCOMPLETE, ABSENT))
                else:
                    result, writes, _ = self.repair()
                    self.assertEqual(writes, [(RECORD, self.expected(receipt))])
                    self.assertEqual((self.judged(result), result.unit(GO).repaired),
                                     ((ReconcileClass.PROMOTED_INCOMPLETE, CONSISTENT), ('event',)))
                    self.assert_only_the_event_changed(before, receipt)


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
        # Since G2.2B, the own holds of ``held`` get their final states instead (test_g2_state_finalization.py).
        for arrange, finalized in ((self.held, GO.unit.members), (self.promoted, ())):
            with self.subTest(states=arrange.__name__):
                self.reset()
                receipt = arrange()
                self.store(self.expected(receipt))
                result, writes, calls = self.repair()
                self.assertNotIn(RECORD, [call[0] for call in calls])
                self.assertEqual(self.targets(writes), [(STATE, name) for name in finalized])
                self.assertEqual((self.judged(result), result.unit(GO).repaired),
                                 ((ReconcileClass.COMPLETE, CONSISTENT), tuple(f'state:{name}' for name in finalized)))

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
        self.assertEqual([call[0] for call in writes], [STATE] * 2)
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
                                                     ('event',), True),
            'CREATED, then the read does not conclude': (lambda record: record, Indeterminate('No answer.'),
                                                         (ReconcileClass.INDETERMINATE, None), ('event',), True),
            'ALREADY_PRESENT, yet nothing stored': (lambda record: lambda event: CreateOutcome.ALREADY_PRESENT,
                                                    None, (ReconcileClass.CONFLICT, ABSENT), (), True),
            'ALREADY_PRESENT with the identical event': (already_stored, None,
                                                         (ReconcileClass.COMPLETE, CONSISTENT), (), False),
        }
        for name, (answer, reread, judged, repaired, stops) in cases.items():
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
                # Only an answer without error that a CONSISTENT re-read confirms lets the call go on (G2 §5.1).
                self.assertEqual('Repairs stop in this invocation' in item.detail, stops)

    def test_a_failed_repair_keeps_earlier_effects_and_starts_no_other(self):
        def java_record(error, after=False):
            return lambda: self.world.fail(RECORD, error, when=lambda event: event.unit == JAVA, after=after)

        def java_wrote():
            return any(call[0] == RECORD and call[1].unit == JAVA for call in self.world.calls)

        cases = {
            # GO repairs; JAVA fails as named; NODE is eligible. Each JAVA result keeps what is known.
            'record times out before its effect': (java_record(Indeterminate('Timeout.')), 1, False,
                                                   (ReconcileClass.PROMOTED_UNVERIFIED, ABSENT), (), ('event',)),
            'record response lost after its effect': (java_record(Indeterminate('Response lost.'), after=True), 1,
                                                      True, (ReconcileClass.COMPLETE, CONSISTENT), ('event',), ()),
            'confirmation read does not conclude': (lambda: self.world.fail(
                EVIDENCE, Indeterminate('No answer.'), when=lambda environment, unit, op_id: unit == JAVA
                and java_wrote()), 1, True, (ReconcileClass.INDETERMINATE, None), ('event',), ()),
            'evidence read denied before record': (lambda: self.world.fail(
                EVIDENCE, AccessDenied('Denied.'), when=lambda environment, unit, op_id: unit == JAVA), 0, False,
                (ReconcileClass.INDETERMINATE, None), (), ()),
        }
        for name, (disturb, records, persisted, judged, repaired, unconfirmed) in cases.items():
            with self.subTest(case=name):
                self.reset()
                _, receipts = self.wide()
                disturb()
                result, writes, calls = self.repair()
                go, java = result.unit(GO), result.unit(JAVA)
                # GO's confirmed effect stays in the report after JAVA's failure.
                self.assertEqual((go.classification, go.evidence, go.repaired), (ReconcileClass.COMPLETE, CONSISTENT,
                                                                                 ('event',)))
                self.assertEqual((java.classification, java.evidence, java.repaired, java.unconfirmed),
                                 (*judged, repaired, unconfirmed))
                if records:
                    # A write was issued: its effect is confirmed or unknown, never reported as none.
                    self.assertNotEqual((java.repaired, java.unconfirmed), ((), ()))
                self.assert_stopped(result, writes, calls, by=JAVA, first=[(RECORD, GO)] + [(RECORD, JAVA)] * records)
                self.assertEqual(self.world.events, {
                    (DEV, unit, OP, COMPLETED): self.expected(receipts[unit])
                    for unit in ((GO, JAVA) if persisted else (GO,))})

    def test_a_second_invocation_is_idempotent(self):
        for arrange, finalized in ((self.held, GO.unit.members), (self.promoted, ())):
            with self.subTest(states=arrange.__name__):
                self.reset()
                receipt = arrange()
                _, writes, _ = self.repair()
                self.assertEqual(writes, [(RECORD, self.expected(receipt))])
                # The event is never written again. Since G2.2B, the call after it finalizes the own holds of
                # ``held`` (test_g2_state_finalization.py), and the one after that writes nothing.
                _, writes, _ = self.repair()
                self.assertEqual(self.targets(writes), [(STATE, name) for name in finalized])
                before = self.snapshot()
                result, writes, calls = self.repair()
                self.assertEqual((writes, self.snapshot()), ([], before))
                self.assertEqual((self.judged(result), result.unit(GO).repaired),
                                 ((ReconcileClass.COMPLETE, CONSISTENT), ()))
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
        self.assertEqual([call[0] for call in writes], [STATE] * 2)
        self.assertTrue(all(call[1].held and call[1].hold.operation == OP for call in writes))
        self.assertEqual(result.unit(GO).repaired, ('hold:go1-26', 'hold:go1-26-dev'))


class StopPolicyTests(EventRepairCase):
    """The stop of one REPAIR call (G2 §5.1), made explicit after the targeted review of 5128a48.
    A: a unit refused on facts read validly, without a write or a port error, stops nothing else.
    B: a port error or a broken read contract on the way to an event repair stops, even before
    any record. C: after a record, only an answer without error that a complete re-read confirms
    as CONSISTENT lets the call go on. D: a stop blocks every later repair write, the FAILED
    re-hold included; later units are still read and classified. Each case runs over ``wide``."""

    def test_a_local_refusal_before_any_write_stops_nothing_else(self):
        runtime, dev = GO.unit.members

        def paused(wide):
            empty = UnitObservation(GO, DEV, tuple(ArtifactState(DEV, name) for name in GO.unit.members),
                                    tuple(StableObservation(DEV, name, None) for name in GO.unit.members))
            for state in rules.holds_for(Operation(OP, DEV, wide.ref, wide.units), empty, release=wide):
                if state.artifact == dev:
                    state = replace(state, hold=replace(state.hold, cause=HoldCause.POST_RECOVERY,
                                                        detail='Operator pause.'))
                self.world.states[DEV, state.artifact] = state

        def diverging(wide):
            # GO's first and only receipt binds another digest than its release; stable follows the receipt.
            digests = ((runtime, digest(999_000)), (dev, wide.image(dev).digest))
            self.world.receipts[DEV, GO, OP] = TerminalReceipt(GO, OP, DEV, wide.ref, TerminalStatus.PROMOTED, NOW,
                                                               digests)
            self.world.current(wide, units=(GO,))
            self.world.stable[DEV, runtime] = digest(999_000)

        cases = {
            'POST_RECOVERY pause': ((GO, JAVA, NODE), paused, (ReconcileClass.PROMOTED_INCOMPLETE, ABSENT)),
            'digest other than the release': ((JAVA, NODE), diverging, (ReconcileClass.CONFLICT, ABSENT)),
            'contradicting event read validly': ((GO, JAVA, NODE), lambda wide: self.store(DerivedEvidence(
                EvidenceKind.FAILED, GO, OP, DEV, wide.ref, NOW)), (ReconcileClass.CONFLICT, CONTRADICTORY)),
            'later state': ((GO, JAVA, NODE), lambda wide: self.world.current(
                self.world.publish(release(111, units=(GO,))), units=(GO,)), (ReconcileClass.CONFLICT, ABSENT)),
        }
        for name, (promoted, refuse, judged) in cases.items():
            with self.subTest(case=name):
                self.reset()
                wide, _ = self.wide(promoted=promoted)
                refuse(wide)
                result, writes, _ = self.repair()
                self.assertEqual((self.judged(result), result.unit(GO).repaired), (judged, ()))
                self.assert_continued(result, writes)

    def test_a_read_error_before_record_stops_every_later_repair(self):
        def failing(method, error, when):
            # INSPECT, then REPAIR: each makes this read of GO once.
            return lambda wide: self.world.fail(method, error, when=when, times=2)

        def misbound(wide):
            evidence = self.world.ports.receipts.evidence

            def answer(environment, unit, op_id):
                # A defective port: a record of another unit under GO's key, which a valid adapter refuses.
                found = evidence(environment, unit, op_id)
                return found + (DerivedEvidence(COMPLETED, PY, OP, DEV, wide.ref, NOW),) if unit == GO else found
            self.enterContext(patch.object(self.world.ports.receipts, 'evidence', side_effect=answer))

        def on_go(environment, unit, *key):
            return unit == GO

        def second_receipt(wide):
            # The history lists another receipt under GO's create-once key, which read never returns.
            later = NOW.replace(hour=13)
            self.world.history_extra.append(replace(self.world.receipts[DEV, GO, OP], completed_at=later))

        def other_environment(wide):
            # A defective port: read and history agree on a receipt of another environment under GO's DEV key.
            receipts = self.world.ports.receipts
            read, history = receipts.read, receipts.history
            misbound = replace(self.world.receipts[DEV, GO, OP], environment=HOM)
            self.enterContext(patch.object(receipts, 'read', side_effect=lambda environment, unit, op_id: (
                misbound if unit == GO else read(environment, unit, op_id))))
            self.enterContext(patch.object(receipts, 'history', side_effect=lambda environment, unit: (
                (misbound,) if unit == GO else history(environment, unit))))

        cases = {
            'evidence read, AccessDenied': (failing(EVIDENCE, AccessDenied('Denied.'), on_go),
                                            (ReconcileClass.INDETERMINATE, None)),
            'evidence read, Indeterminate': (failing(EVIDENCE, Indeterminate('No answer.'), on_go),
                                             (ReconcileClass.INDETERMINATE, None)),
            'evidence read, RecordIntegrityError': (lambda wide: self.world.stray_events.append(
                ((DEV, GO, OP, COMPLETED), b'{"kind": "COMPL')), (ReconcileClass.CONFLICT, None)),
            'evidence read, record outside its key': (misbound, (ReconcileClass.CONFLICT, None)),
            'receipt read, AccessDenied': (failing('TerminalReceipts.read', AccessDenied('Denied.'), on_go),
                                           (ReconcileClass.INDETERMINATE, None)),
            'receipt read, a receipt of another environment': (other_environment, (ReconcileClass.CONFLICT, None)),
            'state read, Indeterminate': (failing('UnitStates.read', Indeterminate('No answer.'),
                                                  lambda environment, name: name == 'go1-26-dev'),
                                          (ReconcileClass.INDETERMINATE, None)),
            'receipt history, Indeterminate': (failing('TerminalReceipts.history', Indeterminate('No answer.'), on_go),
                                               (ReconcileClass.INDETERMINATE, None)),
            'receipt history, a second receipt under the key': (second_receipt, (ReconcileClass.CONFLICT, None)),
            'stable read, Indeterminate': (failing('ImageRegistry.read_stable', Indeterminate('No answer.'),
                                                   lambda environment, name: name == 'go1-26-dev'),
                                           (ReconcileClass.INDETERMINATE, ABSENT)),
        }
        for name, (disturb, judged) in cases.items():
            with self.subTest(case=name):
                self.reset()
                wide, _ = self.wide()
                disturb(wide)
                inspected = reconcile_operation(self.world.ports, DEV, op_id=OP)[0].unit(GO)
                result, writes, calls = self.repair()
                # GO keeps the class and detail of G2.1, and the error never becomes absence.
                self.assertEqual(result.unit(GO), inspected)
                self.assertEqual(self.judged(result), judged)
                self.assert_stopped(result, writes, calls)
                self.assertEqual(self.world.events, {})

    def test_the_first_stop_names_the_cause_of_every_later_refusal(self):
        self.wide()
        self.world.fail(EVIDENCE, AccessDenied('Denied.'), when=lambda environment, unit, op_id: unit == GO)
        self.world.fail('ImageRegistry.read_stable', Indeterminate('No answer.'),
                        when=lambda environment, name: name == 'java21-dev')
        result, writes, _ = self.repair()
        self.assertEqual(writes, [])
        self.assertEqual(self.judged(result, JAVA), (ReconcileClass.INDETERMINATE, ABSENT))
        # JAVA's own read error after the stop never replaces its cause in the report.
        cause = (f'repairs stopped earlier in this invocation ({GO} of {OP}: the evidence read raised '
                 'AccessDenied: Denied.)')
        for unit in (NODE, PY):
            self.assertIn(cause, result.unit(unit).detail)

    def interrupted(self, op_id, candidate, unit):
        """Holds of ``op_id`` over empty states, its first and only PROMOTED receipt and a confirming
        stable, as an interrupted run leaves them; no event."""
        operation = Operation(op_id, DEV, candidate.ref, candidate.units)
        read_back = tuple(StableObservation(DEV, name, candidate.image(name).digest) for name in unit.unit.members)
        receipt = self.world.receipts[DEV, unit, op_id] = rules.receipt_from_read_back(operation, candidate, unit,
                                                                                       read_back, NOW)
        empty = UnitObservation(unit, DEV, tuple(ArtifactState(DEV, name) for name in unit.unit.members),
                                tuple(StableObservation(DEV, name, None) for name in unit.unit.members))
        for state in rules.holds_for(operation, empty, release=candidate):
            self.world.states[DEV, state.artifact] = state
        self.world.stable.update({(DEV, item.artifact): item.digest for item in read_back})
        return receipt

    def test_the_release_record_stops_the_call_unless_its_absence_was_read_validly(self):
        # Discovery over two operations, in op_id order: OP misses GO's event and OP2 JAVA's. The
        # release record of OP is read before its units, so only OP2 shows whether the call stopped.
        def foreign(newer):
            read = self.world.ports.releases.release
            self.enterContext(patch.object(self.world.ports.releases, 'release', side_effect=lambda ref: (
                newer if ref == self.r100.ref else read(ref))))

        cases = {
            'raises': (lambda newer: self.world.fail('ReleaseRecords.release', Indeterminate('No answer.'),
                                                     when=lambda ref: ref == self.r100.ref),
                       (ReconcileClass.INDETERMINATE, None), True),
            'is another release': (foreign, (ReconcileClass.CONFLICT, None), True),
            'is confirmed absent': (lambda newer: self.world.releases.pop(self.r100.ref),
                                    (ReconcileClass.CONFLICT, None), False),
        }
        for name, (disturb, judged, stops) in cases.items():
            with self.subTest(release_record=name):
                self.reset()
                self.interrupted(OP, self.r100, GO)
                newer = self.world.publish(release(110, units=(JAVA,)))
                second = self.interrupted(OP2, newer, JAVA)
                disturb(newer)
                mark = len(self.world.calls)
                results = reconcile_operation(self.world.ports, DEV, mode=ReconcileMode.REPAIR, context=REPAIRER)
                self.assertEqual([item.op_id for item in results], [OP, OP2])
                self.assertEqual(self.judged(results[0]), judged)
                writes = [call for call in self.world.calls[mark:] if call[0] in WRITES]
                java = results[1].unit(JAVA)
                if stops:
                    self.assertEqual(writes, [])
                    self.assertEqual((java.classification, java.evidence, java.repaired),
                                     (ReconcileClass.PROMOTED_INCOMPLETE, ABSENT, ()))
                    self.assertIn(f'repairs stopped earlier in this invocation ({OP}: the release record of '
                                  f'{self.r100.ref}', java.detail)
                else:
                    self.assertEqual(writes, [(RECORD, self.expected(second))])
                    self.assertEqual((java.classification, java.evidence, java.repaired),
                                     (ReconcileClass.PROMOTED_INCOMPLETE, CONSISTENT, ('event',)))

    def test_read_errors_of_a_unit_outside_the_event_repair_keep_the_i1_scope(self):
        # GO carries a FAILED receipt: its reads serve the I1 re-hold, never an event repair.
        cases = {
            'AccessDenied': (lambda: self.world.fail(EVIDENCE, AccessDenied('Denied.'),
                                                     when=lambda environment, unit, op_id: unit == GO),
                             (ReconcileClass.INDETERMINATE, None)),
            'RecordIntegrityError': (lambda: self.world.stray_events.append(
                ((DEV, GO, OP, EvidenceKind.FAILED), b'{')), (ReconcileClass.CONFLICT, None)),
        }
        for name, (disturb, judged) in cases.items():
            with self.subTest(case=name):
                self.reset()
                self.wide(promoted=(JAVA, NODE), failed=(GO, PY))
                disturb()
                result, writes, _ = self.repair()
                self.assertEqual((self.judged(result), result.unit(GO).repaired), (judged, ()))
                self.assert_continued(result, writes)

    def test_each_record_outcome_continues_only_when_the_re_read_confirms_it_cleanly(self):
        def answering(effect):
            def arrange(wide, receipts):
                # GO's record is logged by the fake; ``effect`` stands for what the port did and answered.
                # A defensive arrangement, not a model of a valid writer under G1.
                original = self.world.ports.receipts.record

                def record(event):
                    if event.unit != GO:
                        return original(event)
                    return self.world.call(RECORD, event, effect=lambda: effect(event))
                self.enterContext(patch.object(self.world.ports.receipts, 'record', side_effect=record))
            return arrange

        def acknowledged(event):
            self.store(event)  # the identical event appears between the first read and the record
            return CreateOutcome.ALREADY_PRESENT

        def contradicted(event):
            self.store(event, DerivedEvidence(EvidenceKind.FAILED, GO, OP, DEV, event.release, event.recorded_at))
            return CreateOutcome.CREATED

        def another(event):
            self.store(replace(event, recorded_at=NOW.replace(hour=13)))
            return CreateOutcome.ALREADY_PRESENT

        complete = ReconcileClass.COMPLETE, CONSISTENT
        cases = {
            'CREATED, consistent re-read': (
                lambda wide, receipts: None, 1, True, complete, ('event',),
                'The missing COMPLETED event was written, and a complete read confirms it'),
            'ALREADY_PRESENT, consistent re-read': (
                answering(acknowledged), 1, True, complete, (),
                'record answered ALREADY_PRESENT: the port acknowledges an identical COMPLETED event, which this call '
                'does not claim to have written'),
            'event found by the first read': (
                lambda wide, receipts: self.store(self.expected(receipts[GO])), 0, True, complete, (),
                'Receipt, final states, stable and the derived event agree'),
            'Indeterminate after the effect, consistent re-read': (
                lambda wide, receipts: self.world.fail(RECORD, Indeterminate('Response lost.'), after=True,
                                                       when=lambda event: event.unit == GO),
                1, False, complete, ('event',),
                'record raised Indeterminate: Response lost.; a complete read then confirms the event'),
            'CREATED, contradicting re-read': (
                answering(contradicted), 1, False, (ReconcileClass.CONFLICT, CONTRADICTORY), ('event',),
                'record answered CREATED. The FAILED event'),
            'CREATED, inconclusive re-read': (
                lambda wide, receipts: self.world.fail(EVIDENCE, Indeterminate('No answer.'),
                                                       when=lambda environment, unit, op_id: unit == GO
                                                       and RECORD in self.world.names()),
                1, False, (ReconcileClass.INDETERMINATE, None), ('event',),
                'The port confirms the write; the set under the key is not verified.'),
            'ALREADY_PRESENT, inconclusive re-read': (
                lambda wide, receipts: (answering(acknowledged)(wide, receipts), self.world.fail(
                    EVIDENCE, Indeterminate('No answer.'), when=lambda environment, unit, op_id: unit == GO
                    and RECORD in self.world.names())),
                1, False, (ReconcileClass.INDETERMINATE, None), (),
                'The port acknowledges an identical event, which this call does not claim to have written; the set '
                'under the key is not verified.'),
            'ALREADY_PRESENT, nothing stored': (
                answering(lambda event: CreateOutcome.ALREADY_PRESENT), 1, False, (ReconcileClass.CONFLICT, ABSENT),
                (), 'record answered ALREADY_PRESENT. The confirmation read found ABSENT.'),
            'ALREADY_PRESENT, another event stored': (
                answering(another), 1, False, (ReconcileClass.CONFLICT, CONTRADICTORY), (),
                'record answered ALREADY_PRESENT. The COMPLETED event is not the one its receipt derives'),
        }
        for name, (arrange, records, continues, judged, repaired, says) in cases.items():
            with self.subTest(case=name):
                self.reset()
                wide, receipts = self.wide()
                arrange(wide, receipts)
                result, writes, calls = self.repair()
                go = result.unit(GO)
                self.assertEqual((self.judged(result), go.repaired, go.unconfirmed), (judged, repaired, ()))
                self.assertIn(says, go.detail)
                # The log tells an event found by the first read (no record) from an ALREADY_PRESENT answer.
                self.assertEqual([call for call in calls if call[0] == RECORD and call[1].unit == GO],
                                 [(RECORD, self.expected(receipts[GO]))] * records)
                self.assertEqual([call for call in calls if call[:3] == (EVIDENCE, DEV, GO)],
                                 [(EVIDENCE, DEV, GO, OP)] * (1 + records))
                first = [(RECORD, GO)] * records
                if continues:
                    self.assertNotIn('Repairs stop', go.detail)
                    self.assert_continued(result, writes, first)
                else:
                    self.assertIn('Repairs stop in this invocation', go.detail)
                    self.assert_stopped(result, writes, calls, first=first)



class CatalogGuardTests(unittest.TestCase):
    def test_this_module_runs_over_the_real_catalog_where_python3_14_is_a_pair(self):
        # The helpers above follow PY.unit.members; here they must see the pair of #122.
        self.assertEqual(PY.unit.members, ('python3-14', 'python3-14-dev'))


if __name__ == '__main__':
    unittest.main()
