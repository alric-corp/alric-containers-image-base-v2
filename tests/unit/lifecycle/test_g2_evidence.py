"""G2.1: the derived-evidence read and its classification in ReconcileOperation.

Tests 1 to 4 treat the fake as an implementation of ``TerminalReceipts.evidence``: what
a valid port returns and how an adapter fails. The others check the classification of
the application (docs/engineering/contrato-evidencias-g2.md §4.4 and §6). Each oracle
is the arrangement, never the classifier. Nothing here proves S3, ECR, real pagination
or operational exclusion, and KI-04 is not started.
"""
from dataclasses import replace
from datetime import timedelta
import unittest
from unittest.mock import patch

from distroless_factory.lifecycle import rules
from distroless_factory.lifecycle.identity import OperationId, UnitId
from distroless_factory.lifecycle.model import (
    ArtifactState, DerivedEvidence, EvidenceKind, Hold, HoldCause, Operation, OperationPhase, StableObservation,
    TerminalReceipt, TerminalStatus, UnitObservation, Watermark,
)
from distroless_factory.lifecycle.ports import AccessDenied, Indeterminate, RecordIntegrityError
from distroless_factory.lifecycle.usecases import (
    EvidenceVerdict, ReconcileClass, ReconcileMode, execute_promotion, plan_promotion, reconcile_operation,
)
from tests.unit.lifecycle.usecase_fakes import (
    DEV, GO, HOM, NOW, OP, OTHER, PY, WRITES, World, context, digest, release,
)

OP2 = OperationId.parse('op-promote-r201-a1')
JAVA = UnitId('java21')
REPAIRER = context(op_id=OperationId.parse('op-promote-r300-a1'))
COMPLETED, FAILED, STARTED = EvidenceKind.COMPLETED, EvidenceKind.FAILED, EvidenceKind.STARTED
KEY = (DEV, GO, OP, COMPLETED)
CONSISTENT, ABSENT, CONTRADICTORY = EvidenceVerdict.CONSISTENT, EvidenceVerdict.ABSENT, EvidenceVerdict.CONTRADICTORY


class EvidenceCase(unittest.TestCase):
    def setUp(self):
        self.reset()

    def reset(self):
        self.world = World()
        self.r100 = self.world.publish(release(100))
        self.operation = Operation(OP, DEV, self.r100.ref, self.r100.units)

    def event(self, kind=COMPLETED, unit=GO, op_id=OP, environment=DEV, ref=None, at=NOW):
        return DerivedEvidence(kind, unit, op_id, environment, self.r100.ref if ref is None else ref, at)

    def store(self, *events):
        for item in events:
            self.world.events[item.environment, item.unit, item.op_id, item.kind] = item

    def promoted(self, unit=GO):
        """The PROMOTED receipt with final states and stable, without any derived event."""
        read_back = tuple(StableObservation(DEV, name, self.r100.image(name).digest) for name in unit.unit.members)
        receipt = rules.receipt_from_read_back(self.operation, self.r100, unit, read_back, NOW)
        self.world.receipts[DEV, unit, OP] = receipt
        self.world.current(self.r100, units=(unit,))
        return receipt

    def failed(self, unit=GO):
        """A FAILED receipt whose holds vanished: REPAIR would hold every member again."""
        receipt = rules.receipt_for_failure(self.operation, self.r100, unit, OperationPhase.READ_BACK, 'Diverged.', NOW)
        self.world.receipts[DEV, unit, OP] = receipt
        return receipt

    def diverging(self, digests, held=False):
        """The release keeps its digests; the receipt, written once in the arrangement, and stable
        name ``digests``. The final states keep the release digests or, ``held``, the holds of
        the operation stay as an interrupted run leaves them. Every other fact agrees."""
        receipt = TerminalReceipt(GO, OP, DEV, self.r100.ref, TerminalStatus.PROMOTED, NOW, digests)
        self.world.receipts[DEV, GO, OP] = receipt
        if held:
            self.hold(GO)
        else:
            self.world.current(self.r100, units=(GO,))
        self.world.stable.update({(DEV, name): value for name, value in digests})
        return receipt

    def hold(self, unit=GO):
        """Holds of the operation exactly as the rules propose them, without a receipt."""
        observation = UnitObservation(unit, DEV, tuple(ArtifactState(DEV, name) for name in unit.unit.members),
                                      tuple(StableObservation(DEV, name, None) for name in unit.unit.members))
        for state in rules.holds_for(self.operation, observation, release=self.r100):
            self.world.states[DEV, state.artifact] = state

    def snapshot(self):
        world = self.world
        return (dict(world.states), dict(world.stable), dict(world.receipts), dict(world.events),
                list(world.stray_events))

    def reconcile_both(self, op_id=OP):
        """INSPECT and REPAIR: the same result, no write call and every record unchanged."""
        before, mark = self.snapshot(), len(self.world.calls)
        results = [reconcile_operation(self.world.ports, DEV, op_id=op_id, mode=mode,
                                       context=REPAIRER if mode is ReconcileMode.REPAIR else None)
                   for mode in ReconcileMode]
        self.assertEqual([call for call in self.world.calls[mark:] if call[0] in WRITES], [])
        self.assertEqual(self.snapshot(), before)
        self.assertEqual(results[0], results[1])
        return results[0][0]

    def inspect(self, op_id=OP):
        """INSPECT alone: no write call and every record unchanged. Since G2.2A, REPAIR may also
        write the missing event of a PROMOTED receipt (test_g2_event_repair.py)."""
        before, mark = self.snapshot(), len(self.world.calls)
        result = reconcile_operation(self.world.ports, DEV, op_id=op_id)
        self.assertEqual([call for call in self.world.calls[mark:] if call[0] in WRITES], [])
        self.assertEqual(self.snapshot(), before)
        return result[0]

    def repair_once(self, op_id=OP):
        """One REPAIR call and its write calls. Since G2.2B, REPAIR may also finalize the states of a
        PROMOTED unit whose event is consistent on entry (test_g2_state_finalization.py)."""
        mark = len(self.world.calls)
        result = reconcile_operation(self.world.ports, DEV, op_id=op_id, mode=ReconcileMode.REPAIR, context=REPAIRER)
        return result[0], [call for call in self.world.calls[mark:] if call[0] in WRITES]

    def judged(self, result, unit=GO):
        item = result.unit(unit)
        return item.classification, item.evidence


class EvidenceReadTests(EvidenceCase):
    def test_read_returns_every_kind_under_the_key_in_kind_order_without_filtering(self):
        receipts = self.world.ports.receipts
        failed = self.event(FAILED, ref=release(101).ref)
        completed = self.event(COMPLETED)
        started = self.event(STARTED, ref=release(1, producer=OTHER).ref)
        for item in (failed, completed, started, self.event(op_id=OP2), self.event(unit=PY),
                     self.event(environment=HOM)):
            receipts.record(item)
        self.assertEqual(receipts.evidence(DEV, GO, OP), (started, completed, failed))
        self.assertEqual(self.world.calls[-1], ('TerminalReceipts.evidence', DEV, GO, OP))

    def test_empty_tuple_is_the_confirmed_absence_of_every_kind(self):
        receipts = self.world.ports.receipts
        self.assertEqual(receipts.evidence(DEV, GO, OP), ())
        for item in (self.event(op_id=OP2), self.event(unit=PY), self.event(environment=HOM)):
            receipts.record(item)
        self.assertEqual(receipts.evidence(DEV, GO, OP), ())
        receipts.record(self.event(STARTED))
        self.assertEqual(receipts.evidence(DEV, GO, OP), (self.event(STARTED),))

    def test_unreadable_unrepresentable_misbound_or_duplicated_records_raise_integrity_errors(self):
        completed = self.event()
        cases = {
            'unreadable content': [(KEY, b'{"kind": "COMPL')],
            'kind outside EvidenceKind': [((DEV, GO, OP, 'ABORTED'), b'{"kind": "ABORTED"}')],
            'record of another unit': [(KEY, self.event(unit=PY))],
            'record of another operation': [(KEY, self.event(op_id=OP2))],
            'record of another environment': [(KEY, self.event(environment=HOM))],
            'record of another kind': [(KEY, self.event(FAILED))],
            'identical second record': [(KEY, completed)],
            'different second record': [(KEY, self.event(at=NOW + timedelta(seconds=1)))],
        }
        for name, stray in cases.items():
            with self.subTest(case=name):
                self.world.events = {KEY: completed} if name.endswith('second record') else {}
                self.world.stray_events = stray
                with self.assertRaises(RecordIntegrityError):
                    self.world.ports.receipts.evidence(DEV, GO, OP)

    def test_denied_or_interrupted_reads_raise_per_call(self):
        receipts = self.world.ports.receipts
        receipts.record(self.event())
        for error in (AccessDenied('No list permission.'), Indeterminate('Listing interrupted.')):
            with self.subTest(error=type(error).__name__):
                self.world.fail('TerminalReceipts.evidence', error, when=lambda environment, unit, op_id: unit == GO)
                with self.assertRaises(type(error)):
                    receipts.evidence(DEV, GO, OP)
                self.assertEqual(receipts.evidence(DEV, GO, OP), (self.event(),))
        self.assertEqual(self.world.names().count('TerminalReceipts.evidence'), 4)


class EvidenceReconciliationTests(EvidenceCase):
    def test_consistent_event_with_final_states_and_stable_is_complete(self):
        report = execute_promotion(self.world.ports, plan_promotion(self.world.ports, DEV, OP), context())
        self.assertEqual(report.promoted, (GO, PY))
        # The deterministic event of CL-05A §4, built from each stored receipt.
        self.assertEqual(self.world.events, {
            (DEV, unit, OP, COMPLETED): DerivedEvidence(COMPLETED, unit, OP, DEV, self.r100.ref,
                                                        self.world.receipts[DEV, unit, OP].completed_at)
            for unit in (GO, PY)})
        mark = len(self.world.calls)
        result = self.reconcile_both()
        for unit in (GO, PY):
            with self.subTest(unit=unit):
                self.assertEqual(self.judged(result, unit), (ReconcileClass.COMPLETE, CONSISTENT))
                self.assertEqual((result.unit(unit).repaired, result.unit(unit).unconfirmed), ((), ()))
        self.assertEqual([call[1:] for call in self.world.calls[mark:] if call[0] == 'TerminalReceipts.evidence'],
                         [(DEV, GO, OP), (DEV, PY, OP)] * 2)

    def test_absent_event_after_a_complete_read_is_promoted_unverified(self):
        receipt = self.promoted()
        self.assertEqual(self.judged(self.inspect()), (ReconcileClass.PROMOTED_UNVERIFIED, ABSENT))
        self.assertNotIn('TerminalReceipts.record', self.world.names())
        # The same facts with the deterministic event: the event is the only difference.
        self.store(self.event(at=receipt.completed_at))
        self.assertEqual(self.judged(self.reconcile_both()), (ReconcileClass.COMPLETE, CONSISTENT))

    def test_terminal_event_of_the_other_kind_contradicts_the_receipt(self):
        promoted = self.promoted(GO)
        self.store(self.event(COMPLETED, at=promoted.completed_at), self.event(FAILED, at=promoted.completed_at))
        failed = self.failed(PY)
        self.store(self.event(COMPLETED, unit=PY, at=failed.completed_at))
        result = self.reconcile_both()
        for unit in (GO, PY):
            with self.subTest(unit=unit):
                self.assertEqual(self.judged(result, unit), (ReconcileClass.CONFLICT, CONTRADICTORY))
        self.assertEqual(self.world.receipts[DEV, PY, OP], failed)

    def test_event_content_producer_or_release_that_differs_from_the_receipt_contradicts_it(self):
        receipt = self.promoted()
        variants = {
            'recorded_at': self.event(at=receipt.completed_at + timedelta(seconds=1)),
            'release of the same producer': self.event(ref=release(101).ref, at=receipt.completed_at),
            'producer': self.event(ref=release(100, producer=OTHER).ref, at=receipt.completed_at),
        }
        for name, event in variants.items():
            with self.subTest(variant=name):
                self.world.events = {}
                self.store(event)
                self.assertEqual(self.world.ports.receipts.evidence(DEV, GO, OP), (event,))
                self.assertEqual(self.judged(self.reconcile_both()), (ReconcileClass.CONFLICT, CONTRADICTORY))

    def test_records_under_other_operations_units_or_environments_never_enter_the_verdict(self):
        receipt = self.promoted()
        for options in ({'op_id': OP2}, {'environment': HOM}, {'unit': JAVA}):
            self.store(self.event(FAILED, at=receipt.completed_at, **options),
                       self.event(COMPLETED, ref=release(101).ref, **options))
        mark = len(self.world.calls)
        result = self.inspect()
        self.assertEqual(self.judged(result), (ReconcileClass.PROMOTED_UNVERIFIED, ABSENT))
        self.assertEqual(self.judged(result, PY), (ReconcileClass.NOT_STARTED, ABSENT))
        self.assertEqual({call[1:] for call in self.world.calls[mark:] if call[0] == 'TerminalReceipts.evidence'},
                         {(DEV, GO, OP), (DEV, PY, OP)})

    def test_unreadable_misbound_or_duplicated_record_is_a_conflict_without_verdict(self):
        receipt = self.promoted()
        deterministic = self.event(at=receipt.completed_at)
        cases = {
            'unreadable content': [(KEY, b'{"kind": "COMPL')],
            'kind outside EvidenceKind': [((DEV, GO, OP, 'ABORTED'), b'{}')],
            'record of another unit': [(KEY, self.event(unit=PY, at=receipt.completed_at))],
            'record of another operation': [(KEY, self.event(op_id=OP2, at=receipt.completed_at))],
            'record of another environment': [(KEY, self.event(environment=HOM, at=receipt.completed_at))],
            'second record': [(KEY, deterministic)],
        }
        for name, stray in cases.items():
            with self.subTest(case=name):
                self.world.events = {KEY: deterministic} if name == 'second record' else {}
                self.world.stray_events = stray
                with self.assertRaises(RecordIntegrityError):
                    self.world.ports.receipts.evidence(DEV, GO, OP)
                item = self.reconcile_both().unit(GO)
                self.assertEqual((item.classification, item.evidence), (ReconcileClass.CONFLICT, None))
                self.assertIn('RecordIntegrityError', item.detail)

    def test_port_that_breaks_the_read_contract_is_never_trusted(self):
        receipt = self.promoted()
        deterministic = self.event(at=receipt.completed_at)
        self.store(deterministic)
        broken = {
            'record of another unit': (self.event(unit=PY, at=receipt.completed_at),),
            'record of another operation': (self.event(op_id=OP2, at=receipt.completed_at),),
            'record of another environment': (self.event(environment=HOM, at=receipt.completed_at),),
            'two records of one kind': (deterministic, deterministic),
        }
        for name, returned in broken.items():
            with self.subTest(case=name), patch.object(self.world.ports.receipts, 'evidence', return_value=returned):
                self.assertEqual(self.judged(self.reconcile_both()), (ReconcileClass.CONFLICT, None))
        with patch.object(self.world.ports.receipts, 'evidence', return_value=[deterministic]):
            with self.assertRaises(TypeError):
                reconcile_operation(self.world.ports, DEV, op_id=OP)

    def test_denied_or_interrupted_evidence_read_is_indeterminate_without_verdict(self):
        receipt = self.promoted()
        self.store(self.event(at=receipt.completed_at))
        for error in (AccessDenied('No list permission.'), Indeterminate('Listing interrupted.')):
            with self.subTest(error=type(error).__name__):
                self.world.fail('TerminalReceipts.evidence', error, when=lambda environment, unit, op_id: unit == GO,
                                times=2)
                item = self.reconcile_both().unit(GO)
                self.assertEqual((item.classification, item.evidence), (ReconcileClass.INDETERMINATE, None))
                self.assertIn(type(error).__name__, item.detail)

    def test_terminal_event_without_a_receipt_breaks_the_order_and_is_a_conflict(self):
        self.hold(GO)
        self.store(self.event(COMPLETED))
        result = self.reconcile_both()
        self.assertEqual(self.judged(result), (ReconcileClass.CONFLICT, CONTRADICTORY))
        self.assertEqual(self.judged(result, PY), (ReconcileClass.NOT_STARTED, ABSENT))
        # Nothing bound to the operation at all: every unit is read, and only GO contradicts.
        self.store(self.event(FAILED, op_id=OP2))
        result = self.reconcile_both(op_id=OP2)
        self.assertEqual(self.judged(result), (ReconcileClass.CONFLICT, CONTRADICTORY))
        self.assertEqual({self.judged(result, item.unit) for item in result.units if item.unit != GO},
                         {(ReconcileClass.NOT_STARTED, ABSENT)})
        self.assertEqual(len(result.units), 12)
        self.assertNotIn('TerminalReceipts.create', self.world.names())

    def test_started_without_a_receipt_is_neither_corruption_nor_completion(self):
        self.hold(GO)
        self.store(self.event(STARTED), self.event(STARTED, op_id=OP2))
        for op_id, expected in ((OP, ReconcileClass.INCOMPLETE), (OP2, ReconcileClass.NOT_STARTED)):
            with self.subTest(op_id=str(op_id)):
                item = self.reconcile_both(op_id=op_id).unit(GO)
                self.assertEqual((item.classification, item.evidence), (expected, ABSENT))
                self.assertIn('STARTED', item.detail)
        # With the receipt, an agreeing STARTED never completes anything, nor blocks COMPLETE.
        self.reset()
        receipt = self.promoted()
        self.store(self.event(STARTED))
        self.assertEqual(self.judged(self.inspect()), (ReconcileClass.PROMOTED_UNVERIFIED, ABSENT))
        self.store(self.event(at=receipt.completed_at))
        self.assertEqual(self.judged(self.reconcile_both()), (ReconcileClass.COMPLETE, CONSISTENT))
        # A STARTED of another release under the key contradicts the receipt like any record.
        self.store(self.event(STARTED, ref=release(101).ref))
        self.assertEqual(self.judged(self.reconcile_both()), (ReconcileClass.CONFLICT, CONTRADICTORY))

    def test_consistent_evidence_never_completes_a_state_that_moved_past_the_release(self):
        newer, foreign = release(101), release(1, producer=OTHER)
        moves = {
            'current': None,
            'newer watermark': Watermark(newer.ref),
            'foreign watermark': Watermark(foreign.ref),
        }
        for name, watermark in moves.items():
            with self.subTest(move=name):
                self.reset()
                receipt = self.promoted()
                self.store(self.event(at=receipt.completed_at))
                if watermark is None:
                    self.world.current(self.world.publish(newer), units=(GO,))
                else:
                    for image in (self.r100.image(member) for member in GO.unit.members):
                        self.world.states[DEV, image.artifact] = ArtifactState(
                            DEV, image.artifact, self.r100.ref, image.digest, watermark)
                item = self.reconcile_both().unit(GO)
                expected = ReconcileClass.CONFLICT if watermark is None else ReconcileClass.PROMOTED_UNVERIFIED
                self.assertEqual((item.classification, item.evidence), (expected, CONSISTENT))

    def test_consistent_evidence_never_releases_the_holds_of_promoted_incomplete(self):
        def interrupted():
            # The event persisted but its reply was lost: the attempt ended with the holds.
            self.reset()
            self.world.fail('TerminalReceipts.record', Indeterminate('Event response lost.'), after=True)
            execute_promotion(self.world.ports, plan_promotion(self.world.ports, DEV, OP), context())
            receipt = self.world.receipts[DEV, GO, OP]
            self.assertEqual(self.world.events, {
                KEY: DerivedEvidence(COMPLETED, GO, OP, DEV, self.r100.ref, receipt.completed_at)})

        interrupted()
        result = self.inspect()
        self.assertEqual(self.judged(result), (ReconcileClass.PROMOTED_INCOMPLETE, CONSISTENT))
        self.assertEqual(result.unit(GO).repaired, ())
        for name in GO.unit.members:
            state = self.world.state(name)
            with self.subTest(artifact=name):
                self.assertEqual((state.held, state.hold.operation, state.hold.cause),
                                 (True, OP, HoldCause.INCOMPLETE_OPERATION))
        # Since G2.2B, REPAIR finalizes these eligible holds (test_g2_state_finalization.py) and still releases
        # none outside G2 §5.2: with a pause on one member, both holds stay.
        interrupted()
        dev = self.world.state('go1-26-dev')
        self.world.states[DEV, 'go1-26-dev'] = replace(dev, hold=replace(dev.hold, cause=HoldCause.POST_RECOVERY))
        before = self.snapshot()
        result, writes = self.repair_once()
        self.assertEqual((writes, self.snapshot()), ([], before))
        self.assertEqual(self.judged(result), (ReconcileClass.PROMOTED_INCOMPLETE, CONSISTENT))
        interrupted()
        result, writes = self.repair_once()
        self.assertEqual([(call[0], call[1].artifact) for call in writes],
                         [('UnitStates.write', name) for name in GO.unit.members])
        self.assertEqual((self.judged(result), result.unit(GO).repaired),
                         ((ReconcileClass.COMPLETE, CONSISTENT), ('state:go1-26', 'state:go1-26-dev')))

    def test_failed_repair_runs_only_on_consistent_or_absent_evidence(self):
        bare = ('hold:go1-26', 'hold:go1-26-dev')

        def fail(error):
            # Both reconciliations below read GO's evidence once.
            return lambda receipt: self.world.fail('TerminalReceipts.evidence', error, times=2,
                                                   when=lambda environment, unit, op_id: unit == GO)
        cases = {
            'absent': (lambda receipt: None, ReconcileClass.FAILED, ABSENT, bare),
            'consistent': (lambda receipt: self.store(self.event(FAILED, at=receipt.completed_at)),
                           ReconcileClass.FAILED, CONSISTENT, bare),
            'contradictory': (lambda receipt: self.store(self.event(COMPLETED, at=receipt.completed_at)),
                              ReconcileClass.CONFLICT, CONTRADICTORY, ()),
            'unreadable': (lambda receipt: self.world.stray_events.append(((DEV, GO, OP, FAILED), b'{')),
                           ReconcileClass.CONFLICT, None, ()),
            'denied': (fail(AccessDenied('Denied.')), ReconcileClass.INDETERMINATE, None, ()),
            'interrupted': (fail(Indeterminate('Lost.')), ReconcileClass.INDETERMINATE, None, ()),
        }
        for name, (arrange, expected, verdict, repaired) in cases.items():
            with self.subTest(evidence=name):
                self.reset()
                arrange(self.failed())
                inspected = reconcile_operation(self.world.ports, DEV, op_id=OP)[0].unit(GO)
                self.assertEqual((inspected.classification, inspected.evidence, inspected.repaired),
                                 (expected, verdict, ()))
                self.assertEqual(self.world.writes(), [])
                item = reconcile_operation(self.world.ports, DEV, op_id=OP, mode=ReconcileMode.REPAIR,
                                           context=REPAIRER)[0].unit(GO)
                self.assertEqual((item.classification, item.evidence, item.repaired), (expected, verdict, repaired))
                written = [call[1] for call in self.world.writes()]
                self.assertEqual([f'hold:{state.artifact}' for state in written], list(repaired))
                self.assertTrue(all(state.held and (state.hold.operation, state.hold.pending) == (OP, self.r100.ref)
                                    for state in written))
                self.assertNotIn('TerminalReceipts.create', self.world.names())

    def test_plan_and_execute_never_read_evidence(self):
        arrangements = {
            'success': lambda world: None,
            'event reply lost': lambda world: world.fail('TerminalReceipts.record', Indeterminate('Lost.'), after=True),
            'read-back failure': lambda world: world.lost_writes.add('go1-26-dev'),
        }
        for name, arrange in arrangements.items():
            with self.subTest(execution=name):
                self.reset()
                arrange(self.world)
                execute_promotion(self.world.ports, plan_promotion(self.world.ports, DEV, OP), context())
                self.assertIn('TerminalReceipts.create', self.world.names())
                self.assertNotIn('TerminalReceipts.evidence', self.world.names())
        self.reset()
        self.world.publish(release(100), environments=(DEV, HOM))
        plan_promotion(self.world.ports, HOM, OP)
        self.assertNotIn('TerminalReceipts.evidence', self.world.names())


class ReviewRegressionTests(EvidenceCase):
    """Two defects found by the targeted review of bbe0f16: COMPLETE needs one digest per member
    in release, receipt, stable and final state, and a later read error keeps a verdict already
    established. Both stay as permanent regressions."""

    def test_complete_needs_one_digest_per_member_in_release_receipt_stable_and_state(self):
        runtime, dev = GO.unit.members
        cases = {
            # Digest B in receipt and stable for one member; A in its release and final state.
            f'{runtime} differs': lambda found: ((runtime, digest(999_000)), (dev, found[dev])),
            f'{dev} differs': lambda found: ((runtime, found[runtime]), (dev, digest(999_000))),
            # The same values swapped between members: only the artifact-digest pairing breaks.
            'members swapped': lambda found: ((runtime, found[dev]), (dev, found[runtime])),
        }
        for name, digests in cases.items():
            for verdict in (CONSISTENT, ABSENT):
                with self.subTest(case=name, evidence=verdict):
                    self.reset()
                    found = {member: self.r100.image(member).digest for member in GO.unit.members}
                    receipt = self.diverging(digests(found))
                    if verdict is CONSISTENT:
                        self.store(self.event(at=receipt.completed_at))
                    self.assertNotEqual(receipt.digests, tuple(found.items()))
                    self.assertEqual(tuple((member, self.world.state(member).digest) for member in GO.unit.members),
                                     tuple(found.items()))
                    # The evidence still agrees with the receipt; the release does not.
                    self.assertEqual(self.judged(self.reconcile_both()), (ReconcileClass.CONFLICT, verdict))
                    self.assertIs(self.world.receipts[DEV, GO, OP], receipt)

    def test_complete_keeps_distinct_member_digests_and_the_other_guards(self):
        runtime, dev = GO.unit.members
        self.assertNotEqual(self.r100.image(runtime).digest, self.r100.image(dev).digest)
        receipt = self.promoted()
        self.store(self.event(at=receipt.completed_at))
        for name in GO.unit.members:
            self.assertEqual({self.r100.image(name).digest, dict(receipt.digests)[name], self.world.stable[DEV, name],
                              self.world.state(name).digest}, {self.r100.image(name).digest})
        self.assertEqual(self.judged(self.reconcile_both()), (ReconcileClass.COMPLETE, CONSISTENT))
        newer = release(101)

        def own(cause):
            held = Hold(cause, 'Interrupted.', self.r100.ref, OP)
            return lambda: self.world.states.update({(DEV, runtime): ArtifactState(
                DEV, runtime, self.r100.ref, self.r100.image(runtime).digest, Watermark(self.r100.ref), held)})

        # Each guard: its arrangement, the class of the read and, over an own hold, what REPAIR writes (G2.2B).
        guards = {
            'own hold': (own(HoldCause.INCOMPLETE_OPERATION), ReconcileClass.PROMOTED_INCOMPLETE, (runtime,)),
            'own pause': (own(HoldCause.POST_RECOVERY), ReconcileClass.PROMOTED_INCOMPLETE, ()),
            'later state': (lambda: self.world.current(self.world.publish(newer), units=(GO,)),
                            ReconcileClass.CONFLICT, None),
            'newer watermark': (lambda: self.world.states.update({(DEV, dev): ArtifactState(
                DEV, dev, self.r100.ref, self.r100.image(dev).digest, Watermark(newer.ref))}),
                ReconcileClass.PROMOTED_UNVERIFIED, None),
        }
        for name, (arrange, expected, finalized) in guards.items():
            with self.subTest(guard=name):
                self.reset()
                receipt = self.promoted()
                self.store(self.event(at=receipt.completed_at))
                arrange()
                if finalized is None:
                    self.assertEqual(self.judged(self.reconcile_both()), (expected, CONSISTENT))
                    continue
                # The read never concludes over an own hold. Since G2.2B, REPAIR writes the final state of an
                # eligible one alone and confirms the unit (test_g2_state_finalization.py); a pause stays.
                self.assertEqual(self.judged(self.inspect()), (expected, CONSISTENT))
                result, writes = self.repair_once()
                self.assertEqual([call[1].artifact for call in writes], list(finalized))
                self.assertEqual(self.judged(result), (ReconcileClass.COMPLETE if finalized else expected, CONSISTENT))

    def test_a_later_stable_error_keeps_the_verdict_already_established(self):
        for verdict in (CONSISTENT, ABSENT):
            for error in (AccessDenied('Denied.'), Indeterminate('No answer.')):
                with self.subTest(evidence=verdict, error=type(error).__name__):
                    self.reset()
                    receipt = self.promoted()
                    if verdict is CONSISTENT:
                        self.store(self.event(at=receipt.completed_at))
                    # Both reconciliations reach go1-26-dev once, after the evidence read.
                    self.world.fail('ImageRegistry.read_stable', error, times=2,
                                    when=lambda environment, name: name == 'go1-26-dev')
                    item = self.reconcile_both().unit(GO)
                    self.assertEqual((item.classification, item.evidence), (ReconcileClass.INDETERMINATE, verdict))
                    self.assertIn(f'{type(error).__name__}: {error}', item.detail)

    def test_a_verdict_is_never_fabricated_carried_over_or_erased(self):
        go, py = self.promoted(GO), self.promoted(PY)
        self.store(self.event(at=go.completed_at), self.event(unit=PY, at=py.completed_at))
        # The evidence read of PY fails after GO was judged in the same call.
        self.world.fail('TerminalReceipts.evidence', Indeterminate('No answer.'), times=2,
                        when=lambda environment, unit, op_id: unit == PY)
        result = self.reconcile_both()
        self.assertEqual(self.judged(result, GO), (ReconcileClass.COMPLETE, CONSISTENT))
        self.assertEqual(self.judged(result, PY), (ReconcileClass.INDETERMINATE, None))
        # A later call whose own evidence read fails never reuses an earlier verdict.
        self.world.fail('TerminalReceipts.evidence', AccessDenied('Denied.'), times=2,
                        when=lambda environment, unit, op_id: unit == GO)
        self.assertEqual(self.judged(self.reconcile_both()), (ReconcileClass.INDETERMINATE, None))
        # An error before the evidence read never fabricates a verdict, and the read never happens.
        earlier = (('TerminalReceipts.read', lambda environment, unit, op_id: unit == GO),
                   ('TerminalReceipts.history', lambda environment, unit: unit == GO))
        for method, when in earlier:
            with self.subTest(failing=method):
                self.world.fail(method, Indeterminate('No answer.'), times=2, when=when)
                mark = len(self.world.calls)
                self.assertEqual(self.judged(self.reconcile_both()), (ReconcileClass.INDETERMINATE, None))
                self.assertNotIn(('TerminalReceipts.evidence', DEV, GO, OP), self.world.calls[mark:])
        # Contradicting evidence stops before stable is read, so no later error can replace it.
        self.reset()
        receipt = self.promoted()
        self.store(self.event(FAILED, at=receipt.completed_at))
        self.world.fail('ImageRegistry.read_stable', Indeterminate('No answer.'), times=2)
        mark = len(self.world.calls)
        self.assertEqual(self.judged(self.reconcile_both()), (ReconcileClass.CONFLICT, CONTRADICTORY))
        self.assertNotIn('ImageRegistry.read_stable', [call[0] for call in self.world.calls[mark:]])


class HeldDigestPrecedenceTests(EvidenceCase):
    """Owner decision of 2026-10-20 (G2 §4.4): the receipt-release digest check comes before
    the class given by the operation's own holds. A diagnostic precedence only: nothing is
    written, and the holds stay."""

    def assert_held_by_the_operation(self):
        for name in GO.unit.members:
            state = self.world.state(name)
            with self.subTest(artifact=name):
                self.assertEqual((state.held, state.hold.operation, state.hold.pending), (True, OP, self.r100.ref))

    def test_a_receipt_that_diverges_from_its_release_is_a_conflict_even_with_own_holds(self):
        runtime, dev = GO.unit.members
        cases = {
            f'{runtime} differs': lambda found: ((runtime, digest(999_000)), (dev, found[dev])),
            f'{dev} differs': lambda found: ((runtime, found[runtime]), (dev, digest(999_000))),
            'members swapped': lambda found: ((runtime, found[dev]), (dev, found[runtime])),
        }
        for name, digests in cases.items():
            for verdict in (CONSISTENT, ABSENT):
                with self.subTest(case=name, evidence=verdict):
                    self.reset()
                    found = {member: self.r100.image(member).digest for member in GO.unit.members}
                    receipt = self.diverging(digests(found), held=True)
                    if verdict is CONSISTENT:
                        self.store(self.event(at=receipt.completed_at))
                    self.assertNotEqual(receipt.digests, tuple(found.items()))
                    item = self.reconcile_both().unit(GO)
                    # The evidence still agrees with the receipt; the receipt does not agree with its release.
                    self.assertEqual((item.classification, item.evidence), (ReconcileClass.CONFLICT, verdict))
                    self.assertIn('other than its release', item.detail)
                    self.assertIs(self.world.receipts[DEV, GO, OP], receipt)
                    self.assert_held_by_the_operation()

    def test_own_holds_on_a_receipt_bound_to_its_release_stay_promoted_incomplete(self):
        for verdict in (CONSISTENT, ABSENT):
            with self.subTest(evidence=verdict):
                self.reset()
                read_back = tuple(StableObservation(DEV, name, self.r100.image(name).digest)
                                  for name in GO.unit.members)
                receipt = rules.receipt_from_read_back(self.operation, self.r100, GO, read_back, NOW)
                self.world.receipts[DEV, GO, OP] = receipt
                self.hold(GO)
                self.world.stable.update({(DEV, item.artifact): item.digest for item in read_back})
                if verdict is CONSISTENT:
                    self.store(self.event(at=receipt.completed_at))
                # Since G2.2A, REPAIR writes the missing event (test_g2_event_repair.py), and since G2.2B it
                # finalizes the states of a consistent one (test_g2_state_finalization.py).
                item = self.inspect().unit(GO)
                self.assertEqual((item.classification, item.evidence), (ReconcileClass.PROMOTED_INCOMPLETE, verdict))
                self.assertIn('The holds stay', item.detail)
                self.assertEqual(item.repaired, ())
                self.assert_held_by_the_operation()
                if verdict is CONSISTENT:
                    # Bound to its release, the receipt leads REPAIR to the finalization, never to CONFLICT.
                    result, writes = self.repair_once()
                    self.assertEqual([call[1].artifact for call in writes], list(GO.unit.members))
                    self.assertEqual(self.judged(result), (ReconcileClass.COMPLETE, CONSISTENT))

    def test_the_complete_path_is_unchanged_by_the_precedence(self):
        receipt = self.promoted()
        self.store(self.event(at=receipt.completed_at))
        self.assertEqual(self.judged(self.reconcile_both()), (ReconcileClass.COMPLETE, CONSISTENT))


if __name__ == '__main__':
    unittest.main()
