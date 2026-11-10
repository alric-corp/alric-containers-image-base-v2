"""G2.2B: REPAIR finalizes the pending states of a proven promotion (G2 §5.2).

Every expected final state is written here from the release, never by the rule under test, and
the fakes only return what was stored. The call log gives the order and the arguments of each
state read and write after the unit's evidence read; the scan of the call reads every artifact
before that. Defensive arrangements patch one port method of the fakes, keep the call log and
say so: they stand for another writer, which G1 excludes. Nothing here proves S3, ECR, real
pagination, permissions, retention or the exclusion of other writers.
"""
from contextlib import nullcontext
from dataclasses import replace
import unittest
from unittest.mock import patch

from distroless_factory.lifecycle import rules, usecases
from distroless_factory.lifecycle.model import (
    ArtifactState, BlockReason, Eligibility, EvidenceKind, Hold, HoldCause, Operation, StableObservation,
    UnitObservation, Watermark,
)
from distroless_factory.lifecycle.ports import AccessDenied, CreateOutcome, Indeterminate, RecordIntegrityError
from distroless_factory.lifecycle.usecases import (
    ReconcileClass, ReconcileMode, UnitOutcome, execute_promotion, plan_promotion, reconcile_operation,
)
from tests.unit.lifecycle.test_g2_event_repair import (
    ABSENT, CONSISTENT, CONTRADICTORY, EVIDENCE, JAVA, NODE, RECORD, STATE, EventRepairCase,
)
from tests.unit.lifecycle.test_g2_evidence import OP2, REPAIRER
from tests.unit.catalog.test_units import one_member_catalog
from tests.unit.lifecycle.usecase_fakes import DEV, GO, NOW, OP, OTHER, PY, WRITES, context, digest, release

READ = 'UnitStates.read'
UNTOUCHED = ('ImageRegistry.write_stable', 'ImageRegistry.copy_image', 'TerminalReceipts.create', 'Clock.now')
RUNTIME, TOOLS = GO.unit.members
# This module tests the one-member unit path ('singleton' cases), which python3-14 exercised until the
# owner's decision of 2026-11-10 gave it a -dev (#122). It now runs over the pre-#122 catalog, patched in
# for this module only (setUpModule) and undone after it (tearDownModule).
SINGLE = 'python3-14'
_ONE_MEMBER = one_member_catalog()


def setUpModule():
    _ONE_MEMBER.start()
    if PY.unit.members != (SINGLE,):
        _ONE_MEMBER.stop()
        raise AssertionError(f'the one-member catalog is not in place: {PY.unit.members!r}')


def tearDownModule():
    _ONE_MEMBER.stop()

COMPLETE, PROMOTED_INCOMPLETE = ReconcileClass.COMPLETE, ReconcileClass.PROMOTED_INCOMPLETE
INDETERMINATE, CONFLICT = ReconcileClass.INDETERMINATE, ReconcileClass.CONFLICT


class FinalizationCase(EventRepairCase):
    def final(self, name, candidate=None):
        """The final state of ``name`` for ``candidate``, written from the release alone."""
        candidate = candidate or self.r100
        return ArtifactState(DEV, name, candidate.ref, candidate.image(name).digest, Watermark(candidate.ref))

    def finalizable(self, unit=GO, causes=None, older=None):
        """The PROMOTED receipt bound to its release, a confirming stable, the deterministic event and
        the operation's own holds, as an interrupted run leaves them. ``causes`` names the cause of some
        members' holds; with ``older``, the held members keep that release's fields, as before the run."""
        receipt = self.held(unit)
        self.store(self.expected(receipt))
        for name in unit.unit.members:
            state = self.world.state(name)
            if older is not None:
                state = replace(state, current=older.ref, digest=older.image(name).digest,
                                watermark=Watermark(older.ref))
            if causes and name in causes:
                state = replace(state, hold=replace(state.hold, cause=causes[name]))
            self.world.states[DEV, name] = state
        return receipt

    def hold_unit(self, candidate, unit):
        """The operation's own holds on ``unit`` for ``candidate``, over empty states, as holds_for proposes."""
        operation = Operation(OP, DEV, candidate.ref, candidate.units)
        empty = UnitObservation(unit, DEV, tuple(ArtifactState(DEV, name) for name in unit.unit.members),
                                tuple(StableObservation(DEV, name, None) for name in unit.unit.members))
        for state in rules.holds_for(operation, empty, release=candidate):
            self.world.states[DEV, state.artifact] = state

    def state_calls(self, calls, unit=GO):
        """Each state read and write of ``unit`` after its evidence read, in order."""
        members = unit.unit.members
        return [('read', call[2]) if call[0] == READ else ('write', call[1])
                for call in calls[calls.index((EVIDENCE, DEV, unit, OP)):]
                if call[0] == READ and call[2] in members or call[0] == STATE and call[1].artifact in members]

    def mode(self, mode):
        """One call in ``mode``: its result and the write calls it made."""
        mark = len(self.world.calls)
        result = reconcile_operation(self.world.ports, DEV, op_id=OP, mode=mode,
                                     context=REPAIRER if mode is ReconcileMode.REPAIR else None)[0]
        return result, [call for call in self.world.calls[mark:] if call[0] in WRITES]

    def assert_finalized(self, result, unit, before, written):
        """``written`` got its final state, confirmed by a read; nothing else of the world changed."""
        item = result.unit(unit)
        self.assertEqual((item.classification, item.evidence, item.repaired, item.unconfirmed),
                         (COMPLETE, CONSISTENT, tuple(f'state:{name}' for name in written), ()))
        states, stable, receipts, events, stray = before
        self.assertEqual((self.world.stable, self.world.receipts, self.world.events, self.world.stray_events),
                         (stable, receipts, events, stray))
        self.assertEqual(self.world.states, {**states, **{(DEV, name): self.final(name) for name in written}})

    def assert_refused(self, result, unit, says):
        item = result.unit(unit)
        self.assertEqual((item.classification, item.evidence, item.repaired, item.unconfirmed),
                         (PROMOTED_INCOMPLETE, CONSISTENT, (), ()))
        self.assertIn(says, item.detail)

    def assert_stopped_by(self, result, unit, cause):
        """``unit`` would be finalized: after the stop it is read and classified, and nothing is written."""
        self.assert_refused(result, unit, f'The holds stay, and no final state is written: repairs stopped earlier '
                                          f'in this invocation ({GO} of {OP}: {cause})')


class FinalizationTests(FinalizationCase):
    def test_eligible_holds_of_a_pair_or_a_singleton_are_finalized_and_confirmed(self):
        arrangements = {
            'pair, WRITE_IN_PROGRESS over empty states': (GO, None, None, False),
            'pair, mixed causes over the fields of an older release': (
                GO, {TOOLS: HoldCause.INCOMPLETE_OPERATION}, release(99), False),
            'pair, with an agreeing STARTED event': (GO, None, None, True),
            'singleton': (PY, None, None, False),
        }
        for name, (unit, causes, older, started) in arrangements.items():
            with self.subTest(arrangement=name):
                self.reset()
                self.finalizable(unit, causes, older)
                if started:
                    self.store(self.event(EvidenceKind.STARTED, unit=unit))
                before = self.snapshot()
                read, proposed = {}, []
                evidence, success = self.world.ports.receipts.evidence, rules.states_after_success

                def reading(environment, of, op_id):
                    read[of] = evidence(environment, of, op_id)
                    return read[of]

                def proposing(*args, **kwargs):
                    proposed.append(kwargs['evidence'])
                    return success(*args, **kwargs)
                with patch.object(self.world.ports.receipts, 'evidence', side_effect=reading), \
                        patch.object(rules, 'states_after_success', side_effect=proposing):
                    result, writes, calls = self.repair()
                # The rule gets the very tuple the port returned, never an event rebuilt to satisfy it.
                self.assertEqual(len(proposed), 1)
                self.assertIs(proposed[0], read[unit])
                members = unit.unit.members
                # The re-read of every member, then one write and one confirmation read per member, in order.
                self.assertEqual(self.state_calls(calls, unit), [('read', name) for name in members] + [
                    call for name in members for call in (('write', self.final(name)), ('read', name))])
                self.assertEqual(writes, [(STATE, self.final(name)) for name in members])
                self.assertFalse({*UNTOUCHED, RECORD} & {call[0] for call in calls})
                # Receipts, events, stable and every other state unchanged; the watermark only moves to the release.
                self.assert_finalized(result, unit, before, members)
                self.assertIn(f'Final states written for {", ".join(members)}; a read of every member confirms the '
                              'unit final (G2.2B).', result.unit(unit).detail)
                self.assertNotIn('Repairs stop', result.unit(unit).detail)

    def test_a_member_already_final_is_confirmed_and_never_rewritten(self):
        for final, pending in ((RUNTIME, TOOLS), (TOOLS, RUNTIME)):
            with self.subTest(final=final):
                self.reset()
                self.finalizable()
                self.world.states[DEV, final] = self.final(final)
                before = self.snapshot()
                result, writes, calls = self.repair()
                self.assertEqual(self.state_calls(calls), [('read', RUNTIME), ('read', TOOLS),
                                                           ('write', self.final(pending)), ('read', pending),
                                                           ('read', final)])
                self.assertEqual(writes, [(STATE, self.final(pending))])
                self.assert_finalized(result, GO, before, (pending,))
                self.assertIn(f'{final} was already final: confirmed, and not rewritten.', result.unit(GO).detail)

    def test_a_unit_already_final_writes_no_state(self):
        for unit in (GO, PY):
            with self.subTest(unit=unit):
                self.reset()
                self.store(self.expected(self.promoted(unit)))
                before = self.snapshot()
                result, writes, calls = self.repair()
                self.assertEqual((writes, self.snapshot()), ([], before))
                self.assertEqual((self.judged(result, unit), result.unit(unit).repaired), ((COMPLETE, CONSISTENT), ()))
                # Nothing is pending: no read before a write and no confirmation.
                self.assertEqual(self.state_calls(calls, unit), [])

    def test_a_member_without_hold_that_differs_from_its_final_state_blocks_the_unit(self):
        older, r100 = release(99), release(100).ref
        drifts = {
            'an older watermark': (lambda final: replace(final, watermark=Watermark(older.ref)),
                                   f'{RUNTIME} has no hold and is not exactly its final state for {r100}; it is not '
                                   'corrected.'),
            'no watermark': (lambda final: replace(final, watermark=None), f'{RUNTIME} has no hold and is not'),
            'the fields of an older release': (
                lambda final: replace(final, current=older.ref, digest=older.image(RUNTIME).digest,
                                      watermark=Watermark(older.ref)), f'{RUNTIME} has no hold and is not'),
            'the release with another digest': (lambda final: replace(final, digest=older.image(RUNTIME).digest),
                                                f'{RUNTIME} records {r100} with another digest.'),
        }
        for name, (drift, says) in drifts.items():
            with self.subTest(drift=name):
                self.reset()
                self.finalizable()
                self.finalizable(PY)
                self.world.states[DEV, RUNTIME] = drift(self.final(RUNTIME))
                kept = self.world.state(RUNTIME)
                result, writes, _ = self.repair()
                self.assert_refused(result, GO, 'The holds stay, and no final state is written: ' + says)
                # Never corrected, and nobody is named as its writer; the other member keeps its hold.
                self.assertEqual((self.world.state(RUNTIME), self.world.state(TOOLS).hold.operation), (kept, OP))
                # A refusal read validly stops nothing: PY is finalized after it.
                self.assertEqual(writes, [(STATE, self.final(SINGLE))])
                self.assertEqual(self.judged(result, PY), (COMPLETE, CONSISTENT))

    def test_post_recovery_on_any_member_is_never_finalized(self):
        cases = {
            'runtime': (GO, (RUNTIME,), None),
            'dev': (GO, (TOOLS,), None),
            'both': (GO, (RUNTIME, TOOLS), None),
            'final runtime, paused dev': (GO, (TOOLS,), RUNTIME),
            'singleton': (PY, (SINGLE,), None),
        }
        for name, (unit, paused, final) in cases.items():
            for mode in ReconcileMode:
                with self.subTest(case=name, mode=mode):
                    self.reset()
                    self.finalizable(unit, {member: HoldCause.POST_RECOVERY for member in paused})
                    if final is not None:
                        self.world.states[DEV, final] = self.final(final)
                    before = self.snapshot()
                    result, writes = self.mode(mode)
                    self.assertEqual((writes, self.snapshot()), ([], before))
                    self.assert_refused(result, unit, 'The holds stay')
                    if mode is ReconcileMode.REPAIR:
                        self.assertIn(f'no final state is written: the POST_RECOVERY hold of {paused[0]} is never '
                                      'finalized', result.unit(unit).detail)

    def test_foreign_or_unbound_holds_divergent_pending_and_unlisted_causes_are_never_finalized(self):
        r100 = release(100)
        # The pure check: only this operation's hold for the release, with a cause of the closed list, passes.
        own = Hold(HoldCause.WRITE_IN_PROGRESS, 'Stable write in progress.', r100.ref, OP)
        held = ArtifactState(DEV, TOOLS, hold=own)
        foreign = f"the hold of {TOOLS} is not this operation's hold for {r100.ref}"
        states = {
            "this operation's, for its release": (held, None),
            'of another operation': (replace(held, hold=replace(own, operation=OP2)), foreign),
            'without an operation (V1)': (replace(held, hold=replace(own, operation=None)), foreign),
            'for another pending release': (replace(held, hold=replace(own, pending=release(99).ref)), foreign),
            'a POST_RECOVERY pause': (replace(held, hold=replace(own, cause=HoldCause.POST_RECOVERY)),
                                      f'the POST_RECOVERY hold of {TOOLS} is never finalized'),
            # A held record that already names the release keeps its digest: an invalid record, no earlier state.
            'naming the release with another digest': (replace(held, current=r100.ref, digest=digest(999)),
                                                       f'{TOOLS} records {r100.ref} with another digest'),
        }
        for name, (state, says) in states.items():
            with self.subTest(hold=name):
                self.assertEqual(usecases._finalization_impediment(OP, r100, (state,)), says)

        def tools(**fields):
            state = self.world.state(TOOLS)
            self.world.states[DEV, TOOLS] = replace(state, hold=replace(state.hold, **fields))

        cases = {
            'a hold of another operation': (lambda: tools(operation=OP2), False,
                                            'A member is held by another operation; cannot conclude.'),
            'a hold without an operation (V1)': (lambda: tools(operation=None), False,
                                                 'A member is held by another operation; cannot conclude.'),
            'a cause outside the closed list': (lambda: tools(cause=HoldCause.INCOMPLETE_OPERATION), True,
                                                f'the INCOMPLETE_OPERATION hold of {TOOLS} is never finalized'),
        }
        for name, (arrange, narrowed, says) in cases.items():
            with self.subTest(case=name):
                self.reset()
                self.finalizable()
                self.finalizable(PY)
                arrange()
                kept = [self.world.state(member) for member in GO.unit.members]
                # No HoldCause outside the enum can be built: narrowing the closed list shows that only the list
                # admits a cause, so a cause added later stays out.
                with (patch.object(usecases, '_FINALIZABLE', frozenset({HoldCause.WRITE_IN_PROGRESS})) if narrowed
                      else nullcontext()):
                    result, writes, _ = self.repair()
                self.assert_refused(result, GO, says)
                self.assertEqual([self.world.state(member) for member in GO.unit.members], kept)
                # A refusal read validly stops nothing: PY is finalized after it.
                self.assertEqual(writes, [(STATE, self.final(SINGLE))])
        # An own hold for another pending release makes the operation name two releases before any unit is
        # judged: the whole operation is CONFLICT, and nothing is written.
        self.reset()
        self.finalizable()
        self.finalizable(PY)
        tools(pending=release(99).ref)
        result, writes, _ = self.repair()
        self.assertEqual(writes, [])
        for unit in (GO, PY):
            self.assertEqual(self.judged(result, unit), (ReconcileClass.CONFLICT, None))
            self.assertIn('Holds and receipts of the operation name different releases.', result.unit(unit).detail)

    def test_later_or_unorderable_states_are_never_finalized(self):
        newer, foreign = release(101), release(1, producer=OTHER)
        moves = {
            'held, current at a later release': lambda state: replace(
                state, current=newer.ref, digest=newer.image(RUNTIME).digest),
            'held, watermark at a later release': lambda state: replace(state, watermark=Watermark(newer.ref)),
            'held, current of another producer': lambda state: replace(
                state, current=foreign.ref, digest=foreign.image(RUNTIME).digest),
            'final, watermark at a later release': lambda state: replace(self.final(RUNTIME),
                                                                         watermark=Watermark(newer.ref)),
        }
        for name, move in moves.items():
            with self.subTest(case=name):
                self.reset()
                self.finalizable()
                self.finalizable(PY)
                self.world.states[DEV, RUNTIME] = move(self.world.state(RUNTIME))
                kept = self.world.state(RUNTIME)
                result, writes, _ = self.repair()
                self.assert_refused(result, GO, f'no final state is written: the state of {RUNTIME} moved past '
                                                f'{self.r100.ref}')
                # Never an old state over a newer or unorderable one.
                self.assertEqual(self.world.state(RUNTIME), kept)
                self.assertEqual(writes, [(STATE, self.final(SINGLE))])

    def test_an_own_incomplete_operation_hold_is_finalized_without_proof_of_origin(self):
        # LC-34 as the reference: the event persisted, its reply was lost, and the execution held the pair again.
        self.world.fail(RECORD, Indeterminate('Event response lost.'), after=True)
        execute_promotion(self.world.ports, plan_promotion(self.world.ports, DEV, OP), context())
        self.assertEqual({self.world.state(name).hold.cause for name in GO.unit.members},
                         {HoldCause.INCOMPLETE_OPERATION})
        before = self.snapshot()
        result, writes, _ = self.repair()
        self.assertEqual(writes, [(STATE, self.final(name)) for name in GO.unit.members])
        self.assert_finalized(result, GO, before, GO.unit.members)
        # The same cause with another detail: the model keeps no origin, and none is asked for.
        self.reset()
        self.finalizable(causes=dict.fromkeys(GO.unit.members, HoldCause.INCOMPLETE_OPERATION))
        for name in GO.unit.members:
            state = self.world.state(name)
            self.world.states[DEV, name] = replace(state, hold=replace(state.hold, detail='Stopped by the operator.'))
        before = self.snapshot()
        result, _, _ = self.repair()
        self.assert_finalized(result, GO, before, GO.unit.members)

    def test_facts_read_before_the_finalization_refuse_it_without_a_write(self):
        def receipt_diverging():
            self.store(self.expected(self.diverging(tuple((name, digest(900 + position)) for position, name in
                                                          enumerate(GO.unit.members)), held=True)))

        # Each case: its arrangement over GO, GO's class and verdict, and whether the call stops before PY.
        cases = {
            'stable does not confirm the receipt': (lambda: self.world.stable.update({(DEV, TOOLS): digest(999)}),
                                                    (PROMOTED_INCOMPLETE, CONSISTENT), False),
            'the stable read does not conclude': (
                lambda: self.world.fail('ImageRegistry.read_stable', Indeterminate('No answer.'),
                                        when=lambda environment, name: name == TOOLS),
                (INDETERMINATE, CONSISTENT), True),
            'the receipt diverges from its release': (receipt_diverging, (CONFLICT, CONSISTENT), False),
            'a contradicting event': (lambda: self.store(self.event(EvidenceKind.FAILED)), (CONFLICT, CONTRADICTORY),
                                      False),
            'the evidence read is denied': (
                lambda: self.world.fail(EVIDENCE, AccessDenied('Denied.'),
                                        when=lambda environment, unit, op_id: unit == GO), (INDETERMINATE, None), True),
            'the receipt history contradicts the receipt': (lambda: self.world.history_extra.append(replace(
                self.world.receipts[DEV, GO, OP], completed_at=NOW.replace(hour=13))), (CONFLICT, None), True),
        }
        for name, (arrange, judged, stops) in cases.items():
            with self.subTest(case=name):
                self.reset()
                self.finalizable()
                self.finalizable(PY)
                arrange()
                result, writes, _ = self.repair()
                self.assertEqual((self.judged(result), result.unit(GO).repaired), (judged, ()))
                self.assertEqual(writes, [] if stops else [(STATE, self.final(SINGLE))])
        # A release record confirmed absent: the whole operation is CONFLICT, and nothing is written.
        self.reset()
        self.finalizable()
        self.world.releases.pop(self.r100.ref)
        result, writes, _ = self.repair()
        self.assertEqual((self.judged(result), writes), ((CONFLICT, None), []))
        # Without the executor context, REPAIR reads and writes nothing.
        mark = len(self.world.calls)
        with self.assertRaisesRegex(ValueError, 'Repair requires the executor context'):
            reconcile_operation(self.world.ports, DEV, op_id=OP, mode=ReconcileMode.REPAIR)
        self.assertEqual(self.world.calls[mark:], [])

    def test_inspection_never_writes_in_any_finalizable_arrangement(self):
        arrangements = {
            'pair': (GO, lambda: self.finalizable()),
            'mixed causes': (GO, lambda: self.finalizable(causes={TOOLS: HoldCause.INCOMPLETE_OPERATION})),
            'one member final': (GO, lambda: (self.finalizable(),
                                              self.world.states.update({(DEV, RUNTIME): self.final(RUNTIME)}))),
            'singleton': (PY, lambda: self.finalizable(PY)),
        }
        for name, (unit, arrange) in arrangements.items():
            with self.subTest(arrangement=name):
                self.reset()
                arrange()
                result = self.inspect()  # no write call, every record unchanged
                self.assert_refused(result, unit, 'inspection writes nothing (only REPAIR finalizes, G2.2B)')


class FinalizationAndEventRepairTests(FinalizationCase):
    def test_a_unit_whose_event_this_call_writes_keeps_its_holds(self):
        def acknowledged(event):
            # Defensive: the identical event appears between the first read and the record.
            self.store(event)
            return CreateOutcome.ALREADY_PRESENT

        def answering():
            record = self.world.ports.receipts.record
            self.enterContext(patch.object(self.world.ports.receipts, 'record', side_effect=lambda event: (
                self.world.call(RECORD, event, effect=lambda: acknowledged(event)) if event.unit == GO
                else record(event))))

        for name, arrange, repaired in (('CREATED', lambda: None, ('event',)), ('ALREADY_PRESENT', answering, ())):
            with self.subTest(record=name):
                self.reset()
                self.held()
                arrange()
                result, writes, calls = self.repair()
                go = result.unit(GO)
                self.assertEqual(self.targets(writes), [(RECORD, GO)])
                self.assertEqual((go.classification, go.evidence, go.repaired),
                                 (PROMOTED_INCOMPLETE, CONSISTENT, repaired))
                self.assertIn('The holds stay: no final state is written in the call that writes the event (G2.2B).',
                              go.detail)
                # No state read or write after the evidence read: the re-read of the event authorizes nothing.
                self.assertEqual(self.state_calls(calls), [])
                self.assertEqual({self.world.state(name).hold.cause for name in GO.unit.members},
                                 {HoldCause.WRITE_IN_PROGRESS})

    def test_the_next_call_reads_the_event_again_and_finalizes(self):
        receipt = self.held()
        _, writes, _ = self.repair()
        self.assertEqual(writes, [(RECORD, self.expected(receipt))])
        before = self.snapshot()
        result, writes, calls = self.repair()
        # One complete evidence read on entry finds it CONSISTENT; the event is never written again.
        self.assertEqual([call for call in calls if call[:3] == (EVIDENCE, DEV, GO)], [(EVIDENCE, DEV, GO, OP)])
        self.assertEqual(writes, [(STATE, self.final(name)) for name in GO.unit.members])
        self.assert_finalized(result, GO, before, GO.unit.members)
        # A third call finds every member final and writes nothing.
        before = self.snapshot()
        _, writes, _ = self.repair()
        self.assertEqual((writes, self.snapshot()), ([], before))

    def test_units_of_one_call_take_their_own_paths_without_a_batch_barrier(self):
        self.held()  # GO: the event is missing, G2.2A writes it
        self.finalizable(PY)  # PY: consistent on entry, G2.2B finalizes it
        result, writes, _ = self.repair()
        self.assertEqual(self.targets(writes), [(RECORD, GO), (STATE, SINGLE)])
        self.assertEqual((self.judged(result), result.unit(GO).repaired),
                         ((PROMOTED_INCOMPLETE, CONSISTENT), ('event',)))
        self.assertEqual((self.judged(result, PY), result.unit(PY).repaired), ((COMPLETE, CONSISTENT),
                                                                               (f'state:{SINGLE}',)))
        # The same split under a stop: GO's record fails, and PY is read and classified, never finalized.
        self.reset()
        self.held()
        self.finalizable(PY)
        self.world.fail(RECORD, Indeterminate('Timeout.'))
        result, writes, _ = self.repair()
        self.assertEqual(self.targets(writes), [(RECORD, GO)])
        self.assert_stopped_by(result, PY,
                               'record raised Indeterminate: Timeout., and the confirmation read found ABSENT')

    def test_the_event_repair_and_the_failed_re_hold_still_run_beside_a_finalization(self):
        wide, receipts = self.wide()
        self.hold_unit(wide, GO)  # GO: its own holds again, with its event stored
        self.store(self.expected(receipts[GO]))
        result, writes, _ = self.repair()
        self.assert_continued(result, writes, first=[(STATE, RUNTIME), (STATE, TOOLS)])
        self.assertEqual((self.judged(result), result.unit(GO).repaired),
                         ((COMPLETE, CONSISTENT), (f'state:{RUNTIME}', f'state:{TOOLS}')))
        self.assertEqual([self.world.state(name) for name in GO.unit.members],
                         [self.final(name, wide) for name in GO.unit.members])


class FinalizationFailureTests(FinalizationCase):
    def setUp(self):
        super().setUp()
        self.finalizable()
        self.finalizable(PY)  # the next eligible unit, which a stop leaves unwritten

    def final_write(self, name):
        return lambda state: state.artifact == name and not state.held

    def test_a_state_changed_or_unreadable_before_the_first_write_stops_the_call(self):
        newer = release(101)

        def changing(change):
            def arrange():
                read = self.world.ports.states.read
                done = []

                def changed(environment, name):
                    # Defensive: another writer between the read that decided and the re-read (no G1).
                    if name == TOOLS and (EVIDENCE, DEV, GO, OP) in self.world.calls and not done:
                        done.append(name)
                        self.world.states[DEV, TOOLS] = change(self.world.state(TOOLS))
                    return read(environment, name)
                self.enterContext(patch.object(self.world.ports.states, 'read', side_effect=changed))
            return arrange

        def failing(error):
            return lambda: self.world.fail(READ, error, when=lambda environment, name: name == RUNTIME and (
                EVIDENCE, DEV, GO, OP) in self.world.calls)

        obsolete = f'The state of {TOOLS} changed after it was read for this decision: the observation is obsolete'
        cases = {
            'another operation took the hold': (changing(lambda state: replace(state, hold=replace(
                state.hold, operation=OP2, pending=newer.ref))), INDETERMINATE, obsolete,
                f'the state of {TOOLS} changed before the first write'),
            'the member became final': (changing(lambda state: self.final(TOOLS)), INDETERMINATE, obsolete,
                                        f'the state of {TOOLS} changed before the first write'),
            'the re-read is denied': (failing(AccessDenied('Denied.')), INDETERMINATE, 'AccessDenied: Denied.',
                                      'the state read before the first write raised AccessDenied: Denied.'),
            'the re-read is untrustworthy': (failing(RecordIntegrityError('Unreadable.')), CONFLICT,
                                             'RecordIntegrityError: Unreadable.', 'the state read before the first '
                                                                                  'write raised RecordIntegrityError: '
                                                                                  'Unreadable.'),
        }
        for name, (disturb, klass, says, cause) in cases.items():
            with self.subTest(case=name):
                self.reset()
                self.finalizable()
                self.finalizable(PY)
                disturb()
                result, writes, calls = self.repair()
                go = result.unit(GO)
                self.assertEqual(writes, [])
                self.assertEqual((go.classification, go.evidence, go.repaired, go.unconfirmed),
                                 (klass, CONSISTENT, (), ()))
                for text in (says, 'nothing is written', 'repairs stop in this invocation'):
                    self.assertIn(text, go.detail.replace('Repairs stop', 'repairs stop'))
                # Never a write on the new values: no plan is made again.
                self.assertNotIn('write', [kind for kind, _ in self.state_calls(calls)])
                self.assert_stopped_by(result, PY, cause)

    def test_a_first_write_failing_before_its_effect_attempts_no_other_member(self):
        self.world.fail(STATE, Indeterminate('Timeout.'), when=self.final_write(RUNTIME))
        result, writes, calls = self.repair()
        go = result.unit(GO)
        self.assertEqual(self.state_calls(calls), [('read', RUNTIME), ('read', TOOLS),
                                                   ('write', self.final(RUNTIME)), ('read', RUNTIME)])
        self.assertEqual(writes, [(STATE, self.final(RUNTIME))])
        self.assertEqual((go.classification, go.evidence, go.repaired, go.unconfirmed),
                         (PROMOTED_INCOMPLETE, CONSISTENT, (), (f'state:{RUNTIME}',)))
        for says in (f'{RUNTIME}: the write raised Indeterminate: Timeout., but the confirmation read still shows its '
                     'hold.', f'{TOOLS} is not attempted, and its hold stays.', 'Repairs stop in this invocation.'):
            self.assertIn(says, go.detail)
        self.assertTrue(all(self.world.state(name).held for name in GO.unit.members))
        self.assert_stopped_by(result, PY, f'the final-state write of {RUNTIME} raised Indeterminate: Timeout.')

    def test_a_first_write_with_a_lost_response_is_confirmed_and_still_stops(self):
        self.world.fail(STATE, Indeterminate('Response lost.'), after=True, when=self.final_write(RUNTIME))
        result, writes, calls = self.repair()
        go = result.unit(GO)
        self.assertEqual(self.state_calls(calls), [('read', RUNTIME), ('read', TOOLS),
                                                   ('write', self.final(RUNTIME)), ('read', RUNTIME)])
        # Confirmed by the read, the error kept, the next member never written, and no conclusion of the unit.
        self.assertEqual((go.classification, go.evidence, go.repaired, go.unconfirmed),
                         (PROMOTED_INCOMPLETE, CONSISTENT, (f'state:{RUNTIME}',), ()))
        for says in ('Not every member is confirmed final, and the unit stays held (G2.2B).',
                     f'{RUNTIME}: the write raised Indeterminate: Response lost.; the confirmation read shows its '
                     'final state.', f'{TOOLS} is not attempted, and its hold stays.',
                     'Repairs stop in this invocation.'):
            self.assertIn(says, go.detail)
        self.assertEqual((self.world.state(RUNTIME), self.world.state(TOOLS).held), (self.final(RUNTIME), True))
        self.assertEqual(writes, [(STATE, self.final(RUNTIME))])
        self.assert_stopped_by(result, PY, f'the final-state write of {RUNTIME} raised Indeterminate: Response lost.')

    def test_a_second_write_failing_after_a_confirmed_first_leaves_the_pair_held(self):
        self.world.fail(STATE, AccessDenied('Denied.'), when=self.final_write(TOOLS))
        result, writes, calls = self.repair()
        go = result.unit(GO)
        self.assertEqual(self.state_calls(calls), [('read', RUNTIME), ('read', TOOLS),
                                                   ('write', self.final(RUNTIME)), ('read', RUNTIME),
                                                   ('write', self.final(TOOLS)), ('read', TOOLS)])
        self.assertEqual((go.classification, go.evidence, go.repaired, go.unconfirmed),
                         (PROMOTED_INCOMPLETE, CONSISTENT, (f'state:{RUNTIME}',), (f'state:{TOOLS}',)))
        self.assertIn(f'{TOOLS}: the write raised AccessDenied: Denied., but the confirmation read still shows its '
                      'hold.', go.detail)
        self.assertEqual((self.world.state(RUNTIME), self.world.state(TOOLS).held), (self.final(RUNTIME), True))
        self.assertEqual(self.targets(writes), [(STATE, RUNTIME), (STATE, TOOLS)])
        self.assert_stopped_by(result, PY, f'the final-state write of {TOOLS} raised AccessDenied: Denied.')

    def test_a_second_write_with_a_lost_response_completes_the_unit_and_still_stops(self):
        self.world.fail(STATE, Indeterminate('Response lost.'), after=True, when=self.final_write(TOOLS))
        result, writes, _ = self.repair()
        go = result.unit(GO)
        # Every member is confirmed final by a read, so the facts of a complete unit are reported; the error
        # stays, and no later write follows.
        self.assertEqual((go.classification, go.evidence, go.repaired, go.unconfirmed),
                         (COMPLETE, CONSISTENT, (f'state:{RUNTIME}', f'state:{TOOLS}'), ()))
        for says in (f'Final states written for {RUNTIME}, {TOOLS}; a read of every member confirms the unit final',
                     f'{TOOLS}: the write raised Indeterminate: Response lost.; the confirmation read shows its final '
                     'state.', 'Repairs stop in this invocation.'):
            self.assertIn(says, go.detail)
        self.assertEqual([self.world.state(name) for name in GO.unit.members],
                         [self.final(name) for name in GO.unit.members])
        self.assertEqual(self.targets(writes), [(STATE, RUNTIME), (STATE, TOOLS)])
        self.assert_stopped_by(result, PY, f'the final-state write of {TOOLS} raised Indeterminate: Response lost.')

    def test_a_diverging_or_inconclusive_confirmation_is_never_success(self):
        newer = release(101)

        def writing(effect):
            def arrange():
                # Defensive: what the port did with the write of RUNTIME, logged as the fake logs it.
                write = self.world.ports.states.write
                self.enterContext(patch.object(self.world.ports.states, 'write', side_effect=lambda state: (
                    self.world.call(STATE, state, effect=lambda: effect(state)) if state.artifact == RUNTIME
                    else write(state))))
            return arrange

        def another(state):
            self.world.states[DEV, RUNTIME] = replace(state, hold=Hold(HoldCause.WRITE_IN_PROGRESS, 'Another run.',
                                                                       newer.ref, OP2))

        def confirming(error):
            return lambda: self.world.fail(READ, error, when=lambda environment, name: name == RUNTIME and (
                STATE in self.world.names()))

        answered = f'{RUNTIME}: the port answered the write'
        cases = {
            'the port answers and stores nothing': (writing(lambda state: None), PROMOTED_INCOMPLETE,
                                                    f'{answered}, but the confirmation read still shows its hold.'),
            'the port stores another state': (writing(another), INDETERMINATE,
                                              f'{answered}, but the confirmation read shows another state.'),
            'the confirmation read does not conclude': (
                confirming(Indeterminate('No answer.')), INDETERMINATE,
                f'{answered}, and the confirmation read raised Indeterminate: No answer.: the effect is unknown.'),
            'the confirmation read is untrustworthy': (confirming(RecordIntegrityError('Unreadable.')), CONFLICT,
                                                       'the confirmation read raised RecordIntegrityError'),
        }
        for name, (disturb, klass, says) in cases.items():
            with self.subTest(case=name):
                self.reset()
                self.finalizable()
                self.finalizable(PY)
                disturb()
                result, writes, _ = self.repair()
                go = result.unit(GO)
                # Never success: the effect is not confirmed, the next member is not attempted.
                self.assertEqual((go.classification, go.evidence, go.repaired, go.unconfirmed),
                                 (klass, CONSISTENT, (), (f'state:{RUNTIME}',)))
                for text in (says, f'{TOOLS} is not attempted, and its hold stays.',
                             'Repairs stop in this invocation.'):
                    self.assertIn(text, go.detail)
                self.assertEqual(self.targets(writes), [(STATE, RUNTIME)])
                self.assert_stopped_by(result, PY, f'the confirmation read of {RUNTIME} does not show its final state')
        # A member final before the writes that shows another state at its confirmation: the written member
        # stays confirmed, and the unit is not concluded.
        self.reset()
        self.finalizable()
        self.world.states[DEV, TOOLS] = self.final(TOOLS)
        read = self.world.ports.states.read

        def drifted(environment, name):
            if name == TOOLS and STATE in self.world.names():  # defensive: another writer after the write
                self.world.states[DEV, TOOLS] = replace(self.final(TOOLS), watermark=Watermark(newer.ref))
            return read(environment, name)
        self.enterContext(patch.object(self.world.ports.states, 'read', side_effect=drifted))
        result, _, _ = self.repair()
        go = result.unit(GO)
        self.assertEqual((go.classification, go.repaired, go.unconfirmed), (INDETERMINATE, (f'state:{RUNTIME}',), ()))
        for text in (f'{TOOLS} was already final, but its confirmation read shows another state.',
                     'Repairs stop in this invocation.'):
            self.assertIn(text, go.detail)

    def test_a_new_call_after_a_partial_finalization_writes_only_the_pending_member(self):
        self.reset()
        self.finalizable()
        self.world.fail(STATE, AccessDenied('Denied.'), when=self.final_write(TOOLS))
        first, _, _ = self.repair()
        self.assertEqual(first.unit(GO).repaired, (f'state:{RUNTIME}',))
        before = self.snapshot()
        result, writes, calls = self.repair()
        # Every fact read again: the final member is recognized and confirmed, never rewritten.
        self.assertEqual(self.state_calls(calls), [('read', RUNTIME), ('read', TOOLS),
                                                   ('write', self.final(TOOLS)), ('read', TOOLS),
                                                   ('read', RUNTIME)])
        self.assertEqual(writes, [(STATE, self.final(TOOLS))])
        self.assert_finalized(result, GO, before, (TOOLS,))

    def test_a_stop_blocks_every_later_repair_write(self):
        self.reset()
        wide, receipts = self.wide()  # GO, JAVA and NODE final without event; PY FAILED, its holds gone
        for unit in (GO, NODE):  # GO and NODE: own holds again, with their events stored
            self.hold_unit(wide, unit)
            self.store(self.expected(receipts[unit]))
        self.world.fail(STATE, Indeterminate('Timeout.'), when=self.final_write(RUNTIME))
        result, writes, calls = self.repair()
        self.assertEqual(self.targets(writes), [(STATE, RUNTIME)])
        cause = f'the final-state write of {RUNTIME} raised Indeterminate: Timeout.'
        stopped = f'repairs stopped earlier in this invocation ({GO} of {OP}: {cause})'
        java, python = result.unit(JAVA), result.unit(PY)
        self.assertEqual((java.classification, java.evidence, java.repaired), (ReconcileClass.PROMOTED_UNVERIFIED,
                                                                               ABSENT, ()))
        self.assertIn(f'The missing event is not repaired: {stopped}', java.detail)
        self.assert_stopped_by(result, NODE, cause)
        self.assertEqual((python.classification, python.repaired), (ReconcileClass.FAILED, ()))
        self.assertIn(f'The conservative re-hold of python3-14 is deferred: {stopped}', python.detail)
        # Reads and classes go on after the stop.
        self.assertLessEqual({(EVIDENCE, DEV, unit, OP) for unit in (JAVA, NODE, PY)}, set(calls))

    def test_a_partly_final_pair_stays_held_for_planning_and_reconciliation(self):
        self.reset()
        self.finalizable()
        self.world.current(self.r100, units=(PY,))  # PY current: a newer release has a unit to promote
        self.world.fail(STATE, AccessDenied('Denied.'), when=self.final_write(TOOLS))
        self.repair()
        self.assertEqual((self.world.state(RUNTIME), self.world.state(TOOLS).held), (self.final(RUNTIME), True))
        # Reconciliation: one confirmed member never concludes the unit.
        self.assertEqual(self.judged(self.inspect()), (PROMOTED_INCOMPLETE, CONSISTENT))
        # Planning and execution keep the unit whole: half of the pair is never promoted.
        newer = self.world.publish(release(101))
        plan = plan_promotion(self.world.ports, DEV, OP2)
        self.assertEqual(plan.release, newer)
        go = dict(plan.units)[GO]
        self.assertEqual((go.status, go.reasons), (Eligibility.BLOCKED, (BlockReason.UNIT_HELD,)))
        report = execute_promotion(self.world.ports, plan, context(op_id=OP2))
        self.assertEqual((report.unit(GO).outcome, report.unit(PY).outcome),
                         (UnitOutcome.REFUSED, UnitOutcome.PROMOTED))
        self.assertEqual([call for call in self.world.calls if call[0] == 'ImageRegistry.write_stable'
                          and call[2].artifact in GO.unit.members], [])


if __name__ == '__main__':
    unittest.main()
