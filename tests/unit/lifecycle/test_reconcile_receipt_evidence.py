"""KI-21 (#141): what ReconcileOperation establishes about the terminal receipt of each unit.

Slice 1 of #135, by the owner's decision on the alternative (a): the reconciliation reports, for each
(operation, unit), one of five states of the receipt evidence, taken from the reads it already makes.
READ carries the record the port returned; ABSENT, UNREADABLE, DIVERGENT and CONTRADICTORY carry no
record and say why. The classification, the repairs and the port calls stay as they were: the tests of
this directory that existed before are not changed and keep passing.

``CASES`` is the table of arrangements, one line per way a state arises. The command line tests
(tests/unit/test_cli_operations.py) run the same table through ``main``. Each oracle is the arrangement,
never the classifier. The doubles of ``usecase_fakes`` model the port contracts only: nothing here proves
S3, and a double does not apply the rule of the real adapter, which only returns a receipt whose
canonical form is the stored bytes.
"""
from dataclasses import fields, replace
import unittest

from distroless_factory.lifecycle import rules
from distroless_factory.lifecycle.identity import OperationId, ReleaseId, ReleaseRef
from distroless_factory.lifecycle.model import (
    ArtifactState, DerivedEvidence, EvidenceKind, Hold, HoldCause, OperationPhase, TerminalReceipt, TerminalStatus,
)
from distroless_factory.lifecycle.ports import AccessDenied, Indeterminate, RecordIntegrityError
from distroless_factory.lifecycle.usecases import (
    EvidenceVerdict, ReceiptEvidence, ReceiptState, ReconcileClass, ReconcileMode, UnitReconciliation,
    execute_promotion, plan_promotion, reconcile_operation,
)
from tests.unit.lifecycle.usecase_fakes import (
    DEV, GO, HOM, NOW, OP, PRODUCER, PY, WRITES, World, context, digest, release,
)

OTHER_OP = OperationId.parse('op-promote-r201-a1')
RECOVERY = OperationId.parse('op-recover-r300-a1')
REPAIRER = context(op_id=OperationId.parse('op-promote-r300-a1'))
READ, ABSENT, UNREADABLE, DIVERGENT, CONTRADICTORY = (
    ReceiptState.READ, ReceiptState.ABSENT, ReceiptState.UNREADABLE, ReceiptState.DIVERGENT, ReceiptState.CONTRADICTORY)
ERRORS = (Indeterminate('the read did not conclude'), AccessDenied('access denied on the read'),
          RecordIntegrityError('the stored record cannot be read'))
MEMBER, DEV_MEMBER = GO.unit.members


def error_class(error):
    """The class the reconciliation gives a read that raised: repeat later, or stop (CL-05A §5.3)."""
    return ReconcileClass.CONFLICT if isinstance(error, RecordIntegrityError) else ReconcileClass.INDETERMINATE


# --- arrangements: each one returns a new World, ready for one reconciliation -----------------------

def published(units=(GO, PY)):
    world = World()
    world.publish(release(100, units=units))
    return world


def promote(world):
    return execute_promotion(world.ports, plan_promotion(world.ports, DEV, OP), context())


def promoted():
    """Both units promoted: receipts, events and final states, and no hold."""
    world = published()
    promote(world)
    return world


def failed(units=(GO, PY)):
    """The stable write of one member of go1-26 has no effect: a FAILED receipt and conservative holds.
    The other unit of the release, when there is one, is promoted by the same operation."""
    world = published(units)
    world.lost_writes.add(DEV_MEMBER)
    promote(world)
    world.lost_writes.clear()
    return world


def interrupted():
    """The read-back of go1-26 never concludes: holds of the operation and no receipt."""
    world = published()
    world.fail('ImageRegistry.read_stable', Indeterminate('read-back did not conclude'),
               when=lambda environment, artifact: world.written(artifact), times=3)
    promote(world)
    return world


def stopped_after_failure():
    """go1-26 fails and its conservative hold is not confirmed on one member: the attempt ends, and
    python3-14 is never reached."""
    world = published()
    world.lost_writes.add(DEV_MEMBER)
    world.fail('UnitStates.write', Indeterminate('the conservative hold write did not conclude'),
               when=lambda state: state.artifact == DEV_MEMBER and state.held
               and state.hold.cause is HoldCause.INCOMPLETE_OPERATION)
    promote(world)
    world.lost_writes.clear()
    return world


def event_lost():
    """The event write of go1-26 does not conclude: a PROMOTED receipt, and the holds stay."""
    world = published()
    world.fail('TerminalReceipts.record', Indeterminate('the event write did not conclude'))
    promote(world)
    return world


def without_event():
    world = promoted()
    del world.events[DEV, GO, OP, EvidenceKind.COMPLETED]
    return world


def failing(arrange, method, error, when):
    world = arrange()
    world.fail(method, error, when=when)
    return world


def stored(world, unit=GO, op_id=OP):
    return world.receipts[DEV, unit, op_id]


def restored(world, **changes):
    """The receipt of go1-26 written again with other content, as only a writer outside the contract could."""
    world.receipts[DEV, GO, OP] = replace(stored(world), **changes)
    return world


def held(world, artifact, operation, pending):
    state = world.states.get((DEV, artifact)) or ArtifactState(DEV, artifact)
    hold = Hold(HoldCause.INCOMPLETE_OPERATION, 'Arranged.', pending, operation)
    world.states[DEV, artifact] = replace(state, hold=hold)
    return world


def other_ref(run=999):
    return ReleaseRef(PRODUCER, ReleaseId.parse(f'r{run}-a1'))


def with_event(world, kind, at=NOW, unit=GO):
    ref = release(100).ref
    world.events[DEV, unit, OP, kind] = DerivedEvidence(kind, unit, OP, DEV, ref, at)
    return world


def failed_receipt(unit, op_id=OP, ref=None, environment=DEV):
    return TerminalReceipt(unit, op_id, environment, ref or release(100).ref, TerminalStatus.FAILED, NOW,
                           failed_phase=OperationPhase.READ_BACK, detail='Arranged.')


class Lying:
    """A receipts port that answers one read against its own contract; the rest is the double's."""

    def __init__(self, inner, **answers):
        self.inner, self.answers = inner, answers

    def __getattr__(self, name):
        return getattr(self.inner, name)

    def create(self, receipt):
        return self.inner.create(receipt)

    def read(self, environment, unit, op_id):
        return self.inner.read(environment, unit, op_id)

    def record(self, evidence):
        return self.inner.record(evidence)

    def history(self, environment, unit):
        answer = self.answers.get('history')
        return self.inner.history(environment, unit) if answer is None or unit != GO else answer

    def evidence(self, environment, unit, op_id):
        answer = self.answers.get('evidence')
        return self.inner.evidence(environment, unit, op_id) if answer is None or unit != GO else answer


def lying(world, **answers):
    world.ports = replace(world.ports, receipts=Lying(world.ports.receipts, **answers))
    return world


def foreign_event():
    """An event of another unit, returned under the key of go1-26."""
    return (DerivedEvidence(EvidenceKind.FAILED, PY, OP, DEV, release(100).ref, NOW),)


def outside_release():
    """A release of go1-26 alone fails, and a receipt of the operation exists for python3-14."""
    world = failed((GO,))
    world.receipts[DEV, PY, OP] = failed_receipt(PY)
    return world


def split_holds():
    """Holds of one operation that name two releases, and no receipt."""
    world = interrupted()
    return held(world, PY.unit.members[0], OP, other_ref())


def recovery_hold(with_receipt):
    world = published()
    for name in GO.unit.members:
        held(world, name, RECOVERY, release(100).ref)
    if with_receipt:
        world.receipts[DEV, GO, RECOVERY] = failed_receipt(GO, RECOVERY)
    return world


def other_digests():
    world = promoted()
    return restored(world, digests=tuple((name, digest(4242 + index)) for index, name in enumerate(GO.unit.members)))


def in_unit(unit):
    return lambda environment, item, *rest: item == unit


def in_artifact(name):
    return lambda environment, artifact: artifact == name


def appended(world, receipt):
    """A receipt that only the history lists: the read of its key does not find it."""
    world.history_extra.append(receipt)
    return world


# What backs an absence: every read of the unit, the reads an unbound operation makes, or the receipt read alone.
ABSENT_CHECKED = 'no receipt, the history lists none for the operation, and no terminal event exists.'
ABSENT_UNBOUND = 'no receipt, and no terminal event exists; the history of the unit was not read.'
ABSENT_STOPPED = 'no receipt; the history and the evidence of the unit were not read.'

# name: (arrangement, the operation to reconcile or None for discovery, unit, class, state, text of the reason)
CASES = {
    'read: a FAILED receipt': (failed, None, GO, ReconcileClass.FAILED, READ, ''),
    'read: a PROMOTED receipt of a complete unit': (promoted, OP, GO, ReconcileClass.COMPLETE, READ, ''),
    'read: a PROMOTED receipt whose event is missing': (
        without_event, OP, GO, ReconcileClass.PROMOTED_UNVERIFIED, READ, ''),
    'read: a PROMOTED receipt whose holds stay': (
        event_lost, None, GO, ReconcileClass.PROMOTED_INCOMPLETE, READ, ''),
    'read: the stable read fails after the receipt was validated': (
        lambda: failing(failed, 'ImageRegistry.read_stable', ERRORS[0], in_artifact(MEMBER)),
        None, GO, ReconcileClass.INDETERMINATE, READ, ''),
    'absent: holds of the operation and no receipt': (
        interrupted, None, GO, ReconcileClass.INCOMPLETE, ABSENT, ABSENT_CHECKED),
    'absent: a unit the operation never reached': (
        stopped_after_failure, None, PY, ReconcileClass.NOT_STARTED, ABSENT, ABSENT_CHECKED),
    'absent: an operation that never ran': (published, OP, GO, ReconcileClass.NOT_STARTED, ABSENT, ABSENT_UNBOUND),
    'absent: the operation stops on its holds, and the unit has no receipt': (
        split_holds, None, GO, ReconcileClass.CONFLICT, ABSENT, ABSENT_STOPPED),
    'absent: holds of a recovery operation and no receipt': (
        lambda: recovery_hold(False), None, GO, ReconcileClass.CONFLICT, ABSENT, ABSENT_STOPPED),
    'unreadable: a state read fails before the receipt is validated': (
        lambda: failing(failed, 'UnitStates.read', ERRORS[0], in_artifact(DEV_MEMBER)),
        None, GO, ReconcileClass.INDETERMINATE, UNREADABLE, 'A state read raised Indeterminate'),
    'unreadable: the release record read fails': (
        lambda: failing(failed, 'ReleaseRecords.release', ERRORS[0], None),
        None, GO, ReconcileClass.INDETERMINATE, UNREADABLE, 'The release record read raised Indeterminate'),
    'unreadable: the evidence port answers a record outside its key': (
        lambda: lying(failed(), evidence=foreign_event()),
        None, GO, ReconcileClass.CONFLICT, UNREADABLE, 'outside its key'),
    'unreadable: the receipt read fails where no receipt exists': (
        lambda: failing(interrupted, 'TerminalReceipts.read', ERRORS[0], in_unit(GO)),
        None, GO, ReconcileClass.INDETERMINATE, UNREADABLE, 'The receipt read raised Indeterminate'),
    # The two other places a read that did not conclude is met: an operation nothing binds to a release, and
    # a stop of the whole operation. Neither may answer ABSENT for the unit whose read failed.
    'unreadable: the receipt read fails for an operation that never ran': (
        lambda: failing(published, 'TerminalReceipts.read', ERRORS[0], in_unit(GO)),
        OP, GO, ReconcileClass.INDETERMINATE, UNREADABLE, 'The receipt read raised Indeterminate'),
    'unreadable: a state read fails for an operation that never ran': (
        lambda: failing(published, 'UnitStates.read', ERRORS[0], in_artifact(MEMBER)),
        OP, GO, ReconcileClass.INDETERMINATE, UNREADABLE, 'A state read raised Indeterminate'),
    'unreadable: the receipt read fails and the operation stops on its holds': (
        lambda: failing(split_holds, 'TerminalReceipts.read', ERRORS[0], in_unit(GO)),
        None, GO, ReconcileClass.CONFLICT, UNREADABLE, 'The receipt read raised Indeterminate'),
    'divergent: the receipt names another release': (
        lambda: restored(failed(), release=other_ref()),
        None, GO, ReconcileClass.CONFLICT, DIVERGENT, 'name different releases'),
    'divergent: the receipt names another environment': (
        lambda: restored(failed(), environment=HOM),
        None, GO, ReconcileClass.CONFLICT, DIVERGENT, 'another release or environment'),
    'divergent: the history lists two receipts of the operation': (
        lambda: (lambda world: appended(world, replace(stored(world), detail='Another.')))(failed()),
        None, GO, ReconcileClass.CONFLICT, DIVERGENT, 'does not match the receipt read'),
    'divergent: the history lists another record': (
        lambda: lying(failed(), history=(failed_receipt(GO),)),
        None, GO, ReconcileClass.CONFLICT, DIVERGENT, 'does not match the receipt read'),
    'divergent: the history lists a receipt the read did not find': (
        lambda: appended(interrupted(), failed_receipt(GO)),
        None, GO, ReconcileClass.CONFLICT, DIVERGENT, 'does not match the receipt read'),
    'divergent: the record under the key is of another operation': (
        lambda: restored(failed(), op_id=OTHER_OP),
        None, GO, ReconcileClass.CONFLICT, DIVERGENT, 'does not match the receipt read'),
    'divergent: the record under the key is of another unit': (
        lambda: restored(failed((GO,)), unit=PY),
        None, GO, ReconcileClass.FAILED, DIVERGENT, 'binds another unit'),
    'divergent: the release record is missing': (
        lambda: (lambda world: (world.releases.clear(), world)[1])(failed()),
        None, GO, ReconcileClass.CONFLICT, DIVERGENT, 'missing or another release'),
    'divergent: a receipt of the operation for a unit outside its release': (
        outside_release, None, PY, ReconcileClass.CONFLICT, DIVERGENT, 'outside its release'),
    'divergent: a PROMOTED receipt with other member digests': (
        other_digests, OP, GO, ReconcileClass.CONFLICT, DIVERGENT, 'member digests other than its release'),
    'divergent: a receipt under a recovery operation': (
        lambda: recovery_hold(True), None, GO, ReconcileClass.CONFLICT, DIVERGENT, 'Recovery operations'),
    'contradictory: an event of the other outcome': (
        lambda: with_event(failed(), EvidenceKind.COMPLETED),
        None, GO, ReconcileClass.CONFLICT, CONTRADICTORY, 'contradicts the FAILED receipt'),
    'contradictory: the event of the receipt at another instant': (
        lambda: with_event(failed(), EvidenceKind.FAILED, at=NOW.replace(year=2027)),
        None, GO, ReconcileClass.CONFLICT, CONTRADICTORY, 'recorded_at is not completed_at'),
    'contradictory: an event without a receipt': (
        lambda: with_event(interrupted(), EvidenceKind.FAILED),
        None, GO, ReconcileClass.CONFLICT, CONTRADICTORY, 'exists without a receipt'),
}
# The three reads of the receipt evidence, each with the three errors of a port (CL-04).
for _read, _method in (('the receipt read', 'TerminalReceipts.read'),
                       ('the receipt history read', 'TerminalReceipts.history'),
                       ('the evidence read', 'TerminalReceipts.evidence')):
    for _error in ERRORS:
        CASES[f'unreadable: {_read} raises {type(_error).__name__}'] = (
            lambda method=_method, error=_error: failing(failed, method, error, in_unit(GO)),
            None, GO, error_class(_error), UNREADABLE, f'{_read[0].upper()}{_read[1:]} raised {type(_error).__name__}')


def reconciled(world, operation, unit):
    """The reconciliation of ``unit`` in the group of the operation that holds or was asked for it."""
    found = reconcile_operation(world.ports, DEV, op_id=operation)
    groups = [group for group in found if group.op_id is not None and any(item.unit == unit for item in group.units)]
    if len(groups) != 1:
        raise AssertionError(f'expected one operation with {unit}, found {[str(group.op_id) for group in groups]}')
    return groups[0].unit(unit)


class StateTests(unittest.TestCase):
    """Each line of CASES: the class the reconciliation already gave, and the state it now says."""

    def test_every_case_gives_its_class_its_state_and_its_reason(self):
        for name, (arrange, operation, unit, expected, state, reason) in CASES.items():
            with self.subTest(case=name):
                found = reconciled(arrange(), operation, unit)
                self.assertEqual((found.classification, found.receipt.state), (expected, state), found.detail)
                self.assertIn(reason, found.receipt.detail)

    def test_only_read_carries_the_record_and_it_is_the_one_the_port_returned(self):
        for name, (arrange, operation, unit, _, state, _) in CASES.items():
            with self.subTest(case=name):
                world = arrange()
                found = reconciled(world, operation, unit).receipt
                if state is READ:
                    self.assertIs(found.receipt, stored(world, unit))
                    self.assertEqual(found.detail, '')
                else:
                    self.assertIsNone(found.receipt)
                    self.assertNotEqual(found.detail.strip(), '')

    def test_a_reason_names_the_class_of_a_port_error_and_never_its_message(self):
        # The message of a port error may carry text of the service. It stays in the detail of the unit,
        # where the reconciliation already put it; the receipt evidence adds none of it to a report.
        messages = [str(error) for error in ERRORS] + ['read-back did not conclude']
        seen = 0
        for name, (arrange, operation, unit, _, state, _) in CASES.items():
            with self.subTest(case=name):
                found = reconciled(arrange(), operation, unit).receipt
                for message in messages:
                    self.assertNotIn(message, found.detail)
                seen += any(type(error).__name__ in found.detail for error in ERRORS)
        self.assertGreaterEqual(seen, 12)

    def test_the_five_states_are_all_in_the_table_and_no_other_exists(self):
        self.assertEqual({state for *_, state, _ in CASES.values()}, set(ReceiptState))
        self.assertEqual([state.value for state in ReceiptState],
                         ['READ', 'ABSENT', 'UNREADABLE', 'DIVERGENT', 'CONTRADICTORY'])

    def test_no_state_is_assumed_from_another(self):
        # A read that did not conclude is never ABSENT, and a record that was not validated is never READ.
        for name, (arrange, operation, unit, _, state, _) in CASES.items():
            kind = name.partition(':')[0]
            with self.subTest(case=name):
                self.assertEqual(state.value.lower(), kind)
                found = reconciled(arrange(), operation, unit).receipt
                if kind == 'unreadable':
                    self.assertNotIn(found.state, (READ, ABSENT))
                if kind in ('divergent', 'contradictory'):
                    self.assertIsNot(found.state, READ)

    def test_every_unit_of_an_operation_has_its_evidence(self):
        for name, (arrange, operation, _, _, _, _) in CASES.items():
            with self.subTest(case=name):
                for group in reconcile_operation(arrange().ports, DEV, op_id=operation):
                    for item in group.units:
                        self.assertEqual(item.receipt is None, group.op_id is None, f'{group.op_id} {item.unit}')

    def test_an_operation_that_never_ran_is_absent_in_every_unit_of_the_catalog(self):
        group, = reconcile_operation(published().ports, DEV, op_id=OP)
        self.assertGreater(len(group.units), 2)
        self.assertEqual({item.receipt.state for item in group.units}, {ABSENT})

    def test_two_operations_of_one_reconciliation_each_have_their_own_evidence(self):
        # go1-26 failed under one operation, which promoted python3-14; another operation then holds
        # python3-14 and has no receipt. Each (operation, unit) answers for its own key.
        world = failed()
        for name in PY.unit.members:
            held(world, name, OTHER_OP, release(100).ref)
        before = len(world.calls)
        first, second = reconcile_operation(world.ports, DEV)
        found = {(group.op_id, item.unit): (item.classification, item.receipt.state, item.receipt.receipt)
                 for group in (first, second) for item in group.units}
        self.assertEqual(found, {
            (OP, GO): (ReconcileClass.FAILED, READ, stored(world, GO)),
            (OP, PY): (ReconcileClass.CONFLICT, READ, stored(world, PY)),
            (OTHER_OP, GO): (ReconcileClass.NOT_STARTED, ABSENT, None),
            (OTHER_OP, PY): (ReconcileClass.INCOMPLETE, ABSENT, None)})
        reads = [call[1:] for call in world.calls[before:] if call[0] == 'TerminalReceipts.read']
        self.assertEqual((len(reads), len(set(reads)), {call[2] for call in reads}), (24, 24, {OP, OTHER_OP}))

    def test_the_group_without_an_operation_has_no_receipt_to_speak_of(self):
        # A hold written by V1 names no operation: there is no receipt key to read.
        world = published()
        world.states[DEV, MEMBER] = ArtifactState(DEV, MEMBER, hold=Hold(HoldCause.INCOMPLETE_OPERATION, 'V1.'))
        group, = reconcile_operation(world.ports, DEV)
        self.assertEqual([(group.op_id, item.classification, item.receipt) for item in group.units],
                         [(None, ReconcileClass.V1_HOLD, None)])
        # A state that cannot be read also lands in that group, with no receipt evidence either.
        world = failing(published, 'UnitStates.read', ERRORS[0], in_artifact(MEMBER))
        group, = reconcile_operation(world.ports, DEV)
        self.assertEqual([(group.op_id, item.classification, item.receipt) for item in group.units],
                         [(None, ReconcileClass.INDETERMINATE, None)])


class UnchangedTests(unittest.TestCase):
    """What the new field must not change: the objects, the reads and the writes."""

    def test_the_receipt_takes_no_part_in_equality_or_hash(self):
        bare = UnitReconciliation(GO, ReconcileClass.FAILED, 'Detail.', (), (), EvidenceVerdict.ABSENT)
        seen = replace(bare, receipt=ReceiptEvidence(ABSENT, 'The receipt read found no receipt.'))
        self.assertIsNone(bare.receipt)
        self.assertEqual((bare, hash(bare)), (seen, hash(seen)))
        self.assertEqual([item.name for item in fields(UnitReconciliation)],
                         ['unit', 'classification', 'detail', 'repaired', 'unconfirmed', 'evidence', 'receipt'])
        self.assertEqual([item.compare for item in fields(UnitReconciliation)], [True] * 6 + [False])

    def test_a_receipt_evidence_is_read_with_its_record_or_says_why(self):
        receipt = failed_receipt(GO)
        self.assertEqual(ReceiptEvidence(READ, receipt=receipt).receipt, receipt)
        for arguments in ((READ,), (READ, 'Why.', receipt), (ABSENT,), (ABSENT, '  '), (ABSENT, 'Why.', receipt),
                          (DIVERGENT, 'Why.', receipt), (UNREADABLE, ''), (CONTRADICTORY, 'Why.', 'a text')):
            with self.subTest(arguments=arguments[:2]):
                self.assertRaises(ValueError, ReceiptEvidence, *arguments)
        self.assertRaises(TypeError, ReceiptEvidence, 'READ', '', receipt)

    def test_the_reconciliation_reads_each_receipt_once_and_calls_no_other_method(self):
        allowed = {'UnitStates.read', 'TerminalReceipts.read', 'ReleaseRecords.release', 'TerminalReceipts.history',
                   'TerminalReceipts.evidence', 'ImageRegistry.read_stable'}
        for name, (arrange, operation, _, _, _, _) in CASES.items():
            with self.subTest(case=name):
                world = arrange()
                before = len(world.calls)
                groups = reconcile_operation(world.ports, DEV, op_id=operation)
                calls = world.calls[before:]
                self.assertLessEqual({call[0] for call in calls}, allowed)
                reads = [call[1:] for call in calls if call[0] == 'TerminalReceipts.read']
                self.assertEqual(len(reads), len(set(reads)))
                operations = [group for group in groups if group.op_id is not None]
                self.assertEqual(len(reads), 12 * len(operations))
                for method in ('TerminalReceipts.history', 'TerminalReceipts.evidence'):
                    made = [call[1:] for call in calls if call[0] == method]
                    self.assertEqual(len(made), len(set(made)), method)

    def test_an_inspection_writes_nothing_and_leaves_the_destination_as_it_was(self):
        for name, (arrange, operation, _, _, _, _) in CASES.items():
            with self.subTest(case=name):
                world = arrange()
                kept = dict(world.states), dict(world.stable), dict(world.receipts), dict(world.events)
                before = len(world.writes())
                reconcile_operation(world.ports, DEV, op_id=operation)
                self.assertEqual((len(world.writes()), dict(world.states), dict(world.stable), dict(world.receipts),
                                  dict(world.events)), (before, *kept))

    def test_two_inspections_of_the_same_destination_say_the_same(self):
        for name, (arrange, operation, unit, _, _, _) in CASES.items():
            with self.subTest(case=name):
                world = arrange()
                world.faults.clear()         # an injected fault answers once; the destination itself stays
                first = reconciled(world, operation, unit)
                second = reconciled(world, operation, unit)
                self.assertEqual((first, first.receipt), (second, second.receipt))

    def test_a_receipt_changed_between_two_inspections_is_another_record(self):
        # The receipt is create-once; only a writer outside the contract changes it. The second inspection
        # reports the record it read, never the one of the first.
        world = failed()
        first = reconciled(world, None, GO).receipt
        restored(world, detail='Another failure text.')
        second = reconciled(world, None, GO).receipt
        self.assertEqual((first.state, second.state), (READ, READ))
        self.assertNotEqual(first.receipt, second.receipt)
        self.assertIs(second.receipt, stored(world))
        # And holds that vanish between two inspections hide the operation from the discovery: the
        # receipt is then read only when the operation is named.
        for name in GO.unit.members:
            world.states[DEV, name] = replace(world.states[DEV, name], hold=None)
        self.assertEqual(reconcile_operation(world.ports, DEV), ())
        self.assertEqual(reconciled(world, OP, GO).receipt.state, READ)


class RepairTests(unittest.TestCase):
    """REPAIR: the receipt is read before any write of the invocation, and a repair never writes a receipt.
    The state follows the evidence last read for the unit, which the event repair reads again."""

    def repaired(self, world, operation=None):
        before = len(world.calls)
        groups = reconcile_operation(world.ports, DEV, op_id=operation, mode=ReconcileMode.REPAIR, context=REPAIRER)
        calls = [call[0] for call in world.calls[before:]]
        writes = [index for index, name in enumerate(calls) if name in WRITES]
        reads = [index for index, name in enumerate(calls) if name == 'TerminalReceipts.read']
        if writes:
            self.assertLess(max(reads), min(writes), 'a receipt read after a write of the repair')
        self.assertNotIn('TerminalReceipts.create', calls)
        group, = [item for item in groups if item.op_id == OP]
        return group.unit(GO), [calls[index] for index in writes]

    def test_the_hold_of_a_failed_unit_is_written_again_and_its_receipt_is_read(self):
        world = failed()
        for name in GO.unit.members[1:]:
            world.states[DEV, name] = replace(world.states[DEV, name], hold=None)
        found, writes = self.repaired(world)
        self.assertEqual((found.classification, found.repaired, writes),
                         (ReconcileClass.FAILED, (f'hold:{DEV_MEMBER}',), ['UnitStates.write']))
        self.assertEqual((found.receipt.state, found.receipt.receipt), (READ, stored(world)))

    def test_the_missing_event_is_written_and_the_evidence_read_again_keeps_the_receipt_read(self):
        world = without_event()
        found, writes = self.repaired(world, OP)
        self.assertEqual((found.classification, found.repaired, found.evidence, writes),
                         (ReconcileClass.COMPLETE, ('event',), EvidenceVerdict.CONSISTENT, ['TerminalReceipts.record']))
        self.assertEqual((found.receipt.state, found.receipt.receipt), (READ, stored(world)))

    def test_the_evidence_read_after_the_event_write_does_not_conclude(self):
        for error in ERRORS:
            with self.subTest(error=type(error).__name__):
                world, reads = without_event(), []
                world.fail('TerminalReceipts.evidence', error, when=lambda environment, unit, op_id: (
                    unit == GO and reads.append(unit) is None and len(reads) == 2))
                found, writes = self.repaired(world, OP)
                self.assertEqual((found.classification, found.evidence, writes),
                                 (error_class(error), None, ['TerminalReceipts.record']))
                self.assertEqual((found.receipt.state, found.receipt.receipt), (UNREADABLE, None))
                self.assertIn('The confirmation read of the event repair did not conclude', found.receipt.detail)

    def test_the_evidence_read_after_the_event_write_contradicts_the_receipt(self):
        world, reads = without_event(), []

        def second_read(environment, unit, op_id):
            if unit == GO:
                reads.append(unit)
                if len(reads) == 2:
                    with_event(world, EvidenceKind.FAILED)      # appears between the write and its confirmation
            return False
        world.fail('TerminalReceipts.evidence', ERRORS[0], when=second_read)
        found, writes = self.repaired(world, OP)
        self.assertEqual((found.classification, found.evidence, writes),
                         (ReconcileClass.CONFLICT, EvidenceVerdict.CONTRADICTORY, ['TerminalReceipts.record']))
        self.assertEqual((found.receipt.state, found.receipt.receipt), (CONTRADICTORY, None))
        self.assertIn('The confirmation read of the event repair found evidence that contradicts',
                      found.receipt.detail)

    def test_the_final_states_are_written_and_the_receipt_stays_read(self):
        world = event_lost()
        first, writes = self.repaired(world)
        self.assertEqual((first.classification, first.repaired, writes),
                         (ReconcileClass.PROMOTED_INCOMPLETE, ('event',), ['TerminalReceipts.record']))
        second, writes = self.repaired(world)
        self.assertEqual((second.classification, set(writes)), (ReconcileClass.COMPLETE, {'UnitStates.write'}))
        self.assertEqual([found.receipt.state for found in (first, second)], [READ, READ])
        self.assertIs(second.receipt.receipt, stored(world))

    def test_a_repair_gives_every_case_the_state_of_the_inspection_when_it_writes_nothing(self):
        for name, (arrange, operation, unit, _, state, _) in CASES.items():
            with self.subTest(case=name):
                world = arrange()
                before = len(world.writes())
                groups = reconcile_operation(world.ports, DEV, op_id=operation, mode=ReconcileMode.REPAIR,
                                             context=REPAIRER)
                if len(world.writes()) != before:
                    continue         # the repair wrote: its own tests above say what the state follows
                found, = [group.unit(unit) for group in groups
                          if group.op_id is not None and any(item.unit == unit for item in group.units)]
                self.assertIs(found.receipt.state, state)


if __name__ == '__main__':
    unittest.main()
