"""KI-06: acceptance of the DEV isolation demonstration over both S3 adapters, offline.

The real ``plan_promotion``, ``execute_promotion`` and ``reconcile_operation`` run with
``S3UnitStates`` and ``S3TerminalReceipts`` over ONE ``FakeBucket(page_size=1)``, through the
reviewed KI-04 bridge. Registry, verifier, clock, policies and release records stay the
application fakes. Every scenario runs twice, over the application fakes (the accepted oracle of
CL-05B and G2) and over the S3 adapters, and the use cases must make the same port calls, with the
same arguments, in the same order, and leave the same records.

The release has three units in canonical order: go1-26, python3-13 (the injected Python unit) and
python3-14 (the witness that runs after it). Go always runs before Python, so Go's success never
shows that the attempt continued: only the witness does. A proven local failure lets it run; a
port error ends the attempt and it never starts (CL-05A §5.1). The two-operation repair scenario
uses the (go1-26, python3-14) release of usecase_fakes.

Storage effects are observed only through public model operations: the bridge's calls, logged in
order with the other port calls, and the public version listing. A green run proves the use cases
over the reference model; it proves nothing about S3, ECR, the verifier, IAM, a CLI or a hosted
lock (G1). Acceptance matrix: docs/engineering/aceite-demonstracao-dev.md.
"""
from dataclasses import dataclass, field, replace
import unittest

from distroless_factory.adapters.s3_receipts import S3TerminalReceipts
from distroless_factory.adapters.s3_states import S3UnitStates
from distroless_factory.adapters.state_codec import decode_state
from distroless_factory.catalog.units import catalog_artifacts
from distroless_factory.lifecycle.identity import OperationId, UnitId
from distroless_factory.lifecycle.model import (
    BlockReason, Environment, Gate, HoldCause, OperationPhase, PromotionPolicy, TerminalStatus,
)
from distroless_factory.lifecycle.ports import AccessDenied, Indeterminate
from distroless_factory.lifecycle.usecases import (
    READ_BACK_ATTEMPTS, Attempt, EndCause, EvidenceVerdict, PlanStatus, ReconcileClass, ReconcileMode,
    UnitOutcome, execute_promotion, plan_promotion, reconcile_operation,
)
from tests.reference_s3.model import FakeBucket, S3Error, WriteResponseLost
from tests.unit.adapters.model_transport import ModelTransport
from tests.unit.lifecycle.usecase_fakes import DEV, GO, OP, PY, World, context, release

PY13 = UnitId('python3-13')
UNITS = (GO, PY13, PY)
OLDER = release(99, units=UNITS)
OP_B = OperationId.parse('op-promote-r201-a1')
REPAIRER = context(op_id=OperationId.parse('op-promote-r900-a1'))
INSPECT, REPAIR = ReconcileMode.INSPECT, ReconcileMode.REPAIR
WRITE_OPERATIONS = ('S3.put', 'S3.put_if_absent')


def state_key(artifact):
    return f'v2/DEV/state/{artifact}.json'


def receipt_key(unit, op_id=OP):
    return f'v2/DEV/receipts/{unit}/{op_id}.json'


def event_key(unit, op_id=OP):
    return f'v2/DEV/evidence/{unit}/{op_id}/COMPLETED.json'


def keys_of(unit, op_id=OP):
    return {state_key(name) for name in unit.unit.members} | {receipt_key(unit, op_id), event_key(unit, op_id)}


class _ObservedTransport:
    """The reviewed bridge; each storage operation is appended to the shared call log first."""

    def __init__(self, bridge, log):
        self._bridge, self._log = bridge, log

    def put(self, key, body):
        self._log.append(('S3.put', key, body))
        return self._bridge.put(key, body)

    def get(self, key):
        self._log.append(('S3.get', key))
        return self._bridge.get(key)

    def put_if_absent(self, key, body):
        self._log.append(('S3.put_if_absent', key, body))
        return self._bridge.put_if_absent(key, body)

    def list_versions(self, prefix, key_marker, version_id_marker):
        self._log.append(('S3.list_versions', prefix))
        return self._bridge.list_versions(prefix, key_marker, version_id_marker)

    def get_version(self, key, version_id):
        self._log.append(('S3.get_version', key))
        return self._bridge.get_version(key, version_id)


class _States:
    """The S3 adapter as the use cases see it; each port call is logged as the application fake logs it."""

    def __init__(self, adapter, log):
        self._adapter, self._log = adapter, log

    def read(self, environment, artifact):
        self._log.append(('UnitStates.read', environment, artifact))
        return self._adapter.read(environment, artifact)

    def write(self, state):
        self._log.append(('UnitStates.write', state))
        return self._adapter.write(state)


class _Receipts:
    """The S3 adapter as the use cases see it; each port call is logged as the application fake logs it."""

    def __init__(self, adapter, log):
        self._adapter, self._log = adapter, log

    def create(self, receipt):
        self._log.append(('TerminalReceipts.create', receipt))
        return self._adapter.create(receipt)

    def read(self, environment, unit, op_id):
        self._log.append(('TerminalReceipts.read', environment, unit, op_id))
        return self._adapter.read(environment, unit, op_id)

    def history(self, environment, unit):
        self._log.append(('TerminalReceipts.history', environment, unit))
        return self._adapter.history(environment, unit)

    def record(self, evidence):
        self._log.append(('TerminalReceipts.record', evidence))
        return self._adapter.record(evidence)

    def evidence(self, environment, unit, op_id):
        self._log.append(('TerminalReceipts.evidence', environment, unit, op_id))
        return self._adapter.evidence(environment, unit, op_id)


def listing(bucket, prefix='v2/'):
    """Every version and delete marker under ``prefix``, through the public paginated listing."""
    rows, cursor = [], (None, None)
    while True:
        page = bucket.list_object_versions(prefix, key_marker=cursor[0], version_id_marker=cursor[1])
        rows.extend((entry.key, entry.is_delete_marker, entry.is_current) for entry in page.versions)
        if not page.is_truncated:
            return rows
        cursor = page.next_key_marker, page.next_version_id_marker


@dataclass
class Run:
    """One arrangement: the application fakes, or the same world with both S3 adapters on one bucket."""

    world: World
    ports: object
    bucket: FakeBucket | None
    mark: int
    start: int = 0
    end: int = 0
    report: object = None
    calls: list = field(default_factory=list)
    before: list = field(default_factory=list)
    seed: dict = field(default_factory=dict)

    @property
    def s3(self):
        return self.bucket is not None

    def window(self, start=None, stop=None):
        return self.world.calls[self.start if start is None else start:self.end if stop is None else stop]

    def port_calls(self, start, stop=None):
        return [call for call in self.world.calls[start:stop] if not call[0].startswith('S3.')]

    def storage_writes(self, start=None, stop=None):
        return [(call[0], call[1]) for call in self.window(start, stop) if call[0] in WRITE_OPERATIONS]


def arrange(s3, units=UNITS):
    """r99 is current in DEV; r100 is approved and eligible for every unit of the policy."""
    world = World()
    for environment in Environment:
        world.policy[environment] = PromotionPolicy(environment, True, units, environment.minimum_soak)
    world.current(world.publish(release(99, units=units)))
    world.publish(release(100, units=units))
    ports, bucket = world.ports, None
    if s3:
        bucket = FakeBucket(page_size=1)
        transport = _ObservedTransport(ModelTransport(bucket), world.calls)
        ports = replace(ports, states=_States(S3UnitStates(transport), world.calls),
                        receipts=_Receipts(S3TerminalReceipts(transport), world.calls))
        for record in world.states.values():
            ports.states.write(record)  # the prior promotion, stored as the application fake holds it
    return Run(world, ports, bucket, len(world.calls), seed=dict(world.states))


def execute(run, plan, executor):
    run.before = listing(run.bucket) if run.s3 else []
    run.start = len(run.world.calls)
    run.report = execute_promotion(run.ports, plan, executor)
    run.end = len(run.world.calls)
    run.calls = run.port_calls(run.start, run.end)
    return run.report


def report_signature(report, exact):
    """What the report says; without ``exact`` the error texts count only by presence (adapter wording)."""
    text = (lambda value: value) if exact else bool
    return (report.attempt, report.cause, text(report.detail), report.plan, report.replan, report.aggregate_ready,
            tuple((item.unit, item.outcome, item.phase, text(item.reasons), item.receipt, item.confirmed,
                   item.unknown, item.holds) for item in report.units))


def reconcile_signature(groups):
    return tuple((group.op_id, group.release, tuple((item.unit, item.classification, item.repaired, item.unconfirmed,
                                                     item.evidence) for item in group.units)) for group in groups)


def records(run, units, op_ids=(OP,)):
    """Every DEV state, the receipts and events of the operations, and stable, as the ports read them."""
    ports = run.ports
    return (tuple(ports.states.read(DEV, name) for name in catalog_artifacts()),
            tuple(ports.receipts.read(DEV, unit, op_id) for op_id in op_ids for unit in units),
            tuple(ports.receipts.evidence(DEV, unit, op_id) for op_id in op_ids for unit in units),
            dict(run.world.stable))


def lose(port, applied, unit=PY13, op_id=OP):
    """A lost response of ``create`` or ``record`` for ``unit``, before the effect or after it."""
    key = receipt_key(unit, op_id) if port == 'create' else event_key(unit, op_id)

    def inject(run):
        if run.s3:
            run.bucket.fail('put_object', WriteResponseLost(False), after=applied,
                            when=lambda stored, *rest: stored == key)
        else:
            run.world.fail(f'TerminalReceipts.{port}', Indeterminate('Response lost.'), after=applied,
                           when=lambda record: (record.unit, record.op_id) == (unit, op_id))
    return inject


def deny_hold(artifact):
    """403 on the first state write of ``artifact`` after planning: its WRITE_IN_PROGRESS hold."""
    def inject(run):
        if run.s3:
            run.bucket.fail('put_object', S3Error(403, 'AccessDenied'),
                            when=lambda key, *rest: key == state_key(artifact))
        else:
            run.world.fail('UnitStates.write', AccessDenied('Hold write denied.'),
                           when=lambda state: state.artifact == artifact and state.held)
    return inject


def deny_final_state(artifact):
    """403 on the final-state PUT of ``artifact``: refused before any effect."""
    def inject(run):
        if run.s3:
            run.bucket.fail('put_object', S3Error(403, 'AccessDenied'),
                            when=lambda key, body, *rest: key == state_key(artifact) and not decode_state(body).held)
        else:
            run.world.fail('UnitStates.write', AccessDenied('Final state denied.'),
                           when=lambda state: state.artifact == artifact and not state.held)
    return inject


def deny_confirmation(artifact):
    """The final-state PUT of ``artifact`` is accepted; the confirming GET answers 403."""
    def inject(run):
        if run.s3:
            key = state_key(artifact)

            def written():
                return any(call[0] == 'S3.put' and call[1] == key and not decode_state(call[2]).held
                           for call in run.world.calls[run.mark:])
            run.bucket.fail('get_object', S3Error(403, 'AccessDenied'),
                            when=lambda stored, version_id: stored == key and version_id is None and written())
        else:
            run.world.fail('UnitStates.write', Indeterminate('Accepted; the confirmation was denied.'), after=True,
                           when=lambda state: state.artifact == artifact and not state.held)
    return inject


class AcceptanceCase(unittest.TestCase):
    def both(self, inject=None, *, exact, units=UNITS, executor=None):
        """The scenario over the application fakes and over S3; the use cases must see the same."""
        runs = []
        for s3 in (False, True):
            run = arrange(s3, units)
            plan = plan_promotion(run.ports, DEV, OP)
            if inject is not None:
                inject(run)
            execute(run, plan, executor or context())
            runs.append(run)
        fake, s3 = runs
        self.assertEqual(fake.calls, s3.calls, 'the use cases made other port calls over S3')
        self.assertEqual(report_signature(fake.report, exact), report_signature(s3.report, exact))
        self.assertEqual(records(fake, units), records(s3, units))
        return fake, s3

    def reconcile(self, runs, mode, *, op_id=OP):
        """One invocation over both arrangements; the S3 groups and the storage writes it made."""
        seen = []
        for run in runs:
            listed = listing(run.bucket) if run.s3 else []
            start = len(run.world.calls)
            groups = reconcile_operation(run.ports, DEV, op_id=op_id, mode=mode,
                                         context=REPAIRER if mode is REPAIR else None)
            seen.append((groups, run.port_calls(start), run.storage_writes(start, len(run.world.calls)), listed))
        (fake_groups, fake_calls, _, _), (groups, calls, writes, listed) = seen
        self.assertEqual(reconcile_signature(fake_groups), reconcile_signature(groups))
        self.assertEqual(fake_calls, calls)
        if mode is INSPECT:
            self.assertEqual(writes, [])
            self.assertEqual(listing(runs[1].bucket), listed)
        return groups, writes

    @staticmethod
    def classified(groups, unit, op_id=OP):
        item = next(group for group in groups if group.op_id == op_id).unit(unit)
        return item.classification, item.evidence, item.repaired

    @staticmethod
    def state_writes(run, artifact, start=None, stop=None):
        """The states PUT under ``artifact``'s key, decoded, in the order the bridge received them."""
        return [decode_state(call[2]) for call in run.window(start, stop)
                if call[0] == 'S3.put' and call[1] == state_key(artifact)]

    @staticmethod
    def held_as(states):
        return [(state.hold.cause, state.hold.operation) if state.held else 'final' for state in states]

    def counts(self, run, *units):
        """Adapter calls, transport writes and accepted versions of ``units``, for the execution only."""
        members = {name for unit in units for name in unit.unit.members}
        states, receipts, events = ({state_key(name) for name in members}, {receipt_key(unit) for unit in units},
                                    {event_key(unit) for unit in units})
        writes, after = run.storage_writes(), listing(run.bucket)

        def added(keys):
            return sum(row[0] in keys for row in after) - sum(row[0] in keys for row in run.before)
        return {'adapter': (sum(call[0] == 'UnitStates.write' and call[1].artifact in members for call in run.calls),
                            sum(call[0] == 'TerminalReceipts.create' and call[1].unit in units for call in run.calls),
                            sum(call[0] == 'TerminalReceipts.record' and call[1].unit in units for call in run.calls)),
                'transport': (sum(op == 'S3.put' and key in states for op, key in writes),
                              sum(op == 'S3.put_if_absent' and key in receipts for op, key in writes),
                              sum(op == 'S3.put_if_absent' and key in events for op, key in writes)),
                'accepted': (added(states), added(receipts), added(events))}

    def registry_writes(self, run, unit):
        return [call for call in run.window() if call[0] == 'ImageRegistry.write_stable'
                and call[2].artifact in unit.unit.members]

    def assert_continues(self, report):
        """A proven local failure: the attempt concludes, and the witness after Python is promoted."""
        self.assertEqual((report.attempt, report.cause), (Attempt.CONCLUDED, None))
        self.assertEqual(report.unit(PY).outcome, UnitOutcome.PROMOTED)
        self.assertEqual(report.promoted, (GO, PY))
        self.assertFalse(report.aggregate_ready)

    def assert_ends(self, run):
        """A port error ends the attempt: the witness never starts and nothing is written for it."""
        report = run.report
        self.assertEqual((report.attempt, report.cause), (Attempt.ENDED, EndCause.PORT_ERROR))
        self.assertEqual(report.unit(PY).outcome, UnitOutcome.NOT_STARTED)
        self.assertFalse(report.aggregate_ready)
        self.assertEqual([write for write in run.storage_writes() if write[1] in keys_of(PY)], [])
        self.assertEqual(self.registry_writes(run, PY), [])

    def assert_go_complete(self, run):
        """Go, first in canonical order, is promoted with its receipt, event and final states stored."""
        self.assertEqual(run.report.unit(GO).outcome, UnitOutcome.PROMOTED)
        self.assertEqual(run.report.unit(GO).holds, ())
        for name in GO.unit.members:
            self.assertEqual(self.held_as(self.state_writes(run, name)), [(HoldCause.WRITE_IN_PROGRESS, OP), 'final'])
        self.assertEqual([row[0] for row in listing(run.bucket, receipt_key(GO))], [receipt_key(GO)])
        self.assertEqual([row[0] for row in listing(run.bucket, event_key(GO))], [event_key(GO)])


class DemonstrationTests(AcceptanceCase):
    def test_success_promotes_every_unit_in_the_effect_order_of_cl05a_4(self):
        fake, s3 = self.both(exact=True)
        report = s3.report
        self.assertEqual((report.attempt, report.cause, report.promoted, report.aggregate_ready),
                         (Attempt.CONCLUDED, None, UNITS, True))
        log, previous = s3.window(), -1

        def at(predicate):
            return [index for index, call in enumerate(log) if predicate(call)]
        for unit in UNITS:
            members, keys = unit.unit.members, {state_key(name) for name in unit.unit.members}
            holds = at(lambda c: c[0] == 'S3.put' and c[1] in keys and decode_state(c[2]).held)
            stable = at(lambda c: c[0] == 'ImageRegistry.write_stable' and c[2].artifact in members)
            receipt = at(lambda c: c[0] == 'S3.put_if_absent' and c[1] == receipt_key(unit))
            event = at(lambda c: c[0] == 'S3.put_if_absent' and c[1] == event_key(unit))
            final = at(lambda c: c[0] == 'S3.put' and c[1] in keys and not decode_state(c[2]).held)
            with self.subTest(unit=str(unit)):
                self.assertEqual((len(holds), len(stable), len(receipt), len(event), len(final)),
                                 (len(members), len(members), 1, 1, len(members)))
                self.assertLess(previous, min(holds))      # one unit ends before the next starts
                self.assertLess(max(holds), min(stable))   # every hold is durable before the first registry write
                for name in members:                       # read-back of each member before the receipt
                    self.assertTrue(any(max(stable) < index < receipt[0] for index in at(
                        lambda c, name=name: c[0] == 'ImageRegistry.read_stable' and c[2] == name)))
                self.assertLess(receipt[0], event[0])      # the event derives from the stored receipt
                self.assertLess(event[0], min(final))      # final states only after the event
                previous = max(final)
                for name in members:
                    self.assertEqual(self.held_as(self.state_writes(s3, name)), [(HoldCause.WRITE_IN_PROGRESS, OP),
                                                                                 'final'])
                    self.assertEqual(len(listing(s3.bucket, state_key(name))), 3)  # r99, hold, final
        self.assertEqual(self.counts(s3, *UNITS), {'adapter': (12, 3, 3), 'transport': (12, 3, 3),
                                                   'accepted': (12, 3, 3)})
        # The S3 run never touched the application fakes of the two persisted ports.
        self.assertEqual((s3.world.receipts, s3.world.events, s3.world.states), ({}, {}, s3.seed))
        groups, _ = self.reconcile((fake, s3), INSPECT)
        for unit in UNITS:
            self.assertEqual(self.classified(groups, unit), (ReconcileClass.COMPLETE, EvidenceVerdict.CONSISTENT, ()))
        self.assertEqual(self.reconcile((fake, s3), REPAIR)[1], [])

    def test_lc_18_a2_11_python_gate_failure_is_local_and_the_attempt_continues(self):
        for gate in (Gate.TRUST, Gate.SCAN):
            with self.subTest(gate=gate.value):
                def inject(run, gate=gate):
                    run.world.gate_failures['python3-13', gate] = f'{gate.value} refused.'
                fake, s3 = self.both(inject, exact=True)
                report = s3.report
                self.assert_continues(report)
                self.assert_go_complete(s3)
                python = report.unit(PY13)
                self.assertEqual((python.outcome, python.phase, python.receipt, python.confirmed, python.unknown,
                                  python.holds), (UnitOutcome.REFUSED, OperationPhase.GATES, None, (), (), ()))
                self.assertIn(f'{gate.value} python3-13: {gate.value} refused.', python.reasons)
                self.assertEqual([write for write in s3.storage_writes() if write[1] in keys_of(PY13)], [])
                self.assertEqual(self.registry_writes(s3, PY13), [])
                self.assertEqual(self.counts(s3, PY13), {'adapter': (0, 0, 0), 'transport': (0, 0, 0),
                                                         'accepted': (0, 0, 0)})
                groups, _ = self.reconcile((fake, s3), INSPECT)
                self.assertEqual(self.classified(groups, PY13),
                                 (ReconcileClass.NOT_STARTED, EvidenceVerdict.ABSENT, ()))

    def test_a2_13_global_gate_failure_refuses_every_unit_without_a_write(self):
        fake, s3 = self.both(exact=True, executor=context(passed=False))
        report = s3.report
        self.assertEqual((report.attempt, report.cause, report.promoted), (Attempt.CONCLUDED, None, ()))
        for item in report.units:
            self.assertEqual(item.outcome, UnitOutcome.REFUSED)
            self.assertIn('Global gates failed (A2-13).', item.reasons)
        self.assertEqual(s3.storage_writes(), [])
        self.assertFalse(any(call[0] == 'ImageRegistry.write_stable' for call in s3.window()))

    def test_lc_12_python_stable_write_without_effect_fails_locally_and_the_attempt_continues(self):
        fake, s3 = self.both(lambda run: run.world.lost_writes.add('python3-13'), exact=True)
        report = s3.report
        self.assert_continues(report)
        self.assert_go_complete(s3)
        python = report.unit(PY13)
        self.assertEqual((python.outcome, python.phase, python.receipt.status, python.receipt.failed_phase),
                         (UnitOutcome.FAILED, OperationPhase.READ_BACK, TerminalStatus.FAILED,
                          OperationPhase.READ_BACK))
        self.assertEqual(s3.ports.receipts.read(DEV, PY13, OP), python.receipt)
        self.assertEqual(self.held_as(self.state_writes(s3, 'python3-13')),
                         [(HoldCause.WRITE_IN_PROGRESS, OP), (HoldCause.INCOMPLETE_OPERATION, OP)])
        self.assertEqual(s3.world.stable[DEV, 'python3-13'], OLDER.image('python3-13').digest)
        # A FAILED receipt gets no event in the I1 baseline (G2 §4.1).
        self.assertEqual(self.counts(s3, PY13), {'adapter': (4, 1, 0), 'transport': (4, 1, 0), 'accepted': (4, 1, 0)})
        groups, _ = self.reconcile((fake, s3), INSPECT)
        self.assertEqual(self.classified(groups, PY13), (ReconcileClass.FAILED, EvidenceVerdict.ABSENT, ()))
        groups, writes = self.reconcile((fake, s3), REPAIR)
        self.assertEqual((self.classified(groups, PY13), writes),
                         ((ReconcileClass.FAILED, EvidenceVerdict.ABSENT, ()), []))

    def test_lc_32_lc_35_indeterminate_python_read_back_ends_the_attempt(self):
        def inject(run):
            world = run.world
            world.fail('ImageRegistry.read_stable', Indeterminate('Python read-back unknown.'),
                       when=lambda environment, artifact: artifact == 'python3-13' and world.written('python3-13'),
                       times=READ_BACK_ATTEMPTS)
        fake, s3 = self.both(inject, exact=True)
        self.assert_ends(s3)
        self.assert_go_complete(s3)
        python = s3.report.unit(PY13)
        self.assertEqual((python.outcome, python.phase, python.receipt, python.unknown),
                         (UnitOutcome.UNRESOLVED, OperationPhase.READ_BACK, None,
                          ('stable:python3-13', 'stable:python3-13-dev')))
        self.assertEqual(self.held_as(python.holds), [(HoldCause.WRITE_IN_PROGRESS, OP)] * 2)
        first = next(i for i, call in enumerate(s3.window()) if call[0] == 'ImageRegistry.write_stable'
                     and call[2].artifact == 'python3-13')
        self.assertEqual(sum(call[0] == 'ImageRegistry.read_stable' and call[2] == 'python3-13'
                             for call in s3.window()[first:]), READ_BACK_ATTEMPTS)
        self.assertEqual(self.counts(s3, PY13), {'adapter': (2, 0, 0), 'transport': (2, 0, 0), 'accepted': (2, 0, 0)})
        groups, _ = self.reconcile((fake, s3), INSPECT)
        self.assertEqual(self.classified(groups, PY13), (ReconcileClass.INCOMPLETE, EvidenceVerdict.ABSENT, ()))
        groups, writes = self.reconcile((fake, s3), REPAIR)
        self.assertEqual((self.classified(groups, PY13), writes),
                         ((ReconcileClass.INCOMPLETE, EvidenceVerdict.ABSENT, ()), []))


class PersistenceFailureTests(AcceptanceCase):
    def test_a2_08_a2_09_lost_create_response_is_reread_and_created_at_most_once_more(self):
        for applied in (False, True):
            with self.subTest(applied=applied):
                fake, s3 = self.both(lose('create', applied), exact=False)
                report = s3.report
                self.assert_ends(s3)
                self.assert_go_complete(s3)
                self.assertEqual(report.promoted, (GO, PY13))
                python = report.unit(PY13)
                self.assertEqual((python.outcome, python.phase, python.receipt.status),
                                 (UnitOutcome.PROMOTED, OperationPhase.EVIDENCE, TerminalStatus.PROMOTED))
                self.assertEqual(self.held_as(python.holds), [(HoldCause.WRITE_IN_PROGRESS, OP)] * 2)
                self.assertIn(f"create: put_if_absent '{receipt_key(PY13)}': response lost", python.reasons[0])
                creates = [call[1] for call in s3.calls
                           if call[0] == 'TerminalReceipts.create' and call[1].unit == PY13]
                self.assertEqual(len(creates), 1 if applied else 2)
                self.assertTrue(all(item == creates[0] for item in creates))  # same object, completed_at included
                self.assertEqual(self.counts(s3, PY13), {'adapter': (2, len(creates), 0),
                                                         'transport': (2, len(creates), 0), 'accepted': (2, 1, 0)})
                # CL-06 item 6, three levels: one request per transport call; at most one conditional write per
                # create; at most two creates by the use case. Every create enumerates first; only an accepted
                # write is enumerated again and read by versionId (page_size=1: one page per enumeration).
                operations = [call[0] for call in s3.window() if call[0].startswith('S3.')
                              and call[1] == receipt_key(PY13)]
                self.assertEqual((operations.count('S3.list_versions'), operations.count('S3.put_if_absent'),
                                  operations.count('S3.get_version')), (6, 2, 1) if not applied else (4, 1, 1))
                reads = [call[1] for call in s3.calls if call[0] == 'TerminalReceipts.read' and call[2] == PY13]
                # the op_id admission reads every environment (N4); then the read before create and one reread
                self.assertEqual((reads.count(DEV), reads.count(Environment.HOM)), (3, 1))
                self.assert_event_then_states((fake, s3), PY13, event_absent=True)

    def test_lc_34_lost_event_response_holds_python_again_and_record_is_never_repeated(self):
        for applied in (False, True):
            with self.subTest(applied=applied):
                fake, s3 = self.both(lose('record', applied), exact=False)
                report = s3.report
                self.assert_ends(s3)
                self.assert_go_complete(s3)
                python = report.unit(PY13)
                self.assertEqual((python.outcome, python.phase, python.receipt.status, python.unknown),
                                 (UnitOutcome.UNRESOLVED, OperationPhase.EVIDENCE, TerminalStatus.PROMOTED, ('event',)))
                self.assertEqual(self.held_as(python.holds), [(HoldCause.INCOMPLETE_OPERATION, OP)] * 2)
                self.assertIn(f"record: put_if_absent '{event_key(PY13)}': response lost", python.reasons[0])
                self.assertEqual(self.held_as(self.state_writes(s3, 'python3-13')),
                                 [(HoldCause.WRITE_IN_PROGRESS, OP), (HoldCause.INCOMPLETE_OPERATION, OP)])
                self.assertEqual(self.counts(s3, PY13), {'adapter': (4, 1, 1), 'transport': (4, 1, 1),
                                                         'accepted': (4, 1, int(applied))})
                self.assert_event_then_states((fake, s3), PY13, event_absent=not applied)

    def test_a2_05_denied_hold_write_never_reaches_the_registry(self):
        for artifact, unit in (('python3-13', PY13), ('go1-26-dev', GO)):
            with self.subTest(artifact=artifact):
                fake, s3 = self.both(deny_hold(artifact), exact=False)
                self.assert_ends(s3)
                item = s3.report.unit(unit)
                self.assertEqual((item.outcome, item.phase, item.receipt),
                                 (UnitOutcome.UNRESOLVED, OperationPhase.HOLDS, None))
                self.assertIn(f'hold:{artifact}', item.unknown)  # never claimed written nor absent by the report
                self.assertIn(f"write: put '{state_key(artifact)}': status=403 code=AccessDenied", item.reasons[0])
                self.assertIn('write_accepted=False', item.reasons[0])
                self.assertEqual(self.registry_writes(s3, unit), [])
                self.assertEqual(len(listing(s3.bucket, state_key(artifact))), 1)  # only r99
                self.assertEqual(listing(s3.bucket, receipt_key(unit)), [])
                expected = ReconcileClass.NOT_STARTED if unit == PY13 else ReconcileClass.INCOMPLETE
                for mode in (INSPECT, REPAIR):
                    groups, writes = self.reconcile((fake, s3), mode)
                    self.assertEqual((self.classified(groups, unit), writes),
                                     ((expected, EvidenceVerdict.ABSENT, ()), []))

    def test_lc_34_denied_confirmation_of_an_accepted_state_write_is_indeterminate(self):
        fake, s3 = self.both(deny_confirmation('python3-13'), exact=False)
        self.assert_ends(s3)
        self.assert_go_complete(s3)
        python = s3.report.unit(PY13)
        self.assertEqual((python.outcome, python.phase, python.receipt.status, python.unknown),
                         (UnitOutcome.UNRESOLVED, OperationPhase.EVIDENCE, TerminalStatus.PROMOTED,
                          ('state:python3-13',)))
        self.assertEqual(self.held_as(python.holds), [(HoldCause.INCOMPLETE_OPERATION, OP)] * 2)
        self.assertIn(f"write: get '{state_key('python3-13')}': status=403 code=AccessDenied", python.reasons[0])
        self.assertIn('write_accepted=True', python.reasons[0])
        self.assertEqual(self.held_as(self.state_writes(s3, 'python3-13')),
                         [(HoldCause.WRITE_IN_PROGRESS, OP), 'final', (HoldCause.INCOMPLETE_OPERATION, OP)])
        # python3-13: hold, final, re-hold; python3-13-dev: hold, re-hold (its final write never starts).
        self.assertEqual(self.counts(s3, PY13), {'adapter': (5, 1, 1), 'transport': (5, 1, 1), 'accepted': (5, 1, 1)})
        groups, _ = self.reconcile((fake, s3), INSPECT)
        self.assertEqual(self.classified(groups, PY13),
                         (ReconcileClass.PROMOTED_INCOMPLETE, EvidenceVerdict.CONSISTENT, ()))
        groups, writes = self.reconcile((fake, s3), REPAIR)
        self.assertEqual((self.classified(groups, PY13), writes), ((ReconcileClass.COMPLETE, EvidenceVerdict.CONSISTENT,
                                                                    ('state:python3-13', 'state:python3-13-dev')),
                                                                   [('S3.put', state_key('python3-13')),
                                                                    ('S3.put', state_key('python3-13-dev'))]))
        self.assertEqual(self.reconcile((fake, s3), REPAIR)[1], [])

    def assert_event_then_states(self, runs, unit, *, event_absent):
        """INSPECT writes nothing; one REPAIR writes the missing event and leaves every hold byte for byte;
        only a later REPAIR writes the final states; the next one writes nothing (G2 §5.1, §5.2)."""
        s3 = runs[1]
        names = unit.unit.members
        groups, _ = self.reconcile(runs, INSPECT)
        verdict = EvidenceVerdict.ABSENT if event_absent else EvidenceVerdict.CONSISTENT
        self.assertEqual(self.classified(groups, unit), (ReconcileClass.PROMOTED_INCOMPLETE, verdict, ()))
        if event_absent:
            held = [listing(s3.bucket, state_key(name)) for name in names]
            current = [s3.bucket.get_object(state_key(name)).body for name in names]
            groups, writes = self.reconcile(runs, REPAIR)
            self.assertEqual((self.classified(groups, unit), writes), (
                (ReconcileClass.PROMOTED_INCOMPLETE, EvidenceVerdict.CONSISTENT, ('event',)),
                [('S3.put_if_absent', event_key(unit))]))
            self.assertEqual([listing(s3.bucket, state_key(name)) for name in names], held)
            self.assertEqual([s3.bucket.get_object(state_key(name)).body for name in names], current)
        groups, writes = self.reconcile(runs, REPAIR)
        self.assertEqual((self.classified(groups, unit), writes), (
            (ReconcileClass.COMPLETE, EvidenceVerdict.CONSISTENT, tuple(f'state:{name}' for name in names)),
            [('S3.put', state_key(name)) for name in names]))
        self.assertEqual(self.reconcile(runs, REPAIR)[1], [])
        self.assertEqual(self.classified(self.reconcile(runs, INSPECT)[0], PY),
                         (ReconcileClass.NOT_STARTED, EvidenceVerdict.ABSENT, ()))


class RepairSeparationTests(AcceptanceCase):
    def test_g2_2a_and_g2_2b_repair_two_operations_in_one_invocation_without_finalizing_the_event_unit(self):
        """Operation A loses Go's event; operation B, a rerun that finds Go held (UNIT_HELD), promotes Python
        with its event but a denied final state. One REPAIR then writes A's event and B's state, never Go's."""
        runs = []
        for s3 in (False, True):
            run = arrange(s3, units=(GO, PY))
            plan = plan_promotion(run.ports, DEV, OP)
            lose('record', False, unit=GO)(run)
            first = execute(run, plan, context())
            rerun = plan_promotion(run.ports, DEV, OP_B)
            self.assertEqual(rerun.status, PlanStatus.EXECUTABLE)
            self.assertEqual(dict(rerun.units)[GO].reasons, (BlockReason.UNIT_HELD,))
            deny_final_state('python3-14')(run)
            second = execute(run, rerun, context(op_id=OP_B))
            run.reports = (first, second)
            runs.append(run)
        fake, s3 = runs
        self.assertEqual(fake.port_calls(fake.mark), s3.port_calls(s3.mark))  # both plans and both executions
        for one, other in zip(fake.reports, s3.reports):
            self.assertEqual(report_signature(one, False), report_signature(other, False))
        self.assertEqual(records(fake, (GO, PY), (OP, OP_B)), records(s3, (GO, PY), (OP, OP_B)))
        first, second = s3.reports
        self.assertEqual((first.unit(GO).outcome, first.unit(PY).outcome), (UnitOutcome.UNRESOLVED,
                                                                             UnitOutcome.NOT_STARTED))
        self.assertEqual((second.unit(GO).outcome, second.unit(PY).outcome), (UnitOutcome.REFUSED,
                                                                               UnitOutcome.UNRESOLVED))
        groups, writes = self.reconcile(runs, REPAIR, op_id=None)
        self.assertEqual(writes, [('S3.put_if_absent', event_key(GO, OP)), ('S3.put', state_key('python3-14')),
                                  ('S3.put', state_key('python3-14-dev'))])
        self.assertEqual(self.classified(groups, GO, OP),
                         (ReconcileClass.PROMOTED_INCOMPLETE, EvidenceVerdict.CONSISTENT, ('event',)))
        self.assertEqual(self.classified(groups, PY, OP_B),
                         (ReconcileClass.COMPLETE, EvidenceVerdict.CONSISTENT,
                          ('state:python3-14', 'state:python3-14-dev')))
        groups, writes = self.reconcile(runs, REPAIR, op_id=None)
        self.assertEqual(writes, [('S3.put', state_key('go1-26')), ('S3.put', state_key('go1-26-dev'))])
        self.assertEqual(self.classified(groups, GO, OP),
                         (ReconcileClass.COMPLETE, EvidenceVerdict.CONSISTENT, ('state:go1-26', 'state:go1-26-dev')))
        self.assertEqual(self.reconcile(runs, REPAIR, op_id=None), ((), []))


if __name__ == '__main__':
    unittest.main()
