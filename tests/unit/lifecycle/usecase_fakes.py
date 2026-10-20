"""In-memory ports for the lifecycle use-case tests (CL-05B I1 and G2.1).

Every fake implements its CL-04 ``Protocol``, appends each call to one shared log
and raises an injected port error on a matching call, before or after applying the
effect (``after=True`` models a lost response). They model the port contracts only:
they prove nothing about S3, ECR or the verifier, and are not the KI-04 transplant.
"""
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from distroless_factory.lifecycle.identity import (
    BuildTag, OperationId, ProducerIdentity, ReleaseId, ReleaseRef, UnitId,
)
from distroless_factory.lifecycle.model import (
    Approval, ArtifactState, DerivedEvidence, Environment, EvidenceKind, Gate, GateResult, GateStatus,
    ImageCandidate, PromotionPolicy, Release, StableObservation, Watermark,
)
from distroless_factory.lifecycle.ports import CreateOutcome, RecordConflict, RecordIntegrityError
from distroless_factory.lifecycle.usecases import ExecutorContext, LifecyclePorts

NOW = datetime(2026, 10, 19, 12, tzinfo=timezone.utc)
PRODUCER = ProducerIdentity('factory/v1', 100, 10)
OTHER = ProducerIdentity('factory/v2', 101, 10)
GO, PY = UnitId('go1-26'), UnitId('python3-14')
DEV, HOM = Environment.DEV, Environment.HOM
OP = OperationId.parse('op-promote-r200-a1')
WRITES = ('UnitStates.write', 'ImageRegistry.write_stable', 'ImageRegistry.copy_image',
          'TerminalReceipts.create', 'TerminalReceipts.record')


def digest(number):
    return f'sha256:{number:064x}'


def release(run=100, units=(GO, PY), producer=PRODUCER):
    ref = ReleaseRef(producer, ReleaseId.parse(f'r{run}-a1'))
    tag = BuildTag('191026-1200', ref.release_id)
    offset = 0 if producer == PRODUCER else 50_000
    return Release(ref, 'a' * 40, tuple(
        ImageCandidate(name, digest(offset + run * 100 + unit.position * 2 + member), tag)
        for unit in units for member, name in enumerate(unit.unit.members)))


def context(environment=DEV, op_id=OP, passed=True):
    return ExecutorContext(environment, op_id, passed)


@dataclass
class Fault:
    method: str
    error: Exception
    when: object
    times: int
    after: bool


class World:
    """Shared state of all fakes, the call log and the injected faults."""

    def __init__(self, now=NOW):
        self.now = now
        self.calls, self.faults = [], []
        self.policy = {env: PromotionPolicy(env, True, (GO, PY), env.minimum_soak) for env in Environment}
        self.producers = (PRODUCER,)
        self.quarantine = frozenset()
        self.releases, self.approvals = {}, {}
        self.states, self.stable = {}, {}
        self.receipts, self.events = {}, {}
        self.gate_failures = {}
        self.lost_writes = set()  # write_stable returns, but stable keeps its old digest
        self.history_extra = []  # receipts history() lists although read() does not
        self.misfiled = []  # (environment, unit, record) history() lists whatever the record says
        self.stray_events = []  # (key, content) also stored: unreadable, misbound or a second record
        self.ports = LifecyclePorts(Releases(self), States(self), Receipts(self), Registry(self),
                                    Verifier(self), Clock(self), Policies(self))

    # --- arrangement -------------------------------------------------------------------------
    def publish(self, candidate, *, approved=True, age=timedelta(hours=7), environments=(DEV,)):
        self.releases[candidate.ref] = candidate
        if approved:
            for env in environments:
                self.approvals[candidate.ref, env] = Approval(candidate.ref, env, self.now - age)
        return candidate

    def current(self, candidate, environment=DEV, units=None):
        """Record ``candidate`` as promoted: state, watermark and stable agree."""
        for image in candidate.images:
            if units is None or image.artifact in {name for unit in units for name in unit.unit.members}:
                self.states[environment, image.artifact] = ArtifactState(
                    environment, image.artifact, candidate.ref, image.digest, Watermark(candidate.ref))
                self.stable[environment, image.artifact] = image.digest

    def fail(self, method, error, *, when=None, times=1, after=False):
        self.faults.append(Fault(method, error, when or (lambda *args: True), times, after))

    # --- observation -------------------------------------------------------------------------
    def names(self):
        return [call[0] for call in self.calls]

    def writes(self):
        return [call for call in self.calls if call[0] in WRITES]

    def state(self, artifact, environment=DEV):
        return self.states.get((environment, artifact))

    def written(self, artifact):
        return any(call[0] == 'ImageRegistry.write_stable' and call[2].artifact == artifact
                   for call in self.calls)

    # --- dispatch ----------------------------------------------------------------------------
    def call(self, method, *args, effect=lambda: None):
        self.calls.append((method, *args))
        fault = next((item for item in self.faults
                      if item.method == method and item.times > 0 and item.when(*args)), None)
        if fault is not None:
            fault.times -= 1
            if not fault.after:
                raise fault.error
        result = effect()
        if fault is not None:
            raise fault.error
        return result


class _Port:
    def __init__(self, world):
        self.world = world


class Releases(_Port):
    def release_ids(self, producer):
        return self.world.call('ReleaseRecords.release_ids', producer, effect=lambda: tuple(
            ref.release_id for ref in self.world.releases if ref.producer == producer))

    def release(self, ref):
        return self.world.call('ReleaseRecords.release', ref, effect=lambda: self.world.releases.get(ref))

    def approval(self, ref, environment):
        return self.world.call('ReleaseRecords.approval', ref, environment,
                               effect=lambda: self.world.approvals.get((ref, environment)))

    def v1_promotion(self, ref):
        return self.world.call('ReleaseRecords.v1_promotion', ref)


class States(_Port):
    def read(self, environment, artifact):
        return self.world.call('UnitStates.read', environment, artifact,
                               effect=lambda: self.world.states.get((environment, artifact)))

    def write(self, state):
        def effect():
            self.world.states[state.environment, state.artifact] = state
        return self.world.call('UnitStates.write', state, effect=effect)


class Receipts(_Port):
    def create(self, receipt):
        key = receipt.environment, receipt.unit, receipt.op_id

        def effect():
            existing = self.world.receipts.get(key)
            if existing is None:
                self.world.receipts[key] = receipt
                return CreateOutcome.CREATED
            if existing == receipt:
                return CreateOutcome.ALREADY_PRESENT
            raise RecordConflict('A different receipt already exists.')
        return self.world.call('TerminalReceipts.create', receipt, effect=effect)

    def read(self, environment, unit, op_id):
        return self.world.call('TerminalReceipts.read', environment, unit, op_id,
                               effect=lambda: self.world.receipts.get((environment, unit, op_id)))

    def history(self, environment, unit):
        return self.world.call('TerminalReceipts.history', environment, unit, effect=lambda: tuple(
            receipt for (env, item, _), receipt in self.world.receipts.items()
            if env is environment and item == unit) + tuple(
            receipt for receipt in self.world.history_extra
            if receipt.environment is environment and receipt.unit == unit) + tuple(
            record for env, item, record in self.world.misfiled if env is environment and item == unit))

    def record(self, evidence):
        key = evidence.environment, evidence.unit, evidence.op_id, evidence.kind

        def effect():
            existing = self.world.events.get(key)
            if existing is None:
                self.world.events[key] = evidence
                return CreateOutcome.CREATED
            if existing == evidence:
                return CreateOutcome.ALREADY_PRESENT
            raise RecordConflict('A different event already exists.')
        return self.world.call('TerminalReceipts.record', evidence, effect=effect)

    def evidence(self, environment, unit, op_id):
        """Enumerate every stored key of (environment, unit, op_id), then read and validate it."""
        def effect():
            found = {}
            for key, content in (*self.world.events.items(), *self.world.stray_events):
                if key[:3] != (environment, unit, op_id):
                    continue
                if not isinstance(key[3], EvidenceKind) or not isinstance(content, DerivedEvidence):
                    raise RecordIntegrityError(f'The event under {key} cannot be read.')
                if (content.environment, content.unit, content.op_id, content.kind) != key:
                    raise RecordIntegrityError(f'The event under {key} binds another key.')
                if key[3] in found:
                    raise RecordIntegrityError(f'Two events are stored under {key}.')
                found[key[3]] = content
            return tuple(found[kind] for kind in EvidenceKind if kind in found)
        return self.world.call('TerminalReceipts.evidence', environment, unit, op_id, effect=effect)


class Registry(_Port):
    def read_stable(self, environment, artifact):
        return self.world.call('ImageRegistry.read_stable', environment, artifact, effect=lambda: StableObservation(
            environment, artifact, self.world.stable.get((environment, artifact))))

    def copy_image(self, image, source, target):
        return self.world.call('ImageRegistry.copy_image', image, source, target)

    def write_stable(self, environment, image):
        def effect():
            if image.artifact not in self.world.lost_writes:
                self.world.stable[environment, image.artifact] = image.digest
        return self.world.call('ImageRegistry.write_stable', environment, image, effect=effect)


class Verifier(_Port):
    def verify(self, environment, producer, image):
        def effect():
            return tuple(GateResult(gate, image.artifact, image.digest, GateStatus.FAILED, detail)
                         if (detail := self.world.gate_failures.get((image.artifact, gate)))
                         else GateResult(gate, image.artifact, image.digest, GateStatus.PASSED)
                         for gate in Gate)
        return self.world.call('ArtifactVerifier.verify', environment, producer, image, effect=effect)


class Clock(_Port):
    def now(self):
        return self.world.call('Clock.now', effect=lambda: self.world.now)


class Policies(_Port):
    def promotion(self, environment):
        return self.world.call('PolicyProvider.promotion', environment,
                               effect=lambda: self.world.policy[environment])

    def accepted_producers(self):
        return self.world.call('PolicyProvider.accepted_producers', effect=lambda: self.world.producers)

    def quarantined(self):
        return self.world.call('PolicyProvider.quarantined', effect=lambda: self.world.quarantine)
