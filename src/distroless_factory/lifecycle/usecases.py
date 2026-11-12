"""Lifecycle use cases of the first CL-05B increment (I1) and the evidence read of G2.1.

``plan_promotion`` is PlanPromotion (DEV and HOM, reads only), ``execute_promotion``
is ExecutePromotion (DEV only) and ``reconcile_operation`` is ReconcileOperation
(DEV, inspect or metadata repair), as specified in
docs/engineering/contrato-casos-de-uso-cl-05.md (CL-05A). G2.1 adds the derived-evidence
read and its classification to ReconcileOperation, G2.2A the repair of a missing terminal
event and G2.2B the final states of a proven promotion, in DEV
(docs/engineering/contrato-evidencias-g2.md). Use cases only orchestrate:
they read facts through the ports, hand them to ``distroless_factory.lifecycle.rules``
and carry out the effects the rules propose. Eligibility, holds, receipts and scope come
from the rules alone.

The caller is the trusted executor (G1). It holds the destination-wide lock for the
whole call and supplies its own context. Nothing here proves that other writers are
excluded, and a green run over in-memory ports proves nothing about S3 or ECR.

Out of scope: HOM execution and copy, recovery, a persisted v2 aggregate, releasing any hold
but the eligible own holds of G2.2B, a new attempt after FAILED (P1), FAILED(HOLDS) (P2),
FAILED(GATES) or FAILED(COPY) (P3) and adopting stable content that has no state.
"""
from dataclasses import dataclass, field, replace
from datetime import datetime
from enum import StrEnum

from distroless_factory.catalog.units import canonical_units, catalog_artifacts
from distroless_factory.lifecycle import rules
from distroless_factory.lifecycle.identity import (
    OperationAction, OperationId, ProducerIdentity, ProducerOrderUndefined, ReleaseRef, UnitId,
)
from distroless_factory.lifecycle.model import (
    ArtifactState, DerivedEvidence, Eligibility, EligibilityDecision, Environment,
    EvidenceKind, GateStatus, HoldCause, Operation, OperationPhase, PromotionPolicy, Release,
    StableObservation, TerminalReceipt, TerminalStatus, UnitObservation,
)
from distroless_factory.lifecycle.ports import (
    AccessDenied, ArtifactVerifier, Clock, CreateOutcome, ImageRegistry, Indeterminate,
    PolicyProvider, PortError, ReleaseRecords, TerminalReceipts, UnitStates,
)

__all__ = (
    'LifecyclePorts', 'PlanStatus', 'Plan', 'plan_promotion',
    'ExecutorContext', 'Attempt', 'EndCause', 'UnitOutcome', 'Knowledge', 'UnitReport',
    'ExecutionReport', 'execute_promotion',
    'ReconcileMode', 'ReconcileClass', 'EvidenceVerdict', 'ReceiptState', 'ReceiptEvidence', 'UnitReconciliation',
    'OperationReconciliation', 'reconcile_operation',
)

# Bounded rereads of an indeterminate read-back; they only read, never rewrite (§5.1).
READ_BACK_ATTEMPTS = 3

_UNITS = tuple(UnitId.of(unit) for unit in canonical_units())
_UNIT_OF = {name: UnitId.of(unit) for unit in canonical_units() for name in unit.members}

# Hold causes a G2.2B finalization may remove (G2 §5.2). A closed list: a cause added later is never eligible.
_FINALIZABLE = frozenset({HoldCause.WRITE_IN_PROGRESS, HoldCause.INCOMPLETE_OPERATION})


def _typed(value, kind, what):
    if not isinstance(value, kind):
        raise TypeError(f'{what} must be a {kind.__name__}, got {value!r}.')
    return value


def _require(condition, detail):
    if not condition:
        raise ValueError(detail)


def _describe(error):
    return f'{type(error).__name__}: {error}'


def _created(outcome):
    _typed(outcome, CreateOutcome, 'create-once outcome')
    return outcome


@dataclass(frozen=True)
class LifecyclePorts:
    """The CL-04 ports one use-case call works through."""

    releases: ReleaseRecords
    states: UnitStates
    receipts: TerminalReceipts
    registry: ImageRegistry
    verifier: ArtifactVerifier
    clock: Clock
    policies: PolicyProvider

    def __post_init__(self):
        for name, kind in (('releases', ReleaseRecords), ('states', UnitStates),
                           ('receipts', TerminalReceipts), ('registry', ImageRegistry),
                           ('verifier', ArtifactVerifier), ('clock', Clock), ('policies', PolicyProvider)):
            _typed(getattr(self, name), kind, name)


def _state(ports, environment, artifact):
    """The recorded state; ``None`` is an empty state, an error never is (§3)."""
    state = ports.states.read(environment, artifact)
    if state is None:
        return ArtifactState(environment, artifact)
    _typed(state, ArtifactState, 'recorded state')
    _require(state.environment is environment and state.artifact == artifact,
             f'The state read for {artifact} in {environment} binds another record.')
    return state


def _stable(ports, environment, artifact):
    observed = _typed(ports.registry.read_stable(environment, artifact), StableObservation, 'stable observation')
    _require(observed.environment is environment and observed.artifact == artifact,
             f'The stable read for {artifact} in {environment} binds another artifact.')
    return observed


class _Reads:
    """One snapshot of states and stable tags, each artifact read once."""

    def __init__(self, ports, environment):
        self.ports, self.environment = ports, environment
        self.states, self.stable = {}, {}

    def observations(self, release):
        for artifact in (image.artifact for image in release.images):
            if artifact not in self.states:
                self.states[artifact] = _state(self.ports, self.environment, artifact)
                self.stable[artifact] = _stable(self.ports, self.environment, artifact)
        return tuple(UnitObservation(unit, self.environment,
                                     tuple(self.states[name] for name in unit.unit.members),
                                     tuple(self.stable[name] for name in unit.unit.members))
                     for unit in release.units)


# --- PlanPromotion ---------------------------------------------------------------------------

class PlanStatus(StrEnum):
    """Summary of a plan; only EXECUTABLE runs.

    EXECUTABLE: exactly one winner. AMBIGUOUS: winners of different producers, never
    broken by any order (N1). DISABLED: the policy is off and no record was read
    (LC-42). BLOCKED: no winner, and the newest release of an accepted producer is
    blocked; with ``requested``, that release is blocked or was not found.
    NOTHING_TO_DO: no winner and nothing of the kind blocked. Older releases stay
    blocked behind what stable holds, so they never decide the summary. Newest is
    ordered only within one producer; the decisions always carry every release.
    """

    EXECUTABLE = 'EXECUTABLE'
    NOTHING_TO_DO = 'NOTHING_TO_DO'
    BLOCKED = 'BLOCKED'
    DISABLED = 'DISABLED'
    AMBIGUOUS = 'AMBIGUOUS'


@dataclass(frozen=True)
class Plan:
    """A plan read without the lock. ExecutePromotion replans under the lock and compares.

    ``decisions`` are the release decisions after ``select``. When EXECUTABLE, the plan
    also carries the winning ``release``, the ``operation`` over the whole release, the
    per-unit ``units`` decisions, the ``observations`` they were made on and the validated
    receipt ``history`` of the release's units, which the rules receive at execution
    (``execution_units(previous_receipts=...)``).

    ``superseding`` is the optional hold binding of a resume, an input like ``resume``: for each
    hold the caller authorizes the plan to supersede, the unit, the operation of the hold and the
    record_sha256 declared for the FAILED receipt of that operation; ``receipt_digest`` is the
    function the caller gives to compute that value from a receipt the plan read. ``superseded``
    are the receipts of ``history`` the plan verified that way, the only holds the rules let the
    resume supersede. None is no binding, and then a resume supersedes every hold, as it always did.
    """

    status: PlanStatus
    environment: Environment
    op_id: OperationId
    now: datetime
    requested: ReleaseRef | None
    resume: bool
    decisions: tuple[EligibilityDecision, ...] = ()
    release: Release | None = None
    operation: Operation | None = None
    units: tuple[tuple[UnitId, EligibilityDecision], ...] = ()
    observations: tuple[UnitObservation, ...] = ()
    history: tuple[TerminalReceipt, ...] = ()
    superseding: tuple[tuple[UnitId, OperationId, str], ...] | None = None
    receipt_digest: object = None
    superseded: tuple[TerminalReceipt, ...] = ()

    @property
    def winners(self) -> tuple[EligibilityDecision, ...]:
        return tuple(item for item in self.decisions if item.status is Eligibility.ELIGIBLE)


def plan_promotion(ports: LifecyclePorts, environment: Environment, op_id: OperationId, *,
                   requested: ReleaseRef | None = None, resume: bool = False,
                   superseding: tuple[tuple[UnitId, OperationId, str], ...] | None = None,
                   receipt_digest=None) -> Plan:
    """PlanPromotion: read the facts, evaluate, select and summarize. Never writes.

    A port error propagates: an interrupted plan is no plan (LC-20, LC-28). Trust and
    scan are not run here; they belong to the execution, under the lock (LC-18).
    ``resume`` is a manual authorization the entry point already verified (LC-41).
    ``superseding`` binds the resume to the holds it may supersede (see ``Plan``); with it,
    ``receipt_digest`` is required. No entry point passes the binding yet.
    """
    _typed(ports, LifecyclePorts, 'ports')
    _typed(environment, Environment, 'environment')
    _typed(op_id, OperationId, 'operation id')
    _require(op_id.action is OperationAction.PROMOTE, 'A promotion plan needs a promote operation id.')
    if requested is not None:
        _typed(requested, ReleaseRef, 'requested release')
    _require(type(resume) is bool, 'resume must be a boolean.')
    return _plan(ports, environment, op_id, requested, resume, superseding, receipt_digest)


def _plan(ports, environment, op_id, requested, resume, superseding=None, receipt_digest=None):
    if superseding is None:
        _require(receipt_digest is None, 'A receipt digest function comes only with a hold binding.')
    else:
        # Refused before any read: the binding needs resume, names each (unit, operation) once and
        # declares a whole SHA-256 for it. No wildcard exists: an empty binding supersedes nothing.
        _require(resume is True, 'A hold binding requires resume.')
        _require(isinstance(superseding, tuple), 'A hold binding is a tuple of (unit, operation, record_sha256).')
        named = set()
        for item in superseding:
            _require(isinstance(item, tuple) and len(item) == 3,
                     'A hold binding names a unit, the operation of the hold and the record_sha256 of its receipt.')
            _typed(item[0], UnitId, 'bound unit')
            _typed(item[1], OperationId, 'bound operation')
            _require(isinstance(item[2], str) and len(item[2]) == 64 and not set(item[2]) - set('0123456789abcdef'),
                     'The record_sha256 of a hold binding is 64 lowercase hexadecimal digits.')
            _require(item[:2] not in named, 'A hold binding names an operation twice for one unit.')
            named.add(item[:2])
        _require(callable(receipt_digest), 'A hold binding needs the function that gives the record_sha256.')
    now = ports.clock.now()
    policy = _typed(ports.policies.promotion(environment), PromotionPolicy, 'policy')
    _require(policy.environment is environment, 'The policy belongs to another environment.')
    plan = Plan(PlanStatus.DISABLED, environment, op_id, now, requested, resume, superseding=superseding,
                receipt_digest=receipt_digest)
    if not policy.enabled:
        return plan
    producers = ports.policies.accepted_producers()
    quarantined = ports.policies.quarantined()
    reads, facts, decisions = _Reads(ports, environment), {}, []
    for producer in producers:
        _typed(producer, ProducerIdentity, 'accepted producer')
        for release_id in ports.releases.release_ids(producer):
            ref = ReleaseRef(producer, release_id)
            release = ports.releases.release(ref)
            _require(release is not None, f'Listed release {ref} has no record.')
            _typed(release, Release, 'release record')
            _require(release.ref == ref, f'The record listed as {ref} is another release.')
            approval = ports.releases.approval(ref, environment)
            observations = reads.observations(release)
            facts[ref] = release, approval, observations
            decisions.append(rules.evaluate(release, approval, observations, policy, producers, quarantined,
                                            now, requested=requested, resume=resume))
    selected = rules.select(tuple(decisions))
    plan = replace(plan, decisions=selected)
    if len(plan.winners) > 1:
        return replace(plan, status=PlanStatus.AMBIGUOUS)
    if plan.winners:
        release, approval, observations = facts[plan.winners[0].release]
        history = _receipt_history(ports, environment, release)
        bound = {}
        if superseding is not None:
            # The winner was found as a resume always finds it, every hold ignored. With the binding the
            # release is judged again on the same facts and the history just read: a hold is superseded
            # only if its (unit, operation) is bound and the receipt of that operation, in this history,
            # is a FAILED one whose record_sha256 is the declared one. No read is added.
            verified = tuple(receipt for unit, operation, declared in superseding for receipt in history
                             if (receipt.unit, receipt.op_id) == (unit, operation)
                             and receipt.status is TerminalStatus.FAILED and receipt_digest(receipt) == declared)
            bound = {'superseded': tuple((receipt.unit, receipt.op_id, receipt.release) for receipt in verified)}
            again = rules.evaluate(release, approval, observations, policy, producers, quarantined, now,
                                   requested=requested, resume=resume, **bound)
            selected = tuple(again if item.release == release.ref else item for item in selected)
            plan = replace(plan, decisions=selected, superseded=verified)
    if plan.winners:
        units = rules.evaluate_units(release, approval, observations, policy, producers, quarantined, now,
                                     requested=requested, resume=resume, **bound)
        return replace(plan, status=PlanStatus.EXECUTABLE, release=release,
                       operation=Operation(op_id, environment, release.ref, release.units),
                       units=units, observations=observations, history=history)
    if requested is not None:
        considered = [item for item in selected if item.release == requested]
    else:
        newest = {}
        for item in selected:
            known = newest.get(item.release.producer)
            if known is None or known.release.precedes(item.release):
                newest[item.release.producer] = item
        considered = list(newest.values())
    blocked = (requested is not None and not considered) or any(
        item.status is Eligibility.BLOCKED for item in considered)
    return replace(plan, status=PlanStatus.BLOCKED if blocked else PlanStatus.NOTHING_TO_DO)


def _receipt_history(ports, environment, release):
    """Receipts of every unit of ``release`` (§3), validated before the rules use them.

    A port error propagates and an invalid listing aborts: no executable plan rests on
    a history that could not be read, names another unit or environment, or holds two
    different receipts under one create-once key.
    """
    found, keys = [], {}
    for unit in release.units:
        listed = ports.receipts.history(environment, unit)
        _require(isinstance(listed, tuple), f'The receipt history of {unit} is not a tuple.')
        for receipt in listed:
            _require(isinstance(receipt, TerminalReceipt) and receipt.environment is environment
                     and receipt.unit == unit, f'The receipt history of {unit} in {environment} lists another record.')
            _require(keys.setdefault((receipt.unit, receipt.op_id), receipt) == receipt,
                     f'The receipt history of {unit} holds two different receipts for {receipt.op_id}.')
            found.append(receipt)
    return tuple(found)


# --- ExecutePromotion ------------------------------------------------------------------------

@dataclass(frozen=True)
class ExecutorContext:
    """What the trusted executor supplies (G1): checked for coherence, never proof of exclusion.

    ``op_id`` derives from the executor's own run and attempt. ``global_gates_passed``
    is the confirmed outcome of the release-wide checks of the environment adapters
    (V1 ``validate_destination``); anything but a boolean ends the attempt.
    """

    environment: Environment
    op_id: OperationId
    global_gates_passed: bool | None


class Attempt(StrEnum):
    """CONCLUDED: every admitted unit reached its end. ENDED: stopped by a cause.

    The end of an attempt says nothing about its effects; see each ``UnitReport``.
    """

    CONCLUDED = 'CONCLUDED'
    ENDED = 'ENDED'


class EndCause(StrEnum):
    """Why an attempt ended. Before GATES none of them leaves an effect.

    OPERATION_INCOMPLETE: the op_id already has holds or receipts of the same frozen
    identity (op_id, environment, release.ref, release.units): legitimate but
    interrupted. OPERATION_REUSED: they attest another identity. Both go to
    reconciliation; the promotion path never resumes in the same invocation (N4).
    """

    INVALID_CONTEXT = 'INVALID_CONTEXT'
    OPERATION_INCOMPLETE = 'OPERATION_INCOMPLETE'
    OPERATION_REUSED = 'OPERATION_REUSED'
    STALE_PLAN = 'STALE_PLAN'
    PORT_ERROR = 'PORT_ERROR'
    INVALID_RECORD = 'INVALID_RECORD'


class UnitOutcome(StrEnum):
    """PROMOTED and FAILED name a confirmed terminal receipt. REFUSED: not admitted by the
    rules, nothing written. NOT_STARTED: never reached. UNRESOLVED: admitted, without a
    confirmed outcome; holds and the report tell what is known."""

    PROMOTED = 'PROMOTED'
    FAILED = 'FAILED'
    REFUSED = 'REFUSED'
    NOT_STARTED = 'NOT_STARTED'
    UNRESOLVED = 'UNRESOLVED'


class Knowledge(StrEnum):
    """What is known about a unit's effects: none issued, all confirmed, or some unknown."""

    NONE = 'NONE'
    CONFIRMED = 'CONFIRMED'
    UNKNOWN = 'UNKNOWN'


@dataclass(frozen=True)
class UnitReport:
    """Result of one unit. ``confirmed`` and ``unknown`` list effects as ``kind:artifact``
    (``hold``, ``stable``, ``state``) or ``receipt`` and ``event``. A ``stable`` effect is
    confirmed only by a read-back equal to the candidate, never by the write returning.
    ``conservative-hold`` marks the protection of §5.1. ``holds`` is the last confirmed
    state of each held member; an unknown write after it may have replaced it with another
    hold, and the report never claims which."""

    unit: UnitId
    outcome: UnitOutcome
    phase: OperationPhase | None = None
    reasons: tuple[str, ...] = ()
    receipt: TerminalReceipt | None = None
    confirmed: tuple[str, ...] = ()
    unknown: tuple[str, ...] = ()
    holds: tuple[ArtifactState, ...] = ()

    @property
    def effects(self) -> Knowledge:
        if self.unknown:
            return Knowledge.UNKNOWN
        return Knowledge.CONFIRMED if self.confirmed else Knowledge.NONE


@dataclass(frozen=True)
class ExecutionReport:
    """What one ExecutePromotion call did. ``aggregate_ready`` is computed only from the
    receipts this call confirmed, and is never persisted (G3)."""

    attempt: Attempt
    cause: EndCause | None
    detail: str
    plan: Plan
    replan: Plan | None
    units: tuple[UnitReport, ...]
    aggregate_ready: bool

    @property
    def promoted(self) -> tuple[UnitId, ...]:
        """The health view: confirmed PROMOTED units only (LC-29)."""
        return tuple(item.unit for item in self.units if item.outcome is UnitOutcome.PROMOTED)

    def unit(self, unit: UnitId) -> UnitReport:
        return next(item for item in self.units if item.unit == unit)


def _context_problem(context, environment, op_id=None):
    if not isinstance(context, ExecutorContext):
        return 'The executor context is missing.'
    if context.environment is not environment:
        return 'The executor environment does not match.'
    if not isinstance(context.op_id, OperationId) or (op_id is not None and context.op_id != op_id):
        return 'The executor operation does not match the plan.'
    if type(context.global_gates_passed) is not bool:
        return 'The global gate outcome is missing or not boolean.'
    return None


def _operation_use(ports, operation):
    """Holds or receipts already bound to the op_id, classified by frozen identity (N4).

    The environment is part of the frozen identity, so every supported environment is
    read; a read that does not conclude raises and never authorizes the execution. This
    detects a binding that already exists. It is no atomic reservation of the op_id and
    no proof against concurrent writers (G1).
    """
    environment, op_id = operation.environment, operation.op_id
    holds = [state for env in Environment for state in (_state(ports, env, name) for name in catalog_artifacts())
             if state.held and state.hold.operation == op_id]
    receipts = [_typed(receipt, TerminalReceipt, 'receipt') for env in Environment for receipt in
                (ports.receipts.read(env, unit, op_id) for unit in _UNITS) if receipt is not None]
    if not holds and not receipts:
        return None
    found = f'{len(holds)} hold(s) and {len(receipts)} receipt(s) already carry {op_id}'
    same = (all(state.environment is environment and state.hold.pending == operation.release
                and _UNIT_OF[state.artifact] in operation.units for state in holds)
            and all((receipt.op_id, receipt.environment, receipt.release) == (op_id, environment, operation.release)
                    and receipt.unit in operation.units for receipt in receipts))
    if same:
        return EndCause.OPERATION_INCOMPLETE, f'{found} for the same frozen identity; reconcile, never resume.'
    return EndCause.OPERATION_REUSED, f'{found} for another (op_id, environment, release, units).'


def _plan_difference(plan, replan):
    """What differs in winner, units, decisions or reasons; empty when identical (N3)."""
    if replan.status is not PlanStatus.EXECUTABLE:
        return f'The replan under the lock is {replan.status}.'
    if replan.release != plan.release:
        return f'The winner changed to {replan.release.ref}.'
    if replan.operation != plan.operation:
        return 'The operation units changed.'
    if replan.units != plan.units:
        return 'A unit decision or its reasons changed.'
    if set(replan.decisions) != set(plan.decisions):
        return 'A release decision or its reasons changed.'
    if plan.superseding is not None:
        # A bound resume also rests on the receipts it read and on the holds it supersedes: both must be
        # the same under the lock. This covers the two reads only; after the replan nothing fences a writer.
        def held(item):
            return [(state.artifact, state.hold.cause, state.hold.operation, state.hold.pending)
                    for (_, decision), observation in zip(item.units, item.observations)
                    if decision.status is Eligibility.ELIGIBLE for state in observation.states if state.held]
        if set(replan.history) != set(plan.history):
            return 'The receipt history of the units changed.'
        if held(replan) != held(plan):
            return 'A hold the resume supersedes changed.'
    return ''


def execute_promotion(ports: LifecyclePorts, plan: Plan, context: ExecutorContext | None) -> ExecutionReport:
    """ExecutePromotion in DEV, inside the executor's destination lock (§4).

    Before any effect: the executor context, an op_id already used, and the replan,
    which must be identical to ``plan``. Then GATES for every member, the rules'
    ``execution_units`` and, unit after unit in canonical order: holds, stable
    writes, read-back, terminal receipt, derived event, final states. A proven local
    failure isolates its unit; a port error ends the attempt, and no other unit starts.
    """
    _typed(ports, LifecyclePorts, 'ports')
    _typed(plan, Plan, 'plan')
    _require(plan.status is PlanStatus.EXECUTABLE, 'Only an EXECUTABLE plan can be executed.')
    _require(plan.environment is Environment.DEV, 'HOM execution is outside the first increment (CL-05A §8).')
    _require(plan.operation == Operation(plan.op_id, plan.environment, plan.release.ref, plan.release.units),
             'The plan operation must declare the entire release.')
    run = _Execution(ports, plan)
    problem = _context_problem(context, plan.environment, plan.op_id)
    if problem is not None:
        return run.report(EndCause.INVALID_CONTEXT, problem)
    try:
        used = _operation_use(ports, plan.operation)
        if used is not None:
            return run.report(*used)
        run.replan = _plan(ports, plan.environment, plan.op_id, plan.requested, plan.resume, plan.superseding,
                           plan.receipt_digest)
        difference = _plan_difference(plan, run.replan)
        if difference:
            return run.report(EndCause.STALE_PLAN, difference)
        allowed = run.gates(context.global_gates_passed)
    except PortError as error:
        return run.report(EndCause.PORT_ERROR, _describe(error))
    except ValueError as error:
        return run.report(EndCause.INVALID_RECORD, str(error))
    for unit, observation in zip(run.release.units, run.replan.observations):
        if unit in allowed:
            ended = run.promote(unit, observation)
            if ended is not None:
                return run.report(*ended)
    return run.report()


class _Track:
    """Effects of one unit and the last state confirmed for each member."""

    def __init__(self, unit, states):
        self.unit = unit
        self.states = {state.artifact: state for state in states}
        self.confirmed, self.unknown = [], []

    def issue(self, label):
        if label not in self.unknown:
            self.unknown.append(label)

    def confirm(self, label):
        if label in self.unknown:
            self.unknown.remove(label)
        self.confirmed.append(label)

    def write(self, ports, state, label=None):
        label = label or f'{"hold" if state.held else "state"}:{state.artifact}'
        self.issue(label)
        ports.states.write(state)
        self.confirm(label)
        self.states[state.artifact] = state

    def current(self):
        return tuple(self.states[name] for name in self.unit.unit.members)

    def report(self, outcome, phase=None, reasons=(), receipt=None):
        return UnitReport(self.unit, outcome, phase, tuple(reasons), receipt, tuple(self.confirmed),
                          tuple(self.unknown), tuple(state for state in self.current() if state.held))


class _Execution:
    def __init__(self, ports, plan):
        self.ports, self.plan = ports, plan
        self.environment, self.release, self.operation = plan.environment, plan.release, plan.operation
        self.replan = None
        self.reports, self.final = {}, {}

    def report(self, cause=None, detail=''):
        units = tuple(self.reports.get(unit, UnitReport(unit, UnitOutcome.NOT_STARTED))
                      for unit in self.release.units)
        return ExecutionReport(Attempt.CONCLUDED if cause is None else Attempt.ENDED, cause, detail,
                               self.plan, self.replan, units, self.aggregate())

    def aggregate(self):
        if set(self.final) != set(self.release.units):
            return False
        receipts, events, observations = zip(*(self.final[unit] for unit in self.release.units))
        return rules.aggregate_ready(self.release, self.environment, receipts, observations, events)

    def gates(self, global_gates_passed):
        """Phase 1: every gate of every member, then the rules choose the executable units."""
        release, environment = self.release, self.environment
        previous = self.replan.history
        results = []
        for image in release.images:
            found = self.ports.verifier.verify(environment, release.ref.producer, image)
            _require(isinstance(found, tuple), 'Gate results must be a tuple.')
            results.extend(found)
        allowed = rules.execution_units(self.operation, release, self.replan.units, tuple(results),
                                        global_gates_passed=global_gates_passed, previous_receipts=previous)
        for unit, decision in self.replan.units:
            if unit not in allowed:
                self.reports[unit] = UnitReport(unit, UnitOutcome.REFUSED, OperationPhase.GATES,
                                                self.refusal(unit, decision, results, previous, global_gates_passed))
        return allowed

    def refusal(self, unit, decision, results, previous, global_gates_passed):
        """Why ``execution_units`` left a unit out, for the report; the rules decided."""
        reasons = []
        if not global_gates_passed:
            reasons.append('Global gates failed (A2-13).')
        if decision.status is not Eligibility.ELIGIBLE:
            reasons.append(' '.join((decision.status.value, *(reason.value for reason in decision.reasons))))
        reasons.extend(f'{item.gate.value} {item.artifact}: {item.detail}' for item in results
                       if item.status is GateStatus.FAILED and item.artifact in unit.unit.members)
        if any(item.unit == unit and item.release == self.release.ref and item.status is TerminalStatus.FAILED
               for item in previous):
            reasons.append('FAILED earlier for this release and environment (D-FAILED baseline).')
        return tuple(reasons) or ('Not admitted by execution_units.',)

    def read_back(self, unit):
        observed = []
        for name in unit.unit.members:
            for attempt in range(READ_BACK_ATTEMPTS):
                try:
                    observed.append(_stable(self.ports, self.environment, name))
                    break
                except Indeterminate:
                    if attempt == READ_BACK_ATTEMPTS - 1:
                        raise
        return tuple(observed)

    def promote(self, unit, observation):
        """Phases 2 to 7 of one admitted unit. Returns the end of the attempt, or None."""
        track = _Track(unit, observation.states)
        try:
            return self._promote(track, observation)
        except ValueError as error:
            self.reports[unit] = track.report(UnitOutcome.UNRESOLVED, reasons=(str(error),))
            return EndCause.INVALID_RECORD, str(error)

    def _promote(self, track, observation):
        ports, environment, operation, release = self.ports, self.environment, self.operation, self.release
        unit = track.unit
        phase = rules.next_phase(operation, OperationPhase.GATES, release=release, confirmed=True)
        try:
            for state in rules.holds_for(operation, observation, release=release):
                track.write(ports, state)
        except PortError as error:
            # A2-05: no registry write happened; no receipt in I1 (P2 baseline).
            return self.unresolved(track, phase, error)
        phase = rules.next_phase(operation, phase, release=release, confirmed=True)
        write_error = None
        for name in unit.unit.members:
            track.issue(f'stable:{name}')
            try:
                ports.registry.write_stable(environment, release.image(name))
            except PortError as error:
                write_error = error
                break
        if write_error is None:
            phase = rules.next_phase(operation, phase, release=release, confirmed=True)
        # A failed write retains REGISTRY_WRITE; read-back still runs, to learn what stable holds.
        try:
            read_back = self.read_back(unit)
        except PortError as error:
            return self.unresolved(track, phase, write_error, error)
        for item in read_back:
            label = f'stable:{item.artifact}'
            if item.digest == release.image(item.artifact).digest:
                track.confirm(label)
            elif label in track.unknown:
                track.unknown.remove(label)
        now = ports.clock.now()
        if all(item.digest == release.image(item.artifact).digest for item in read_back):
            def propose(existing=None):
                return rules.receipt_from_read_back(operation, release, unit, read_back, now, existing=existing)
        else:
            failed_phase = phase
            detail = ('Read-back did not confirm the candidate: '
                      + ', '.join(f'{item.artifact}={item.digest}' for item in read_back)
                      + (f' after {_describe(write_error)}' if write_error else '') + '.')

            def propose(existing=None):
                return rules.receipt_for_failure(operation, release, unit, failed_phase, detail, now,
                                                 existing=existing)
        stable = UnitObservation(unit, environment, observation.states, read_back)
        receipt, error = self.receipt(track, propose)
        stop = write_error or error
        if receipt is None:
            protection = self.conservative(track, stable, propose().detail) \
                if propose().status is TerminalStatus.FAILED else []
            return self.unresolved(track, OperationPhase.RECEIPT, write_error, error, *protection)
        if receipt.status is TerminalStatus.FAILED:
            # A proven local failure lets the release go on only once its protection is confirmed.
            errors = [item for item in (write_error, error, *self.conservative(track, stable, receipt.detail))
                      if item is not None]
            self.reports[unit] = track.report(UnitOutcome.FAILED, receipt.failed_phase,
                                              (receipt.detail, *map(_describe, errors)), receipt)
            return (EndCause.PORT_ERROR, '; '.join(map(_describe, errors))) if errors else None
        if stop is not None:
            # The authority exists; event and final states were not written, so the holds stay.
            self.reports[unit] = track.report(UnitOutcome.PROMOTED, OperationPhase.EVIDENCE, (
                f'Holds kept after {_describe(stop)}: no event or final state was written, and '
                'reconciliation does not release them without G2.',), receipt)
            return EndCause.PORT_ERROR, _describe(stop)
        event = DerivedEvidence(receipt.evidence, unit, operation.op_id, environment, release.ref,
                                receipt.completed_at)
        try:
            track.issue('event')
            _created(ports.receipts.record(event))
            track.confirm('event')
            final = rules.states_after_success(operation, release,
                                               UnitObservation(unit, environment, track.current(), read_back),
                                               receipt=receipt, evidence=(event,))
            for state in final:
                track.write(ports, state)
        except PortError as error:
            # LC-34: the receipt stays PROMOTED; the pair is held again.
            protection = self.conservative(track, stable, 'Metadata after the stable write is incomplete.')
            return self.unresolved(track, OperationPhase.EVIDENCE, error, *protection, receipt=receipt)
        self.final[unit] = receipt, event, UnitObservation(unit, environment, final, read_back)
        self.reports[unit] = track.report(UnitOutcome.PROMOTED, receipt=receipt)
        return None

    def receipt(self, track, propose):
        """Phase 5: read, then create once. Returns (confirmed receipt or None, port error or None)."""
        ports, proposed = self.ports, propose()
        key = proposed.environment, proposed.unit, proposed.op_id
        try:
            existing = ports.receipts.read(*key)
        except PortError as error:
            return None, error
        if existing is not None:
            return self.identical(track, propose, existing), None
        track.issue('receipt')
        try:
            _created(ports.receipts.create(proposed))
        except (Indeterminate, AccessDenied) as error:
            # A2-08 and A2-09: reread; create the same object again only on confirmed absence.
            try:
                again = ports.receipts.read(*key)
                if again is None:
                    _created(ports.receipts.create(proposed))
                    track.confirm('receipt')
                    return proposed, error
            except PortError:
                return None, error
            return self.identical(track, propose, again), error
        except PortError as error:
            return None, error
        track.confirm('receipt')
        return proposed, None

    def identical(self, track, propose, existing):
        """Only an identical receipt confirms; anything else leaves the existing one in force."""
        _typed(existing, TerminalReceipt, 'receipt')
        propose(existing=existing)
        if existing != propose():
            raise ValueError('A different terminal receipt already exists for this unit and operation.')
        track.confirm('receipt')
        return existing

    def conservative(self, track, observation, detail):
        """Conservative holds (§5.1): one attempt per member, never repeated; returns the errors.

        An error is a port error of the attempt: reported, never suppressed, and no further
        unit starts. A hold that did not confirm may or may not be persisted.
        """
        observation = UnitObservation(track.unit, self.environment, track.current(), observation.stable)
        errors = []
        for state in rules.states_after_failure(self.operation, observation, detail, release=self.release):
            try:
                track.write(self.ports, state, f'conservative-hold:{state.artifact}')
            except PortError as error:
                errors.append(error)
        return errors

    def unresolved(self, track, phase, *errors, receipt=None):
        reasons = tuple(_describe(error) for error in errors if error is not None)
        self.reports[track.unit] = track.report(UnitOutcome.UNRESOLVED, phase, reasons, receipt)
        return EndCause.PORT_ERROR, '; '.join(reasons)


# --- ReconcileOperation ----------------------------------------------------------------------

class ReconcileMode(StrEnum):
    """INSPECT (default) only reads and classifies. REPAIR may also write the conservative
    hold that a FAILED receipt of the operation itself calls for, since G2.2A the
    deterministic terminal event that a PROMOTED receipt is missing (G2 §5.1) and, since
    G2.2B, the final states of the members still held by the operation with an eligible
    cause (G2 §5.2), and nothing else.

    REPAIR removes no other hold. The FAILED re-hold runs only after the unit's evidence
    read concluded as CONSISTENT or ABSENT, the event write only after one concluded as
    ABSENT with every G2 §5.1 precondition met, and the final states only after one
    concluded as CONSISTENT on entry, never in the call that writes the unit's event. A
    unit refused on facts read validly stops nothing else. A port error or a broken read
    contract on the way to the repair of a PROMOTED unit, or a write that its read does
    not confirm cleanly, stops every later repair write of the call, the FAILED re-hold
    included (G2 §5.1 and §5.2).
    """

    INSPECT = 'inspect'
    REPAIR = 'repair'


class ReconcileClass(StrEnum):
    """Classes of (operation, unit), CL-05A §5.3 and G2 §4.4. COMPLETE (G2.1) needs the
    PROMOTED receipt, final states, a confirming stable, no watermark past the release and
    the consistent derived event. PROMOTED_UNVERIFIED has the receipt, final states and
    stable, with the event absent or a watermark past the release. Every class qualifies
    one observation, never a new terminal authority."""

    COMPLETE = 'COMPLETE'
    PROMOTED_UNVERIFIED = 'PROMOTED_UNVERIFIED'
    PROMOTED_INCOMPLETE = 'PROMOTED_INCOMPLETE'
    FAILED = 'FAILED'
    INCOMPLETE = 'INCOMPLETE'
    NOT_STARTED = 'NOT_STARTED'
    INDETERMINATE = 'INDETERMINATE'
    CONFLICT = 'CONFLICT'
    V1_HOLD = 'V1_HOLD'


class EvidenceVerdict(StrEnum):
    """What the derived evidence of one (operation, unit) says about its receipt (G2 §4.1).

    Only a read that concluded has a verdict; ``None`` in a report means it could not be
    established. Events never decide an outcome: a verdict only qualifies the class.
    """

    CONSISTENT = 'CONSISTENT'
    ABSENT = 'ABSENT'
    CONTRADICTORY = 'CONTRADICTORY'


class ReceiptState(StrEnum):
    """What one reconciliation established about the terminal receipt of one (operation, unit).

    READ: the receipt read found a record; the history lists it and only it for the operation; it
    binds the key it was read under, the release of the operation and, when PROMOTED, the member
    digests of that release; and the derived evidence last read for the unit does not contradict
    it. Only READ carries the record.
    ABSENT: the receipt read concluded and found no record, every read made for the unit concluded,
    and none contradicts the absence. The reason says which reads back it.
    UNREADABLE: a read did not conclude, or the port answered it against its own contract, before
    the receipt was validated (the receipt, a state of the unit, the release record, the history or
    the derived evidence, the confirmation read of an event repair included), whatever the receipt
    read itself gave.
    DIVERGENT: a record was read, but the reconciliation did not bind it to this operation and
    release: it binds another unit, operation, environment or release, or other member digests; the
    history does not match the receipt read; the holds and receipts of the operation name different
    releases; the release record is missing or another; the unit is outside the release; or the
    operation is a recovery one, outside the first increment.
    CONTRADICTORY: the derived evidence, read validly, contradicts the receipt or its absence.

    No state is assumed: each one comes from a read that concluded or names the read that did not.
    """

    READ = 'READ'
    ABSENT = 'ABSENT'
    UNREADABLE = 'UNREADABLE'
    DIVERGENT = 'DIVERGENT'
    CONTRADICTORY = 'CONTRADICTORY'


@dataclass(frozen=True)
class ReceiptEvidence:
    """The receipt evidence of one (operation, unit), from the reads the reconciliation already makes.

    ``receipt`` is the record the port returned and exists only with READ. Every other state says
    why in ``detail`` and carries no record, so no digest is ever derived from a record that was
    not validated.
    """

    state: ReceiptState
    detail: str = ''
    receipt: TerminalReceipt | None = None

    def __post_init__(self):
        _typed(self.state, ReceiptState, 'receipt state')
        read = self.state is ReceiptState.READ
        _require(read == isinstance(self.receipt, TerminalReceipt) and (read or self.receipt is None),
                 'Only a READ receipt evidence carries the receipt, and it always carries it.')
        _require(isinstance(self.detail, str) and (self.detail == '' if read else self.detail.strip() != ''),
                 'A receipt evidence says why exactly when it is not READ.')


@dataclass(frozen=True)
class UnitReconciliation:
    """``repaired`` lists confirmed writes; ``unconfirmed`` the writes whose effect is unknown,
    as ``hold:<artifact>``, ``event`` or, in G2.2B, ``state:<artifact>``. A state write is in
    ``repaired`` only when a later read shows its final state, and in ``unconfirmed`` when that
    read shows another state or does not conclude; a member not attempted is in neither.
    ``evidence`` is the verdict of the last concluded evidence read, or ``None`` when none was
    established. ``receipt`` is what the reconciliation established about the terminal receipt,
    ``None`` only in the group without an operation, where there is no receipt key to read; it
    takes no part in the equality of the object, so a reconciliation compares as it did before."""

    unit: UnitId
    classification: ReconcileClass
    detail: str = ''
    repaired: tuple[str, ...] = ()
    unconfirmed: tuple[str, ...] = ()
    evidence: EvidenceVerdict | None = None
    receipt: ReceiptEvidence | None = field(default=None, compare=False)


@dataclass(frozen=True)
class OperationReconciliation:
    """One operation; ``op_id`` None groups V1 holds and states that could not be read."""

    op_id: OperationId | None
    release: ReleaseRef | None
    units: tuple[UnitReconciliation, ...]

    def unit(self, unit: UnitId) -> UnitReconciliation:
        return next(item for item in self.units if item.unit == unit)


def _unreadable(unit, error, evidence=None, note=''):
    """A read that did not conclude; a verdict already established for the unit stays (G2 §4.1)."""
    if isinstance(error, (Indeterminate, AccessDenied)):
        return UnitReconciliation(unit, ReconcileClass.INDETERMINATE, f'{_describe(error)}; repeat later.{note}',
                                  evidence=evidence)
    return UnitReconciliation(unit, ReconcileClass.CONFLICT, f'{_describe(error)}; stop.{note}', evidence=evidence)


# What backs an ABSENT receipt evidence: always the receipt read, and whatever else the path of the unit read.
_NO_RECEIPT = 'The receipt read found no receipt'
_ABSENT = f'{_NO_RECEIPT}, the history lists none for the operation, and no terminal event exists.'
_ABSENT_UNBOUND = f'{_NO_RECEIPT}, and no terminal event exists; the history of the unit was not read.'
_ABSENT_STOPPED = f'{_NO_RECEIPT}; the history and the evidence of the unit were not read.'


def _witnessed(result, state, detail='', receipt=None):
    """The same unit reconciliation with what it established about the receipt. Nothing else changes."""
    return replace(result, receipt=ReceiptEvidence(state, detail, receipt))


def _kind(error):
    """The class of a port error, for a receipt reason. The message of the port stays where the
    reconciliation already reports it, the detail of the unit: the receipt evidence repeats none of it."""
    return type(error).__name__


def _unread(receipt, error):
    """Why the receipt evidence is UNREADABLE when a unit stops on its first reads."""
    if error is receipt:
        return f'The receipt read raised {_kind(error)}.'
    return f'A state read raised {_kind(error)}; the receipt was not validated.'


def reconcile_operation(ports: LifecyclePorts, environment: Environment, *, op_id: OperationId | None = None,
                        mode: ReconcileMode = ReconcileMode.INSPECT,
                        context: ExecutorContext | None = None) -> tuple[OperationReconciliation, ...]:
    """ReconcileOperation in DEV: classify each (operation, unit), reading its derived
    evidence (G2.1). In REPAIR mode, write only the conservative hold of a FAILED receipt
    of the operation, the missing deterministic event of a PROMOTED one (G2.2A) and the
    final states of its members still held with an eligible cause (G2.2B). Never writes
    stable, creates or changes a receipt, or releases any other hold.

    Without ``op_id`` the operations are discovered from ``Hold.operation`` on the 18
    artifacts. REPAIR needs the same executor context as ExecutePromotion.
    """
    _typed(ports, LifecyclePorts, 'ports')
    _typed(environment, Environment, 'environment')
    _require(environment is Environment.DEV, 'The first increment reconciles DEV only.')
    _typed(mode, ReconcileMode, 'mode')
    if mode is ReconcileMode.REPAIR:
        problem = _context_problem(context, environment)
        _require(problem is None, f'Repair requires the executor context: {problem}')
    if op_id is not None:
        _typed(op_id, OperationId, 'operation id')
        _require(op_id.action is OperationAction.PROMOTE, 'Recovery reconciliation is deferred (CL-05A §8).')
    scan = {}
    for name in catalog_artifacts():
        try:
            scan[name] = _state(ports, environment, name)
        except PortError as error:
            scan[name] = error
    results = []
    if op_id is None:
        loose = []
        for unit in _UNITS:
            found = [scan[name] for name in unit.unit.members]
            errors = [item for item in found if isinstance(item, PortError)]
            if errors:
                loose.append(_unreadable(unit, errors[0]))
            elif any(state.held and state.hold.operation is None for state in found):
                loose.append(UnitReconciliation(unit, ReconcileClass.V1_HOLD, 'Hold written by V1; outside v2.'))
        if loose:
            results.append(OperationReconciliation(None, None, tuple(loose)))
        operations = sorted({state.hold.operation for state in scan.values()
                             if isinstance(state, ArtifactState) and state.held and state.hold.operation is not None},
                            key=str)
    else:
        operations = [op_id]
    halt = _Halt()
    for operation in operations:
        results.append(_Reconciliation(ports, environment, operation, scan, mode, halt).run())
    return tuple(results)


class _Halt:
    """Shared by the operations of one call: why its repair writes stopped, or ''. Only REPAIR
    reads it; once set, later units are still read and classified, and none is repaired (G2 §5.1)."""

    def __init__(self):
        self.reason = ''

    def stop(self, reason):
        self.reason = self.reason or reason


def _repairable(receipt):
    """Whether a unit may be on the way to the event repair of G2 §5.1 or the finalization of §5.2:
    its receipt is PROMOTED, or could not be read. Read errors of any other unit keep the I1 scope
    and stop nothing."""
    return isinstance(receipt, PortError) or (
        isinstance(receipt, TerminalReceipt) and receipt.status is TerminalStatus.PROMOTED)


class _Reconciliation:
    def __init__(self, ports, environment, op_id, scan, mode, halt):
        self.ports, self.environment, self.op_id, self.scan, self.mode = ports, environment, op_id, scan, mode
        self.halt = halt

    def run(self):
        receipts = {}
        for unit in _UNITS:
            try:
                found = self.ports.receipts.read(self.environment, unit, self.op_id)
                receipts[unit] = None if found is None else _typed(found, TerminalReceipt, 'receipt')
            except PortError as error:
                receipts[unit] = error
        held = {name: state for name, state in self.scan.items()
                if isinstance(state, ArtifactState) and state.held and state.hold.operation == self.op_id}
        refs = {state.hold.pending for state in held.values()} | {
            receipt.release for receipt in receipts.values() if isinstance(receipt, TerminalReceipt)}
        touched = sorted({_UNIT_OF[name] for name in held} | {
            unit for unit, receipt in receipts.items() if isinstance(receipt, TerminalReceipt)},
            key=lambda unit: unit.position)
        if self.op_id.action is not OperationAction.PROMOTE:
            return self.witness(self.conflict(None, touched, 'Recovery operations are outside the first increment.'),
                                receipts)
        if not refs:
            return OperationReconciliation(self.op_id, None, tuple(self.untouched(unit, receipts[unit])
                                                                  for unit in _UNITS))
        if len(refs) > 1 or None in refs:
            return self.witness(self.conflict(None, touched, 'Holds and receipts of the operation name different '
                                                             'releases.'), receipts)
        ref = refs.pop()
        repairable = any(map(_repairable, receipts.values()))
        try:
            release = self.ports.releases.release(ref)
        except PortError as error:
            if repairable:
                self.halt.stop(f'{self.op_id}: the release record of {ref} raised {_describe(error)}')
            return self.witness(OperationReconciliation(self.op_id, ref, tuple(_unreadable(unit, error)
                                                                               for unit in touched)), receipts, error)
        if not isinstance(release, Release) or release.ref != ref:
            # A record of another release breaks the read contract; a confirmed absence is a fact read validly.
            if repairable and release is not None:
                self.halt.stop(f'{self.op_id}: the release record of {ref} is another record')
            return self.witness(self.conflict(ref, touched, f'The release record of {ref} is missing or another '
                                                            'release.'), receipts)
        outside = [unit for unit in touched if unit not in release.units]
        units = [self.unit(release, unit, receipts[unit]) for unit in release.units]
        # Each unit of the release says its own receipt evidence; only the units outside it are witnessed here.
        beyond = self.witness(self.conflict(ref, outside, 'Bound to the operation outside its release.'), receipts)
        return OperationReconciliation(self.op_id, ref, tuple(units) + beyond.units)

    def conflict(self, ref, units, detail):
        return OperationReconciliation(self.op_id, ref, tuple(
            UnitReconciliation(unit, ReconcileClass.CONFLICT, detail) for unit in units))

    def witness(self, result, receipts, error=None):
        """The receipt evidence of units that never reach ``unit``: those a stop of the whole operation
        answers, and those bound to the operation outside its release. With ``error``, the read of the
        release record did not conclude: nothing was validated, so nothing is READ or ABSENT. Otherwise
        the stop rests on facts read validly: a read that found no record stays ABSENT, and a record that
        was read is DIVERGENT, with the reason of the stop, because it was never bound to an operation
        and a release."""
        def seen(item):
            found = receipts[item.unit]
            if isinstance(found, PortError):
                return _witnessed(item, ReceiptState.UNREADABLE, f'The receipt read raised {_kind(found)}.')
            if error is not None:
                return _witnessed(item, ReceiptState.UNREADABLE, (
                    f'The release record read raised {_kind(error)}; the receipt was not validated.'))
            if found is None:
                return _witnessed(item, ReceiptState.ABSENT, _ABSENT_STOPPED)
            return _witnessed(item, ReceiptState.DIVERGENT, item.detail)
        return replace(result, units=tuple(map(seen, result.units)))

    def bound(self, result, receipt, release):
        """The evidence of a receipt that passed the checks of the entry. It is READ only if the record also
        binds the key it was read under and, when PROMOTED, the member digests of its release, and if the
        evidence last read for the unit does not contradict it: a repair that tries to write the missing
        event reads the evidence again (the confirmation read of G2.2A), whatever the write answered."""
        unit = result.unit
        if (receipt.unit, receipt.op_id, receipt.environment, receipt.release) != (
                unit, self.op_id, self.environment, release.ref):
            return _witnessed(result, ReceiptState.DIVERGENT,
                              'The record read binds another unit, operation, environment or release.')
        if receipt.status is TerminalStatus.PROMOTED and receipt.digests != tuple(
                (name, release.image(name).digest) for name in unit.unit.members):
            return _witnessed(result, ReceiptState.DIVERGENT,
                              'The PROMOTED receipt binds member digests other than its release.')
        if result.evidence is EvidenceVerdict.CONTRADICTORY:
            return _witnessed(result, ReceiptState.CONTRADICTORY,
                              'The confirmation read of the event repair found evidence that contradicts the receipt.')
        if result.evidence is None:
            return _witnessed(result, ReceiptState.UNREADABLE, (
                'The confirmation read of the event repair did not conclude or broke its contract.'))
        return _witnessed(result, ReceiptState.READ, receipt=receipt)

    def unreadable(self, unit, receipt, error, read, evidence=None, note=''):
        """A read that did not conclude keeps the class and detail of G2.1. On the way to an event
        repair, even before any record, it stops the later repair writes of the call (G2 §5.1 B)."""
        if _repairable(receipt):
            self.halt.stop(f'{unit} of {self.op_id}: {read} raised {_describe(error)}')
        return _unreadable(unit, error, evidence, note)

    def untrusted(self, unit, repairable, detail, why=None):
        """A read the port answered against its own contract, never judged as content: CONFLICT
        without verdict. On the way to an event repair it stops like a port error (G2 §5.1 B)."""
        if repairable:
            self.halt.stop(f'{unit} of {self.op_id}: {why or detail}')
        return UnitReconciliation(unit, ReconcileClass.CONFLICT, detail)

    def untouched(self, unit, receipt):
        errors = [item for item in (receipt, *(self.scan[name] for name in unit.unit.members))
                  if isinstance(item, PortError)]
        if errors:
            return _witnessed(_unreadable(unit, errors[0]), ReceiptState.UNREADABLE, _unread(receipt, errors[0]))
        verdict, note, stop, _ = self.evidence(unit, None)
        if stop is not None:
            return stop
        return _witnessed(UnitReconciliation(unit, ReconcileClass.NOT_STARTED, (
            'No hold and no receipt of the operation.' + note), evidence=verdict), ReceiptState.ABSENT,
            _ABSENT_UNBOUND)

    def unit(self, release, unit, receipt):
        states = tuple(self.scan[name] for name in unit.unit.members)
        errors = [item for item in (receipt, *states) if isinstance(item, PortError)]
        if errors:
            return _witnessed(self.unreadable(unit, receipt, errors[0], 'the receipt read' if errors[0] is receipt
                                              else 'a state read'), ReceiptState.UNREADABLE,
                              _unread(receipt, errors[0]))
        try:
            history = [item for item in self.ports.receipts.history(self.environment, unit)
                       if item.op_id == self.op_id]
        except PortError as error:
            return _witnessed(self.unreadable(unit, receipt, error, 'the receipt history'), ReceiptState.UNREADABLE,
                              f'The receipt history read raised {_kind(error)}.')
        if len(history) > 1 or history != ([] if receipt is None else [receipt]):
            return _witnessed(self.untrusted(unit, any(map(_repairable, (receipt, *history))),
                                             'Receipt history contradicts the receipt.'), ReceiptState.DIVERGENT, (
                'The receipt history does not match the receipt read: it lists another record, more than one, or '
                'one that the read did not find.'))
        if receipt is not None and (receipt.environment, receipt.release) != (self.environment, release.ref):
            return _witnessed(self.untrusted(unit, _repairable(receipt), 'The receipt binds another release.'),
                              ReceiptState.DIVERGENT, 'The receipt binds another release or environment.')
        verdict, note, stop, events = self.evidence(unit, receipt)
        if stop is not None:
            return stop
        own = [state for state in states if state.held and state.hold.operation == self.op_id]
        if receipt is None:
            if own:
                return _witnessed(UnitReconciliation(unit, ReconcileClass.INCOMPLETE, (
                    'Holds of the operation without a receipt: the authority is missing. Only an explicit '
                    'new operation (resume) or a recovery rebuilds it.' + note), evidence=verdict),
                    ReceiptState.ABSENT, _ABSENT)
            return _witnessed(UnitReconciliation(unit, ReconcileClass.NOT_STARTED, (
                'No hold and no receipt of the operation.' + note), evidence=verdict), ReceiptState.ABSENT, _ABSENT)
        try:
            stable = tuple(_stable(self.ports, self.environment, name) for name in unit.unit.members)
        except PortError as error:
            return self.bound(self.unreadable(unit, receipt, error, 'the stable read', verdict, note), receipt, release)
        observation = UnitObservation(unit, self.environment, states, stable)
        operation = Operation(self.op_id, self.environment, release.ref, release.units)
        if receipt.status is TerminalStatus.FAILED:
            return self.bound(self.failed(operation, release, observation, receipt, verdict, note), receipt, release)
        return self.bound(self.promoted(operation, release, observation, receipt, own, verdict, note, events),
                          receipt, release)

    def evidence(self, unit, receipt):
        """G2.1: the verdict on the evidence of (operation, unit), a note for the report, the
        reconciliation it forces when the read is unreadable or contradicts (G2 §4.4), and the
        events read, which G2.2B hands to the success rule as they are (G2 §5.2)."""
        try:
            events = self.ports.receipts.evidence(self.environment, unit, self.op_id)
        except PortError as error:
            return None, '', _witnessed(self.unreadable(unit, receipt, error, 'the evidence read'),
                                        ReceiptState.UNREADABLE, f'The evidence read raised {_kind(error)}.'), ()
        verdict, note = _evidence_verdict(self.environment, unit, self.op_id, receipt, events)
        if verdict is None:
            return verdict, note, _witnessed(self.untrusted(unit, _repairable(receipt), (
                f'{note} Stop; nothing is written.'), note), ReceiptState.UNREADABLE, note), events
        if verdict is EvidenceVerdict.CONTRADICTORY:
            # Contradicting content read validly refuses this unit alone (G2 §5.1 A).
            return verdict, note, _witnessed(UnitReconciliation(unit, ReconcileClass.CONFLICT, (
                f'{note} Stop; nothing is written.'), evidence=verdict), ReceiptState.CONTRADICTORY, note), events
        return verdict, note, None, events

    def failed(self, operation, release, observation, receipt, verdict, note):
        """Conservative re-hold of members whose hold vanished; one attempt each, all reported.
        Reached only with a CONSISTENT or ABSENT evidence verdict."""
        notes = ['FAILED confirmed: a new attempt depends on P1 and recovery is deferred.' + note]
        repaired, unconfirmed = [], []
        if self.mode is ReconcileMode.REPAIR:
            bare = [state for state in observation.states if not state.held]
            moved = [state.artifact for state in bare if _moved_past(state, release.ref)]
            if moved:
                notes.append(f'Not held again: the state of {", ".join(moved)} moved past {release.ref}.')
            proposed = [state for state in rules.states_after_failure(operation, observation, receipt.detail,
                                                                     release=release)
                        if state.artifact in {item.artifact for item in bare} and state.artifact not in moved]
            if proposed and self.halt.reason:
                notes.append(f'The conservative re-hold of {", ".join(state.artifact for state in proposed)} is '
                             f'deferred: repairs stopped earlier in this invocation ({self.halt.reason}).')
                proposed = []
            for state in proposed:
                try:
                    self.ports.states.write(state)
                    repaired.append(f'hold:{state.artifact}')
                except PortError as error:
                    unconfirmed.append(f'hold:{state.artifact}')
                    notes.append(f'Conservative hold of {state.artifact} not confirmed: {_describe(error)}.')
        return UnitReconciliation(observation.unit, ReconcileClass.FAILED, ' '.join(notes), tuple(repaired),
                                  tuple(unconfirmed), verdict)

    def promoted(self, operation, release, observation, receipt, own, verdict, note, events):
        unit, states = observation.unit, observation.states
        confirms = tuple((item.artifact, item.digest) for item in observation.stable) == receipt.digests
        # One digest per member in release, receipt, stable and final state. The receipt against
        # the release comes first, own holds or not (G2 §4.4); without own holds, stable against
        # the receipt and each state against the release follow.
        if receipt.digests != tuple((name, release.image(name).digest) for name in unit.unit.members):
            return UnitReconciliation(unit, ReconcileClass.CONFLICT, (
                'The PROMOTED receipt binds member digests other than its release; nothing is concluded.'
                + (' The holds stay.' if own else '') + note), evidence=verdict)
        if own:
            if not confirms:
                return UnitReconciliation(unit, ReconcileClass.PROMOTED_INCOMPLETE,
                                          'Stable does not confirm the receipt digests; cannot conclude.' + note,
                                          evidence=verdict)
            if any(state.held and state.hold.operation != self.op_id for state in states):
                return UnitReconciliation(unit, ReconcileClass.PROMOTED_INCOMPLETE,
                                          'A member is held by another operation; cannot conclude.' + note,
                                          evidence=verdict)
            if self.mode is ReconcileMode.REPAIR and verdict is EvidenceVerdict.CONSISTENT:
                # A consistent event on entry, never one this call wrote (G2 §5.2).
                return self.finalize(operation, release, observation, receipt, events, note)
            if self.mode is ReconcileMode.REPAIR and verdict is EvidenceVerdict.ABSENT:
                blocked = self.impediment(release, states)
                if blocked is None:
                    return self.repair_event(unit, release, receipt, own)
                note += f' The missing event is not repaired: {blocked}.'
            why = ('inspection writes nothing (only REPAIR finalizes, G2.2B)' if self.mode is ReconcileMode.INSPECT
                   else 'the final states need a consistent event read on entry (G2.2B)')
            return UnitReconciliation(unit, ReconcileClass.PROMOTED_INCOMPLETE, (
                f'The holds stay: {why}, and the evidence read is {verdict}.' + note), evidence=verdict)
        final = confirms and all(not state.held and state.current == release.ref
                                 and state.digest == release.image(state.artifact).digest for state in states)
        if not final:
            return UnitReconciliation(unit, ReconcileClass.CONFLICT, (
                'The PROMOTED receipt no longer matches the recorded states or stable; nothing is concluded, '
                'and the class of a superseded operation is pending (G2 D5).' + note), evidence=verdict)
        moved = [state.artifact for state in states if _moved_past(state, release.ref)]
        if moved:
            return UnitReconciliation(unit, ReconcileClass.PROMOTED_UNVERIFIED, (
                f'Receipt and final states agree, but the watermark of {", ".join(moved)} is past {release.ref}: '
                'never COMPLETE (G2 D5). Nothing is written.' + note), evidence=verdict)
        if verdict is EvidenceVerdict.CONSISTENT:
            return UnitReconciliation(unit, ReconcileClass.COMPLETE, (
                'Receipt, final states, stable and the derived event agree. A classification of this read, '
                'not a new authority; nothing is written.' + note), evidence=verdict)
        if self.mode is ReconcileMode.REPAIR:
            blocked = self.impediment(release, states)
            if blocked is None:
                return self.repair_event(unit, release, receipt, own)
            note += f' The missing event is not repaired: {blocked}.'
        return UnitReconciliation(unit, ReconcileClass.PROMOTED_UNVERIFIED,
                                  'Receipt and final states agree; the derived event is absent (G2.1). Nothing is '
                                  'written.' + note, evidence=verdict)

    def impediment(self, release, states):
        """Why the event repair of G2 §5.1 cannot start for these states, or None. No member is held
        by a POST_RECOVERY pause, whatever operation the hold names; each is held by this operation
        for its release, or final for that release, and none moved past."""
        if self.halt.reason:
            return f'repairs stopped earlier in this invocation ({self.halt.reason})'
        paused = [state.artifact for state in states if state.held and state.hold.cause is HoldCause.POST_RECOVERY]
        if paused:
            return f'a POST_RECOVERY pause holds {", ".join(paused)}'
        for state in states:
            if state.held and (state.hold.operation, state.hold.pending) != (self.op_id, release.ref):
                return f'the hold of {state.artifact} is not this operation\'s hold for {release.ref}'
            if not state.held and (state.current, state.digest) != (release.ref, release.image(state.artifact).digest):
                return f'{state.artifact} is neither held by the operation nor final for {release.ref}'
            if _moved_past(state, release.ref):
                return f'the state of {state.artifact} moved past {release.ref}'
        return None

    def repair_event(self, unit, release, receipt, own):
        """G2.2A (G2 §5.1): record once the deterministic event a concluded read found missing,
        then re-read the whole set and judge it again. Never retried; no hold, state or stable write.
        Only an answer without error that the re-read confirms as CONSISTENT lets the call go on."""
        _require((receipt.unit, receipt.op_id, receipt.environment) == (unit, self.op_id, self.environment),
                 'A PROMOTED receipt must bind the reconciled key before its event is written.')
        event = DerivedEvidence(receipt.evidence, unit, self.op_id, self.environment, release.ref,
                                receipt.completed_at)
        answer = failure = None
        try:
            answer = _created(self.ports.receipts.record(event))
            said = f'record answered {answer}'
        except PortError as error:
            failure, said = error, f'record raised {_describe(error)}'
        holds = ' The holds stay: no final state is written in the call that writes the event (G2.2B).' if own else ''
        try:
            events = self.ports.receipts.evidence(self.environment, unit, self.op_id)
        except PortError as error:
            self.halt.stop(f'{unit} of {self.op_id}: {said}, and the confirmation read did not conclude')
            known = {CreateOutcome.CREATED: ' The port confirms the write; the set under the key is not verified.',
                     CreateOutcome.ALREADY_PRESENT: ' The port acknowledges an identical event, which this call does '
                                                    'not claim to have written; the set under the key is not verified.'}
            return replace(_unreadable(unit, error), detail=(
                f'{said}; the confirmation read raised {_describe(error)}.'
                f'{known.get(answer, " The effect of the write is unknown.")} Repairs stop in this invocation.{holds}'),
                repaired=('event',) if answer is CreateOutcome.CREATED else (),
                unconfirmed=('event',) if failure is not None else ())
        verdict, note = _evidence_verdict(self.environment, unit, self.op_id, receipt, events)
        stored = event in events
        repaired = ('event',) if answer is CreateOutcome.CREATED or (failure is not None and stored) else ()
        unconfirmed = ('event',) if failure is not None and not stored else ()
        settled = ReconcileClass.PROMOTED_INCOMPLETE if own else ReconcileClass.COMPLETE
        missing = ReconcileClass.PROMOTED_INCOMPLETE if own else ReconcileClass.PROMOTED_UNVERIFIED
        if answer is CreateOutcome.CREATED and verdict is EvidenceVerdict.CONSISTENT:
            return UnitReconciliation(unit, settled, (
                f'The missing {event.kind} event was written, and a complete read confirms it (G2.2A).{holds}' + note),
                repaired, unconfirmed, verdict)
        if answer is CreateOutcome.ALREADY_PRESENT and verdict is EvidenceVerdict.CONSISTENT:
            # The port acknowledges an identical event; this call never claims to have written it.
            return UnitReconciliation(unit, settled, (
                f'record answered ALREADY_PRESENT: the port acknowledges an identical {event.kind} event, which this '
                f'call does not claim to have written, and a complete read confirms it (G2.2A).{holds}' + note),
                repaired, unconfirmed, verdict)
        # Any other outcome is not verified: no later repair is written in this call (G2 §5.1 C).
        self.halt.stop(f'{unit} of {self.op_id}: {said}, and the confirmation read found {verdict or "no verdict"}')
        if ((failure is not None and not isinstance(failure, (Indeterminate, AccessDenied)))
                or verdict in (None, EvidenceVerdict.CONTRADICTORY) or (answer is not None and not stored)):
            seen = note.strip() or f'The confirmation read found {verdict}.'
            return UnitReconciliation(unit, ReconcileClass.CONFLICT, (
                f'{said}. {seen} Repairs stop in this invocation.{holds}'), repaired, unconfirmed, verdict)
        if verdict is EvidenceVerdict.CONSISTENT:
            return UnitReconciliation(unit, settled, (
                f'{said}; a complete read then confirms the event. Repairs stop in this invocation.{holds}' + note),
                repaired, unconfirmed, verdict)
        return UnitReconciliation(unit, missing, (
            f'{said}; a complete read still finds no event, and the write may yet take effect. Not retried; repairs '
            f'stop in this invocation.{holds}' + note), repaired, unconfirmed, verdict)

    def finalize(self, operation, release, observation, receipt, events, note):
        """G2.2B (G2 §5.2): write the final states of the members still held by this operation, once each,
        after a consistent event read on entry. states_after_success only proposes them; whether they may be
        written is decided first: ``_finalization_impediment`` for the held members, and every member without
        a hold must already be exactly final. The states are read again right before the first write, each
        write is confirmed by a read, the members already final are confirmed and never rewritten, and
        nothing is retried or compensated. Only a clean confirmation of every member lets the call go on."""
        unit, states, verdict = observation.unit, observation.states, EvidenceVerdict.CONSISTENT
        blocked = (f'repairs stopped earlier in this invocation ({self.halt.reason})' if self.halt.reason
                   else _finalization_impediment(self.op_id, release, states))
        if blocked is None:
            final = rules.states_after_success(operation, release, observation, receipt=receipt, evidence=events)
            differing = [state.artifact for state, target in zip(states, final) if not state.held and state != target]
            if differing:
                blocked = (f'{", ".join(differing)} has no hold and is not exactly its final state for {release.ref}; '
                           'it is not corrected')
        if blocked is not None:
            return UnitReconciliation(unit, ReconcileClass.PROMOTED_INCOMPLETE,
                                      f'The holds stay, and no final state is written: {blocked}.' + note,
                                      evidence=verdict)
        try:
            again = tuple(_state(self.ports, self.environment, name) for name in unit.unit.members)
        except PortError as error:
            self.halt.stop(f'{unit} of {self.op_id}: the state read before the first write raised {_describe(error)}')
            return _unreadable(unit, error, verdict, ' The states were not read again before the first write: nothing '
                                                     'is written, and repairs stop in this invocation.' + note)
        changed = [state.artifact for state, now in zip(states, again) if now != state]
        if changed:
            # Neither corruption nor a superseded operation (G2 D5): the decision rests on facts that changed.
            self.halt.stop(f'{unit} of {self.op_id}: the state of {", ".join(changed)} changed before the first write')
            return UnitReconciliation(unit, ReconcileClass.INDETERMINATE, (
                f'The state of {", ".join(changed)} changed after it was read for this decision: the observation is '
                'obsolete, and nothing is written. Repairs stop in this invocation; repeat later.' + note),
                evidence=verdict)
        errors, notes, repaired, unconfirmed = [], [], [], []
        unknown, cause = False, None

        def read(name):
            try:
                return _state(self.ports, self.environment, name), None
            except PortError as error:
                errors.append(error)
                return None, error

        pending = [(state, target) for state, target in zip(states, final) if state.held]
        for state, target in pending:
            name = state.artifact
            if cause is not None:
                notes.append(f'{name} is not attempted, and its hold stays.')
                continue
            raised = None
            try:
                self.ports.states.write(target)
            except PortError as error:
                errors.append(error)
                raised = error
                cause = f'{unit} of {self.op_id}: the final-state write of {name} raised {_describe(error)}'
            said = f'the write raised {_describe(raised)}' if raised else 'the port answered the write'
            seen, failed = read(name)
            if seen == target:
                repaired.append(f'state:{name}')
                if raised:
                    notes.append(f'{name}: {said}; the confirmation read shows its final state.')
                continue
            unconfirmed.append(f'state:{name}')
            if failed:
                notes.append(f'{name}: {said}, and the confirmation read raised {_describe(failed)}: the effect is '
                             'unknown.')
            elif seen == state:
                notes.append(f'{name}: {said}, but the confirmation read still shows its hold.')
            else:
                notes.append(f'{name}: {said}, but the confirmation read shows another state.')
            unknown = unknown or seen != state
            cause = cause or f'{unit} of {self.op_id}: the confirmation read of {name} does not show its final state'
        for state, target in zip(states, final):
            if not state.held:
                seen, failed = read(state.artifact)
                if seen == target:
                    notes.append(f'{state.artifact} was already final: confirmed, and not rewritten.')
                    continue
                unknown = True
                notes.append(f'{state.artifact} was already final, but its confirmation read '
                             + (f'raised {_describe(failed)}.' if failed else 'shows another state.'))
                cause = cause or (f'{unit} of {self.op_id}: the confirmation read of {state.artifact} does not show '
                                  'its final state')
        if any(not isinstance(error, (Indeterminate, AccessDenied)) for error in errors):
            klass, lead = ReconcileClass.CONFLICT, 'A state record cannot be trusted; stop (G2.2B).'
        elif unknown:
            klass, lead = ReconcileClass.INDETERMINATE, 'The final states are not established; repeat later (G2.2B).'
        elif len(repaired) == len(pending):
            klass = ReconcileClass.COMPLETE
            lead = (f'Final states written for {", ".join(state.artifact for state, _ in pending)}; a read of every '
                    'member confirms the unit final (G2.2B).')
        else:
            klass, lead = (ReconcileClass.PROMOTED_INCOMPLETE,
                           'Not every member is confirmed final, and the unit stays held (G2.2B).')
        if cause is not None:
            self.halt.stop(cause)
            notes.append('Repairs stop in this invocation.')
        return UnitReconciliation(unit, klass, ' '.join((lead, *notes)) + note, tuple(repaired), tuple(unconfirmed),
                                  verdict)


def _evidence_verdict(environment, unit, op_id, receipt, events):
    """The verdict on one concluded evidence read and a note for the report (G2 §4.1).

    ``None`` when the port broke its contract: a record outside the queried key, or two of
    one kind, is never judged as content. Without a receipt, a COMPLETED or FAILED event
    breaks the A.3 order; a STARTED is outside G2.1 and never completes anything (D3).
    """
    _typed(events, tuple, 'evidence read')
    for event in events:
        _typed(event, DerivedEvidence, 'derived event')
    kinds = [event.kind for event in events]
    if len(set(kinds)) < len(kinds) or any(
            (event.environment, event.unit, event.op_id) != (environment, unit, op_id) for event in events):
        return None, 'The evidence read returned a record outside its key or two of one kind.'
    terminal = [event for event in events if event.kind is not EvidenceKind.STARTED]
    note = ' A STARTED event exists: outside G2.1, it never completes anything.' if len(terminal) < len(events) else ''
    if receipt is None:
        if terminal:
            return EvidenceVerdict.CONTRADICTORY, (
                f'A {terminal[0].kind} event exists without a receipt: evidence comes after the receipt (A.3).')
        return EvidenceVerdict.ABSENT, note
    against = [event for event in events if not event.agrees_with(receipt)]
    if against:
        return EvidenceVerdict.CONTRADICTORY, (
            f'The {against[0].kind} event of {against[0].release} contradicts the {receipt.status} receipt.')
    found = [event for event in events if event.kind is receipt.evidence]
    if not found:
        return EvidenceVerdict.ABSENT, note
    if found != [DerivedEvidence(receipt.evidence, receipt.unit, receipt.op_id, receipt.environment,
                                 receipt.release, receipt.completed_at)]:
        return EvidenceVerdict.CONTRADICTORY, (
            f'The {receipt.evidence} event is not the one its receipt derives: recorded_at is not completed_at.')
    return EvidenceVerdict.CONSISTENT, note


def _moved_past(state, ref):
    """Whether a later or foreign release reached the state: holding it again would replay
    the old operation's protection over a newer state."""
    for known in (state.current, state.watermark.release if state.watermark else None):
        if known is not None and known != ref:
            try:
                if ref.precedes(known):
                    return True
            except ProducerOrderUndefined:
                return True
    return False


def _finalization_impediment(op_id, release, states):
    """Why G2 §5.2 forbids writing the final states of these members, or None. Pure, and asked before the
    success rule, which would remove any hold of a promotion. A held member needs this operation's hold
    for the release, with a cause of the closed list; its other fields may still be the previous ones.
    No member may have moved past the release, or record the release with another digest."""
    for state in states:
        if state.held and state.hold.cause not in _FINALIZABLE:
            return f'the {state.hold.cause} hold of {state.artifact} is never finalized'
        if state.held and (state.hold.operation, state.hold.pending) != (op_id, release.ref):
            return f'the hold of {state.artifact} is not this operation\'s hold for {release.ref}'
        if _moved_past(state, release.ref):
            return f'the state of {state.artifact} moved past {release.ref}'
        if state.current == release.ref and state.digest != release.image(state.artifact).digest:
            return f'{state.artifact} records {release.ref} with another digest'
    return None
