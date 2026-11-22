"""Pure lifecycle decisions. Every external fact must already be confirmed.

Returned states and receipts are proposed values, never claims of persistence.
The executor must serialize all mutations under the destination-wide lock.
Exceptions supplied instead of confirmed values propagate unchanged, including
indeterminate results; rules never import ports or turn an error into absence.
"""
from dataclasses import replace
from datetime import datetime

from distroless_factory.lifecycle.identity import (
    OperationAction, OperationId, ProducerIdentity, ProducerOrderUndefined, ReleaseRef, UnitId,
)
from distroless_factory.lifecycle.model import (
    Approval, ArtifactState, BlockReason, DerivedEvidence, Eligibility, EligibilityDecision,
    Environment, EvidenceKind, Gate, GateResult, GateStatus, Hold, HoldCause, Operation,
    OperationPhase, PromotionPolicy, Release, StableObservation, TerminalReceipt,
    TerminalStatus, UnitObservation, V1PromotionReceipt, Watermark,
)

__all__ = (
    'evaluate', 'evaluate_units', 'select', 'execution_units', 'next_phase',
    'holds_for', 'states_after_failure', 'states_after_success',
    'receipt_from_read_back', 'receipt_for_failure', 'recovery_target', 'aggregate_ready',
)

_GLOBAL_BLOCK_REASONS = frozenset({
    BlockReason.POLICY_DISABLED, BlockReason.PRODUCER_NOT_ACCEPTED,
    BlockReason.NOT_REQUESTED, BlockReason.OUTSIDE_POLICY_SCOPE, BlockReason.APPROVAL_MISSING,
})


def _confirmed(value):
    if isinstance(value, BaseException):
        raise value
    return value


def _typed(value, kind):
    _confirmed(value)
    if not isinstance(value, kind):
        raise TypeError(f'Expected {kind.__name__}, got {value!r}.')
    return value


def _records(values, kind):
    _confirmed(values)
    if not isinstance(values, (tuple, list)):
        raise TypeError(f'Expected a list or tuple of {kind.__name__}.')
    return tuple(_typed(value, kind) for value in values)


def _require(condition, detail):
    if not condition:
        raise ValueError(detail)


def _moment(value):
    _typed(value, datetime)
    _require(value.utcoffset() is not None, 'Evaluation time must be timezone-aware.')


def _observations(release, environment, observations):
    observations = _records(observations, UnitObservation)
    by_unit = {item.unit: item for item in observations}
    _require(len(by_unit) == len(observations) and set(by_unit) == set(release.units),
             'Observations must cover every release unit exactly once.')
    _require(all(item.environment is environment for item in observations),
             'Observation environment differs from the policy.')
    return tuple(by_unit[unit] for unit in release.units)


def _inputs(release, approval, observations, policy, producers, quarantined, now, requested, resume,
            superseded=None):
    _typed(release, Release)
    _typed(policy, PromotionPolicy)
    _moment(now)
    producers = _records(producers, ProducerIdentity)
    _confirmed(quarantined)
    _require(isinstance(quarantined, frozenset) and all(isinstance(x, str) for x in quarantined),
             'Quarantine must be a frozenset of digest strings.')
    if requested is not None:
        _typed(requested, ReleaseRef)
    _require(type(resume) is bool and (not resume or requested is not None),
             'Resume requires an explicitly requested release and a boolean authorization.')
    _confirmed(approval)
    if approval is not None:
        _typed(approval, Approval)
        _require(approval.release == release.ref and approval.environment is policy.environment,
                 'Approval does not bind this release and environment.')
        _require(approval.approved_at <= now, 'Approval timestamp is in the future.')
    # The optional binding of a resume: the holds it may supersede, each already verified by the caller
    # against the FAILED receipt of its operation. None is no binding, and an empty tuple supersedes nothing.
    authorized = None
    if superseded is not None:
        _require(resume, 'A hold binding requires resume.')
        _require(isinstance(superseded, tuple), 'A hold binding must be a tuple of (unit, operation, release).')
        authorized = {}
        for item in superseded:
            _require(isinstance(item, tuple) and len(item) == 3,
                     'A hold binding names a unit, the operation of the hold and its pending release.')
            unit, operation, pending = item
            _typed(unit, UnitId)
            _typed(operation, OperationId)
            _typed(pending, ReleaseRef)
            _require((unit, operation) not in authorized, 'A hold binding names an operation twice for one unit.')
            authorized[unit, operation] = pending
    return _observations(release, policy.environment, observations), producers, authorized


def _evaluate(release, approval, observations, policy, producers, quarantined, now,
              requested, resume, units, authorized=None):
    reasons = set()
    if not policy.enabled:
        reasons.add(BlockReason.POLICY_DISABLED)
    if release.ref.producer not in producers:
        reasons.add(BlockReason.PRODUCER_NOT_ACCEPTED)
    if requested is not None and requested != release.ref:
        reasons.add(BlockReason.NOT_REQUESTED)
    # Policy authorizes the immutable release, even when evaluating local
    # failures for a single DEV unit. It must never authorize a trimmed view.
    if not set(release.units) <= set(policy.units):
        reasons.add(BlockReason.OUTSIDE_POLICY_SCOPE)
    if approval is None:
        reasons.add(BlockReason.APPROVAL_MISSING)
    current = True
    for observation in observations:
        if observation.unit not in units:
            continue
        for state, stable in zip(observation.states, observation.stable):
            image = release.image(state.artifact)
            if image.digest in quarantined:
                reasons.add(BlockReason.QUARANTINED)
            # Without a binding, resume supersedes every hold, as it always did. With one, only the hold
            # of an authorized (unit, operation) whose pending release is the one bound, and never a
            # POST_RECOVERY pause. A hold of V1 has no operation, so no binding ever names it.
            bound = None if not state.held or authorized is None else authorized.get(
                (observation.unit, state.hold.operation))
            if state.held and not (resume and (authorized is None or (
                    bound is not None and bound == state.hold.pending
                    and state.hold.cause is not HoldCause.POST_RECOVERY))):
                reasons.add(BlockReason.UNIT_HELD)
            if state.current == release.ref:
                _require(state.digest == image.digest, 'Recorded release binds different image content.')
            # A legacy state may omit its watermark; known current/pending
            # content still cannot be crossed by an older or foreign build.
            known_refs = (state.current, state.hold.pending if state.held else None)
            for known in known_refs:
                if known is not None:
                    try:
                        if release.ref.precedes(known):
                            reasons.add(BlockReason.WATERMARK_AHEAD)
                    except ProducerOrderUndefined:
                        reasons.add(BlockReason.PRODUCER_ORDER_UNDEFINED)
            if state.watermark is not None:
                try:
                    if not state.watermark.admits(release.ref):
                        reasons.add(BlockReason.WATERMARK_AHEAD)
                except ProducerOrderUndefined:
                    reasons.add(BlockReason.PRODUCER_ORDER_UNDEFINED)
            if not state.held and state.digest != stable.digest:
                reasons.add(BlockReason.STABLE_DIVERGED)
            current &= (state.current == release.ref and state.digest == image.digest
                        and stable.digest == image.digest and not state.held)
    if reasons:
        return EligibilityDecision(release.ref, policy.environment, Eligibility.BLOCKED,
                                   tuple(reason for reason in BlockReason if reason in reasons))
    if current:
        return EligibilityDecision(release.ref, policy.environment, Eligibility.CURRENT)
    ready_at = approval.approved_at + policy.soak
    if now < ready_at:
        return EligibilityDecision(release.ref, policy.environment, Eligibility.WAITING, ready_at=ready_at)
    return EligibilityDecision(release.ref, policy.environment, Eligibility.ELIGIBLE)


def evaluate(release: Release, approval: Approval | None, observations: tuple[UnitObservation, ...],
             policy: PromotionPolicy, producers: tuple[ProducerIdentity, ...], quarantined: frozenset[str],
             now: datetime, *, requested: ReleaseRef | None = None, resume: bool = False,
             superseded: tuple[tuple[UnitId, OperationId, ReleaseRef], ...] | None = None) -> EligibilityDecision:
    """Decide release selection, preserving global authorization and local DEV isolation.

    Approval is admission to DEV validation soak or HOM's DEV-stable soak. No
    environment has a soak floor (D51): with a soak of zero nothing waits.
    ``resume`` is an already verified manual authorization, not a request to
    bypass time, identity, quarantine or watermark checks.
    DEV remains selectable if at least one complete unit is eligible and there
    is no global blocker. Local reasons remain in evaluate_units; an ELIGIBLE
    release decision does not authorize every unit. HOM remains global.
    ``superseded`` binds a resume to the holds it may supersede: (unit, operation,
    pending release) of each, already verified by the caller against the FAILED
    receipt of that operation. Without it a resume supersedes every hold; with it,
    any other hold keeps UNIT_HELD, and an empty tuple supersedes nothing.
    """
    observations, producers, authorized = _inputs(release, approval, observations, policy, producers,
                                                 quarantined, now, requested, resume, superseded)
    if policy.environment is Environment.HOM:
        return _evaluate(release, approval, observations, policy, producers, quarantined,
                         now, requested, resume, release.units, authorized)
    decisions = tuple(_evaluate(release, approval, observations, policy, producers, quarantined,
                                now, requested, resume, (unit,), authorized) for unit in release.units)
    reasons = {reason for decision in decisions for reason in decision.reasons}
    if not reasons.intersection(_GLOBAL_BLOCK_REASONS):
        if any(decision.status is Eligibility.ELIGIBLE for decision in decisions):
            return EligibilityDecision(release.ref, policy.environment, Eligibility.ELIGIBLE)
        waiting = tuple(decision for decision in decisions if decision.status is Eligibility.WAITING)
        if waiting:
            return EligibilityDecision(release.ref, policy.environment, Eligibility.WAITING,
                                       ready_at=min(decision.ready_at for decision in waiting))
        if all(decision.status is Eligibility.CURRENT for decision in decisions):
            return EligibilityDecision(release.ref, policy.environment, Eligibility.CURRENT)
    return EligibilityDecision(release.ref, policy.environment, Eligibility.BLOCKED,
                               tuple(reason for reason in BlockReason if reason in reasons))


def evaluate_units(release: Release, approval: Approval | None, observations: tuple[UnitObservation, ...],
                   policy: PromotionPolicy, producers: tuple[ProducerIdentity, ...], quarantined: frozenset[str],
                   now: datetime, *, requested: ReleaseRef | None = None, resume: bool = False,
                   superseded: tuple[tuple[UnitId, OperationId, ReleaseRef], ...] | None = None,
                   ) -> tuple[tuple[UnitId, EligibilityDecision], ...]:
    """Assess complete DEV units without changing the release or its approval.

    All input integrity checks run before any decision. Policy must authorize
    every release unit before local DEV eligibility can allow execution. HOM
    repeats the global release decision: it never gains partial selection.
    ``superseded`` is the hold binding of ``evaluate``, with the same meaning.
    """
    observations, producers, authorized = _inputs(release, approval, observations, policy, producers,
                                                 quarantined, now, requested, resume, superseded)
    if policy.environment is Environment.HOM:
        decision = _evaluate(release, approval, observations, policy, producers, quarantined,
                             now, requested, resume, release.units, authorized)
        return tuple((unit, decision) for unit in release.units)
    return tuple((unit, _evaluate(release, approval, observations, policy, producers, quarantined,
                                  now, requested, resume, (unit,), authorized)) for unit in release.units)


def select(decisions: tuple[EligibilityDecision, ...]) -> tuple[EligibilityDecision, ...]:
    """Keep one eligible winner per producer and environment; retain every decision.

    Output is ordered by environment, producer identity and build run/attempt.
    Sorting producer identities only arranges output; it never chooses between
    producers. Conflicting decisions for the same release are invalid input.
    """
    decisions = _records(decisions, EligibilityDecision)
    keys = [(item.environment, item.release) for item in decisions]
    _require(len(set(keys)) == len(keys), 'A release has more than one eligibility decision.')
    winners = {}
    for item in decisions:
        if item.status is Eligibility.ELIGIBLE:
            key = item.environment, item.release.producer
            previous = winners.get(key)
            if previous is None or previous.release.precedes(item.release):
                winners[key] = item
    result = tuple(replace(item, status=Eligibility.NOT_SELECTED)
                   if item.status is Eligibility.ELIGIBLE
                   and winners[item.environment, item.release.producer] != item else item
                   for item in decisions)
    return tuple(sorted(result, key=lambda item: (
        item.environment.value, item.release.producer.repository,
        item.release.producer.repository_id, item.release.producer.owner_id, item.release.release_id.build,
    )))


def _operation_release(operation, release):
    _typed(operation, Operation)
    _typed(release, Release)
    _require(operation.release == release.ref and set(operation.units) <= set(release.units),
             'Operation does not bind this release and its complete units.')
    if operation.action is OperationAction.PROMOTE or operation.environment is Environment.HOM:
        _require(operation.units == release.units, 'Promotion and HOM execution require the entire release.')


def _operation_observation(operation, observation):
    _typed(operation, Operation)
    _typed(observation, UnitObservation)
    _require(observation.unit in operation.units and observation.environment is operation.environment,
             'Observation does not belong to this operation.')


def _history(receipts):
    receipts = _records(receipts, TerminalReceipt)
    unique = {}
    for receipt in receipts:
        key = receipt.environment, receipt.unit, receipt.op_id
        _require(key not in unique or unique[key] == receipt, 'Contradictory create-once receipts.')
        unique[key] = receipt
    return tuple(unique.values())


def execution_units(operation: Operation, release: Release,
                    decisions: tuple[tuple[UnitId, EligibilityDecision], ...],
                    gates: tuple[GateResult, ...], *, global_gates_passed: bool,
                    previous_receipts: tuple[TerminalReceipt, ...] = ()) -> tuple[UnitId, ...]:
    """Propose units for promotion, never assert that effects have happened.

    Policy scope blocks the whole release. DEV isolates proven local failures
    only after global authorization; HOM is all-or-nothing.
    Gate coverage must be exact, including failed units. Unknown or malformed
    evidence aborts the whole decision. Recovery validation is separate from
    execution authorization, whose operational contract is still required.
    """
    _operation_release(operation, release)
    _require(operation.action is OperationAction.PROMOTE,
             'Recovery target validation does not authorize recovery execution.')
    _confirmed(global_gates_passed)
    _require(type(global_gates_passed) is bool, 'Global gate outcome must be confirmed boolean.')
    _confirmed(decisions)
    _require(isinstance(decisions, (tuple, list)), 'Unit decisions must be a sequence.')
    by_unit = {}
    for pair in decisions:
        _require(isinstance(pair, tuple) and len(pair) == 2, 'Expected a unit and its decision.')
        unit, decision = pair
        _typed(unit, UnitId)
        _typed(decision, EligibilityDecision)
        _require(unit not in by_unit and decision.release == release.ref
                 and decision.environment is operation.environment, 'Inconsistent unit decision.')
        by_unit[unit] = decision
    _require(set(by_unit) == set(release.units), 'Decisions must cover the unchanged release.')
    gates = _records(gates, GateResult)
    expected = {(gate, name) for unit in operation.units for name in unit.unit.members for gate in Gate}
    actual = {(item.gate, item.artifact) for item in gates}
    _require(actual == expected and len(gates) == len(expected), 'Gate coverage is incomplete or duplicated.')
    _require(all(item.digest == release.image(item.artifact).digest for item in gates),
             'Gate result binds another digest.')
    previous = _history(previous_receipts)
    if any(_GLOBAL_BLOCK_REASONS.intersection(item.reasons) for item in by_unit.values()):
        return ()
    allowed = []
    for unit in operation.units:
        failed_before = any(item.unit == unit and item.environment is operation.environment
                            and item.release == release.ref and item.status is TerminalStatus.FAILED
                            for item in previous)
        already_terminal = any(item.unit == unit and item.environment is operation.environment
                               and item.op_id == operation.op_id for item in previous)
        if (not failed_before and not already_terminal and by_unit[unit].status is Eligibility.ELIGIBLE
                and all(item.status is GateStatus.PASSED for item in gates
                        if item.artifact in unit.unit.members)):
            allowed.append(unit)
    if not global_gates_passed or (operation.environment is Environment.HOM
                                   and tuple(allowed) != operation.units):
        return ()
    return tuple(allowed)


def next_phase(operation: Operation, phase: OperationPhase, *,
               release: Release, confirmed: bool) -> OperationPhase | None:
    """Advance only a confirmed step. False retains the unresolved phase.

    A retained phase requires reconciliation before effects may be retried.
    None after EVIDENCE means the step sequence ended, never terminal authority.
    """
    _operation_release(operation, release)
    _typed(phase, OperationPhase)
    _confirmed(confirmed)
    _require(type(confirmed) is bool, 'Step confirmation must be boolean.')
    _require(not (phase is OperationPhase.COPY and operation.environment is Environment.DEV),
             'DEV operations do not copy images.')
    if not confirmed:
        return phase
    phases = tuple(item for item in OperationPhase
                   if item is not OperationPhase.COPY or operation.environment is Environment.HOM)
    index = phases.index(phase) + 1
    return phases[index] if index < len(phases) else None


def holds_for(operation: Operation, observation: UnitObservation, *,
              release: Release) -> tuple[ArtifactState, ...]:
    """Propose holds for every unit member before any registry write is allowed."""
    _operation_release(operation, release)
    _operation_observation(operation, observation)
    hold = Hold(HoldCause.WRITE_IN_PROGRESS, 'Stable write in progress.', operation.release, operation.op_id)
    return tuple(replace(state, hold=hold) for state in observation.states)


def states_after_failure(operation: Operation, observation: UnitObservation, detail: str, *,
                         release: Release) -> tuple[ArtifactState, ...]:
    """Propose conservative holds, preserving recorded content and watermarks."""
    _operation_release(operation, release)
    _operation_observation(operation, observation)
    hold = Hold(HoldCause.INCOMPLETE_OPERATION, detail, operation.release, operation.op_id)
    return tuple(replace(state, hold=hold) for state in observation.states)


def _receipt_binding(receipt, operation, unit):
    _typed(receipt, TerminalReceipt)
    _require((receipt.unit, receipt.op_id, receipt.environment, receipt.release)
             == (unit, operation.op_id, operation.environment, operation.release),
             'Receipt does not bind this operation, unit and release.')


def _read_back(operation, release, unit, read_back):
    _operation_release(operation, release)
    _typed(unit, UnitId)
    _require(unit in operation.units, 'Unit is outside the operation.')
    read_back = _records(read_back, StableObservation)
    _require(tuple(item.artifact for item in read_back) == unit.unit.members
             and all(item.environment is operation.environment for item in read_back),
             'Read-back must cover every unit member in order and in the correct environment.')
    _require(all(item.digest == release.image(item.artifact).digest for item in read_back),
             'Read-back did not confirm every candidate digest.')
    return tuple((item.artifact, item.digest) for item in read_back)


def receipt_from_read_back(operation: Operation, release: Release, unit: UnitId,
                           read_back: tuple[StableObservation, ...], now: datetime, *,
                           existing: TerminalReceipt | None = None) -> TerminalReceipt:
    """Propose PROMOTED only from exact complete read-back; preserve retry bytes.

    This is not persistence confirmation. The executor must create/read the
    canonical receipt before using it as terminal authority.
    """
    digests = _read_back(operation, release, unit, read_back)
    _moment(now)
    _confirmed(existing)
    if existing is not None:
        _receipt_binding(existing, operation, unit)
        _require(existing.status is TerminalStatus.PROMOTED and existing.digests == digests,
                 'A terminal receipt cannot be reopened or changed.')
        return existing
    return TerminalReceipt(unit, operation.op_id, operation.environment, release.ref,
                           TerminalStatus.PROMOTED, now, digests)


def receipt_for_failure(operation: Operation, release: Release, unit: UnitId, phase: OperationPhase,
                        detail: str, now: datetime, *, existing: TerminalReceipt | None = None) -> TerminalReceipt:
    """Propose FAILED only before RECEIPT; later failures require reconciliation."""
    _operation_release(operation, release)
    _typed(unit, UnitId)
    _typed(phase, OperationPhase)
    _require(unit in operation.units, 'Unit is outside the operation.')
    _require(not (phase is OperationPhase.COPY and operation.environment is Environment.DEV),
             'DEV operations do not copy images.')
    proposed = TerminalReceipt(unit, operation.op_id, operation.environment, release.ref,
                               TerminalStatus.FAILED, now, failed_phase=phase, detail=detail)
    _confirmed(existing)
    if existing is not None:
        _receipt_binding(existing, operation, unit)
        _require(existing.status is TerminalStatus.FAILED and existing.failed_phase is phase
                 and existing.detail == detail, 'A terminal receipt cannot be reopened or changed.')
        return existing
    return proposed


def _evidence_agrees(receipt, evidence):
    evidence = _records(evidence, DerivedEvidence)
    _require(all(item.agrees_with(receipt) for item in evidence), 'Evidence contradicts the canonical receipt.')
    return any(item.kind is receipt.evidence for item in evidence)


def states_after_success(operation: Operation, release: Release, observation: UnitObservation, *,
                         receipt: TerminalReceipt, evidence: tuple[DerivedEvidence, ...]) -> tuple[ArtifactState, ...]:
    """Propose final states from confirmed receipt, read-back and consistent evidence.

    ``receipt`` must be the record confirmed by create/read, not just a proposal
    returned by receipt_from_read_back. Persistence remains the caller's duty.
    """
    _operation_observation(operation, observation)
    digests = _read_back(operation, release, observation.unit, observation.stable)
    _receipt_binding(receipt, operation, observation.unit)
    _require(receipt.status is TerminalStatus.PROMOTED and receipt.digests == digests,
             'Success requires the confirmed PROMOTED receipt for every candidate digest.')
    _require(_evidence_agrees(receipt, evidence), 'Terminal audit evidence requires reconciliation.')
    result = []
    for state in observation.states:
        watermark = state.watermark
        for ref in (state.current, release.ref):
            if ref is not None:
                watermark = Watermark(ref) if watermark is None else watermark.advanced_to(ref)
        if operation.action is OperationAction.PROMOTE:
            _require(watermark.admits(release.ref), 'A promotion cannot regress the watermark.')
        hold = (Hold(HoldCause.POST_RECOVERY, operation.reason, release.ref, operation.op_id)
                if operation.action is OperationAction.RECOVER else None)
        result.append(ArtifactState(operation.environment, state.artifact, release.ref,
                                    release.image(state.artifact).digest, watermark, hold))
    return tuple(result)


def recovery_target(release: Release, unit: UnitId, environment: Environment,
                    receipts: tuple[TerminalReceipt, ...] = (), v1_promotions: tuple[V1PromotionReceipt, ...] = (), *,
                    historical_v1: bool = False, manifest_digest: str | None = None,
                    op_id: OperationId | None = None) -> TerminalReceipt | V1PromotionReceipt | None:
    """Validate recovery evidence, without granting operational authorization.

    V1 requires its whole-release aggregate and the caller's verified canonical
    manifest digest. V2 never falls back to V1. Multiple v2 operations require an
    explicit op_id: the contract supplies no ordering of operational producers.
    Partial HOM execution is deliberately not authorized here.
    """
    _typed(release, Release)
    _typed(unit, UnitId)
    _typed(environment, Environment)
    _require(unit in release.units and type(historical_v1) is bool, 'Invalid recovery scope or version.')
    history = _history(receipts)
    v1_promotions = _records(v1_promotions, V1PromotionReceipt)
    if historical_v1:
        _require(environment is Environment.HOM and manifest_digest is not None,
                 'Historical recovery requires HOM and a verified manifest digest.')
        matches = [item for item in v1_promotions if item.release == release.ref]
        _require(len(matches) <= 1, 'Ambiguous V1 aggregate.')
        if not matches:
            return None
        target = matches[0]
        _require(target.manifest_digest == manifest_digest and target.digests
                 == tuple((item.artifact, item.digest) for item in release.images),
                 'V1 aggregate binds different manifest content.')
        return target
    _require(all(item.unit == unit and item.environment is environment for item in history),
             'Receipt history does not belong to the recovery unit and environment.')
    if op_id is not None:
        _typed(op_id, OperationId)
    matches = [item for item in history if item.release == release.ref
               and (op_id is None or item.op_id == op_id)]
    _require(len(matches) <= 1, 'Choose an explicit operation for ambiguous recovery history.')
    if not matches or matches[0].status is not TerminalStatus.PROMOTED:
        return None
    target = matches[0]
    _require(target.digests == tuple((name, release.image(name).digest) for name in unit.unit.members),
             'Recovery receipt binds different image content.')
    return target


def aggregate_ready(release: Release, environment: Environment, receipts: tuple[TerminalReceipt, ...],
                    observations: tuple[UnitObservation, ...], evidence: tuple[DerivedEvidence, ...]) -> bool:
    """Require simultaneous whole-release proof before a v2 aggregate is proposed."""
    _typed(release, Release)
    _typed(environment, Environment)
    observations = _observations(release, environment, observations)
    receipts = _history(receipts)
    evidence = _records(evidence, DerivedEvidence)
    by_unit = {}
    for receipt in receipts:
        _require(receipt.unit in release.units and receipt.environment is environment
                 and receipt.release == release.ref and receipt.unit not in by_unit,
                 'Aggregate receipts are ambiguous or bind another release.')
        by_unit[receipt.unit] = receipt
    _require(all(item.unit in by_unit and item.agrees_with(by_unit[item.unit]) for item in evidence),
             'Aggregate evidence contradicts its receipt.')
    if set(by_unit) != set(release.units):
        return False
    for observation in observations:
        receipt = by_unit[observation.unit]
        expected = tuple((name, release.image(name).digest) for name in observation.unit.unit.members)
        if (receipt.status is not TerminalStatus.PROMOTED or receipt.digests != expected
                or receipt.op_id.action is not OperationAction.PROMOTE or observation.held
                or not _evidence_agrees(receipt, tuple(item for item in evidence if item.unit == receipt.unit))
                or any(state.current != release.ref or state.digest != release.image(state.artifact).digest
                       for state in observation.states)
                or tuple((item.artifact, item.digest) for item in observation.stable) != expected):
            return False
    return True
