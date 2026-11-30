"""KI-27. Whole-release barriers after the destination lock and a frozen, rechecked copy plan."""
from dataclasses import dataclass, replace

from distroless_factory.lifecycle import rules
from distroless_factory.lifecycle.identity import OperationAction
from distroless_factory.lifecycle.model import (
    ArtifactState, DerivedEvidence, Eligibility, Environment, Gate, GateStatus, HoldCause,
    Operation, TerminalStatus, UnitObservation,
)


class PromotionHold(Exception):
    """A missing or contradictory observation stops the operation at this barrier."""


def require(condition, reason):
    if not condition:
        raise PromotionHold(reason)


@dataclass(frozen=True)
class RecordsView:
    states: object
    receipts: object
    registry: object

    def observe(self, release, environment):
        observations = []
        for unit in release.units:
            members = unit.unit.members
            states = tuple(self.states.read(environment, member) or ArtifactState(environment, member)
                           for member in members)
            stable = tuple(self.registry.read_stable(environment, member) for member in members)
            observations.append(UnitObservation(unit, environment, states, stable))
        return tuple(observations)

    def proven(self, release, environment, operations):
        require(len(operations) == len(release.units), 'missing promotion operation for a unit')
        receipts, events = [], []
        for unit, operation in zip(release.units, operations, strict=True):
            receipt = self.receipts.read(environment, unit, operation)
            require(receipt is not None and receipt.op_id == operation and receipt.unit == unit,
                    'missing or mismatched terminal receipt')
            receipts.append(receipt)
            events.extend(self.receipts.evidence(environment, unit, operation))
        require(rules.aggregate_ready(release, environment, tuple(receipts),
                                      self.observe(release, environment), tuple(events)),
                'whole-release promotion is unproven')
        return tuple(receipts)


def verify_gates(verifier, environment, release):
    for image in release.images:
        results = tuple(verifier.verify(environment, release.ref.producer, image))
        require(len(results) == 2 and {r.gate for r in results} == {Gate.TRUST, Gate.SCAN}
                and all(r.status is GateStatus.PASSED and r.artifact == image.artifact
                        and r.digest == image.digest for r in results),
                f'{environment.value} TRUST/SCAN inconclusive for {image.artifact}')


def execute_hom(operation, release, *, writer, reader, policies, approval, clock, copy_and_verify,
                previously_bound, bind_plan):
    """Caller holds the single HOM destination lock through the final independent reads.

    Only a byte-identical persisted plan can resume holds left by this exact operation.
    Each unit receipt describes a completed registry read-back. Aggregate success is
    returned only after every receipt, evidence record and final state is read back.
    """
    env = Environment.HOM
    require(isinstance(operation, Operation) and operation.environment is env
            and operation.action is OperationAction.PROMOTE and operation.release == release.ref
            and operation.units == release.units, 'operation does not bind this whole release')
    observations = reader.observe(release, env)
    previous = {}
    for obs in observations:
        receipt = reader.receipts.read(env, obs.unit, operation.op_id)
        if receipt is not None:
            require(previously_bound and receipt.status is TerminalStatus.PROMOTED
                    and receipt.release == release.ref and receipt.environment is env,
                    'conflicting terminal result for operation')
            previous[obs.unit] = receipt

    # Evaluate holds conservatively. Only our own durable, matching plan can explain
    # WRITE_IN_PROGRESS and the old-or-candidate ECR value across a process restart.
    admission = []
    for obs in observations:
        states, stable = [], []
        for state, seen in zip(obs.states, obs.stable, strict=True):
            if state.held:
                require(previously_bound and state.hold.cause is HoldCause.WRITE_IN_PROGRESS
                        and state.hold.operation == operation.op_id and state.hold.pending == release.ref
                        and seen.digest in (state.digest, release.image(state.artifact).digest),
                        'destination contains a foreign hold or an unexpected stable')
                states.append(replace(state, hold=None))
                stable.append(replace(seen, digest=state.digest))
            else:
                states.append(state)
                stable.append(seen)
        admission.append(replace(obs, states=tuple(states), stable=tuple(stable)))
    decision = rules.evaluate(release, approval, tuple(admission), policies.promotion(env),
                              policies.accepted_producers(), policies.quarantined(), clock.now(),
                              requested=release.ref)
    if decision.status is Eligibility.CURRENT:
        require(previously_bound and len(previous) == len(release.units),
                'current destination belongs to another operation')
        copy_and_verify(read_only=True)
        return reader.proven(release, env, (operation.op_id,) * len(release.units))
    require(decision.status is Eligibility.ELIGIBLE,
            'HOM policy refused release ' + ', '.join(str(r) for r in decision.reasons))
    bind_plan()
    copy_and_verify(read_only=False)

    return _write_stable_and_finish(operation, release, writer, reader, clock, observations, previous)


def execute_hom_recovery(operation, release, *, writer, reader, clock, baseline, before_write):
    """Use the same release-wide barriers after protected KI-28 admission."""
    require(isinstance(operation, Operation) and operation.environment is Environment.HOM
            and operation.action is OperationAction.RECOVER and operation.release == release.ref
            and operation.units == release.units, 'recovery does not bind the whole HOM release')
    observations = reader.observe(release, Environment.HOM)
    previous = {}
    for obs in observations:
        receipt = reader.receipts.read(Environment.HOM, obs.unit, operation.op_id)
        if receipt is not None:
            expected = tuple((name, release.image(name).digest) for name in obs.unit.unit.members)
            require(receipt.release == release.ref and receipt.environment is Environment.HOM
                    and receipt.op_id == operation.op_id and receipt.unit == obs.unit
                    and receipt.status is TerminalStatus.PROMOTED and receipt.digests == expected,
                    'conflicting terminal result for HOM recovery')
            previous[obs.unit] = receipt
        initial = replace(obs, states=tuple(baseline[state.artifact] for state in obs.states))
        held = rules.holds_for(operation, initial, release=release)
        for state, seen, old, pending in zip(obs.states, obs.stable, initial.states, held, strict=True):
            candidate = release.image(state.artifact).digest
            if state == old and seen.digest == old.digest:
                continue
            if state == pending and seen.digest in (old.digest, candidate):
                continue
            require(receipt is not None and state.current == release.ref and seen.digest == state.digest == candidate
                    and state.held and state.hold.cause is HoldCause.POST_RECOVERY
                    and state.hold.pending == release.ref and state.hold.operation == operation.op_id
                    and state.hold.detail == operation.reason, 'HOM recovery destination differs from intent')
            evidence = reader.receipts.evidence(Environment.HOM, obs.unit, operation.op_id)
            final = rules.states_after_success(operation, release, initial, receipt=receipt, evidence=evidence)
            require(state == next(member for member in final if member.artifact == state.artifact),
                    'HOM recovery final watermark differs')
    return _write_stable_and_finish(operation, release, writer, reader, clock, observations, previous, before_write)


def _write_stable_and_finish(operation, release, writer, reader, clock, observations, previous, before_write=lambda: None):
    env = operation.environment
    # Release-wide barriers: all holds, all registry writes, all independent reads.
    for obs in observations:
        for old, held in zip(obs.states, rules.holds_for(operation, obs, release=release), strict=True):
            if (operation.action is OperationAction.RECOVER and old.held
                    and old.hold.cause is HoldCause.POST_RECOVERY and old.hold.operation == operation.op_id):
                continue
            if old != held:
                before_write()
                writer.states.write(held)
            require(reader.states.read(env, old.artifact) == held, 'destination hold read-back differs')
    for image in release.images:
        if reader.registry.read_stable(env, image.artifact).digest != image.digest:
            before_write()
            writer.registry.write_stable(env, image)
    after = reader.observe(release, env)
    require(all(stable.digest == release.image(stable.artifact).digest
                for obs in after for stable in obs.stable), 'stable read-back differs from approved digest')
    receipts = tuple(rules.receipt_from_read_back(operation, release, obs.unit, obs.stable,
                                                   clock.now(), existing=previous.get(obs.unit))
                     for obs in after)
    for receipt in receipts:
        before_write()
        writer.receipts.create(receipt)
        require(reader.receipts.read(env, receipt.unit, operation.op_id) == receipt,
                'terminal receipt read-back differs')
    final = []
    for obs, receipt in zip(after, receipts, strict=True):
        event = DerivedEvidence(receipt.evidence, obs.unit, operation.op_id, env,
                                release.ref, receipt.completed_at)
        before_write()
        writer.receipts.record(event)
        evidence = reader.receipts.evidence(env, obs.unit, operation.op_id)
        final.extend(rules.states_after_success(operation, release, obs, receipt=receipt, evidence=evidence))
    for state in final:
        before_write()
        writer.states.write(state)
    if operation.action is OperationAction.RECOVER:
        require(all(reader.states.read(env, state.artifact) == state
                    and reader.registry.read_stable(env, state.artifact).digest == state.digest for state in final),
                'HOM recovery final state or stable differs')
        return receipts
    return reader.proven(release, env, (operation.op_id,) * len(release.units))
