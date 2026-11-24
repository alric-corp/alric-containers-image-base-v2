"""Cycle retry policy (#235, #179): failure classes, PASS/RETRY/REMEDIATE/HOLD, limits and idempotent writes.

Pure functions over plain values. Nothing here reads a service, writes, sleeps, dispatches or reads
a clock: the caller passes ``now`` and the observed state, and carries the decision out. No AWS, no
GitHub, no workflow and no orchestrator is touched; the orchestrator (#179) and the CLI/workflow
steps listed in docs/engineering/contrato-retry-remediate-lease-autonomia.md consume these functions
in a later item.

Decisions (``decide``):
  PASS       the step succeeded AND the result was read back. A request that returned success but was
             not read back is not a PASS (a request and its read-back are different things).
  RETRY      the failure is transient and provably wrote nothing (``effect`` NONE): run the same
             operation again, with the same ``op_id``, after a deterministic backoff.
  REMEDIATE  the cause is known and has an automatic repair, or the effect of the failed call is
             unknown or partial: first reconcile (read the destination), then, if ``decide_write``
             allows, write. Never a blind rerun of a write.
  HOLD       stop this unit. Permanent causes, unknown causes, exhausted limits and a unit already in
             HOLD end here. HOLD is sticky: this module never lifts it; only an operator action does.

Not covered: the real transports, the real lease, a destination that does not check the fencing
token (see cycle_destination_lease.py), and the choice of the shared limits' final values (the
defaults below are a proposal; the Owner fixes them).
"""
from dataclasses import dataclass
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cycle_limits_contract as contract  # noqa: E402

PASS, RETRY, REMEDIATE, HOLD = 'PASS', 'RETRY', 'REMEDIATE', 'HOLD'
OUTCOMES = (PASS, RETRY, REMEDIATE, HOLD)

TRANSIENT, REMEDIABLE, PERMANENT, UNKNOWN = 'TRANSIENT', 'REMEDIABLE', 'PERMANENT', 'UNKNOWN'

# What the failed call did to the destination. Anything not listed here is read as UNKNOWN_EFFECT.
EFFECT_NONE, EFFECT_PARTIAL, EFFECT_UNKNOWN = 'NONE', 'PARTIAL', 'UNKNOWN'
EFFECTS = (EFFECT_NONE, EFFECT_PARTIAL, EFFECT_UNKNOWN)

# Closed code tables. A code that is in none of them is UNKNOWN, and UNKNOWN is HOLD.
TRANSIENT_CODES = frozenset({'THROTTLED', 'TIMEOUT', 'SERVICE_UNAVAILABLE', 'NETWORK', 'RATE_LIMITED',
                             'RUNNER_LOST', 'HTTP_5XX'})
# code -> repair action the caller runs before any new write
REMEDIABLE_CODES = {
    'STALE_PLAN': 'REPLAN',
    'INTERRUPTED_OPERATION': 'RECONCILE',
    'UNCONFIRMED_WRITE': 'RECONCILE',
    'STATE_DRIFT': 'RECONCILE',
    'EVIDENCE_MISSING': 'REPRODUCE_EVIDENCE',
}
PERMANENT_CODES = frozenset({'ACCESS_DENIED', 'INTEGRITY_VIOLATION', 'POLICY_REFUSED', 'SCAN_FAILED',
                             'TRUST_FAILED', 'SIGNATURE_INVALID', 'CONTRACT_VIOLATION', 'LEASE_FENCED',
                             'OPERATION_REUSED', 'HOLD_PRESENT'})

# Ceiling of one operation (CL-09 section 10.4); the single definition lives in the shared contract.
MAX_DURATION_CEILING = contract.MAX_DURATION_CEILING
MAX_ATTEMPTS_CEILING = 10
MAX_ACTIVE_UNITS_CEILING = 8


def _int(value):
    return isinstance(value, int) and not isinstance(value, bool)


@dataclass(frozen=True)
class RetryLimits:
    """The limits of #235 (names fixed by the contract document and by cycle_limits_contract)."""
    max_attempts: int = 3
    max_duration_seconds: int = 1800
    backoff_base_seconds: int = 30
    backoff_max_seconds: int = 300
    max_active_units: int = 1

    def __post_init__(self):
        for name in ('max_attempts', 'max_duration_seconds', 'backoff_base_seconds',
                     'backoff_max_seconds', 'max_active_units'):
            if not _int(getattr(self, name)) or getattr(self, name) < 1:
                raise ValueError(f'{name} must be an integer >= 1')
        if self.max_attempts > MAX_ATTEMPTS_CEILING:
            raise ValueError(f'max_attempts above {MAX_ATTEMPTS_CEILING}')
        if self.max_duration_seconds > MAX_DURATION_CEILING:
            raise ValueError(f'max_duration_seconds above {MAX_DURATION_CEILING}')
        if self.max_active_units > MAX_ACTIVE_UNITS_CEILING:
            raise ValueError(f'max_active_units above {MAX_ACTIVE_UNITS_CEILING}')
        if self.backoff_max_seconds < self.backoff_base_seconds:
            raise ValueError('backoff_max_seconds below backoff_base_seconds')


DEFAULT_LIMITS = RetryLimits()


@dataclass(frozen=True)
class Failure:
    code: str
    effect: str = EFFECT_UNKNOWN


@dataclass(frozen=True)
class Outcome:
    """What one attempt reported. ``read_back_confirmed`` is the read of the destination after it."""
    succeeded: bool
    read_back_confirmed: bool = False
    failure: Failure | None = None


@dataclass(frozen=True)
class AttemptState:
    """History of one unit's operation: attempts made so far (the failed one included)."""
    attempts: int
    first_started_at: float
    held: bool = False


@dataclass(frozen=True)
class Decision:
    outcome: str
    reason: str
    failure_class: str | None = None
    action: str | None = None
    delay_seconds: int = 0
    not_before: float | None = None


def classify_failure(failure):
    """Deterministic class of a failure. Permanent causes win; an unknown or partial effect of a
    non-permanent cause is REMEDIABLE (reconcile first); an unlisted code is UNKNOWN."""
    code = failure.code if isinstance(failure, Failure) and isinstance(failure.code, str) else None
    effect = failure.effect if isinstance(failure, Failure) and failure.effect in EFFECTS else EFFECT_UNKNOWN
    if code in PERMANENT_CODES:
        return PERMANENT
    if code in TRANSIENT_CODES:
        return TRANSIENT if effect == EFFECT_NONE else REMEDIABLE
    if code in REMEDIABLE_CODES:
        return REMEDIABLE
    return UNKNOWN


def backoff_seconds(limits, attempt):
    """Delay before attempt ``attempt + 1``: base * 2**(attempt-1), capped. No jitter: the caller's
    runs are serialized per destination, so there is no herd to spread."""
    if not _int(attempt) or attempt < 1:
        raise ValueError('attempt must be an integer >= 1')
    return min(limits.backoff_max_seconds, limits.backoff_base_seconds * 2 ** min(attempt - 1, 62))


def _hold(reason, failure_class=None):
    return Decision(HOLD, reason, failure_class)


def decide(outcome, state, limits, now):
    """PASS, RETRY, REMEDIATE or HOLD for one unit's last attempt."""
    if state.held:
        return _hold('ALREADY_HELD')
    if not isinstance(outcome, Outcome) or not _int(state.attempts) or state.attempts < 1:
        return _hold('MALFORMED_INPUT')
    failure = outcome.failure
    if outcome.succeeded is True:
        if failure is not None:
            return _hold('SUCCESS_WITH_FAILURE')
        if outcome.read_back_confirmed is True:
            return Decision(PASS, 'CONFIRMED')
        failure = Failure('UNCONFIRMED_WRITE', EFFECT_UNKNOWN)
    elif failure is None:
        failure = Failure('UNSPECIFIED', EFFECT_UNKNOWN)
    klass = classify_failure(failure)
    if klass in (PERMANENT, UNKNOWN):
        return _hold(failure.code if klass == PERMANENT else 'UNKNOWN_CAUSE', klass)
    if state.attempts >= limits.max_attempts:
        return _hold('MAX_ATTEMPTS', klass)
    if now - state.first_started_at >= limits.max_duration_seconds:
        return _hold('MAX_DURATION', klass)
    if klass == TRANSIENT:
        delay = backoff_seconds(limits, state.attempts)
        if now + delay - state.first_started_at >= limits.max_duration_seconds:
            return _hold('MAX_DURATION_BEFORE_NEXT', klass)
        return Decision(RETRY, failure.code, klass, 'RERUN_SAME_OP_ID', delay, now + delay)
    return Decision(REMEDIATE, failure.code, klass, REMEDIABLE_CODES.get(failure.code, 'RECONCILE'), 0, now)


# --- idempotency by op_id, revalidation before a write, reconciliation ------------------------------

STARTED, DONE = 'STARTED', 'DONE'
WRITE, SKIP_ALREADY_APPLIED, REFUSE_STALE, REFUSE_REUSED, HOLD_UNKNOWN = (
    'WRITE', 'SKIP_ALREADY_APPLIED', 'REFUSE_STALE', 'REFUSE_REUSED', 'HOLD_UNKNOWN')
_OP_ID = re.compile(r'[A-Za-z0-9._:-]{1,128}')


@dataclass(frozen=True)
class WriteRequest:
    """One logical write. ``planned_from`` is the destination state the plan was made on and
    ``target`` the state it must reach; both are opaque tokens (a digest, a version)."""
    op_id: str
    planned_from: str
    target: str


@dataclass(frozen=True)
class OperationRecord:
    request: WriteRequest
    status: str


@dataclass(frozen=True)
class Observed:
    """The destination read now. ``known`` False: the read failed or was not conclusive."""
    state: str | None
    known: bool


@dataclass(frozen=True)
class WriteDecision:
    action: str
    reason: str
    record_status_after: str | None = None


def decide_write(request, record, observed):
    """May this op_id write now? Revalidates against the destination read at this moment.

    A write happens only when the destination still holds ``planned_from``. A destination that
    already holds ``target`` is never written again (a rerun after an interruption does not
    duplicate). Anything else, or an unknown read, writes nothing. This function is a decision on
    one read: a legitimate writer that moves the destination after the read is stopped only by the
    destination's own check (the fencing token or a conditional write), never by this function.
    """
    if not isinstance(request, WriteRequest) or not _OP_ID.fullmatch(str(request.op_id)):
        return WriteDecision(HOLD_UNKNOWN, 'MALFORMED_REQUEST')
    if record is not None and record.request != request:
        return WriteDecision(REFUSE_REUSED, 'OPERATION_REUSED')
    if not isinstance(observed, Observed) or observed.known is not True or observed.state is None:
        return WriteDecision(HOLD_UNKNOWN, 'DESTINATION_NOT_READ')
    if observed.state == request.target:
        return WriteDecision(SKIP_ALREADY_APPLIED, 'TARGET_PRESENT', DONE)
    if observed.state == request.planned_from and (record is None or record.status == STARTED):
        return WriteDecision(WRITE, 'PLANNED_FROM_PRESENT', STARTED)
    return WriteDecision(REFUSE_STALE, 'DESTINATION_MOVED')


COMPLETED, NOT_APPLIED, DIVERGED, INDETERMINATE, NOTHING_PENDING = (
    'COMPLETED', 'NOT_APPLIED', 'DIVERGED', 'INDETERMINATE', 'NOTHING_PENDING')


def reconcile(request, record, observed):
    """Class of an operation that may have been interrupted, from the destination read.

    COMPLETED: the target is there (record the DONE, write nothing). NOT_APPLIED: planned_from is
    still there (the write may be redone with the same op_id). DIVERGED: the destination moved to
    something else (HOLD). INDETERMINATE: not read (HOLD). NOTHING_PENDING: no record and the target
    absent, nothing was started.
    """
    decision = decide_write(request, record, observed)
    if decision.action == REFUSE_REUSED:
        return INDETERMINATE
    if decision.action == HOLD_UNKNOWN:
        return INDETERMINATE
    if decision.action == SKIP_ALREADY_APPLIED:
        return COMPLETED
    if decision.action == WRITE:
        return NOT_APPLIED if record is not None else NOTHING_PENDING
    return DIVERGED


# --- unit isolation ----------------------------------------------------------------------------------

@dataclass(frozen=True)
class UnitPlan:
    done: tuple
    held: tuple
    runnable: tuple
    waiting: tuple
    deferred: tuple


def plan_units(decisions, limits, now):
    """Split units by decision. A unit in HOLD never blocks another. At most ``max_active_units``
    units run at once; the rest are deferred (sorted by unit id, so the choice is deterministic).
    ``waiting`` holds RETRY units whose ``not_before`` has not come."""
    done, held, ready, waiting = [], [], [], []
    for unit in sorted(decisions):
        decision = decisions[unit]
        if decision.outcome == PASS:
            done.append(unit)
        elif decision.outcome == HOLD:
            held.append(unit)
        elif decision.outcome in (RETRY, REMEDIATE):
            if decision.not_before is not None and decision.not_before > now:
                waiting.append(unit)
            else:
                ready.append(unit)
        else:
            held.append(unit)
    return UnitPlan(tuple(done), tuple(held), tuple(ready[:limits.max_active_units]), tuple(waiting),
                    tuple(ready[limits.max_active_units:]))
