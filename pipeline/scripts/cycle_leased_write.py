"""One destination write under the destination lease (#235), over injectable ports.

Composition only: ``cycle_destination_lease`` (lease, token, fenced write) and ``cycle_retry_policy``
(``decide_write``, one ``op_id`` per logical write). It adds no storage, no driver and no new protocol.
No production module calls it yet: the runner and workflow wiring is a later item that needs its own
reservation (see docs/engineering/contrato-retry-remediate-lease-autonomia.md, sections 5 and 7).

Order, each step able to stop the write and none able to force it:
  1. acquire the lease. Held by another, an unreadable record, or a store that gives no conclusive
     answer: nothing is written (HOLD; there is no valid authority).
  2. read the destination NOW, ask ``decide_write`` and bind it to the stored record (below). Target
     already there: no write (a retry of the same ``op_id`` or a duplicate event does not duplicate).
     Destination moved, diverged or not read: no write.
  3. write with the lease token. The destination reports a token lower than the highest it accepted in
     one of two ways, and the result keeps them apart:
       * refused BEFORE any effect (``StaleToken``): ``REFUSED / LEASE_FENCED``, and nothing was stored;
       * stored and then detected (``PersistedThenFenced``): ``PERSISTED_THEN_FENCED``. The effect IS at
         the destination. It is never ``REFUSED``, ``WRITTEN`` or a success. It names destination, key
         and token, and means: preserve it, reconcile, do not write again.
       * stored, but the destination could not raise its fence and saw no higher token
         (``FenceNotRaised``): ``PERSISTED_UNCONFIRMED``. The effect IS at the destination and the loss of
         the lease is NOT proven; reconcile inconclusively, do not write again, do not call it a loss;
       * a retry after a lost conditional put finds the key holding an effect below the fence (``StaleEffectFound``): ``HOLD / STALE_EFFECT_PRESERVED``, no put.
     Detection is not exclusion: nothing here stops an old holder from writing, and nothing here is
     atomic fencing or durable fencing.
  4. release the lease, whatever happened. A release that finds the lease already lost is ignored.

The observation ``decide_write`` acts on is bound to the record the destination holds (``inspect_effect``,
one read of value, token and fence). A target is ``ALREADY_APPLIED``, and a plan is written, only if that
record IS the observed value and is not below the fence. A stored value below the fence is a persisted
effect of a holder that lost the lease: it is preserved, whether the plan wants to skip or to write over
it, and the result is ``HOLD / STALE_EFFECT_PRESERVED`` with no put. A record that is not the observed
value (the destination moved between the two reads), or a target that is not stored, is
``HOLD / DESTINATION_DIVERGED``, before any put. The next holder decides from the record. A destination
that cannot say gives ``HOLD / STALE_EFFECT_NOT_INSPECTABLE``. Limit: a holder that moves the key after
this read is detected only by the destination's own token check (step 3), not here.

What this does NOT do: prove that a real store makes the lease atomic, give fencing at a destination
that does not check the token (an image push, a plain S3 record), persist the ``OperationRecord``
(the caller passes the one it has), or renew during a long write. Option A of D60 section 7 stays the
operational mechanism until the Owner decides where the lease lives.
"""
from dataclasses import dataclass
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cycle_destination_lease as lease  # noqa: E402
import cycle_retry_policy as policy  # noqa: E402

WRITTEN, ALREADY_APPLIED, REFUSED, HOLD = 'WRITTEN', 'ALREADY_APPLIED', 'REFUSED', 'HOLD'
PERSISTED_THEN_FENCED = 'PERSISTED_THEN_FENCED'   # the write took effect, then the lease loss was detected
PERSISTED_UNCONFIRMED = 'PERSISTED_UNCONFIRMED'   # the write took effect, the fence was not raised, no loss seen


@dataclass(frozen=True)
class LeasedWrite:
    outcome: str
    reason: str
    token: int | None = None
    destination: str | None = None    # set for PERSISTED_THEN_FENCED and STALE_EFFECT_*: where to reconcile
    key: str | None = None


def _guard(destination_port, destination, key, observed, decision, held):
    """Bind the decision to the record the destination holds NOW. Returns ``(LeasedWrite, None)`` to stop,
    or ``(None, effect)`` to go on, ``effect`` being the record examined, which the write is bound to.
    ``decision`` acts (WRITE or SKIP) only on what ``observed`` says; the destination is
    read once more (``inspect_effect``) and both must be the same value:
      * a stored value below the fence is a persisted effect of a holder that lost the lease. It is
        preserved: no write over it and no ALREADY_APPLIED (HOLD / STALE_EFFECT_PRESERVED);
      * a stored value that is not the observed one means the destination moved between the two
        reads: HOLD / DESTINATION_DIVERGED, before any put and before declaring anything applied;
      * a target observed but absent from the destination is not applied: the same HOLD."""
    try:
        effect = destination_port.inspect_effect(destination, key)
    except NotImplementedError:
        return LeasedWrite(HOLD, 'STALE_EFFECT_NOT_INSPECTABLE', held.token, destination, key), None
    except (lease.LeaseRecordInvalid, lease.StoreIndeterminate):
        return LeasedWrite(HOLD, 'DESTINATION_NOT_READ', held.token, destination, key), None
    if effect.value is None:
        if decision.action == policy.SKIP_ALREADY_APPLIED:
            return LeasedWrite(HOLD, 'DESTINATION_DIVERGED', held.token, destination, key), None
        return None, effect              # nothing stored under this key: planned_from is a baseline
    if effect.value != observed.state:
        return LeasedWrite(HOLD, 'DESTINATION_DIVERGED', held.token, destination, key), None
    if effect.stale:
        return LeasedWrite(HOLD, 'STALE_EFFECT_PRESERVED', held.token, destination, key), None
    return None, effect


def leased_write(manager, destination_port, read_destination, destination, holder, request, key, payload,
                 record=None):
    """Run one write of ``request`` on ``destination``. ``read_destination()`` returns ``policy.Observed``."""
    try:
        held = manager.acquire(destination, holder)
    except lease.LeaseHeld:
        return LeasedWrite(HOLD, 'HOLD_PRESENT')
    except (lease.LeaseRecordInvalid, lease.StoreIndeterminate):
        return LeasedWrite(HOLD, 'LEASE_UNAVAILABLE')
    try:
        observed = read_destination()
        decision = policy.decide_write(request, record, observed)
        if decision.action not in (policy.SKIP_ALREADY_APPLIED, policy.WRITE):
            return LeasedWrite(HOLD if decision.action == policy.HOLD_UNKNOWN else REFUSED,
                               decision.reason, held.token)
        stop, examined = _guard(destination_port, destination, key, observed, decision, held)
        if stop is not None:
            return stop
        if decision.action == policy.SKIP_ALREADY_APPLIED:
            return LeasedWrite(ALREADY_APPLIED, decision.reason, held.token)
        try:
            lease.fenced_write_bound(destination_port, held, key, payload, examined)
        except lease.StaleToken:
            return LeasedWrite(REFUSED, 'LEASE_FENCED', held.token)      # refused before any effect
        except lease.DestinationMoved:
            return LeasedWrite(HOLD, 'DESTINATION_DIVERGED', held.token, destination, key)   # no put made
        except lease.StaleEffectFound:
            return LeasedWrite(HOLD, 'STALE_EFFECT_PRESERVED', held.token, destination, key)   # no put made
        except lease.PersistedThenFenced:
            return LeasedWrite(PERSISTED_THEN_FENCED, 'EFFECT_PERSISTED_LEASE_LOST', held.token,
                               destination, key)
        except lease.FenceNotRaised:
            return LeasedWrite(PERSISTED_UNCONFIRMED, 'EFFECT_PERSISTED_FENCE_NOT_RAISED', held.token,
                               destination, key)
        return LeasedWrite(WRITTEN, decision.reason, held.token)
    finally:
        try:
            manager.release(held)
        except lease.LeaseError:
            pass   # lost or unreadable: the next holder reconciles from the destination, not from us
