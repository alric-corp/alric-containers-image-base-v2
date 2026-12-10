"""One destination write under the destination lease (#235), over injectable ports.

Composition only: ``cycle_destination_lease`` (lease, token, fenced write) and ``cycle_retry_policy``
(``decide_write``, one ``op_id`` per logical write). It adds no storage, no driver and no new protocol.
No production module calls it yet: the runner and workflow wiring is a later item that needs its own
reservation (see docs/engineering/contrato-retry-remediate-lease-autonomia.md, sections 5 and 7).

Order, each step able to stop the write and none able to force it:
  1. acquire the lease. Held by another, an unreadable record, or a store that gives no conclusive
     answer: nothing is written (HOLD; there is no valid authority).
  2. read the destination NOW and ask ``decide_write``. Target already there: no write (a retry of the
     same ``op_id`` or a duplicate event does not duplicate). Destination moved or not read: no write.
  3. write with the lease token. The destination reports a token lower than the highest it accepted in
     one of two ways, and the result keeps them apart:
       * refused BEFORE any effect (``StaleToken``): ``REFUSED / LEASE_FENCED``, and nothing was stored;
       * stored and then detected (``PersistedThenFenced``): ``PERSISTED_THEN_FENCED``. The effect IS at
         the destination. It is never ``REFUSED``, ``WRITTEN`` or a success. It names destination, key
         and token, and means: preserve it, reconcile, do not write again.
     Detection is not exclusion: nothing here stops an old holder from writing, and nothing here is
     atomic fencing or durable fencing.
  4. release the lease, whatever happened. A release that finds the lease already lost is ignored.

A target already at the destination is ``ALREADY_APPLIED`` only if the destination says the stored
value is not a stale effect (``stale_effect``). A stored value whose token is below the destination's
fence is a persisted effect of a holder that lost the lease: it is preserved and the result is
``HOLD / STALE_EFFECT_PRESERVED``, with no second write. The next holder decides from the record. A
destination that cannot say gives ``HOLD / STALE_EFFECT_NOT_INSPECTABLE``.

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


@dataclass(frozen=True)
class LeasedWrite:
    outcome: str
    reason: str
    token: int | None = None
    destination: str | None = None    # set for PERSISTED_THEN_FENCED and STALE_EFFECT_*: where to reconcile
    key: str | None = None


def _applied_or_stale(destination_port, destination, key, decision, held):
    try:
        stale = destination_port.stale_effect(destination, key)
    except NotImplementedError:
        return LeasedWrite(HOLD, 'STALE_EFFECT_NOT_INSPECTABLE', held.token, destination, key)
    except (lease.LeaseRecordInvalid, lease.StoreIndeterminate):
        return LeasedWrite(HOLD, 'DESTINATION_NOT_READ', held.token, destination, key)
    if stale:
        return LeasedWrite(HOLD, 'STALE_EFFECT_PRESERVED', held.token, destination, key)
    return LeasedWrite(ALREADY_APPLIED, decision.reason, held.token)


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
        decision = policy.decide_write(request, record, read_destination())
        if decision.action == policy.SKIP_ALREADY_APPLIED:
            return _applied_or_stale(destination_port, destination, key, decision, held)
        if decision.action != policy.WRITE:
            return LeasedWrite(HOLD if decision.action == policy.HOLD_UNKNOWN else REFUSED,
                               decision.reason, held.token)
        try:
            lease.fenced_write(destination_port, held, key, payload)
        except lease.StaleToken:
            return LeasedWrite(REFUSED, 'LEASE_FENCED', held.token)      # refused before any effect
        except lease.PersistedThenFenced:
            return LeasedWrite(PERSISTED_THEN_FENCED, 'EFFECT_PERSISTED_LEASE_LOST', held.token,
                               destination, key)
        return LeasedWrite(WRITTEN, decision.reason, held.token)
    finally:
        try:
            manager.release(held)
        except lease.LeaseError:
            pass   # lost or unreadable: the next holder reconciles from the destination, not from us
