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
  3. write with the lease token. The destination decides: a lower token than the highest it has
     accepted is refused (``LEASE_FENCED``), which is the only exclusion of an old holder.
  4. release the lease, whatever happened. A release that finds the lease already lost is ignored.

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


@dataclass(frozen=True)
class LeasedWrite:
    outcome: str
    reason: str
    token: int | None = None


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
            return LeasedWrite(ALREADY_APPLIED, decision.reason, held.token)
        if decision.action != policy.WRITE:
            return LeasedWrite(HOLD if decision.action == policy.HOLD_UNKNOWN else REFUSED,
                               decision.reason, held.token)
        try:
            lease.fenced_write(destination_port, held, key, payload)
        except lease.StaleToken:
            return LeasedWrite(REFUSED, 'LEASE_FENCED', held.token)
        return LeasedWrite(WRITTEN, decision.reason, held.token)
    finally:
        try:
            manager.release(held)
        except lease.LeaseError:
            pass   # lost or unreadable: the next holder reconciles from the destination, not from us
