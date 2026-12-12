"""Durable lease per destination with a monotonic fencing token (#235, #179), over injectable ports.

This module owns the lease protocol and two in-memory doubles. It contains no driver: no AWS call,
no S3 key, no prefix, no bucket. A real store is an adapter of a later item that implements
``LeaseStore`` and does what the contract document asks of it.

What the lease guarantees, and its mechanism:
  * Acquisition: one conditional create (nothing there yet) or one conditional replace (the version
    just read). At most one of two racing acquirers wins, if and only if the store makes the
    condition atomic. That is a requirement on the real store, not something this module proves.
  * Token: every acquisition writes ``previous token + 1``. A record is never deleted: release only
    marks it, so the token never goes backwards. A store that loses the record loses monotonicity.
What it does NOT guarantee:
  * An expired lease alone excludes nobody. Expiry only lets another holder take over. A holder
    that was paused or whose clock is skewed does not know it lost the lease and may still write.
    A destination can only REFUSE a token lower than the highest it has accepted BEFORE it writes
    (``FencedDestination``, ``StaleToken``: nothing was written). A destination that can only notice
    afterwards raises ``PersistedThenFenced``: the effect IS stored and the loss was DETECTED, not
    prevented. Detection does not exclude the old holder and is not durable fencing or atomic
    exclusion. A destination with no such check (for example an image push with no token check) is
    not protected by this lease: that case stays open and is named in the contract document.
  * A local check "my lease is still valid" before a write is a hint, not a guarantee: the lease can
    be taken between the check and the write.
Time is the store's (``server_time``), not the holder's.
"""
from dataclasses import dataclass, replace
import json
import re
import threading

MAX_TTL_SECONDS = 3000     # a run ends before the last 10 minutes of a 3600 s session (CL-09 10.4)
_DESTINATION = re.compile(r'[A-Za-z0-9._-]{1,128}')
_HOLDER = re.compile(r'[A-Za-z0-9._:-]{1,128}')


class LeaseError(Exception):
    pass


class LeaseHeld(LeaseError):
    """Another holder has the lease, or won the race for it."""


class LeaseLost(LeaseError):
    """The caller no longer holds the lease; it must stop writing."""


class LeaseRecordInvalid(LeaseError):
    """The stored record cannot be read as a lease. Never overwritten: the destination is on HOLD."""


class StoreIndeterminate(LeaseError):
    """The store did not answer conclusively (a lost response). The effect is unknown."""


class PersistedThenFenced(Exception):
    """The write TOOK EFFECT at the destination and the destination then found that the token was no
    longer the highest it had accepted. Not a refusal: the stale effect is stored. The caller must
    preserve it and reconcile; it must not report success, report a refusal or write again."""

    def __init__(self, destination, key, token, fence_token):
        super().__init__(f'{destination}/{key}: token {token} persisted below the fence {fence_token}')
        self.destination, self.key, self.token, self.fence_token = destination, key, token, fence_token


class FenceNotRaised(Exception):
    """The write TOOK EFFECT at the destination and the destination could not raise its fence (the
    conditional update kept losing), but it saw NO token above this one. Neither a refusal nor a
    confirmed loss of the lease: the effect is stored and the loss is unproven. The caller must preserve
    the effect and reconcile; it must not report success, report a loss or write again."""

    def __init__(self, destination, key, token):
        super().__init__(f'{destination}/{key}: token {token} persisted, the fence could not be raised')
        self.destination, self.key, self.token = destination, key, token


class StaleEffectFound(Exception):
    """Before any put of this call, the key held an effect below the destination's fence (stored by a
    holder that had lost the lease). Nothing of this call was stored and the effect is untouched: the
    caller must preserve it and reconcile, and must not write over it."""

    def __init__(self, destination, key, token, stored_token):
        super().__init__(f'{destination}/{key}: stored token {stored_token} is below the fence')
        self.destination, self.key, self.token, self.stored_token = destination, key, token, stored_token


class DestinationMoved(Exception):
    """The caller decided on a record it had examined (``StoredEffect``) and, before the first put of this
    call, the destination read a different one (other value or token, or a key that was absent and is
    not, or the reverse). Nothing of this call was stored and the record found is untouched: the caller
    must stop and decide again from the destination, not write over what it did not examine."""

    def __init__(self, destination, key, token):
        super().__init__(f'{destination}/{key}: the record is not the one the decision was made on')
        self.destination, self.key, self.token = destination, key, token


class AlreadyExists(Exception):
    pass


class VersionMismatch(Exception):
    pass


class StaleToken(Exception):
    """The destination refused a write whose token is lower than the highest it has accepted."""


@dataclass(frozen=True)
class LeaseRecord:
    destination: str
    holder: str
    token: int
    acquired_at: float
    expires_at: float
    released: bool = False


@dataclass(frozen=True)
class Lease:
    """What the holder keeps. Every operation re-reads the record, so no store version is kept."""
    destination: str
    holder: str
    token: int
    expires_at: float


@dataclass(frozen=True)
class StoredLease:
    record: LeaseRecord
    version: str


def _is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def _is_number(value):
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def encode_lease(record):
    return json.dumps({'schema_version': 1, 'destination': record.destination, 'holder': record.holder,
                       'token': record.token, 'acquired_at': record.acquired_at,
                       'expires_at': record.expires_at, 'released': record.released},
                      sort_keys=True, separators=(',', ':')).encode()


def decode_lease(data):
    """Strict reader. Any deviation raises ``LeaseRecordInvalid``; nothing is repaired."""
    try:
        doc = json.loads(data)
    except (ValueError, TypeError) as exc:
        raise LeaseRecordInvalid('not JSON') from exc
    names = {'schema_version', 'destination', 'holder', 'token', 'acquired_at', 'expires_at', 'released'}
    if not isinstance(doc, dict) or set(doc) != names or doc['schema_version'] != 1 \
            or not _is_int(doc['schema_version']):
        raise LeaseRecordInvalid('wrong shape or schema')
    if not (isinstance(doc['destination'], str) and _DESTINATION.fullmatch(doc['destination'])
            and isinstance(doc['holder'], str) and _HOLDER.fullmatch(doc['holder'])
            and _is_int(doc['token']) and doc['token'] >= 1
            and _is_number(doc['acquired_at']) and _is_number(doc['expires_at'])
            and doc['expires_at'] >= doc['acquired_at'] and isinstance(doc['released'], bool)):
        raise LeaseRecordInvalid('invalid field')
    return LeaseRecord(doc['destination'], doc['holder'], doc['token'], doc['acquired_at'],
                       doc['expires_at'], doc['released'])


class LeaseStore:
    """Port. ``read`` returns (bytes, version) or None. ``create`` must fail with AlreadyExists if the
    key exists; ``replace`` must fail with VersionMismatch unless the key still has ``expected_version``;
    both atomic with the check. A lost response is StoreIndeterminate. ``server_time`` is the store's
    clock."""

    def read(self, key):
        raise NotImplementedError

    def create(self, key, data):
        raise NotImplementedError

    def replace(self, key, data, expected_version):
        raise NotImplementedError

    def server_time(self):
        raise NotImplementedError


@dataclass(frozen=True)
class StoredEffect:
    """What ONE read of a key and of the destination's fence found. ``value`` is None when the key holds
    nothing. ``stale`` is decided from that same read: the stored token is below the fence."""
    value: str | None
    token: int | None
    stale: bool


class FencedDestination:
    """Port. ``write`` has two ways to report a token that is lower than the highest accepted for the
    destination, and they are not interchangeable:

    * ``StaleToken``: refused BEFORE any effect. Nothing of this call was stored.
    * ``PersistedThenFenced``: the write took effect and the loss was detected afterwards. The effect
      stays stored; the port does not undo it.

    * ``FenceNotRaised``: the write took effect, the fence could not be raised and no higher token was
      seen. The loss is NOT proven: preserve the effect and reconcile; it is not ``PersistedThenFenced``.
    * ``StaleEffectFound``: refused BEFORE any put, because the key already held an effect below the
      fence. Nothing of this call was stored and that effect stays as found.

    This port promises DETECTION. It does not promise atomic exclusion between the token check and
    the write, and it is not durable fencing; an implementation that cannot refuse before writing must
    raise ``PersistedThenFenced``, never ``StaleToken``.

    ``stale_effect`` tells whether the value now stored at ``key`` carries a token lower than the
    highest accepted for the destination (a persisted effect of a holder that had already lost the
    lease). It raises on a record it cannot read, and ``NotImplementedError`` when not supported.

    ``inspect_effect`` returns a ``StoredEffect`` from one read: the value, its token and whether it is
    stale. ``leased_write`` binds its decision to that value, so the observation it decides on and the
    record it guards are the same one. Same errors as ``stale_effect``."""

    def write(self, destination, key, payload, token):
        raise NotImplementedError

    def inspect_effect(self, destination, key):
        raise NotImplementedError

    def write_bound(self, destination, key, payload, token, examined):
        """``write`` for a caller that decided on ``examined`` (the ``StoredEffect`` it inspected). A port
        that can bind the write to it raises ``StaleEffectFound`` for a stored effect below the fence and
        ``DestinationMoved`` for any other record than ``examined``, on every attempt that has not yet
        been decided again by a lost conditional put, before its first put. This default only calls
        ``write``: a port that does not override it gives no such binding."""
        return self.write(destination, key, payload, token)

    def stale_effect(self, destination, key):
        raise NotImplementedError


class LeaseManager:
    def __init__(self, store, ttl_seconds):
        if not _is_int(ttl_seconds) or not 1 <= ttl_seconds <= MAX_TTL_SECONDS:
            raise ValueError(f'ttl_seconds must be an integer in 1..{MAX_TTL_SECONDS}')
        self._store = store
        self._ttl = ttl_seconds

    @staticmethod
    def _key(destination):
        if not isinstance(destination, str) or not _DESTINATION.fullmatch(destination):
            raise ValueError('invalid destination name')
        return destination

    def _read(self, destination):
        found = self._store.read(self._key(destination))
        if found is None:
            return None
        data, version = found
        record = decode_lease(data)
        if record.destination != destination:
            raise LeaseRecordInvalid('record names another destination')
        return StoredLease(record, version)

    def _confirm(self, destination, holder, token):
        """After a lost response: the write took effect only if the record now shows this holder at
        this token. Anything else means this caller does not hold the lease."""
        stored = self._read(destination)
        if stored and stored.record.holder == holder and stored.record.token == token \
                and not stored.record.released:
            return Lease(destination, holder, token, stored.record.expires_at)
        raise LeaseHeld('the acquisition was not confirmed by a read-back')

    def acquire(self, destination, holder):
        if not isinstance(holder, str) or not _HOLDER.fullmatch(holder):
            raise ValueError('invalid holder')
        now = self._store.server_time()
        stored = self._read(destination)
        key = self._key(destination)
        if stored is not None and not stored.record.released and now < stored.record.expires_at:
            raise LeaseHeld(f'held by {stored.record.holder} until {stored.record.expires_at}')
        token = 1 if stored is None else stored.record.token + 1
        record = LeaseRecord(destination, holder, token, now, now + self._ttl)
        try:
            if stored is None:
                self._store.create(key, encode_lease(record))
            else:
                self._store.replace(key, encode_lease(record), stored.version)
        except (AlreadyExists, VersionMismatch) as exc:
            raise LeaseHeld('lost the race for the lease') from exc
        except StoreIndeterminate:
            return self._confirm(destination, holder, token)
        return Lease(destination, holder, token, record.expires_at)

    def _own(self, lease, now):
        stored = self._read(lease.destination)
        record = stored.record if stored else None
        if record is None or record.holder != lease.holder or record.token != lease.token \
                or record.released or now >= record.expires_at:
            raise LeaseLost('the lease is no longer held')
        return stored

    def renew(self, lease):
        now = self._store.server_time()
        stored = self._own(lease, now)
        record = replace(stored.record, expires_at=now + self._ttl)
        try:
            self._store.replace(self._key(lease.destination), encode_lease(record), stored.version)
        except VersionMismatch as exc:
            raise LeaseLost('the lease changed during renewal') from exc
        return Lease(lease.destination, lease.holder, lease.token, record.expires_at)

    def release(self, lease):
        now = self._store.server_time()
        stored = self._own(lease, now)
        record = replace(stored.record, released=True)
        try:
            self._store.replace(self._key(lease.destination), encode_lease(record), stored.version)
        except VersionMismatch as exc:
            raise LeaseLost('the lease changed during release') from exc


def fenced_write(destination_port, lease, key, payload):
    """Write with the lease's token. No local validity check: the destination decides."""
    return destination_port.write(lease.destination, key, payload, lease.token)


def fenced_write_bound(destination_port, lease, key, payload, examined):
    """``fenced_write`` for a caller whose decision rests on the record ``examined``."""
    return destination_port.write_bound(lease.destination, key, payload, lease.token, examined)


# --- in-memory doubles (tests and dry runs only) -----------------------------------------------------

class InMemoryLeaseStore(LeaseStore):
    def __init__(self, start=0.0):
        self._lock = threading.Lock()
        self._objects = {}
        self._counter = 0
        self.now = start
        self.lose_response_after_write = 0   # the next N writes take effect, then raise StoreIndeterminate

    def server_time(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds

    def read(self, key):
        with self._lock:
            return self._objects.get(key)

    def _put(self, key, data):
        self._counter += 1
        version = f'v{self._counter}'
        self._objects[key] = (data, version)
        if self.lose_response_after_write:
            self.lose_response_after_write -= 1
            raise StoreIndeterminate('response lost')
        return version

    def create(self, key, data):
        with self._lock:
            if key in self._objects:
                raise AlreadyExists(key)
            return self._put(key, data)

    def replace(self, key, data, expected_version):
        with self._lock:
            current = self._objects.get(key)
            if current is None or current[1] != expected_version:
                raise VersionMismatch(key)
            return self._put(key, data)


class InMemoryFencedDestination(FencedDestination):
    def __init__(self):
        self._lock = threading.Lock()
        self._highest = {}
        self._tokens = {}
        self.objects = {}
        self.writes = []

    def write(self, destination, key, payload, token):
        with self._lock:
            if token < self._highest.get(destination, 0):
                raise StaleToken(f'token {token} < {self._highest[destination]}')
            self._highest[destination] = token
            self.objects[(destination, key)] = payload
            self._tokens[(destination, key)] = token
            self.writes.append((destination, key, payload, token))

    def inspect_effect(self, destination, key):
        with self._lock:
            return StoredEffect(self.objects.get((destination, key)), self._tokens.get((destination, key)), False)

    def stale_effect(self, destination, key):
        return False      # this double refuses before it writes, so it never stores a stale effect
