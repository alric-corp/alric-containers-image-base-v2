"""Destination side of the lease (#235, KI-21): a fenced destination over compare-and-set, and the tag model.

Two pieces, both over injectable ports, with in-memory doubles. No driver, no AWS call, no bucket, no
repository name. Nothing here makes the lease operational; it gives ``cycle_leased_write`` a destination
that checks the token itself.

1. ``CasFencedDestination`` implements ``FencedDestination`` over ``VersionedObjectPort`` (``get`` with
   an ETag, ``put_if_absent``, ``put_if_match``). The token is stored in the object's envelope. A write
   reads the object, refuses (``StaleToken``) a token lower than the stored one, and writes with the ETag
   it read as the condition. If anything wrote in between, the conditional write fails and the writer
   reads again and decides again. So the token is validated AT the destination, atomically with the
   write, provided the real store makes the condition atomic (S3 ``If-None-Match`` and ``If-Match``).
   An equal token is accepted (the same holder rewriting); a lower one never is.
   Guarantees and mechanism:
     * lower token refused: the stored envelope is compared before every write, and the write is
       conditional on the version that was compared;
     * no lost update between read and write: ``put_if_match`` fails on a changed ETag;
     * an unreadable or foreign record is never overwritten (``LeaseRecordInvalid``), and a read that
       gives no answer writes nothing (fail-closed).
   Does NOT cover: the real atomicity of the conditions (only the double is atomic, by a lock), the clock,
   an object written by something that ignores the envelope, or retries beyond ``MAX_ATTEMPTS`` under
   sustained contention (``DestinationContended``, nothing written).

2. ``guarded_tag_write`` is the model for a destination that has NO condition and NO token, such as an
   image tag pushed with ``PutImage``. It DETECTS and does not EXCLUDE: read the tag, decide, read it
   again immediately before the write, write, read it again. A tag that moved before the second read, or
   that does not hold the target after the write, is a HOLD. A writer that moves the tag after the last
   read and before our write is overwritten without anyone noticing; only a repository with tag
   immutability, or a condition on the write, closes that window. Immutability of the real repositories
   is not claimed here.
"""
from dataclasses import dataclass
import json
from pathlib import Path
import re
import sys
import threading

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cycle_destination_lease as lease  # noqa: E402
import cycle_leased_write as lw  # noqa: E402
import cycle_retry_policy as policy  # noqa: E402

MAX_ATTEMPTS = 3
_PREFIX = re.compile(r'[A-Za-z0-9._-]{1,64}(/[A-Za-z0-9._-]{1,64}){0,3}')
_KEY = re.compile(r'[A-Za-z0-9._-]{1,128}')
_DOTS = frozenset({'.', '..'})
_UNKNOWN_ERRORS = (TimeoutError, ConnectionError, lease.StoreIndeterminate)


class DestinationContended(Exception):
    """The conditional write lost the race ``MAX_ATTEMPTS`` times. Nothing was written."""


class VersionedObjectPort:
    """Port. ``get(key)`` returns ``(bytes, etag)`` or None. ``put_if_absent`` raises ``AlreadyExists`` if
    the key exists. ``put_if_match`` raises ``VersionMismatch`` unless the key still has ``etag``. Both are
    atomic with their check and return the new etag. A lost response is ``StoreIndeterminate``."""

    def get(self, key):
        raise NotImplementedError

    def put_if_absent(self, key, data):
        raise NotImplementedError

    def put_if_match(self, key, data, etag):
        raise NotImplementedError


@dataclass(frozen=True)
class Envelope:
    destination: str
    key: str
    token: int
    payload: str


def _is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def encode_envelope(envelope):
    return json.dumps({'schema_version': 1, 'destination': envelope.destination, 'key': envelope.key,
                       'token': envelope.token, 'payload': envelope.payload},
                      sort_keys=True, separators=(',', ':')).encode()


def decode_envelope(data):
    """Strict reader. Any deviation raises ``LeaseRecordInvalid``; nothing is repaired."""
    try:
        doc = json.loads(data)
    except (ValueError, TypeError) as exc:
        raise lease.LeaseRecordInvalid('not JSON') from exc
    names = {'schema_version', 'destination', 'key', 'token', 'payload'}
    if not isinstance(doc, dict) or set(doc) != names or not _is_int(doc['schema_version']) \
            or doc['schema_version'] != 1:
        raise lease.LeaseRecordInvalid('wrong shape or schema')
    if not (isinstance(doc['destination'], str) and isinstance(doc['key'], str)
            and _is_int(doc['token']) and doc['token'] >= 1 and isinstance(doc['payload'], str)):
        raise lease.LeaseRecordInvalid('invalid field')
    return Envelope(doc['destination'], doc['key'], doc['token'], doc['payload'])


class CasFencedDestination(lease.FencedDestination):
    def __init__(self, objects, prefix):
        if not isinstance(prefix, str) or not _PREFIX.fullmatch(prefix) or _DOTS & set(prefix.split('/')):
            raise ValueError('invalid prefix')
        self._objects = objects
        self._prefix = prefix

    def _object_key(self, destination, key):
        if not isinstance(destination, str) or not lease._DESTINATION.fullmatch(destination) \
                or destination in _DOTS:
            raise ValueError('invalid destination name')
        if not isinstance(key, str) or not _KEY.fullmatch(key) or key in _DOTS:
            raise ValueError('invalid key')
        return f'{self._prefix}/{destination}/{key}'

    def _call(self, function, *args):
        try:
            return function(*args)
        except (TimeoutError, ConnectionError) as exc:
            raise lease.StoreIndeterminate('the object port gave no conclusive answer') from exc

    def _read(self, destination, key):
        """(Envelope, etag) or None. A record that is not ours to read is never returned."""
        found = self._call(self._objects.get, self._object_key(destination, key))
        if found is None:
            return None
        data, etag = found
        envelope = decode_envelope(data)
        if envelope.destination != destination or envelope.key != key:
            raise lease.LeaseRecordInvalid('record names another destination or key')
        return envelope, etag

    def read(self, destination, key):
        """The envelope now stored, or None."""
        found = self._read(destination, key)
        return None if found is None else found[0]

    def write(self, destination, key, payload, token):
        if not _is_int(token) or token < 1 or not isinstance(payload, str):
            raise ValueError('token must be an integer >= 1 and payload a string')
        object_key = self._object_key(destination, key)
        data = encode_envelope(Envelope(destination, key, token, payload))
        for _ in range(MAX_ATTEMPTS):
            found = self._read(destination, key)
            if found is not None and token < found[0].token:
                raise lease.StaleToken(f'token {token} < {found[0].token}')
            try:
                if found is None:
                    self._call(self._objects.put_if_absent, object_key, data)
                else:
                    self._call(self._objects.put_if_match, object_key, data, found[1])
                return
            except (lease.AlreadyExists, lease.VersionMismatch):
                continue      # someone wrote between our read and our write: read again, decide again
            except lease.StoreIndeterminate:
                self._confirm(object_key, data)
                return
        raise DestinationContended(object_key)

    def _confirm(self, object_key, data):
        """After a lost response the write took effect only if the stored bytes are exactly ours."""
        found = self._call(self._objects.get, object_key)
        if found is None or found[0] != data:
            raise lease.StoreIndeterminate('the write was not confirmed by a read-back')


# --- tag model (a destination with no condition and no token) -----------------------------------------

def _observe(read_tag):
    try:
        observed = read_tag()
    except _UNKNOWN_ERRORS:
        return policy.Observed(None, False)
    return observed


def guarded_tag_write(request, read_tag, write_tag, record=None):
    """Move a tag from ``request.planned_from`` to ``request.target``, detecting but not excluding a
    concurrent mover. ``read_tag()`` returns ``policy.Observed``; ``write_tag(target)`` writes."""
    decision = policy.decide_write(request, record, _observe(read_tag))
    if decision.action == policy.SKIP_ALREADY_APPLIED:
        return lw.LeasedWrite(lw.ALREADY_APPLIED, decision.reason)
    if decision.action != policy.WRITE:
        return lw.LeasedWrite(lw.HOLD if decision.action == policy.HOLD_UNKNOWN else lw.REFUSED,
                              decision.reason)
    again = policy.decide_write(request, record, _observe(read_tag))
    if again.action != policy.WRITE:
        return lw.LeasedWrite(lw.HOLD, 'TAG_MOVED_BEFORE_WRITE')
    try:
        write_tag(request.target)
    except _UNKNOWN_ERRORS:
        pass      # the effect is unknown: the read-back below decides
    after = _observe(read_tag)
    if after.known is True and after.state == request.target:
        return lw.LeasedWrite(lw.WRITTEN, 'TARGET_CONFIRMED')
    return lw.LeasedWrite(lw.HOLD, 'TAG_DIVERGED_AFTER_WRITE')


# --- in-memory double (tests and dry runs only) -------------------------------------------------------

class InMemoryVersionedObjectPort(VersionedObjectPort):
    """Atomic conditional objects, by a lock. ``before_put`` runs once before the next put, outside the
    lock, to interleave a writer between the caller's read and its write."""

    def __init__(self):
        self._lock = threading.Lock()
        self._counter = 0
        self.objects = {}
        self.puts = []                       # (key, accepted) for every put attempt
        self.before_put = None
        self.lose_response_after_write = 0   # the next N accepted writes take effect, then raise
        self.fail_before_write = 0           # the next N puts raise a timeout and take no effect
        self.fail_get = 0                    # the next N gets raise a timeout

    def get(self, key):
        with self._lock:
            if self.fail_get:
                self.fail_get -= 1
                raise TimeoutError('timeout on get')
            return self.objects.get(key)

    def _put(self, key, data, check):
        hook, self.before_put = self.before_put, None
        if hook:
            hook()
        with self._lock:
            if self.fail_before_write:
                self.fail_before_write -= 1
                raise TimeoutError('timeout, nothing written')
            error = check(self.objects.get(key))
            self.puts.append((key, error is None))
            if error is not None:
                raise error
            self._counter += 1
            etag = f'e{self._counter}'
            self.objects[key] = (data, etag)
            if self.lose_response_after_write:
                self.lose_response_after_write -= 1
                raise lease.StoreIndeterminate('response lost')
            return etag

    def put_if_absent(self, key, data):
        return self._put(key, data, lambda cur: lease.AlreadyExists(key) if cur is not None else None)

    def put_if_match(self, key, data, etag):
        return self._put(key, data,
                         lambda cur: lease.VersionMismatch(key) if cur is None or cur[1] != etag else None)
