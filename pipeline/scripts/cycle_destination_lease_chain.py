"""Create-once chain adapter for the destination lease (#235, phase F0), over an injectable object port.

``CreateOnceChainLeaseStore`` implements the existing ``LeaseStore`` port of ``cycle_destination_lease``
(there is one lease protocol; this is not a second one). It needs no ``If-Match`` and no delete: every
version of a destination's lease is its own object, written once and never changed or removed.

Layout (names only, no bucket, no account): ``<prefix>/<destination>/<seq:012d>.json``. The port
version is ``seq`` as text. ``create`` writes seq 1. ``replace(expected_version=n)`` writes seq n+1.
Which of two racing writers owns seq n+1 is decided by the object port's create-only write
(``put_if_absent``); the loser gets ``AlreadyExists`` and the adapter turns it into the port's
``AlreadyExists`` (create) or ``VersionMismatch`` (replace).

Guards of the adapter, each with a mutant in its test:
  * the object port has no delete method, and the adapter never calls one;
  * the key of a version is built only from a validated prefix, destination and sequence number;
  * ``read`` lists the destination's folder and refuses (``LeaseRecordInvalid``) a name outside the
    pattern or a hole in the sequence, instead of choosing among them; nothing is repaired;
  * a listed version that cannot be read is ``StoreIndeterminate``, not "absent";
  * a bad ``expected_version`` is refused before any write, and so is one that is not in the chain
    (``VersionMismatch``: writing seq n+1 over a missing n would leave a hole nothing can close);
  * ``.`` and ``..`` are refused as destination and prefix segments; a non-text listed key is
    ``LeaseRecordInvalid``;
  * a timeout or connection error of the port is ``StoreIndeterminate`` (unknown effect), never a
    conclusive answer; ``LeaseManager`` then re-reads before it believes anything;
  * a clock reading that is not a finite number is ``StoreIndeterminate``.

What this adapter does NOT prove:
  * That a real store makes ``put_if_absent`` atomic, or lists a key right after it was written. The
    double in the tests is atomic by construction. Real S3 behaviour needs its own reproduction (F1).
  * That ``server_time`` is the storage clock. The port is asked for it; where it comes from is open.
  * Fencing at the destination. The token is monotonic here, but only a destination that rejects a lower
    token excludes an old holder. S3 records and an image push do not carry one: no effective fencing
    is claimed.
  * Growth of the chain. Nothing is deleted, so keys accumulate (two or three per acquisition).
A lease with the holder lost expires and is taken over (token + 1). Before repeating any write the new
holder must read the destination and apply ``cycle_retry_policy.reconcile``; the lease does not do it.
"""
import math
import threading
from importlib import util
from pathlib import Path
import re
import sys


def _load_lease():
    name = 'cycle_destination_lease'
    if name in sys.modules:
        return sys.modules[name]
    path = Path(__file__).resolve().parent / 'cycle_destination_lease.py'
    spec = util.spec_from_file_location(name, path)
    module = util.module_from_spec(spec)
    sys.modules[name] = module
    try:
        spec.loader.exec_module(module)
    except BaseException:
        del sys.modules[name]
        raise
    return module


lease = _load_lease()

_PREFIX = re.compile(r'[A-Za-z0-9._-]{1,64}(/[A-Za-z0-9._-]{1,64}){0,3}')
_VERSION = re.compile(r'[1-9][0-9]{0,11}')
_UNKNOWN_ERRORS = (TimeoutError, ConnectionError)
_DOTS = frozenset({'.', '..'})     # path segments that mean something to a file-system port


class ObjectPort:
    """Port of create-only objects. There is deliberately no ``delete`` and no conditional replace.

    ``get(key)`` returns bytes or None. ``list_prefix(prefix)`` returns ALL the keys that
    start with ``prefix``: a truncated (paged) listing makes ``read`` see an old version. Writes stay safe
    (they are create-only), but a real port must page to the end (a requirement of F1). ``put_if_absent(key, data)`` writes only if the key does not exist, atomically with the
    check: it raises ``AlreadyExists`` otherwise, and ``StoreIndeterminate`` (or a timeout or connection
    error) when the effect is unknown. ``server_time()`` is the store's clock.
    """

    def get(self, key):
        raise NotImplementedError

    def list_prefix(self, prefix):
        raise NotImplementedError

    def put_if_absent(self, key, data):
        raise NotImplementedError

    def server_time(self):
        raise NotImplementedError


class CreateOnceChainLeaseStore(lease.LeaseStore):
    def __init__(self, objects, prefix):
        if not isinstance(prefix, str) or not _PREFIX.fullmatch(prefix) or _DOTS & set(prefix.split('/')):
            raise ValueError('invalid prefix')
        self._objects = objects
        self._prefix = prefix

    def _folder(self, destination):
        if not isinstance(destination, str) or not lease._DESTINATION.fullmatch(destination) \
                or destination in _DOTS:
            raise ValueError('invalid destination name')
        return f'{self._prefix}/{destination}/'

    def _call(self, function, *args):
        try:
            return function(*args)
        except _UNKNOWN_ERRORS as exc:
            raise lease.StoreIndeterminate('the object port gave no conclusive answer') from exc

    def _chain(self, destination):
        """Sequence numbers of the chain, ascending. A name outside the pattern or a hole refuses."""
        folder = self._folder(destination)
        name = re.compile(re.escape(folder) + r'([0-9]{12})\.json')
        found = []
        for key in self._call(self._objects.list_prefix, folder):
            match = name.fullmatch(key) if isinstance(key, str) else None
            if match is None:
                raise lease.LeaseRecordInvalid('an object in the lease folder is outside the pattern')
            found.append(int(match.group(1)))
        found.sort()
        if found != list(range(1, len(found) + 1)):
            raise lease.LeaseRecordInvalid('the lease chain has a hole, a duplicate or does not start at 1')
        return found

    def _key(self, destination, seq):
        if not isinstance(seq, int) or isinstance(seq, bool) or not 1 <= seq <= 999999999999:
            raise ValueError('invalid sequence number')
        return f'{self._folder(destination)}{seq:012d}.json'

    def read(self, key):
        chain = self._chain(key)
        if not chain:
            return None
        seq = chain[-1]
        data = self._call(self._objects.get, self._key(key, seq))
        if data is None:
            raise lease.StoreIndeterminate('a listed version could not be read')
        return data, str(seq)

    def create(self, key, data):
        self._write(key, 1, data)
        return '1'

    def replace(self, key, data, expected_version):
        if not isinstance(expected_version, str) or not _VERSION.fullmatch(expected_version):
            raise ValueError('invalid expected version')
        # The port cannot delete, so a version that exists stays; one that does not would leave a hole that
        # no later call can close. Existence is monotonic: no race between this read and the write.
        if self._call(self._objects.get, self._key(key, int(expected_version))) is None:
            raise lease.VersionMismatch(key)
        try:
            self._write(key, int(expected_version) + 1, data)
        except lease.AlreadyExists as exc:
            raise lease.VersionMismatch(key) from exc
        return str(int(expected_version) + 1)

    def _write(self, destination, seq, data):
        if not isinstance(data, bytes):
            raise ValueError('lease data must be bytes')
        self._call(self._objects.put_if_absent, self._key(destination, seq), data)

    def server_time(self):
        now = self._call(self._objects.server_time)
        if isinstance(now, bool) or not isinstance(now, (int, float)) or not math.isfinite(now):
            raise lease.StoreIndeterminate('the store clock gave no usable time')
        return now


# --- in-memory double (tests and dry runs only) ------------------------------------------------------

class InMemoryObjectPort(ObjectPort):
    """Atomic create-only objects with a lock, which is the property a real store must give. It has no
    delete either: ``objects`` is only ever added to."""

    def __init__(self, start=0.0):
        self._lock = threading.Lock()
        self.objects = {}
        self.now = start
        self.puts = []                       # every put_if_absent attempt: (key, accepted)
        self.lose_response_after_write = 0   # the next N accepted writes take effect, then raise
        self.fail_before_write = 0           # the next N writes raise a timeout and take no effect
        self.hide_from_get = set()           # keys that list but cannot be read
        self.after_list = None               # hook run once after a listing, to interleave a writer
        self.reverse_listing = False         # return keys in descending order (a port owes no order)

    def server_time(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds

    def get(self, key):
        with self._lock:
            return None if key in self.hide_from_get else self.objects.get(key)

    def list_prefix(self, prefix):
        with self._lock:
            keys = sorted((k for k in self.objects if k.startswith(prefix)), reverse=self.reverse_listing)
        hook, self.after_list = self.after_list, None
        if hook:
            hook()
        return keys

    def put_if_absent(self, key, data):
        with self._lock:
            if self.fail_before_write:
                self.fail_before_write -= 1
                raise TimeoutError('timeout, nothing written')
            accepted = key not in self.objects
            self.puts.append((key, accepted))
            if not accepted:
                raise lease.AlreadyExists(key)
            self.objects[key] = data
            if self.lose_response_after_write:
                self.lose_response_after_write -= 1
                raise lease.StoreIndeterminate('response lost')
