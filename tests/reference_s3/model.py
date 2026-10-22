"""TEST-ONLY reference model of the S3 server behaviours that matter to V2.

This is NOT an adapter and NOT a production module:

* no boto3/SDK, no endpoint, no credential, no network call ever happens here;
* production code (``src/distroless_factory``) never imports it;
* it does not know what a receipt, an evidence object or a release is.

It models only the *storage primitive*: how an S3 bucket responds to a small,
documented subset of operations. Every behaviour below is traced to one of
three origins, recorded alongside the code and in
``docs/engineering/modelo-referencia-s3-premissas.md``:

  (D) DOCUMENTED  -- stated by the S3 User Guide / API reference;
  (S) SIMPLIFYING -- a deliberate narrowing of the real service for the model;
  (H) HYPOTHESIS  -- plausible and consistent with the docs but NOT fixed in
                     writing by AWS; only a hosted read or a controlled test
                     would confirm it (both out of scope -- a conditional PUT
                     is itself a write).

Separation of concerns (owner's KI-04 §6): the model returns server-shaped
outcomes. It never decides, on behalf of the application, that a refused
create means "already present", nor that two bodies are "the same". A refused
precondition is a ``PreconditionFailed`` carrying the current object's
identity; mapping that to an application verdict, and any identical-content
comparison, belong to a future adapter/application and are deliberately absent.

Deliberately NOT modelled (owner's KI-04 §5; each would be a separate, demonstrated
extension): ECR, real IAM, multipart, CopyObject, leases, ownership fencing,
Object Lock, and a full S3 emulator. In particular there is no compare-and-swap
on a mutable write and no ``If-Match``: the model offers create-once and a plain
mutable overwrite, nothing that pins a generation. The absence of native
ownership fencing is preserved as an OPEN gap, not masked by per-object CAS
(premise 8, DIVERGENT).
"""
from __future__ import annotations

import itertools
from dataclasses import dataclass, field
from threading import Lock
from typing import Callable, Optional

# User-metadata total size ceiling. DOCUMENTED (D): S3 caps user metadata at 2 KB.
METADATA_BYTES = 2048

# ListObjectsV2 page ceiling. DOCUMENTED (D): a response returns at most 1,000 keys.
DEFAULT_PAGE_SIZE = 1000

# Version-id shape for an Enabled bucket. SIMPLIFYING (S): a synthetic opaque
# token; only its property "distinct, non-'null', pins a specific body" matters.
_VERSION_PREFIX = "v"
_NULL_VERSION = "null"


class S3Error(Exception):
    """A server-shaped error: an HTTP status plus the S3 error code string.

    The model raises these verbatim. It does NOT translate them into the
    application's port errors (MissingObject / AccessDenied / ...); that mapping
    is the future adapter's job and is intentionally not performed here.
    """

    def __init__(self, status: int, code: str, message: str = "") -> None:
        super().__init__(f"{status} {code}" + (f": {message}" if message else ""))
        self.status = status
        self.code = code


class WriteResponseLost(Exception):
    """The request was sent and the effect MAY have been applied, but no response
    came back (reset/timeout after the bytes left). DOCUMENTED-adjacent (S):
    models the real possibility that a write persisted while its acknowledgement
    was lost. The caller cannot tell from this alone whether the effect exists;
    only a later read can clarify. Carries whether the effect was in fact applied
    so a test can assert the "confirm by a later read" path without peeking at
    private state -- but the production caller would NOT have this flag; it must
    read the object back.
    """

    def __init__(self, applied: bool, detail: str = "write response lost") -> None:
        super().__init__(detail)
        self.applied = applied


@dataclass(frozen=True)
class ObjectVersion:
    """One immutable version entry in a key's history.

    ``version_id`` is ``"null"`` only when the bucket is not Enabled. A delete
    marker carries no body and no user metadata.
    """

    version_id: str
    body: Optional[bytes]
    metadata: tuple  # tuple of (lowercased key, value) pairs, order-insensitive
    delete_marker: bool = False

    @property
    def is_delete_marker(self) -> bool:
        return self.delete_marker

    def metadata_dict(self) -> dict:
        return dict(self.metadata)


@dataclass
class _Fault:
    """A deterministic, one-shot-or-counted fault bound to one primitive.

    ``after`` False  -> raise BEFORE applying the effect (nothing changes).
    ``after`` True   -> apply the effect, THEN signal a lost response.
    ``error`` is the exception instance to raise when ``after`` is False;
    when ``after`` is True the model raises ``WriteResponseLost(applied=True)``.
    ``when`` optionally gates the fault on the call arguments.
    ``times`` bounds how many matching calls fire before the fault retires.
    """

    error: Optional[Exception] = None
    after: bool = False
    times: int = 1
    when: Optional[Callable[..., bool]] = None
    _fired: int = field(default=0, init=False)

    def ready(self, *args) -> bool:
        if self._fired >= self.times:
            return False
        if self.when is not None and not self.when(*args):
            return False
        return True

    def consume(self) -> None:
        self._fired += 1


class FakeBucket:
    """Server-side S3 behaviour for one bucket. No client, no transport.

    The model stores, per key, an ordered list of ``ObjectVersion``. Reads and
    the conditional-create precondition look only at the CURRENT (last) version.
    Faults are injected per primitive name and fire deterministically.

    Nothing here consults receipts, evidence, or any application concept. A test
    inspecting ``self.versions`` directly is reading PRIVATE server state and may
    do so only to prove *preservation*; to prove an *effect was confirmed* a test
    must go back through ``get_object`` (the port), exactly as production would.
    """

    def __init__(
        self,
        versioning: str = "Enabled",
        list_permission: bool = True,
        page_size: int = DEFAULT_PAGE_SIZE,
    ) -> None:
        if versioning not in ("Enabled", "Suspended", "Disabled"):
            raise ValueError("versioning must be Enabled, Suspended or Disabled")
        self.versioning = versioning
        self.list_permission = list_permission
        self.page_size = page_size
        self.exists = True
        self.versions: dict[str, list[ObjectVersion]] = {}
        self._ids = itertools.count(1)
        self._lock = Lock()
        self._faults: dict[str, list[_Fault]] = {}

    # -- fault injection -------------------------------------------------

    def fail(
        self,
        primitive: str,
        error: Optional[Exception] = None,
        *,
        after: bool = False,
        times: int = 1,
        when: Optional[Callable[..., bool]] = None,
    ) -> None:
        """Arm a deterministic fault on ``primitive``.

        ``after=False`` needs ``error`` (raised before any effect). ``after=True``
        applies the effect then raises ``WriteResponseLost`` and ignores ``error``.
        """
        if not after and error is None:
            raise ValueError("a before-effect fault needs an explicit error")
        self._faults.setdefault(primitive, []).append(
            _Fault(error=error, after=after, times=times, when=when)
        )

    def _pending_fault(self, primitive: str, *args) -> Optional[_Fault]:
        for fault in self._faults.get(primitive, []):
            if fault.ready(*args):
                return fault
        return None

    # -- internal helpers ------------------------------------------------

    def _require_bucket(self) -> None:
        if not self.exists:
            raise S3Error(404, "NoSuchBucket")

    def _next_version_id(self) -> str:
        if self.versioning == "Enabled":
            return f"{_VERSION_PREFIX}{next(self._ids):08d}"
        return _NULL_VERSION

    def _append(self, key: str, entry: ObjectVersion) -> None:
        history = self.versions.setdefault(key, [])
        if entry.version_id == _NULL_VERSION:
            # SIMPLIFYING/DOCUMENTED: the null slot is replaced, not versioned.
            history[:] = [v for v in history if v.version_id != _NULL_VERSION]
        history.append(entry)

    @staticmethod
    def _normalise_metadata(metadata: dict) -> tuple:
        # DOCUMENTED (D): S3 returns user-metadata keys lowercased. The model
        # performs ONLY that normalisation; it does not validate ASCII/size here.
        # Size/charset validation is a caller (adapter) concern -- keeping it out
        # of the primitive is part of the storage/application split (§6).
        return tuple(sorted((k.lower(), v) for k, v in metadata.items()))

    # -- primitives ------------------------------------------------------

    def put_object(
        self,
        key: str,
        body: bytes,
        metadata: Optional[dict] = None,
        *,
        if_none_match: bool = False,
    ) -> Optional[str]:
        """PutObject, optionally conditional on absence (``If-None-Match: *``).

        Returns the created version id (``None`` for a Disabled bucket, matching
        the service, which returns no version id there). Raises ``S3Error(412)``
        when ``if_none_match`` is set and a current, non-delete-marker version
        exists (DOCUMENTED). A current version that IS a delete marker counts as
        absent, so the conditional create SUCCEEDS over it (DOCUMENTED -- the
        conditional-writes page states: "if there's no current object version
        with the same name, or if the current object version is a delete marker,
        the write operation succeeds"; this upgrades KI-03 premise 2 from
        "not verified" to DOCUMENTED). Concurrent conditional writes return a
        409 Conflict (first finisher wins); the model raises 409 only when a
        test explicitly injects it (see ``fail('put_object', S3Error(409, ...))``).
        """
        metadata = metadata or {}
        with self._lock:
            self._require_bucket()
            fault = self._pending_fault("put_object", key, body, metadata, if_none_match)
            if fault is not None and not fault.after:
                fault.consume()
                raise fault.error  # effect NOT applied

            history = self.versions.get(key)
            current = history[-1] if history else None
            if if_none_match and current is not None and not current.is_delete_marker:
                # DOCUMENTED (D): 412 when the key already has a live current version.
                if fault is not None:
                    fault.consume()
                raise S3Error(412, "PreconditionFailed", f"current version {current.version_id}")

            version_id = self._next_version_id()
            entry = ObjectVersion(
                version_id=version_id,
                body=body,
                metadata=self._normalise_metadata(metadata),
                delete_marker=False,
            )
            self._append(key, entry)  # effect applied

            if fault is not None and fault.after:
                fault.consume()
                raise WriteResponseLost(applied=True, detail=f"put_object {key} response lost")
            return None if self.versioning == "Disabled" else version_id

    def delete_object(self, key: str) -> Optional[str]:
        """DELETE with no versionId: inserts a delete marker that becomes current
        (Enabled) or replaces the null slot with a delete marker (otherwise).

        This is an administrator/storage action, NOT an application compensation.
        DOCUMENTED (D): a versioned delete inserts a delete marker; the key then
        reads as absent for a simple GET.
        """
        with self._lock:
            self._require_bucket()
            fault = self._pending_fault("delete_object", key)
            if fault is not None and not fault.after:
                fault.consume()
                raise fault.error
            version_id = self._next_version_id()
            self._append(
                key,
                ObjectVersion(version_id=version_id, body=None, metadata=(), delete_marker=True),
            )
            if fault is not None and fault.after:
                fault.consume()
                raise WriteResponseLost(applied=True, detail=f"delete_object {key} response lost")
            return None if self.versioning == "Disabled" else version_id

    def get_object(self, key: str, version_id: Optional[str] = None) -> ObjectVersion:
        """GetObject of the current version, or of an explicit versionId.

        DOCUMENTED (D) outcomes:
          * current version missing / current version is a delete marker ->
            404 NoSuchKey when the caller has list permission, else 403 AccessDenied
            (403 so the service does not reveal existence). 403 is NEVER absence.
          * an explicit versionId that does not exist -> 404 NoSuchVersion.
          * an explicit versionId that IS a delete marker -> 405 MethodNotAllowed.
        """
        with self._lock:
            self._require_bucket()
            fault = self._pending_fault("get_object", key, version_id)
            if fault is not None:
                fault.consume()
                raise fault.error  # a read fault is always "before effect"; reads have no effect
            history = self.versions.get(key, [])
            if version_id is None:
                current = history[-1] if history else None
                if current is None or current.is_delete_marker:
                    if self.list_permission:
                        raise S3Error(404, "NoSuchKey")
                    raise S3Error(403, "AccessDenied")
                return current
            match = next((v for v in history if v.version_id == version_id), None)
            if match is None:
                raise S3Error(404, "NoSuchVersion")
            if match.is_delete_marker:
                raise S3Error(405, "MethodNotAllowed")
            return match

    def list_objects_v2(self, prefix: str, token: Optional[str] = None) -> dict:
        """ListObjectsV2 over current, non-delete-marker keys under ``prefix``.

        Returns at most ``page_size`` keys (DOCUMENTED (D): <= 1,000) with
        ``is_truncated`` and a ``next_token``. The enumeration is NOT a
        transactional snapshot: each page is read independently and writes may
        interleave between pages (owner's §8). 403 AccessDenied is raised when
        the caller lacks list permission and is NEVER turned into an empty page.
        """
        with self._lock:
            self._require_bucket()
            fault = self._pending_fault("list_objects_v2", prefix, token)
            if fault is not None:
                fault.consume()
                raise fault.error
            if not self.list_permission:
                raise S3Error(403, "AccessDenied")
            keys = sorted(
                k
                for k, history in self.versions.items()
                if k.startswith(prefix) and history and not history[-1].is_delete_marker
            )
            start = int(token or 0)
            window = keys[start : start + self.page_size]
            truncated = start + self.page_size < len(keys)
            return {
                "keys": window,
                "is_truncated": truncated,
                "next_token": str(start + self.page_size) if truncated else None,
            }
