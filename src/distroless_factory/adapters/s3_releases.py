"""``ReleaseRecords`` over an injected S3 transport (CL-12, recorte DEV).

The lifecycle reads releases and approvals through the ``ReleaseRecords`` port. This adapter
serves those reads and adds the two create-once writes the executor needs to register a
release and its DEV approval: both write with ``If-None-Match: *`` and are read back after
the write, so a second write of different content is refused (``RecordConflict``) and the
stored bytes are proven equal to the request before the call returns (lesson 5: request and
read-back are different; lesson 6: a write and its read-back are distinct observations).

Key layout, all under ``v2/<ENV>/`` so every read and write is bound to the environment the
adapter serves (lesson 8) and stays inside the records bucket's ``v2/<ENV>/*`` grant:

- release:  ``v2/<ENV>/releases/<repository_id>-<owner_id>/<release_id>.json``
- approval: ``v2/<ENV>/approvals/<repository_id>-<owner_id>/<release_id>.json``

The producer segment uses the immutable GitHub numeric ids (``ProducerIdentity``), never the
``owner/name`` text, so a key has no embedded ``/`` from the repository name. A release
record is bound to the environment it was registered in even though the pure ``Release`` has
no environment: the DEV demonstration registers DEV releases, and HOM would register its own.

No storage client, deployment configuration or credential is created here. The transport
makes exactly one request per call and never retries (CL-11); this adapter interprets what it
returned or raised by the four port outcomes (confirmed value / ``AccessDenied`` /
``RecordConflict`` or ``RecordIntegrityError`` / ``Indeterminate``).
"""
from dataclasses import dataclass
from typing import Protocol

from distroless_factory.adapters.release_codec import (
    ApprovalRecord, ReleaseRecord, decode_approval, decode_release, encode_approval, encode_release,
)
from distroless_factory.adapters.s3_receipts import (
    ListedVersion, ListingPage, ResponseLost, StorageError,
)
from distroless_factory.lifecycle.identity import ProducerIdentity, ReleaseId, ReleaseRef
from distroless_factory.lifecycle.model import Approval, Environment, Release, V1PromotionReceipt
from distroless_factory.lifecycle.ports import (
    AccessDenied, CreateOutcome, Indeterminate, PortError, RecordConflict, RecordIntegrityError,
)


class ReleaseTransport(Protocol):
    """The S3Transport operations this adapter uses; one request per call, never retried."""

    def put_if_absent(self, key: str, body: bytes) -> str | None:
        """Conditional PutObject (``If-None-Match: *``); return the version id, if supplied."""
        ...

    def get(self, key: str) -> bytes:
        """Read the current object; an absent key raises 404 NoSuchKey."""
        ...

    def list_versions(self, prefix: str, key_marker: str | None,
                      version_id_marker: str | None) -> ListingPage:
        """One page, without filtering, reordering or joining pages."""
        ...

    def get_version(self, key: str, version_id: str) -> bytes:
        """GetObject of exactly version_id, never the implicit current version."""
        ...


def _text(value: object) -> bool:
    return isinstance(value, str) and bool(value)


def _producer_segment(producer: ProducerIdentity) -> str:
    if not isinstance(producer, ProducerIdentity):
        raise ValueError('expected ProducerIdentity')
    return f'{producer.repository_id}-{producer.owner_id}'


def _space_prefix(environment: Environment, space: str) -> str:
    if not isinstance(environment, Environment):
        raise ValueError('expected Environment')
    return f'v2/{environment.value}/{space}/'


def _producer_prefix(environment: Environment, space: str, producer: ProducerIdentity) -> str:
    return _space_prefix(environment, space) + _producer_segment(producer) + '/'


def _record_key(environment: Environment, space: str, ref: ReleaseRef) -> str:
    if not isinstance(ref, ReleaseRef):
        raise ValueError('expected ReleaseRef')
    return _producer_prefix(environment, space, ref.producer) + str(ref.release_id) + '.json'


def _validate_key(environment: Environment, key: str) -> None:
    """Reject noncanonical spellings; a key must round-trip to its own (space, producer, id)."""
    parts = key.split('/')
    if len(parts) != 5 or parts[0] != 'v2' or parts[1] != environment.value:
        raise ValueError('invalid logical key layout')
    space = parts[2]
    if space not in ('releases', 'approvals') or not parts[4].endswith('.json'):
        raise ValueError('invalid logical key layout')
    producer_segment = parts[3]
    bits = producer_segment.split('-')
    if len(bits) != 2 or not all(bit.isdigit() and bit == str(int(bit)) and int(bit) > 0 for bit in bits):
        raise ValueError('invalid producer segment')
    release_id = ReleaseId.parse(parts[4][:-5])
    # The producer repository is not in the key; the record carries it and the read binds it.
    expected = f'{_space_prefix(environment, space)}{producer_segment}/{release_id}.json'
    if expected != key:
        raise ValueError('noncanonical logical key')


@dataclass
class _Call:
    """Per-method diagnostic context, never a cache of storage observations."""

    method: str
    transport: ReleaseTransport
    accepted: bool | None = False
    version_id: str | None = None
    precondition_error: StorageError | None = None

    def fail(self, error_type, operation, key, condition, cause=None):
        accepted = 'unknown' if self.accepted is None else str(self.accepted)
        message = f'{self.method}: {operation} {key!r}: {condition}; write_accepted={accepted}'
        if self.accepted:
            message += f'; version_id={self.version_id!r}'
        raise error_type(message) from (cause if cause is not None else self.precondition_error)

    def remote_error(self, operation, key, error):
        result = Indeterminate
        if isinstance(error, StorageError):
            condition = f'status={error.status} code={error.code}: {error.message}'
            if error.status == 403 and not self.accepted:
                result = AccessDenied
            elif operation in ('get', 'get_version') and error.status == 404 \
                    and error.code in ('NoSuchKey', 'NoSuchVersion'):
                result = RecordIntegrityError if operation == 'get_version' else Indeterminate
            elif operation == 'get_version' and error.status == 405:
                result = RecordIntegrityError
        else:
            condition = f'response lost: {error}'
        self.fail(result, operation, key, condition, error)


class S3ReleaseRecords:
    """``ReleaseRecords`` over an injected ``ReleaseTransport``, bound to one environment.

    The pure ``Release`` is what the lifecycle reads; the adapter-level provenance and the
    approver identity are read back and verified by the create-once writers, and are exposed
    for the report through ``release_record`` / ``approval_record``.
    """

    def __init__(self, transport: ReleaseTransport, environment: Environment) -> None:
        if not isinstance(environment, Environment):
            raise TypeError(f'environment must be an Environment, got {environment!r}')
        self._transport = transport
        self._environment = environment

    @property
    def environment(self) -> Environment:
        return self._environment

    # --- ReleaseRecords port: reads only ----------------------------------------------------

    def release_ids(self, producer: ProducerIdentity) -> tuple[ReleaseId, ...]:
        prefix = _producer_prefix(self._environment, 'releases', producer)
        call = _Call('release_ids', self._transport)
        ids = []
        for key in self._inspect(call, prefix):
            self._validate_bound(call, key)
            ids.append(ReleaseId.parse(key.split('/')[4][:-5]))
        return tuple(ids)

    def release_inventory(self) -> tuple[Release, ...]:
        """Read every canonical release in this environment, at its listed version."""
        call = _Call('release_inventory', self._transport)
        releases = []
        for version in self._inspect_versions(call, _space_prefix(self._environment, 'releases')):
            record = decode_release(self._read_version(call, decode_release, version))
            if _record_key(self._environment, 'releases', record.release.ref) != version.key:
                call.fail(RecordIntegrityError, 'get_version', version.key, 'the stored release binds another key')
            releases.append(record.release)
        return tuple(releases)

    def release(self, ref: ReleaseRef) -> Release | None:
        record = self.release_record(ref)
        return None if record is None else record.release

    def release_record(self, ref: ReleaseRef) -> ReleaseRecord | None:
        """The release and its provenance, or ``None`` when confirmed absent."""
        key = _record_key(self._environment, 'releases', ref)
        record = self._read(_Call('release', self._transport), key, decode_release)
        if record is not None and record.release.ref != ref:
            _Call('release', self._transport).fail(RecordIntegrityError, 'get', key,
                                                    'the stored release binds another ref')
        return record

    def approval(self, ref: ReleaseRef, environment: Environment) -> Approval | None:
        record = self.approval_record(ref, environment)
        return None if record is None else record.approval

    def approval_record(self, ref: ReleaseRef, environment: Environment) -> ApprovalRecord | None:
        """The approval and the approver identity it binds, or ``None`` when confirmed absent."""
        if environment is not self._environment:
            raise ValueError(f'this adapter serves {self._environment}, not {environment}')
        key = _record_key(self._environment, 'approvals', ref)
        record = self._read(_Call('approval', self._transport), key, decode_approval)
        if record is not None and (record.approval.release != ref
                                   or record.approval.environment is not environment):
            _Call('approval', self._transport).fail(RecordIntegrityError, 'get', key,
                                                     'the stored approval binds another ref or environment')
        return record

    def v1_promotion(self, ref: ReleaseRef) -> V1PromotionReceipt | None:
        """The V1 HOM aggregate: always confirmed absent (V1 retired in DEV/HOM, 2026-10-23)."""
        if not isinstance(ref, ReleaseRef):
            raise ValueError('expected ReleaseRef')
        return None

    # --- create-once writers (executor path, not the lifecycle port) ------------------------

    def create_release(self, release: Release, provenance: dict) -> CreateOutcome:
        """Register a release create-once, then read it back and prove the bytes (CL-12)."""
        body = encode_release(release, provenance)
        key = _record_key(self._environment, 'releases', release.ref)
        return self._create(_Call('create_release', self._transport), key, body, decode_release)

    def create_approval(self, approval: Approval, approver: str) -> CreateOutcome:
        """Register a DEV approval create-once, bound to the exact release and the approver."""
        if approval.environment is not self._environment:
            raise ValueError(f'this adapter serves {self._environment}, not {approval.environment}')
        body = encode_approval(approval, approver)
        key = _record_key(self._environment, 'approvals', approval.release)
        return self._create(_Call('create_approval', self._transport), key, body, decode_approval)

    # --- transport helpers ------------------------------------------------------------------

    def _inspect(self, call, prefix):
        return [version.key for version in self._inspect_versions(call, prefix)]

    def _inspect_versions(self, call, prefix):
        """Every canonical, single non-null object version under ``prefix``, sorted by key."""
        grouped = {}
        for version in self._enumerate(call, prefix):
            grouped.setdefault(version.key, []).append(version)
        current = []
        for key in sorted(grouped):
            try:
                _validate_key(self._environment, key)
            except ValueError as error:
                call.fail(RecordIntegrityError, 'list_versions', key, 'key outside canonical layout', error)
            versions = grouped[key]
            if len(versions) != 1 or versions[0].is_delete_marker or versions[0].version_id == 'null':
                call.fail(RecordIntegrityError, 'list_versions', key,
                          'history requires one non-null object version and no delete marker')
            current.append(versions[0])
        return current

    def _enumerate(self, call, prefix):
        markers, used, versions = (None, None), set(), {}
        while True:
            used.add(markers)
            try:
                page = self._transport.list_versions(prefix, *markers)
            except (StorageError, ResponseLost) as error:
                call.remote_error('list_versions', prefix, error)
            if not isinstance(page, ListingPage) or not isinstance(page.entries, tuple) \
                    or type(page.is_truncated) is not bool:
                call.fail(Indeterminate, 'list_versions', prefix, 'malformed listing page')
            following = (page.next_key_marker, page.next_version_id_marker)
            if page.is_truncated:
                if not all(_text(marker) for marker in following):
                    call.fail(Indeterminate, 'list_versions', prefix,
                              'truncated page requires both nonempty continuation markers')
                if following in used:
                    call.fail(Indeterminate, 'list_versions', prefix,
                              'continuation marker cycle or marker did not advance')
            elif following != (None, None):
                call.fail(Indeterminate, 'list_versions', prefix, 'final page supplies continuation markers')
            for entry in page.entries:
                if not isinstance(entry, ListedVersion) or not _text(entry.key) \
                        or not _text(entry.version_id) or type(entry.is_delete_marker) is not bool:
                    call.fail(Indeterminate, 'list_versions', prefix, 'malformed version entry')
                if not entry.key.startswith(prefix):
                    call.fail(Indeterminate, 'list_versions', prefix, 'entry outside requested prefix')
                identity = (entry.key, entry.version_id)
                previous = versions.get(identity)
                if previous is not None and previous != entry:
                    call.fail(Indeterminate, 'list_versions', prefix,
                              'same version identity described as object and delete marker')
                versions[identity] = entry
            if not page.is_truncated:
                return tuple(versions.values())
            markers = following

    def _validate_bound(self, call, key):
        try:
            _validate_key(self._environment, key)
        except ValueError as error:
            call.fail(RecordIntegrityError, 'list_versions', key, 'key outside canonical layout', error)

    def _read(self, call, key, decode):
        try:
            body = self._transport.get(key)
        except (StorageError, ResponseLost) as error:
            if isinstance(error, StorageError) and error.status == 404 and error.code == 'NoSuchKey':
                return None
            call.remote_error('get', key, error)
        if not isinstance(body, bytes):
            call.fail(Indeterminate, 'get', key, 'body is not bytes')
        try:
            return decode(body)
        except RecordIntegrityError as error:
            call.fail(RecordIntegrityError, 'get', key, f'invalid persisted document: {error}', error)

    def _read_version(self, call, decode, version):
        try:
            body = self._transport.get_version(version.key, version.version_id)
        except (StorageError, ResponseLost) as error:
            call.remote_error('get_version', version.key, error)
        if not isinstance(body, bytes):
            call.fail(Indeterminate, 'get_version', version.key, 'body is not bytes')
        try:
            decode(body)
        except RecordIntegrityError as error:
            call.fail(RecordIntegrityError, 'get_version', version.key,
                      f'invalid persisted document: {error}', error)
        return body

    def _create(self, call, key, body, decode):
        before = self._enumerate_single(call, key)
        if before is not None:
            return self._compare(call, key, body, decode, before)
        call.accepted = None
        try:
            version_id = self._transport.put_if_absent(key, body)
        except StorageError as error:
            if error.status == 412 and error.code == 'PreconditionFailed':
                call.accepted = False
                call.precondition_error = error
                after = self._enumerate_single(call, key)
                if after is None:
                    call.fail(RecordIntegrityError, 'list_versions', key,
                              '412 PreconditionFailed followed by empty enumeration')
                return self._compare(call, key, body, decode, after)
            call.remote_error('put_if_absent', key, error)
        except ResponseLost as error:
            call.remote_error('put_if_absent', key, error)
        if version_id is not None and not _text(version_id):
            call.fail(Indeterminate, 'put_if_absent', key, 'invalid returned version id')
        call.accepted = True
        call.version_id = version_id
        after = self._enumerate_single(call, key)
        if after is None:
            call.fail(RecordIntegrityError, 'list_versions', key, 'accepted write missing from enumeration')
        persisted = self._read_version(call, decode, after)
        if version_id in (None, 'null') or version_id != after.version_id or persisted != body:
            call.fail(RecordIntegrityError, 'get_version', key,
                      'accepted write version or bytes differ from the verified object')
        return CreateOutcome.CREATED

    def _enumerate_single(self, call, key):
        """The single canonical object version stored exactly at ``key``, or ``None`` if absent."""
        found = None
        for version in self._enumerate(call, key):
            if version.key != key:
                call.fail(Indeterminate, 'list_versions', key, 'enumeration returned another key')
            if found is not None:
                call.fail(RecordIntegrityError, 'list_versions', key, 'more than one version under the key')
            found = version
        if found is None:
            return None
        if found.is_delete_marker or found.version_id == 'null':
            call.fail(RecordIntegrityError, 'list_versions', key,
                      'history requires one non-null object version and no delete marker')
        self._validate_bound(call, key)
        return found

    def _compare(self, call, key, body, decode, version):
        existing = self._read_version(call, decode, version)
        if existing != body:
            call.fail(RecordConflict, 'get_version', key, 'existing valid document has different content')
        return CreateOutcome.ALREADY_PRESENT
