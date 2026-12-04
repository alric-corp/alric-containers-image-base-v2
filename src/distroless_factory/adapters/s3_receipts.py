"""TerminalReceipts over an injected, non-retrying storage transport.

G2 §8.1 defines the logical layout and the strict Factory history policy. These
checks describe the versions observed, not a snapshot or protection from deletion.
No storage client, deployment configuration or credentials are created here.
"""
from dataclasses import dataclass
from hashlib import sha256
from typing import Protocol

from distroless_factory.adapters.receipt_codec import (
    decode_evidence, decode_receipt, encode_evidence, encode_receipt,
)
from distroless_factory.lifecycle.identity import OperationId, UnitId
from distroless_factory.lifecycle.model import (
    DerivedEvidence, Environment, EvidenceKind, TerminalReceipt,
)
from distroless_factory.lifecycle.ports import (
    AccessDenied, CreateOutcome, Indeterminate, PortError, RecordConflict,
    RecordIntegrityError,
)


@dataclass(frozen=True)
class ListedVersion:
    """One entry of a version listing: a version or a delete marker."""

    key: str
    version_id: str
    is_delete_marker: bool


@dataclass(frozen=True)
class ListingPage:
    """One ListObjectVersions page, as the store served it."""

    entries: tuple[ListedVersion, ...]
    is_truncated: bool
    next_key_marker: str | None
    next_version_id_marker: str | None


class StorageError(Exception):
    """An answer of the store, retaining status, code and diagnostic message."""

    def __init__(self, status: int, code: str, message: str = '') -> None:
        self.status = status
        self.code = code
        self.message = message
        super().__init__(f'{status} {code}: {message}')


class ResponseLost(Exception):
    """The request may have reached the store, and no answer came back."""


class ReceiptTransport(Protocol):
    """One request per call, never retried; keys are logical v2/... keys."""

    def put_if_absent(self, key: str, body: bytes) -> str | None:
        """Conditional PutObject; return the version id, if supplied."""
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


def _unit_prefix(environment: Environment, unit: UnitId, space: str) -> str:
    if not isinstance(environment, Environment) or not isinstance(unit, UnitId):
        raise ValueError('expected Environment and UnitId')
    return f'v2/{environment.value}/{space}/{unit}/'


def _operation(op_id: OperationId) -> str:
    if not isinstance(op_id, OperationId):
        raise ValueError('expected OperationId')
    return str(op_id)


def _receipt_key(environment: Environment, unit: UnitId, op_id: OperationId) -> str:
    return _unit_prefix(environment, unit, 'receipts') + _operation(op_id) + '.json'


def _evidence_prefix(environment: Environment, unit: UnitId, op_id: OperationId) -> str:
    return _unit_prefix(environment, unit, 'evidence') + _operation(op_id) + '/'


def _record_key(record: TerminalReceipt | DerivedEvidence) -> str:
    if isinstance(record, TerminalReceipt):
        return _receipt_key(record.environment, record.unit, record.op_id)
    return _evidence_prefix(record.environment, record.unit, record.op_id) + record.kind.value + '.json'


def _validate_key(key: str) -> None:
    """Reject noncanonical spellings and extensions, including .json.bak."""
    parts = key.split('/')
    if len(parts) not in (5, 6) or parts[0] != 'v2':
        raise ValueError('invalid logical key layout')
    environment = Environment(parts[1])
    unit = UnitId.parse(parts[3])
    if parts[2] == 'receipts' and len(parts) == 5 and parts[4].endswith('.json'):
        operation = OperationId.parse(parts[4][:-5])
        expected = _receipt_key(environment, unit, operation)
    elif parts[2] == 'evidence' and len(parts) == 6 and parts[5].endswith('.json'):
        operation = OperationId.parse(parts[4])
        kind = EvidenceKind(parts[5][:-5])
        expected = _evidence_prefix(environment, unit, operation) + kind.value + '.json'
    else:
        raise ValueError('invalid logical key layout')
    if expected != key:
        raise ValueError('noncanonical logical key')


@dataclass
class _Call:
    """Per-method diagnostic context, never a cache of storage observations."""

    method: str
    transport: ReceiptTransport
    accepted: bool | None = False
    version_id: str | None = None
    precondition_error: StorageError | None = None
    sealed: dict | None = None
    matured: dict | None = None

    def fail(self, error_type: type[PortError], operation: str, key: str,
             condition: str, cause: Exception | None = None) -> None:
        accepted = 'unknown' if self.accepted is None else str(self.accepted)
        message = (f'{self.method}: {operation} {key!r}: {condition}; '
                   f'write_accepted={accepted}')
        if self.accepted:
            message += f'; version_id={self.version_id!r}'
        raise error_type(message) from (cause if cause is not None else self.precondition_error)

    def remote_error(self, operation: str, key: str,
                     error: StorageError | ResponseLost) -> None:
        result = Indeterminate
        if isinstance(error, StorageError):
            condition = f'status={error.status} code={error.code}: {error.message}'
            if error.status == 403 and not self.accepted:
                result = AccessDenied
            elif operation == 'get_version' and (
                (error.status == 404 and error.code in ('NoSuchVersion', 'NoSuchKey'))
                or error.status == 405
            ):
                result = RecordIntegrityError
        else:
            condition = f'response lost: {error}'
        self.fail(result, operation, key, condition, error)

    def enumerate(self, prefix: str) -> tuple[ListedVersion, ...]:
        """Finish enumeration before judging any Factory history or key layout."""
        markers = (None, None)
        used = set()
        versions = {}
        while True:
            used.add(markers)
            try:
                page = self.transport.list_versions(prefix, *markers)
            except (StorageError, ResponseLost) as error:
                self.remote_error('list_versions', prefix, error)
            if not isinstance(page, ListingPage) or not isinstance(page.entries, tuple) \
                    or type(page.is_truncated) is not bool:
                self.fail(Indeterminate, 'list_versions', prefix, 'malformed listing page')
            following = (page.next_key_marker, page.next_version_id_marker)
            if page.is_truncated:
                if not all(_text(marker) for marker in following):
                    self.fail(Indeterminate, 'list_versions', prefix,
                              'truncated page requires both nonempty continuation markers')
                if following in used:
                    self.fail(Indeterminate, 'list_versions', prefix,
                              'continuation marker cycle or marker did not advance')
            elif following != (None, None):
                self.fail(Indeterminate, 'list_versions', prefix,
                          'final page supplies continuation markers')
            for entry in page.entries:
                if not isinstance(entry, ListedVersion) or not _text(entry.key) \
                        or not _text(entry.version_id) or type(entry.is_delete_marker) is not bool:
                    self.fail(Indeterminate, 'list_versions', prefix, 'malformed version entry')
                if not entry.key.startswith(prefix):
                    self.fail(Indeterminate, 'list_versions', prefix, 'entry outside requested prefix')
                identity = (entry.key, entry.version_id)
                previous = versions.get(identity)
                if previous is not None and previous != entry:
                    self.fail(Indeterminate, 'list_versions', prefix,
                              'same version identity described as object and delete marker')
                versions[identity] = entry
            if not page.is_truncated:
                return tuple(versions.values())
            markers = following

    def inspect(self, prefix: str) -> tuple[ListedVersion, ...]:
        grouped = {}
        for version in self.enumerate(prefix):
            grouped.setdefault(version.key, []).append(version)
        if self.sealed and self.sealed.keys() - grouped.keys():
            self.fail(RecordIntegrityError, 'list_versions', prefix, 'sealed HOM record is missing')
        result = []
        for key in sorted(grouped):
            try:
                _validate_key(key)
            except ValueError as error:
                self.fail(RecordIntegrityError, 'list_versions', key,
                          'key outside canonical layout', error)
            versions = grouped[key]
            if len(versions) != 1 or versions[0].is_delete_marker \
                    or versions[0].version_id == 'null':
                self.fail(RecordIntegrityError, 'list_versions', key,
                          'history requires one non-null object version and no delete marker')
            if self.sealed and key in self.sealed and self.sealed[key][0] != versions[0].version_id:
                self.fail(RecordIntegrityError, 'list_versions', key, 'sealed HOM version differs')
            result.append(versions[0])
        return tuple(result)

    def read_version(self, version: ListedVersion) -> tuple[TerminalReceipt | DerivedEvidence, bytes]:
        try:
            body = self.transport.get_version(version.key, version.version_id)
        except (StorageError, ResponseLost) as error:
            self.remote_error('get_version', version.key, error)
        if not isinstance(body, bytes):
            self.fail(Indeterminate, 'get_version', version.key, 'body is not bytes')
        if self.sealed and version.key in self.sealed and sha256(body).hexdigest() != self.sealed[version.key][1]:
            self.fail(RecordIntegrityError, 'get_version', version.key, 'sealed HOM content differs')
        decoder = decode_receipt if version.key.split('/')[2] == 'receipts' else decode_evidence
        try:
            record = decoder(body)
        except RecordIntegrityError as error:
            self.fail(RecordIntegrityError, 'get_version', version.key,
                      f'invalid persisted document: {error}', error)
        if _record_key(record) != version.key:
            self.fail(RecordIntegrityError, 'get_version', version.key, 'key and document identity differ')
        return record, body

    def compare(self, key: str, body: bytes, versions: tuple[ListedVersion, ...]) -> CreateOutcome:
        if not versions:
            self.fail(RecordIntegrityError, 'list_versions', key,
                      '412 PreconditionFailed followed by empty enumeration')
        _, existing = self.read_version(versions[0])
        if existing != body:
            self.fail(RecordConflict, 'get_version', key, 'existing valid document has different content')
        return CreateOutcome.ALREADY_PRESENT

    def create(self, key: str, body: bytes) -> CreateOutcome:
        before = self.inspect(key)
        if before:
            return self.compare(key, body, before)
        self.accepted = None
        try:
            version_id = self.transport.put_if_absent(key, body)
        except StorageError as error:
            if error.status == 412 and error.code == 'PreconditionFailed':
                self.accepted = False
                self.precondition_error = error
                return self.compare(key, body, self.inspect(key))
            self.remote_error('put_if_absent', key, error)
        except ResponseLost as error:
            self.remote_error('put_if_absent', key, error)
        if version_id is not None and not _text(version_id):
            self.fail(Indeterminate, 'put_if_absent', key, 'invalid returned version id')
        self.accepted = True
        self.version_id = version_id
        after = self.inspect(key)
        if not after:
            self.fail(RecordIntegrityError, 'list_versions', key, 'accepted write missing from enumeration')
        _, persisted = self.read_version(after[0])
        if version_id in (None, 'null') or version_id != after[0].version_id or persisted != body:
            self.fail(RecordIntegrityError, 'get_version', key,
                      'accepted write version or bytes differ from the verified object')
        return CreateOutcome.CREATED


class S3TerminalReceipts:
    """TerminalReceipts over an injected ReceiptTransport (G2 §8.1)."""

    def __init__(self, transport: ReceiptTransport, *, hom_expiration=None, hom_sealed=None, hom_history=None) -> None:
        if sum(authority is not None for authority in (hom_expiration, hom_sealed, hom_history)) > 1:
            raise ValueError('HOM history must use one retention authority')
        self._hom_history = hom_history
        self._hom_sealed = hom_sealed
        self._transport = transport
        self._hom_expiration = hom_expiration

    def _call(self, method, environment, prefix):
        if environment is Environment.HOM and self._hom_history is not None:
            sealed, matured = self._hom_history(prefix)
            if any(sealed.get(key) != bound for key, bound in matured.items()):
                raise RecordIntegrityError('HOM record maturity lacks a sealed binding')
            return _Call(method, self._transport, sealed=sealed, matured=matured)
        sealed = self._hom_sealed(prefix) if environment is Environment.HOM and self._hom_sealed else None
        return _Call(method, self._transport, sealed=sealed)

    def _expiration(self, environment, prefix):
        if environment is Environment.HOM and self._hom_expiration is not None:
            return self._hom_expiration(prefix)
        return {}

    def _retired(self, call, key, versions, expected, *, recheck=True):
        _validate_key(key)
        objects = [entry for entry in versions if not entry.is_delete_marker]
        markers = [entry for entry in versions if entry.is_delete_marker]
        if (len(objects) > 1 or len(markers) > 1
                or any(entry.version_id == 'null' or entry.key != key for entry in versions)
                or any(entry.version_id != expected[0] for entry in objects)):
            call.fail(RecordIntegrityError, 'list_versions', key,
                      'receipt retirement does not authorize observed object history')
        # Version IDs are immutable. Confirm intact receipts against the seal;
        # once a marker is present the authorized version can disappear mid-read.
        if objects and (not markers or call.matured is not None):
            # If expiration removes this object after listing, verify the new
            # observed state against the same version-bound authorization.
            try:
                _, body = call.read_version(objects[0])
            except RecordIntegrityError as error:
                cause = error.__cause__
                if (not recheck or not isinstance(cause, StorageError)
                        or (cause.status, cause.code) not in ((404, 'NoSuchVersion'), (404, 'NoSuchKey'))):
                    raise
                fresh = call.enumerate(key)
                self._retired(call, key, fresh, expected, recheck=False)
                return
            if sha256(body).hexdigest() != expected[1]:
                call.fail(RecordIntegrityError, 'get_version', key, 'expired receipt differs from retention seal')

    def _visible(self, call, prefix, expired):
        if call.matured is not None:
            expired = call.matured
        if not expired:
            return tuple(call.read_version(version)[0] for version in call.inspect(prefix))
        grouped = {}
        for entry in call.enumerate(prefix):
            grouped.setdefault(entry.key, []).append(entry)
        if call.sealed and call.sealed.keys() - expired.keys() - grouped.keys():
            call.fail(RecordIntegrityError, 'list_versions', prefix, 'sealed HOM record is missing')
        result = []
        for key in sorted(grouped):
            versions = grouped[key]
            if key in expired:
                self._retired(call, key, versions, expired[key])
                continue
            try:
                _validate_key(key)
            except ValueError as error:
                call.fail(RecordIntegrityError, 'list_versions', key, 'key outside canonical layout', error)
            if len(versions) != 1 or versions[0].is_delete_marker or versions[0].version_id == 'null':
                call.fail(RecordIntegrityError, 'list_versions', key,
                          'history requires one non-null object version and no delete marker')
            if call.sealed and key in call.sealed and versions[0].version_id != call.sealed[key][0]:
                call.fail(RecordIntegrityError, 'list_versions', key, 'sealed HOM version differs')
            result.append(call.read_version(versions[0])[0])
        return tuple(result)

    def create(self, receipt: TerminalReceipt) -> CreateOutcome:
        body = encode_receipt(receipt)
        key = _record_key(receipt)
        call = self._call('create', receipt.environment, key)
        if key in (call.matured or self._expiration(receipt.environment, key)):
            raise RecordConflict('HOM operation already used by an expired receipt')
        return call.create(key, body)

    def read(self, environment: Environment, unit: UnitId,
             op_id: OperationId) -> TerminalReceipt | None:
        key = _receipt_key(environment, unit, op_id)
        call = self._call('read', environment, key)
        receipts = self._visible(call, key, self._expiration(environment, key))
        return receipts[0] if receipts else None

    def history(self, environment: Environment, unit: UnitId) -> tuple[TerminalReceipt, ...]:
        prefix = _unit_prefix(environment, unit, 'receipts')
        call = self._call('history', environment, prefix)
        return self._visible(call, prefix, self._expiration(environment, prefix))

    def record(self, evidence: DerivedEvidence) -> CreateOutcome:
        body = encode_evidence(evidence)
        key = _record_key(evidence)
        call = self._call('record', evidence.environment, key)
        if key in (call.matured or self._expiration(evidence.environment, key)):
            raise RecordConflict('HOM operation already used by expired evidence')
        return call.create(key, body)

    def evidence(self, environment: Environment, unit: UnitId,
                 op_id: OperationId) -> tuple[DerivedEvidence, ...]:
        prefix = _evidence_prefix(environment, unit, op_id)
        call = self._call('evidence', environment, prefix)
        records = self._visible(call, prefix, {})
        order = {kind: index for index, kind in enumerate(EvidenceKind)}
        return tuple(sorted(records, key=lambda record: order[record.kind]))
