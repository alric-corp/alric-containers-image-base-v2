"""TerminalReceipts over an injected, non-retrying storage transport.

G2 §8.1 defines the logical layout and the strict Factory history policy. These
checks describe the versions observed, not a snapshot or protection from deletion.
No storage client, deployment configuration or credentials are created here.
"""
from dataclasses import dataclass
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
            result.append(versions[0])
        return tuple(result)

    def read_version(self, version: ListedVersion) -> tuple[TerminalReceipt | DerivedEvidence, bytes]:
        try:
            body = self.transport.get_version(version.key, version.version_id)
        except (StorageError, ResponseLost) as error:
            self.remote_error('get_version', version.key, error)
        if not isinstance(body, bytes):
            self.fail(Indeterminate, 'get_version', version.key, 'body is not bytes')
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

    def __init__(self, transport: ReceiptTransport) -> None:
        self._transport = transport

    def create(self, receipt: TerminalReceipt) -> CreateOutcome:
        body = encode_receipt(receipt)
        return _Call('create', self._transport).create(_record_key(receipt), body)

    def read(self, environment: Environment, unit: UnitId,
             op_id: OperationId) -> TerminalReceipt | None:
        key = _receipt_key(environment, unit, op_id)
        call = _Call('read', self._transport)
        versions = call.inspect(key)
        return call.read_version(versions[0])[0] if versions else None

    def history(self, environment: Environment, unit: UnitId) -> tuple[TerminalReceipt, ...]:
        prefix = _unit_prefix(environment, unit, 'receipts')
        call = _Call('history', self._transport)
        return tuple(call.read_version(version)[0] for version in call.inspect(prefix))

    def record(self, evidence: DerivedEvidence) -> CreateOutcome:
        body = encode_evidence(evidence)
        return _Call('record', self._transport).create(_record_key(evidence), body)

    def evidence(self, environment: Environment, unit: UnitId,
                 op_id: OperationId) -> tuple[DerivedEvidence, ...]:
        prefix = _evidence_prefix(environment, unit, op_id)
        call = _Call('evidence', self._transport)
        records = [call.read_version(version)[0] for version in call.inspect(prefix)]
        order = {kind: index for index, kind in enumerate(EvidenceKind)}
        return tuple(sorted(records, key=lambda record: order[record.kind]))
