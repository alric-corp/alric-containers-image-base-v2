"""Closed, canonical JSON records for TerminalReceipts (G2 §8.1 item 2).

Encoding validates caller input before storage is touched. Decoding treats every
invalid persisted representation as an integrity error; it never repairs bytes.
"""
from datetime import datetime, timezone
import json
import re

from distroless_factory.lifecycle.identity import (
    OperationId, ProducerIdentity, ReleaseId, ReleaseRef, UnitId,
)
from distroless_factory.lifecycle.model import (
    DerivedEvidence, Environment, EvidenceKind, OperationPhase, TerminalReceipt,
    TerminalStatus,
)
from distroless_factory.lifecycle.ports import RecordIntegrityError

_BASE_FIELDS = {'record', 'schema_version', 'environment', 'unit', 'op_id', 'release'}
_RECEIPT_FIELDS = _BASE_FIELDS | {'completed_at', 'status', 'digests', 'failed_phase', 'detail'}
_EVIDENCE_FIELDS = _BASE_FIELDS | {'recorded_at', 'kind'}
_INSTANT = re.compile(r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}Z')


def _require(condition, message):
    if not condition:
        raise ValueError(message)


def _text(value):
    _require(isinstance(value, str), 'expected text')
    return value


def _enum(value, kind):
    _require(isinstance(value, kind), f'expected {kind.__name__}')
    return value.value


def _identity(value, kind):
    _require(isinstance(value, kind), f'expected {kind.__name__}')
    text = str(value)
    _require(str(kind.parse(text)) == text, 'noncanonical identity')
    return text


def _instant(value):
    _require(isinstance(value, datetime), 'expected a datetime')
    offset = value.utcoffset()
    _require(offset is not None, 'instant needs a defined UTC offset')
    try:
        # Use the checked offset once. A changing caller tzinfo must not make
        # astimezone reinterpret an undefined offset through the local timezone.
        utc = value.replace(tzinfo=None) - offset
    except OverflowError as error:
        raise ValueError('instant is outside the representable UTC range') from error
    return (f'{utc.year:04d}-{utc.month:02d}-{utc.day:02d}T'
            f'{utc.hour:02d}:{utc.minute:02d}:{utc.second:02d}.{utc.microsecond:06d}Z')


def _parse_instant(value):
    _require(isinstance(value, str) and _INSTANT.fullmatch(value) is not None,
             'instant must be UTC with six fractional digits and Z')
    return datetime(int(value[0:4]), int(value[5:7]), int(value[8:10]),
                    int(value[11:13]), int(value[14:16]), int(value[17:19]),
                    int(value[20:26]), tzinfo=timezone.utc)


def _object(value, fields):
    _require(type(value) is dict and value.keys() == fields, 'unexpected or missing fields')
    return value


def _release_payload(value):
    _require(isinstance(value, ReleaseRef), 'expected ReleaseRef')
    producer = value.producer
    _require(isinstance(producer, ProducerIdentity), 'expected ProducerIdentity')
    return {'producer': {'owner_id': producer.owner_id, 'repository': producer.repository,
                         'repository_id': producer.repository_id},
            'release_id': _identity(value.release_id, ReleaseId)}


def _parse_release(value):
    _object(value, {'producer', 'release_id'})
    producer = _object(value['producer'], {'owner_id', 'repository', 'repository_id'})
    _require(type(producer['owner_id']) is int and type(producer['repository_id']) is int,
             'producer ids must be integers, never booleans')
    return ReleaseRef(ProducerIdentity(_text(producer['repository']), producer['repository_id'],
                                       producer['owner_id']),
                      ReleaseId.parse(_text(value['release_id'])))


def _base_payload(value, record):
    return {'record': record, 'schema_version': 1,
            'environment': _enum(value.environment, Environment),
            'unit': _identity(value.unit, UnitId), 'op_id': _identity(value.op_id, OperationId),
            'release': _release_payload(value.release)}


def _parse_base(value, fields, record):
    _object(value, fields)
    _require(value['record'] == record, 'record kind differs from the expected kind')
    _require(type(value['schema_version']) is int and value['schema_version'] == 1,
             'unsupported schema_version')
    return {'environment': Environment(_text(value['environment'])),
            'unit': UnitId.parse(_text(value['unit'])),
            'op_id': OperationId.parse(_text(value['op_id'])),
            'release': _parse_release(value['release'])}


def _parse_receipt(value):
    base = _parse_base(value, _RECEIPT_FIELDS, 'terminal-receipt')
    digests = value['digests']
    _require(type(digests) is list and all(type(pair) is list and len(pair) == 2
                                         and all(isinstance(part, str) for part in pair)
                                         for pair in digests), 'digests must be pairs of texts')
    phase = value['failed_phase']
    return TerminalReceipt(**base, status=TerminalStatus(_text(value['status'])),
                           completed_at=_parse_instant(value['completed_at']),
                           digests=tuple(tuple(pair) for pair in digests),
                           failed_phase=None if phase is None else OperationPhase(_text(phase)),
                           detail=_text(value['detail']))


def _parse_evidence(value):
    return DerivedEvidence(**_parse_base(value, _EVIDENCE_FIELDS, 'derived-evidence'),
                           kind=EvidenceKind(_text(value['kind'])),
                           recorded_at=_parse_instant(value['recorded_at']))


def _validate_strings(value):
    """Require Unicode scalar values in every JSON string, including object keys.

    Explicit Python surrogate pairs alias supplementary characters in JSON.
    Check decoded characters, never the escapes used to encode valid scalars.
    """
    pending = [value]
    while pending:
        item = pending.pop()
        if isinstance(item, str):
            _require(not any(0xd800 <= ord(char) <= 0xdfff for char in item),
                     'text contains a surrogate code point')
        elif isinstance(item, dict):
            pending.extend(item.keys())
            pending.extend(item.values())
        elif isinstance(item, (list, tuple)):
            pending.extend(item)


def _dump(value):
    _validate_strings(value)
    return json.dumps(value, sort_keys=True, separators=(',', ':'),
                      ensure_ascii=True, allow_nan=False).encode('ascii')


def encode_receipt(receipt: TerminalReceipt) -> bytes:
    """Encode valid caller input; unrepresentable UTC instants are ValueError."""
    _require(isinstance(receipt, TerminalReceipt), 'expected TerminalReceipt')
    value = _base_payload(receipt, 'terminal-receipt')
    _require(isinstance(receipt.digests, tuple)
             and all(isinstance(pair, tuple) and len(pair) == 2 for pair in receipt.digests),
             'digests must be a tuple of pairs')
    value.update(completed_at=_instant(receipt.completed_at),
                 status=_enum(receipt.status, TerminalStatus),
                 digests=[list(pair) for pair in receipt.digests],
                 failed_phase=(None if receipt.failed_phase is None
                               else _enum(receipt.failed_phase, OperationPhase)),
                 detail=receipt.detail)
    _parse_receipt(value)
    return _dump(value)


def encode_evidence(evidence: DerivedEvidence) -> bytes:
    """Encode an event without consulting a clock or deriving new evidence."""
    _require(isinstance(evidence, DerivedEvidence), 'expected DerivedEvidence')
    value = _base_payload(evidence, 'derived-evidence')
    value.update(recorded_at=_instant(evidence.recorded_at), kind=_enum(evidence.kind, EvidenceKind))
    _parse_evidence(value)
    return _dump(value)


def _unique_object(pairs):
    result = {}
    for name, value in pairs:
        _require(name not in result, f'duplicate JSON property: {name}')
        result[name] = value
    return result


def _reject_constant(value):
    raise ValueError(f'non-JSON number: {value}')


def _decode(body, parse, encode):
    try:
        _require(isinstance(body, bytes), 'persisted document must be bytes')
        text = body.decode('ascii')
        try:
            value = json.loads(text, object_pairs_hook=_unique_object,
                               parse_constant=_reject_constant)
        except RecursionError as error:
            raise ValueError('JSON nesting exceeds the decoder limit') from error
        _validate_strings(value)
        record = parse(value)
        _require(encode(record) == body, 'persisted document is not in canonical representation')
        return record
    except ValueError as error:
        raise RecordIntegrityError(f'invalid persisted record: {error}') from error


def decode_receipt(body: bytes) -> TerminalReceipt:
    """Decode only the exact canonical receipt representation, including invariants."""
    return _decode(body, _parse_receipt, encode_receipt)


def decode_evidence(body: bytes) -> DerivedEvidence:
    """Decode canonical evidence; agreement with a receipt belongs to the caller."""
    return _decode(body, _parse_evidence, encode_evidence)
