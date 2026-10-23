"""Shared canonical JSON and strict record decoding (G2 §8.1 item 2).

The helpers preserve the receipt codec representation and exception boundaries.
"""
import json

from distroless_factory.lifecycle.identity import ProducerIdentity, ReleaseId, ReleaseRef
from distroless_factory.lifecycle.ports import RecordIntegrityError



def _require(condition, message):
    if not condition:
        raise ValueError(message)


def _text(value):
    _require(isinstance(value, str), 'expected text')
    return value


def _identity(value, kind):
    _require(isinstance(value, kind), f'expected {kind.__name__}')
    text = str(value)
    _require(str(kind.parse(text)) == text, 'noncanonical identity')
    return text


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
