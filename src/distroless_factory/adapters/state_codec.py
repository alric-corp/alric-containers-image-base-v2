"""Canonical, closed ArtifactState documents for CL-07 §A.

Caller input is checked before encoding. Invalid stored bytes are integrity
errors, with no normalization of text, identities or JSON representation.
"""
from distroless_factory.adapters.json_records import (
    _decode, _dump, _identity, _object, _parse_release, _release_payload,
    _require, _text,
)
from distroless_factory.lifecycle.identity import OperationId
from distroless_factory.lifecycle.model import (
    ArtifactState, Environment, Hold, HoldCause, Watermark,
)

_FIELDS = {'record', 'schema_version', 'environment', 'artifact',
           'current', 'digest', 'watermark', 'hold'}
_HOLD_FIELDS = {'cause', 'detail', 'pending', 'operation'}


def _optional_release(value):
    return None if value is None else _parse_release(value)


def _parse_state(value):
    _object(value, _FIELDS)
    _require(_text(value['record']) == 'artifact-state', 'expected artifact-state record')
    _require(type(value['schema_version']) is int and value['schema_version'] == 1,
             'unsupported schema_version')
    hold = value['hold']
    if hold is not None:
        _object(hold, _HOLD_FIELDS)
        operation = hold['operation']
        hold = Hold(HoldCause(_text(hold['cause'])), _text(hold['detail']),
                    _optional_release(hold['pending']),
                    None if operation is None else OperationId.parse(_text(operation)))
    watermark = value['watermark']
    return ArtifactState(
        environment=Environment(_text(value['environment'])),
        artifact=_text(value['artifact']),
        current=_optional_release(value['current']),
        digest=None if value['digest'] is None else _text(value['digest']),
        watermark=None if watermark is None else Watermark(_parse_release(watermark)),
        hold=hold,
    )


def encode_state(state: ArtifactState) -> bytes:
    """Serialize a state; invalid caller input raises ValueError before storage."""
    _require(isinstance(state, ArtifactState), 'expected ArtifactState')
    _require(isinstance(state.environment, Environment), 'expected Environment')
    watermark = state.watermark
    if watermark is not None:
        _require(isinstance(watermark, Watermark), 'expected Watermark')
    hold = state.hold
    if hold is not None:
        _require(isinstance(hold, Hold), 'expected Hold')
        _require(isinstance(hold.cause, HoldCause), 'expected HoldCause')
        hold = {'cause': hold.cause.value, 'detail': _text(hold.detail),
                'pending': None if hold.pending is None else _release_payload(hold.pending),
                'operation': None if hold.operation is None else _identity(hold.operation, OperationId)}
    value = {
        'record': 'artifact-state', 'schema_version': 1,
        'environment': state.environment.value, 'artifact': _text(state.artifact),
        'current': None if state.current is None else _release_payload(state.current),
        'digest': state.digest,
        'watermark': None if watermark is None else _release_payload(watermark.release),
        'hold': hold,
    }
    _parse_state(value)
    return _dump(value)


def decode_state(body: bytes) -> ArtifactState:
    """Read only exact canonical state documents satisfying domain invariants."""
    return _decode(body, _parse_state, encode_state)
