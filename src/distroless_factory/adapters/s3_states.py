"""Mutable UnitStates over an injected storage transport (CL-07 §A).

The caller holds the global destination lock. A write performs one unconditional
put and one current read to confirm the exact bytes; no retry or compensation is
performed here. Historical versions and deployment policy belong to other layers.
"""
from dataclasses import dataclass
from typing import Protocol

from distroless_factory.adapters.s3_receipts import ResponseLost, StorageError
from distroless_factory.adapters.state_codec import decode_state, encode_state
from distroless_factory.lifecycle.model import ArtifactState, Environment
from distroless_factory.lifecycle.ports import (
    AccessDenied, Indeterminate, PortError, RecordIntegrityError,
)


class StateTransport(Protocol):
    """One request per call on logical v2/... keys, without automatic retries."""

    def put(self, key: str, body: bytes) -> str | None:
        """Unconditional PutObject; return the version id, if supplied."""
        ...

    def get(self, key: str) -> bytes:
        """Read the current object; an absent key raises 404 NoSuchKey."""
        ...


def _key(environment: Environment, artifact: str) -> str:
    # The domain validates both inputs without interpreting path segments.
    ArtifactState(environment, artifact)
    return f'v2/{environment.value}/state/{artifact}.json'


@dataclass
class _Call:
    """Diagnostic context of one adapter invocation, never a storage cache."""

    method: str
    key: str
    accepted: bool | None = False
    version_id: str | None = None

    def fail(self, error_type: type[PortError], operation: str, condition: str,
             cause: Exception | None = None) -> None:
        accepted = 'unknown' if self.accepted is None else str(self.accepted)
        message = (f'{self.method}: {operation} {self.key!r}: {condition}; '
                   f'write_accepted={accepted}')
        if self.accepted:
            message += f'; version_id={self.version_id!r}'
        raise error_type(message) from cause

    def remote_error(self, operation: str, error: StorageError | ResponseLost) -> None:
        result = Indeterminate
        if isinstance(error, StorageError):
            condition = f'status={error.status} code={error.code}: {error.message}'
            if error.status == 403 and not self.accepted:
                self.accepted = False
                result = AccessDenied
            elif self.accepted and operation == 'get' \
                    and error.status == 404 and error.code == 'NoSuchKey':
                result = RecordIntegrityError
        else:
            condition = f'response lost: {error}'
        self.fail(result, operation, condition, error)


class S3UnitStates:
    """UnitStates over an injected StateTransport; last writer wins under G1."""

    def __init__(self, transport: StateTransport) -> None:
        self._transport = transport

    def read(self, environment: Environment, artifact: str) -> ArtifactState | None:
        key = _key(environment, artifact)
        call = _Call('read', key)
        try:
            body = self._transport.get(key)
        except (StorageError, ResponseLost) as error:
            if isinstance(error, StorageError) and error.status == 404 and error.code == 'NoSuchKey':
                return None
            call.remote_error('get', error)
        if not isinstance(body, bytes):
            call.fail(Indeterminate, 'get', 'body is not bytes')
        try:
            state = decode_state(body)
        except RecordIntegrityError as error:
            call.fail(RecordIntegrityError, 'get', f'invalid persisted document: {error}', error)
        if state.environment is not environment or state.artifact != artifact:
            call.fail(RecordIntegrityError, 'get', 'document identity differs from the requested key')
        return state

    def write(self, state: ArtifactState) -> None:
        body = encode_state(state)
        key = _key(state.environment, state.artifact)
        call = _Call('write', key, accepted=None)
        try:
            version_id = self._transport.put(key, body)
        except (StorageError, ResponseLost) as error:
            call.remote_error('put', error)
        if version_id is not None and not isinstance(version_id, str):
            call.fail(Indeterminate, 'put', 'version id is neither text nor None; write may have occurred')
        call.accepted = True
        call.version_id = version_id
        try:
            observed = self._transport.get(key)
        except (StorageError, ResponseLost) as error:
            call.remote_error('get', error)
        if not isinstance(observed, bytes):
            call.fail(Indeterminate, 'get', 'body is not bytes')
        if observed != body:
            call.fail(RecordIntegrityError, 'get',
                      'accepted write differs from the current bytes; destination exclusion (G1) violated')
