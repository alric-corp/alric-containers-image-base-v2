"""Fixed defensive response sequences, not a second storage model.

Use the KI-04 bridge for storage effects. This double only exposes malformed
responses and defensive sequences that the ordinary model cannot produce.
"""
from dataclasses import dataclass

from distroless_factory.adapters.s3_receipts import ListingPage


@dataclass(frozen=True)
class Step:
    operation: str
    args: tuple
    result: object


class ScriptedTransport:
    def __init__(self, steps) -> None:
        self._steps = iter(tuple(steps))
        self.calls = []

    def _call(self, operation, *args):
        self.calls.append((operation, *args))
        step = next(self._steps, None)
        if step is None:
            raise AssertionError(f'Unexpected transport call: {(operation, *args)!r}')
        if (operation, args) != (step.operation, step.args):
            raise AssertionError(f'Expected {(step.operation, *step.args)!r}; '
                                 f'received {(operation, *args)!r}')
        if isinstance(step.result, BaseException):
            raise step.result
        return step.result

    def put_if_absent(self, key: str, body: bytes) -> str | None:
        return self._call('put_if_absent', key, body)

    def put(self, key: str, body: bytes) -> str | None:
        return self._call('put', key, body)

    def get(self, key: str) -> bytes:
        return self._call('get', key)

    def list_versions(self, prefix: str, key_marker: str | None,
                      version_id_marker: str | None) -> ListingPage:
        return self._call('list_versions', prefix, key_marker, version_id_marker)

    def get_version(self, key: str, version_id: str) -> bytes:
        return self._call('get_version', key, version_id)

    def assert_finished(self) -> None:
        step = next(self._steps, None)
        if step is not None:
            raise AssertionError(f'Unused scripted transport step: {step!r}')
