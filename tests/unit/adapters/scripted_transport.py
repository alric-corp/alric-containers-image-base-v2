"""Fixed defensive response sequences, not a second storage model.

Use the KI-04 bridge for storage effects. This double only exposes malformed
responses and defensive sequences that the ordinary model cannot produce.

The same double serves the ECR transport of CL-13 §10.2 (the four operations and
``region``); use the KI-07 bridge for registry effects.
"""
from dataclasses import dataclass

from distroless_factory.adapters.s3_receipts import ListingPage


@dataclass(frozen=True)
class Step:
    operation: str
    args: tuple
    result: object


class ScriptedTransport:
    def __init__(self, steps, *, region: str = 'us-east-1') -> None:
        self._steps = iter(tuple(steps))
        self.calls = []
        self.region = region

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

    # --- RegistryTransport (CL-13 §3.2, §10.2) -------------------------------------

    def describe_tag(self, registry_id: str, repository: str, tag: str):
        return self._call('describe_tag', registry_id, repository, tag)

    def get_manifest(self, registry_id: str, repository: str, digest: str,
                     accepted_media_types: tuple[str, ...]):
        return self._call('get_manifest', registry_id, repository, digest, accepted_media_types)

    def put_image(self, registry_id: str, repository: str, manifest: str,
                  media_type: str, tag: str, digest: str):
        return self._call('put_image', registry_id, repository, manifest, media_type, tag, digest)

    def describe_repository(self, registry_id: str, repository: str):
        return self._call('describe_repository', registry_id, repository)

    def assert_finished(self) -> None:
        step = next(self._steps, None)
        if step is not None:
            raise AssertionError(f'Unused scripted transport step: {step!r}')
