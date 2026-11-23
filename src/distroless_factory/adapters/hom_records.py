"""Version-pinned CL-12 documents used on both sides of a HOM copy (G4/G6)."""
from dataclasses import dataclass
from hashlib import sha256

from distroless_factory.adapters.release_codec import decode_approval, decode_release
from distroless_factory.adapters.s3_releases import S3ReleaseRecords, _Call, _record_key
from distroless_factory.lifecycle.model import Environment
from distroless_factory.lifecycle.ports import RecordIntegrityError


@dataclass(frozen=True)
class OriginalRecord:
    body: bytes
    version: str

    @property
    def sha256(self):
        return sha256(self.body).hexdigest()


class PromotionRecords(S3ReleaseRecords):
    """Share the version, delete-marker, conflict and conditional-write rules of CL-12."""

    def original(self, ref, *, approval=False):
        space = 'approvals' if approval else 'releases'
        decode = decode_approval if approval else decode_release
        key = _record_key(self.environment, space, ref)
        call = _Call('original', self._transport)
        version = self._enumerate_single(call, key)
        if version is None:
            return None
        body = self._read_version(call, decode, version)
        record = decode(body)
        if approval:
            bound = record.approval.release == ref and record.approval.environment is self.environment
        else:
            bound = record.release.ref == ref
        if not bound:
            raise RecordIntegrityError('versioned document does not bind the requested release and environment')
        return OriginalRecord(body, version.version_id)

    def copy_original(self, ref, original):
        if self.environment is not Environment.HOM or decode_release(original.body).release.ref != ref:
            raise RecordIntegrityError('G4 requires the original of this release and a HOM destination')
        key = _record_key(self.environment, 'releases', ref)
        return self._create(_Call('copy_original', self._transport), key, original.body, decode_release)
