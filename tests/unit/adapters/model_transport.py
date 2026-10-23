"""Test bridge from KI-04's public operations to the CL-06/CO-03 transports.

No record cache, retry, receipt policy or private model access lives here. The
model's listing bodies and response-loss diagnostic flag are deliberately unused.
"""
from distroless_factory.adapters.s3_receipts import (
    ListedVersion, ListingPage, ResponseLost, StorageError,
)
from tests.reference_s3.model import FakeBucket, S3Error, WriteResponseLost


class ModelTransport:
    def __init__(self, bucket: FakeBucket) -> None:
        if type(bucket.page_size) is not int or not 1 <= bucket.page_size <= 1000:
            raise ValueError('The bridge requires page_size between 1 and 1000.')
        self.bucket = bucket

    @staticmethod
    def _call(operation, *args, **kwargs):
        try:
            return operation(*args, **kwargs)
        except S3Error as error:
            raise StorageError(error.status, error.code) from error
        except WriteResponseLost as error:
            raise ResponseLost('The model request has no confirmed response.') from error

    def put_if_absent(self, key: str, body: bytes) -> str | None:
        return self._call(self.bucket.put_object, key, body, if_none_match=True)

    def put(self, key: str, body: bytes) -> str | None:
        return self._call(self.bucket.put_object, key, body)

    def get(self, key: str) -> bytes:
        return self._call(self.bucket.get_object, key).body

    def list_versions(self, prefix: str, key_marker: str | None,
                      version_id_marker: str | None) -> ListingPage:
        page = self._call(self.bucket.list_object_versions, prefix,
                          key_marker=key_marker, version_id_marker=version_id_marker)
        return ListingPage(tuple(ListedVersion(entry.key, entry.version_id, entry.is_delete_marker)
                                 for entry in page.versions),
                           page.is_truncated, page.next_key_marker, page.next_version_id_marker)

    def get_version(self, key: str, version_id: str) -> bytes:
        return self._call(self.bucket.get_object, key, version_id=version_id).body
