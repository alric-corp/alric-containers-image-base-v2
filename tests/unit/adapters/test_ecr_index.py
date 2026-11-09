"""EcrIndexReader and its manifest_digests resolver (CL-13 index read over BatchGetImage).

A fake RegistryTransport returns a ManifestFetch for one index digest; the reader parses the
platforms and the per-platform manifest digests, proves the bytes hash to the digest, skips
referrer entries (no platform), and fails closed on a bad shape or a digest that does not prove.
"""
import hashlib
import json
import unittest

from distroless_factory.adapters.ecr_index import EcrIndexReader
from distroless_factory.adapters.ecr_registry import (
    FetchedManifest, FetchFailure, ManifestFetch, RegistryDestination,
)
from distroless_factory.adapters.s3_receipts import StorageError
from distroless_factory.adapters.verifier import IndexObservation
from distroless_factory.lifecycle.model import Environment
from distroless_factory.lifecycle.ports import Indeterminate, RecordIntegrityError

ACCOUNT, REGION, ARTIFACT, REPO = '712107929769', 'us-east-1', 'go1-26', 'image-base-go1-26'
AMD64 = 'sha256:' + 'a' * 64
ARM64 = 'sha256:' + 'b' * 64


def _index_bytes(entries):
    return json.dumps({'schemaVersion': 2, 'mediaType': 'application/vnd.oci.image.index.v1+json',
                       'manifests': entries}, sort_keys=True).encode('utf-8')


def _digest_of(data):
    return 'sha256:' + hashlib.sha256(data).hexdigest()


class FakeTransport:
    region = REGION

    def __init__(self, result):
        self._result = result       # a ManifestFetch, or an Exception to raise

    def get_manifest(self, registry_id, repository, digest, accepted_media_types):
        if isinstance(self._result, Exception):
            raise self._result
        return self._result

    # Needed by RegistryDestination construction (checks the artifact against the catalog only).
    def describe_tag(self, *a):  # pragma: no cover
        raise AssertionError
    def put_image(self, *a):  # pragma: no cover
        raise AssertionError
    def describe_repository(self, *a):  # pragma: no cover
        raise AssertionError


def _destination(transport):
    return RegistryDestination(Environment.DEV, ACCOUNT, REGION, ((ARTIFACT, REPO),), transport)


def _reader(result):
    return EcrIndexReader((_destination(FakeTransport(result)),))


def _fetch(index_bytes, digest):
    return ManifestFetch(
        images=(FetchedManifest(ACCOUNT, REPO, digest, 'application/vnd.oci.image.index.v1+json',
                                index_bytes.decode('utf-8')),),
        failures=())


class EcrIndexReaderTests(unittest.TestCase):
    def _two_platform_index(self):
        entries = [
            {'mediaType': 'application/vnd.oci.image.manifest.v1+json', 'digest': AMD64,
             'platform': {'os': 'linux', 'architecture': 'amd64'}},
            {'mediaType': 'application/vnd.oci.image.manifest.v1+json', 'digest': ARM64,
             'platform': {'os': 'linux', 'architecture': 'arm64'}},
        ]
        data = _index_bytes(entries)
        return data, _digest_of(data)

    def test_read_index_returns_the_platforms(self):
        data, digest = self._two_platform_index()
        obs = _reader(_fetch(data, digest)).read_index(Environment.DEV, ARTIFACT, digest)
        self.assertIsInstance(obs, IndexObservation)
        self.assertEqual(obs.digest, digest)
        self.assertEqual(obs.platforms, ('linux/amd64', 'linux/arm64'))

    def test_manifest_digests_resolves_each_platform(self):
        data, digest = self._two_platform_index()
        resolved = _reader(_fetch(data, digest)).manifest_digests(Environment.DEV, ARTIFACT, digest)
        self.assertEqual(resolved, {'linux/amd64': AMD64, 'linux/arm64': ARM64})

    def test_a_referrer_entry_without_a_platform_is_skipped(self):
        data_platforms, _ = self._two_platform_index()
        entries = json.loads(data_platforms)['manifests'] + [
            {'mediaType': 'application/vnd.oci.image.manifest.v1+json',
             'digest': 'sha256:' + 'c' * 64, 'subject': {'digest': 'sha256:' + 'd' * 64}}]  # a referrer
        data = _index_bytes(entries)
        digest = _digest_of(data)
        resolved = _reader(_fetch(data, digest)).manifest_digests(Environment.DEV, ARTIFACT, digest)
        self.assertEqual(set(resolved), {'linux/amd64', 'linux/arm64'})     # the referrer is skipped

    def test_bytes_that_do_not_prove_the_digest_fail_closed(self):
        data, _ = self._two_platform_index()
        wrong_digest = 'sha256:' + 'e' * 64     # not the hash of data
        with self.assertRaises(RecordIntegrityError):
            _reader(_fetch(data, wrong_digest)).read_index(Environment.DEV, ARTIFACT, wrong_digest)

    def test_a_non_index_media_type_fails_closed(self):
        data, digest = self._two_platform_index()
        fetch = ManifestFetch(images=(FetchedManifest(ACCOUNT, REPO, digest,
                              'application/vnd.oci.image.manifest.v1+json', data.decode('utf-8')),), failures=())
        with self.assertRaises(RecordIntegrityError):
            _reader(fetch).read_index(Environment.DEV, ARTIFACT, digest)

    def test_image_not_found_is_confirmed_absence(self):
        _, digest = self._two_platform_index()
        reader = _reader(StorageError(400, 'ImageNotFoundException', 'absent'))
        self.assertIsNone(reader.read_index(Environment.DEV, ARTIFACT, digest))
        self.assertEqual(reader.manifest_digests(Environment.DEV, ARTIFACT, digest), {})

    def test_a_lost_or_denied_read_is_indeterminate(self):
        _, digest = self._two_platform_index()
        reader = _reader(StorageError(403, 'AccessDeniedException', 'denied'))
        with self.assertRaises(Indeterminate):
            reader.read_index(Environment.DEV, ARTIFACT, digest)

    def test_an_index_without_any_platform_fails_closed(self):
        data = _index_bytes([{'mediaType': 'application/vnd.oci.image.manifest.v1+json',
                              'digest': 'sha256:' + 'f' * 64, 'subject': {'digest': 'sha256:' + '0' * 64}}])
        digest = _digest_of(data)
        with self.assertRaises(RecordIntegrityError):
            _reader(_fetch(data, digest)).read_index(Environment.DEV, ARTIFACT, digest)


if __name__ == '__main__':
    unittest.main()
