"""EcrIndexReader and its manifest_digests resolver (CL-13 index read over BatchGetImage).

A fake RegistryTransport returns a ManifestFetch for one index digest; the reader parses the
platforms and the per-platform manifest digests, proves the bytes hash to the digest, skips
referrer entries (no platform), and fails closed on a bad shape or a digest that does not prove.
``ClassificationTests`` pin 401/403, absence and the indeterminate read (ARG-CP-P2-04), over the
fake transport, over the KI-07 ECR model and through the verifier.
"""
import hashlib
import json
import unittest

from distroless_factory.adapters.ecr_index import EcrIndexReader
from distroless_factory.adapters.ecr_registry import (
    FetchedManifest, FetchFailure, ManifestFetch, RegistryDestination,
)
from distroless_factory.adapters.s3_receipts import ResponseLost, StorageError
from distroless_factory.adapters.verifier import Ending, IndexObservation
from distroless_factory.lifecycle.model import Environment, Gate, GateStatus
from distroless_factory.lifecycle.ports import AccessDenied, Indeterminate, RecordIntegrityError
from tests.reference_ecr.model import ECRError
from tests.unit.adapters import ecr_model_transport as model
from tests.unit.adapters import verifier_doubles as doubles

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


def _absent(digest, code='ImageNotFound'):
    """A 200 answer with one per-item failure for ``digest`` (M-31)."""
    return ManifestFetch(images=(), failures=(FetchFailure(digest, None, code, 'Requested image not found'),))


# A digest that is not in any test registry.
NEVER_PUSHED = 'sha256:' + '9' * 64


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
        # The per-item failure of a 200 answer that binds the requested digest (M-31, W3).
        _, digest = self._two_platform_index()
        reader = _reader(_absent(digest))
        self.assertIsNone(reader.read_index(Environment.DEV, ARTIFACT, digest))
        self.assertEqual(reader.manifest_digests(Environment.DEV, ARTIFACT, digest), {})

    def test_a_lost_read_is_indeterminate(self):
        _, digest = self._two_platform_index()
        with self.assertRaises(Indeterminate):
            _reader(ResponseLost('no answer')).read_index(Environment.DEV, ARTIFACT, digest)

    def test_an_index_without_any_platform_fails_closed(self):
        data = _index_bytes([{'mediaType': 'application/vnd.oci.image.manifest.v1+json',
                              'digest': 'sha256:' + 'f' * 64, 'subject': {'digest': 'sha256:' + '0' * 64}}])
        digest = _digest_of(data)
        with self.assertRaises(RecordIntegrityError):
            _reader(_fetch(data, digest)).read_index(Environment.DEV, ARTIFACT, digest)


class ClassificationTests(unittest.TestCase):
    """401/403, absence and the indeterminate read (ARG-CP-P2-04; CL-14 §2.3, D-5; CL-13 §7.2, W3).

    Before the fix: 401 and 403 were Indeterminate, the undeclared ``(400, ImageNotFoundException)``
    was absence, and an ``ImageNotFound`` failure was absence whatever digest it named.
    """

    def both(self, result):
        """The answer of read_index and of manifest_digests, or the class each raised."""
        answers = []
        for read in ('read_index', 'manifest_digests'):
            try:
                answers.append(getattr(_reader(result), read)(Environment.DEV, ARTIFACT, NEVER_PUSHED))
            except Exception as error:   # the class is what the test compares
                answers.append(type(error))
        return answers

    def test_401_and_403_are_access_denied_whatever_the_code(self):
        for status in (401, 403):
            for code in ('AccessDeniedException', 'ExpiredTokenException', 'UnrecognizedClientException',
                         'NotAuthorized', 'ImageNotFoundException', ''):
                with self.subTest(status=status, code=code):
                    self.assertEqual(self.both(StorageError(status, code, 'm')), [AccessDenied, AccessDenied])

    def test_no_error_of_the_call_is_absence(self):
        # BGI-04: BatchGetImage does not declare ImageNotFoundException; it is no longer absence.
        # Only an integer status classifies (CL-13 _is_status): bool, text and float fall back.
        for status, code in ((400, 'ImageNotFoundException'), (400, 'RepositoryNotFoundException'),
                             (400, 'ThrottlingException'), (400, 'InvalidParameterException'),
                             (500, 'ServerException'), (503, 'ServiceUnavailable'), (404, 'ImageNotFoundException'),
                             (True, 'AccessDeniedException'), ('403', 'AccessDeniedException'),
                             (403.0, 'AccessDeniedException'), (401.0, 'NotAuthorized'), (None, None)):
            with self.subTest(status=status, code=code):
                self.assertEqual(self.both(StorageError(status, code, 'm')), [Indeterminate, Indeterminate])

    def test_a_bound_image_not_found_failure_is_absence(self):
        # Control: the one confirmed absence.
        self.assertEqual(self.both(_absent(NEVER_PUSHED)), [None, {}])

    def test_a_failure_that_does_not_bind_the_requested_digest_is_indeterminate(self):
        for named in ('sha256:' + '8' * 64, None, '', NEVER_PUSHED.upper()):
            with self.subTest(digest=named):
                self.assertEqual(self.both(_absent(named)), [Indeterminate, Indeterminate])

    def test_a_bound_failure_with_another_code_is_indeterminate(self):
        for code in ('ImageInaccessible', 'KmsError', 'InvalidImageDigest', 'UpstreamUnavailable', None):
            with self.subTest(code=code):
                self.assertEqual(self.both(_absent(NEVER_PUSHED, code)), [Indeterminate, Indeterminate])

    def test_two_items_are_indeterminate_even_with_one_bound_absence(self):
        fetch = ManifestFetch(images=(), failures=(FetchFailure(NEVER_PUSHED, None, 'ImageNotFound', 'r'),) * 2)
        self.assertEqual(self.both(fetch), [Indeterminate, Indeterminate])


class OverTheEcrModelTests(unittest.TestCase):
    """The reader over the KI-07 ECR model (M-31, observed against the real ECR), through the bridge."""

    def setUp(self):
        self.world = model.ordinary_world()
        self.publisher = model.Publisher(self.world)
        self.publisher.repository(REPO)
        transport = model.EcrModelTransport(self.world.client(model.ACCOUNT, model.REGION))
        destination = RegistryDestination(Environment.DEV, model.ACCOUNT, model.REGION, ((ARTIFACT, REPO),),
                                          transport)
        self.reader = EcrIndexReader((destination,))

    def test_a_published_index_is_read(self):
        # Control.
        _, digest = self.publisher.index(REPO, 'published')
        self.assertEqual(self.reader.read_index(Environment.DEV, ARTIFACT, digest).platforms,
                         ('linux/amd64', 'linux/arm64'))

    def test_a_digest_never_pushed_is_confirmed_absence(self):
        self.publisher.index(REPO, 'another')
        self.assertIsNone(self.reader.read_index(Environment.DEV, ARTIFACT, NEVER_PUSHED))

    def test_a_denied_read_is_access_denied(self):
        _, digest = self.publisher.index(REPO, 'denied')
        for code in ('AccessDeniedException', 'NotAuthorized', 'ExpiredTokenException'):
            with self.subTest(code=code):
                self.world.fail('batch_get_image', ECRError(code))
                with self.assertRaises(AccessDenied):
                    self.reader.read_index(Environment.DEV, ARTIFACT, digest)

    def test_throttling_and_a_missing_repository_are_indeterminate(self):
        _, digest = self.publisher.index(REPO, 'throttled')
        for code in ('ThrottlingException', 'ServerException', 'RepositoryNotFoundException'):
            with self.subTest(code=code):
                self.world.fail('batch_get_image', ECRError(code))
                with self.assertRaises(Indeterminate):
                    self.reader.read_index(Environment.DEV, ARTIFACT, digest)


class ThroughTheVerifierTests(unittest.TestCase):
    """The reader behind ToolsArtifactVerifier: the class reaches the call's ending (CL-14 §2.3, §2.4)."""

    def build(self, result):
        verifier, *_ = doubles.verifier(index=_reader(result))
        return verifier

    def test_a_denied_index_read_ends_the_call_access_denied(self):
        verifier = self.build(StorageError(403, 'AccessDeniedException', 'denied'))
        with self.assertRaises(AccessDenied):
            verifier.verify(Environment.DEV, doubles.PRODUCER, doubles.candidate())
        self.assertEqual(verifier.records()[-1].ending, Ending.ACCESS_DENIED)

    def test_a_confirmed_absence_fails_both_gates(self):
        # Control (CL-14 §2.4, D-4): absence by a read that concludes is FAILED, nothing verified.
        image = doubles.candidate()
        results = self.build(_absent(image.digest)).verify(Environment.DEV, doubles.PRODUCER, image)
        self.assertEqual({result.gate: result.status for result in results},
                         {Gate.TRUST: GateStatus.FAILED, Gate.SCAN: GateStatus.FAILED})

    def test_an_unbound_failure_ends_the_call_indeterminate(self):
        verifier = self.build(_absent('sha256:' + '8' * 64))
        with self.assertRaises(Indeterminate):
            verifier.verify(Environment.DEV, doubles.PRODUCER, doubles.candidate())
        self.assertEqual(verifier.records()[-1].ending, Ending.INDETERMINATE)


if __name__ == '__main__':
    unittest.main()
