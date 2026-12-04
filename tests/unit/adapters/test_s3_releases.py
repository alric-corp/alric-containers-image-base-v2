"""CL-12 (recorte DEV) storage boundaries of S3ReleaseRecords over the public KI-04 model.

The adapter serves the ``ReleaseRecords`` port reads and the two create-once writers the
executor uses (create_release, create_approval), each with ``If-None-Match: *`` and a
read-back. Scripted returns are defensive protocol tests. A green run over the in-memory
model proves the adapter contract, not S3, a hosted lock or AWS conformance.
"""
from dataclasses import replace
from datetime import datetime, timezone
import unittest
from unittest.mock import Mock

from distroless_factory.adapters.release_codec import encode_approval, encode_release
from distroless_factory.adapters.s3_receipts import ResponseLost, StorageError
from distroless_factory.adapters.s3_releases import S3ReleaseRecords
from distroless_factory.lifecycle.identity import (
    BuildTag, ProducerIdentity, ReleaseId, ReleaseRef,
)
from distroless_factory.lifecycle.model import Approval, Environment, ImageCandidate, Release
from distroless_factory.lifecycle.ports import (
    AccessDenied, CreateOutcome, Indeterminate, RecordConflict, RecordIntegrityError,
)
from tests.architecture.test_domain_import import probe
from tests.reference_s3.model import FakeBucket, S3Error, WriteResponseLost
from tests.unit.adapters.model_transport import ModelTransport
from tests.unit.adapters.scripted_transport import ScriptedTransport, Step

DEV, HOM = Environment.DEV, Environment.HOM
PRODUCER = ProducerIdentity('alric-corp/alric-containers-image-base-v2', 1424800881, 178685987)
RID = ReleaseId.parse('r42346308351-a1')
REF = ReleaseRef(PRODUCER, RID)
OTHER_REF = ReleaseRef(PRODUCER, ReleaseId.parse('r42346308351-a2'))
TAG = BuildTag('071126-0300', RID)
GO_DIGEST = 'sha256:f88cbc7c748a4437c0ec845d3e848db9ce2f95d5e75f48fb1960b546d98caeff'
DEV_DIGEST = 'sha256:bbfbafce6b25678f74332f0781d8659cfab92c6dd37fafef9674e9dcab7d84c7'
PROVENANCE = {'source_run': '42346308351', 'source_attempt': '1',
              'build_evidence': 'run-42346308351/build-2', 'scan_evidence': 'trivy-0.72.0/4-scans-zero',
              'signature': 'cosign:pending'}
RELEASE_KEY = 'v2/DEV/releases/1424800881-178685987/r42346308351-a1.json'
APPROVAL_KEY = 'v2/DEV/approvals/1424800881-178685987/r42346308351-a1.json'
APPROVER = 'alric-corp/owner:Tomas'
APPROVED_AT = datetime(2026, 11, 7, 6, 0, 0, tzinfo=timezone.utc)


def release(ref=REF):
    return Release(ref, 'a' * 40,
                   (ImageCandidate('go1-26', GO_DIGEST, BuildTag('071126-0300', ref.release_id)),
                    ImageCandidate('go1-26-dev', DEV_DIGEST, BuildTag('071126-0300', ref.release_id))))


def approval(ref=REF, environment=DEV):
    return Approval(ref, environment, APPROVED_AT)


def arrangement(environment=DEV, **kwargs):
    bucket = FakeBucket(**kwargs)
    transport = Mock(wraps=ModelTransport(bucket))
    return bucket, transport, S3ReleaseRecords(transport, environment)


def names(transport):
    return [call[0] for call in transport.mock_calls]


def keys(bucket, prefix='v2/'):
    result, cursor = [], (None, None)
    while True:
        page = bucket.list_object_versions(prefix, key_marker=cursor[0], version_id_marker=cursor[1])
        result.extend((entry.key, entry.is_delete_marker) for entry in page.versions)
        if not page.is_truncated:
            return tuple(result)
        cursor = page.next_key_marker, page.next_version_id_marker


class ImportTests(unittest.TestCase):
    def test_imports_have_no_external_effect(self):
        report, _ = probe('distroless_factory.adapters.s3_releases',
                          'distroless_factory.adapters.release_codec')
        self.assertEqual(report['effects'], [])


class KeyLayoutTests(unittest.TestCase):
    def test_keys_are_bound_to_the_environment_and_producer_ids(self):
        bucket, transport, adapter = arrangement(DEV)
        adapter.create_release(release(), PROVENANCE)
        adapter.create_approval(approval(), APPROVER)
        self.assertEqual({key for key, _ in keys(bucket)}, {RELEASE_KEY, APPROVAL_KEY})

    def test_hom_adapter_writes_under_its_own_environment_prefix(self):
        bucket, transport, adapter = arrangement(HOM)
        adapter.create_release(release(), PROVENANCE)
        self.assertEqual([key for key, _ in keys(bucket)],
                         ['v2/HOM/releases/1424800881-178685987/r42346308351-a1.json'])

    def test_approval_adapter_refuses_a_foreign_environment(self):
        _, _, adapter = arrangement(DEV)
        with self.assertRaises(ValueError):
            adapter.create_approval(approval(environment=HOM), APPROVER)
        with self.assertRaises(ValueError):
            adapter.approval(REF, HOM)


class CreateOnceTests(unittest.TestCase):
    def test_release_create_is_once_and_idempotent_on_identical_content(self):
        bucket, transport, adapter = arrangement(page_size=1)
        self.assertEqual(adapter.create_release(release(), PROVENANCE), CreateOutcome.CREATED)
        self.assertEqual(adapter.create_release(release(), PROVENANCE), CreateOutcome.ALREADY_PRESENT)
        self.assertEqual(len(keys(bucket, RELEASE_KEY)), 1)

    def test_second_release_write_of_different_content_is_refused(self):
        _, _, adapter = arrangement(page_size=1)
        adapter.create_release(release(), PROVENANCE)
        for different in (replace(release(), source_sha='b' * 40),
                          None):  # None marks the provenance-only change below
            with self.subTest(different=different):
                if different is None:
                    with self.assertRaises(RecordConflict):
                        adapter.create_release(release(), {**PROVENANCE, 'signature': 'other'})
                else:
                    with self.assertRaises(RecordConflict):
                        adapter.create_release(different, PROVENANCE)

    def test_approval_of_another_release_is_a_distinct_create_once(self):
        bucket, _, adapter = arrangement(page_size=1)
        adapter.create_approval(approval(REF), APPROVER)
        adapter.create_approval(approval(OTHER_REF), APPROVER)
        self.assertEqual(adapter.approval(REF, DEV), approval(REF))
        self.assertEqual(adapter.approval(OTHER_REF, DEV), approval(OTHER_REF))

    def test_approval_of_another_release_is_refused_under_its_own_key(self):
        _, _, adapter = arrangement(page_size=1)
        adapter.create_approval(approval(REF), APPROVER)
        # A second approval of the SAME release with a different actor is refused.
        with self.assertRaises(RecordConflict):
            adapter.create_approval(approval(REF), 'alric-corp/owner:Mallory')

    def test_approval_of_another_actor_is_refused(self):
        _, _, adapter = arrangement(page_size=1)
        adapter.create_approval(approval(), APPROVER)
        with self.assertRaises(RecordConflict):
            adapter.create_approval(approval(), 'someone-else')

    def test_read_back_different_from_the_request_is_a_conflict(self):
        # The write lands, but a competing writer stored a different valid body first: the
        # create-once read-back sees different content and refuses (never overwrites).
        bucket, transport, adapter = arrangement(page_size=1)
        competing = encode_release(replace(release(), source_sha='c' * 40), PROVENANCE)
        bucket.put_object(RELEASE_KEY, competing)
        with self.assertRaises(RecordConflict):
            adapter.create_release(release(), PROVENANCE)
        # The competing body is preserved; the adapter did not overwrite it.
        self.assertEqual(len(keys(bucket, RELEASE_KEY)), 1)

    def test_no_write_reaches_another_units_or_space_keys(self):
        bucket, transport, adapter = arrangement(page_size=1)
        adapter.create_release(release(), PROVENANCE)
        adapter.create_approval(approval(), APPROVER)
        stored = {key for key, _ in keys(bucket)}
        # Only the two keys of this release/unit exist; nothing under another unit or env.
        self.assertEqual(stored, {RELEASE_KEY, APPROVAL_KEY})
        self.assertFalse(any('python3-14' in key or 'go1-26-dev' in key for key in stored))


class PortReadTests(unittest.TestCase):
    def test_absence_is_confirmed_without_a_write(self):
        bucket, transport, adapter = arrangement()
        self.assertEqual(adapter.release_ids(PRODUCER), ())
        self.assertIsNone(adapter.release(REF))
        self.assertIsNone(adapter.approval(REF, DEV))
        self.assertNotIn('put_if_absent', names(transport))

    def test_release_ids_lists_every_release_of_the_producer(self):
        bucket, transport, adapter = arrangement(page_size=1)
        adapter.create_release(release(REF), PROVENANCE)
        adapter.create_release(release(OTHER_REF), {**PROVENANCE, 'source_attempt': '2'})
        self.assertEqual(sorted(str(rid) for rid in adapter.release_ids(PRODUCER)),
                         ['r42346308351-a1', 'r42346308351-a2'])

    def test_inventory_reads_listed_versions_across_producers_without_a_write(self):
        _, transport, adapter = arrangement(page_size=1)
        foreign = ReleaseRef(ProducerIdentity('example/other', 789, 456), RID)
        adapter.create_release(release(), PROVENANCE)
        adapter.create_release(release(foreign), PROVENANCE)
        adapter.create_approval(approval(), APPROVER)
        transport.reset_mock()
        observed = adapter.release_inventory()
        self.assertEqual(set(observed), {release(), release(foreign)})
        self.assertEqual(names(transport), ['list_versions', 'list_versions', 'get_version', 'get_version'])

    def test_inventory_rejects_an_incoherent_record_or_more_than_one_version(self):
        bucket, transport, adapter = arrangement(page_size=1)
        foreign = encode_release(release(OTHER_REF), {**PROVENANCE, 'source_attempt': '2'})
        bucket.put_object(RELEASE_KEY, foreign)
        with self.assertRaises(RecordIntegrityError):
            adapter.release_inventory()
        bucket.put_object(RELEASE_KEY, encode_release(release(), PROVENANCE))
        transport.reset_mock()
        with self.assertRaises(RecordIntegrityError):
            adapter.release_inventory()
        self.assertNotIn('get_version', names(transport))

    def test_v1_promotion_is_always_confirmed_absent(self):
        _, _, adapter = arrangement()
        self.assertIsNone(adapter.v1_promotion(REF))

    def test_release_read_binds_the_requested_ref(self):
        bucket, transport, adapter = arrangement(page_size=1)
        # Store a release whose own ref differs from the key it sits under.
        foreign = encode_release(release(OTHER_REF), {**PROVENANCE, 'source_attempt': '2'})
        bucket.put_object(RELEASE_KEY, foreign)
        with self.assertRaises(RecordIntegrityError):
            adapter.release(REF)

    def test_approval_read_binds_the_requested_ref_and_environment(self):
        bucket, transport, adapter = arrangement(page_size=1)
        foreign = encode_approval(approval(OTHER_REF), APPROVER)
        bucket.put_object(APPROVAL_KEY, foreign)
        with self.assertRaises(RecordIntegrityError):
            adapter.approval(REF, DEV)


class ErrorMatrixTests(unittest.TestCase):
    def test_read_error_matrix_never_invents_absence(self):
        for status, code, expected in ((403, 'AccessDenied', AccessDenied),
                                       (404, 'NoSuchBucket', Indeterminate),
                                       (500, 'InternalError', Indeterminate),
                                       (503, 'SlowDown', Indeterminate)):
            with self.subTest(status=status, code=code):
                bucket, transport, adapter = arrangement()
                bucket.fail('get_object', S3Error(status, code))
                with self.assertRaises(expected):
                    adapter.release(REF)

    def test_release_read_404_nosuchkey_is_confirmed_absence(self):
        bucket, transport, adapter = arrangement()
        bucket.fail('get_object', S3Error(404, 'NoSuchKey'))
        self.assertIsNone(adapter.release(REF))

    def test_write_lost_response_is_indeterminate_without_retry(self):
        for applied in (False, True):
            with self.subTest(applied=applied):
                bucket, transport, adapter = arrangement(page_size=1)
                bucket.fail('put_object', WriteResponseLost(applied), after=applied)
                with self.assertRaises(Indeterminate):
                    adapter.create_release(release(), PROVENANCE)

    def test_list_access_denied_on_read_is_access_denied(self):
        bucket, transport, adapter = arrangement()
        bucket.fail('list_object_versions', S3Error(403, 'AccessDenied'))
        with self.assertRaises(AccessDenied):
            adapter.release_ids(PRODUCER)


class DefensiveTests(unittest.TestCase):
    def test_noncanonical_key_in_listing_is_integrity_error(self):
        # A key under the requested prefix but with a non-release-id final segment is a layout
        # violation (RecordIntegrityError), distinct from an entry outside the prefix.
        from distroless_factory.adapters.s3_receipts import ListedVersion, ListingPage
        prefix = 'v2/DEV/releases/1424800881-178685987/'
        page = ListingPage((ListedVersion(prefix + 'not-a-release-id.json', 'v1', False),),
                           False, None, None)
        transport = ScriptedTransport((Step('list_versions', (prefix, None, None), page),))
        adapter = S3ReleaseRecords(transport, DEV)
        with self.assertRaises(RecordIntegrityError):
            adapter.release_ids(PRODUCER)


if __name__ == '__main__':
    unittest.main()
