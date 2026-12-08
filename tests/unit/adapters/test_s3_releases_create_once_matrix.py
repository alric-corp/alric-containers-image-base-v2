"""Focused counter-proofs of the release-record create-once property (#39 criterion 2, #26).

``test_s3_releases``, ``test_release_record_multiunidade``, ``test_hom_records`` and
``test_cli_writers`` already prove the first creation, the identical repeat, the divergent
repeat found on the first enumeration and the preservation of the original. This module adds
only the scenarios those files leave open (the matrix is in the K06 report): the race between
the enumeration and the conditional write (412 and 409), two real concurrent writers, a lost
response followed by a later repeat, a refused or unknown write, a partial stored record, a
read-back that does not prove the bytes, and stored objects whose history is not a single
non-null object version.

Everything runs over the public KI-04 model through the bridge; a green run proves the adapter
contract and the model's documented behavior, not S3 conformance, a hosted lock or AWS.
"""
from dataclasses import replace
import threading
import unittest

from distroless_factory.adapters.release_codec import encode_approval, encode_release
from distroless_factory.adapters.s3_receipts import ListingPage, ResponseLost, StorageError
from distroless_factory.adapters.s3_releases import S3ReleaseRecords
from distroless_factory.lifecycle.model import Environment
from distroless_factory.lifecycle.ports import (
    AccessDenied, CreateOutcome, Indeterminate, RecordConflict, RecordIntegrityError,
)
from tests.reference_s3.model import FakeBucket, S3Error, WriteResponseLost
from tests.unit.adapters.model_transport import ModelTransport
from tests.unit.adapters.test_s3_releases import (
    APPROVAL_KEY, APPROVER, DEV, HOM, OTHER_REF, PROVENANCE, RELEASE_KEY, approval, keys, release,
)

BODY = encode_release(release(), PROVENANCE)
OTHER_SHA = encode_release(replace(release(), source_sha='c' * 40), PROVENANCE)


class Bridge:
    """The model transport with one optional hook; it counts the writes the adapter issues."""

    def __init__(self, bucket, before_put=None, put_result=None, read_back=None, listing_after_put=None):
        self._inner = ModelTransport(bucket)
        self._before_put, self._put_result, self._read_back = before_put, put_result, read_back
        self._listing_after_put = listing_after_put
        self.puts = 0

    def put_if_absent(self, key, body):
        self.puts += 1
        if self._before_put is not None:
            self._before_put(key, body)
        result = self._inner.put_if_absent(key, body)
        return result if self._put_result is None else self._put_result(result)

    def list_versions(self, prefix, key_marker, version_id_marker):
        if self._listing_after_put is not None and self.puts:
            return self._listing_after_put()
        return self._inner.list_versions(prefix, key_marker, version_id_marker)

    def get_version(self, key, version_id):
        body = self._inner.get_version(key, version_id)
        return body if self._read_back is None else self._read_back(body)

    def __getattr__(self, name):
        return getattr(self._inner, name)


def build(bucket=None, environment=DEV, **hooks):
    bucket = FakeBucket(page_size=1) if bucket is None else bucket
    bridge = Bridge(bucket, **hooks)
    return bucket, bridge, S3ReleaseRecords(bridge, environment)


def stored(bucket, key=RELEASE_KEY):
    return bucket.get_object(key).body


class RaceBetweenEnumerationAndWriteTests(unittest.TestCase):
    """The writer saw the key absent; a competitor lands before its conditional write (412)."""

    def competitor(self, bucket, body):
        return lambda key, _body: bucket.put_object(key, body)

    def test_a_competitor_with_identical_bytes_makes_the_repeat_already_present(self):
        bucket = FakeBucket(page_size=1)
        _, bridge, adapter = build(bucket, before_put=None)
        bridge._before_put = self.competitor(bucket, BODY)
        self.assertEqual(adapter.create_release(release(), PROVENANCE), CreateOutcome.ALREADY_PRESENT)
        self.assertEqual((bridge.puts, len(keys(bucket, RELEASE_KEY))), (1, 1))
        self.assertEqual(stored(bucket), BODY)

    def test_a_competitor_with_other_bytes_is_a_conflict_that_preserves_the_original(self):
        bucket = FakeBucket(page_size=1)
        _, bridge, adapter = build(bucket)
        bridge._before_put = self.competitor(bucket, OTHER_SHA)
        with self.assertRaises(RecordConflict) as caught:
            adapter.create_release(release(), PROVENANCE)
        self.assertIn('write_accepted=False', str(caught.exception))
        self.assertEqual(caught.exception.__cause__.status, 412)
        self.assertEqual((bridge.puts, len(keys(bucket, RELEASE_KEY))), (1, 1))
        self.assertEqual(stored(bucket), OTHER_SHA)

    def test_an_approval_race_keeps_the_first_approver(self):
        bucket = FakeBucket(page_size=1)
        _, bridge, adapter = build(bucket)
        bridge._before_put = self.competitor(bucket, encode_approval(approval(), 'someone-else'))
        with self.assertRaises(RecordConflict):
            adapter.create_approval(approval(), APPROVER)
        self.assertEqual(stored(bucket, APPROVAL_KEY), encode_approval(approval(), 'someone-else'))

    def test_412_with_an_empty_enumeration_is_an_integrity_error_never_a_success(self):
        bucket = FakeBucket(page_size=1)
        bucket.fail('put_object', S3Error(412, 'PreconditionFailed'))
        _, bridge, adapter = build(bucket)
        with self.assertRaises(RecordIntegrityError):
            adapter.create_release(release(), PROVENANCE)
        self.assertEqual(keys(bucket), ())

    def test_409_conflict_of_a_concurrent_write_is_indeterminate_and_not_retried(self):
        bucket = FakeBucket(page_size=1)
        bucket.fail('put_object', S3Error(409, 'ConditionalRequestConflict'))
        _, bridge, adapter = build(bucket)
        with self.assertRaises(Indeterminate) as caught:
            adapter.create_release(release(), PROVENANCE)
        self.assertIn('write_accepted=unknown', str(caught.exception))
        self.assertEqual((bridge.puts, keys(bucket)), (1, ()))


class ConcurrentWritersTests(unittest.TestCase):
    """Two adapters, one bucket; a barrier holds both after their enumeration and before the write."""

    def race(self, first, second):
        bucket = FakeBucket(page_size=1)
        barrier = threading.Barrier(2, timeout=5)
        results = {}

        def run(name, document):
            _, _, adapter = build(bucket, before_put=lambda key, body: barrier.wait())
            try:
                results[name] = adapter.create_release(document[0], document[1])
            except Exception as error:
                results[name] = error

        threads = [threading.Thread(target=run, args=('first', first)),
                   threading.Thread(target=run, args=('second', second))]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(10)
            self.assertFalse(thread.is_alive())
        return bucket, results

    def test_identical_writers_end_with_one_created_one_already_present_and_one_version(self):
        bucket, results = self.race((release(), PROVENANCE), (release(), PROVENANCE))
        self.assertEqual(sorted(str(value) for value in results.values()),
                         sorted([str(CreateOutcome.CREATED), str(CreateOutcome.ALREADY_PRESENT)]))
        self.assertEqual(len(keys(bucket, RELEASE_KEY)), 1)
        self.assertEqual(stored(bucket), BODY)

    def test_divergent_writers_leave_exactly_one_winner_and_the_loser_a_conflict(self):
        divergent = (replace(release(), source_sha='c' * 40), PROVENANCE)
        bucket, results = self.race((release(), PROVENANCE), divergent)
        outcomes = list(results.values())
        self.assertEqual(sum(value is CreateOutcome.CREATED for value in outcomes), 1)
        self.assertEqual(sum(isinstance(value, RecordConflict) for value in outcomes), 1)
        self.assertEqual(len(keys(bucket, RELEASE_KEY)), 1)
        winner = 'first' if results['first'] is CreateOutcome.CREATED else 'second'
        self.assertEqual(stored(bucket), BODY if winner == 'first' else OTHER_SHA)


class LostOrUnknownWriteTests(unittest.TestCase):
    def test_a_lost_response_after_the_effect_is_unknown_then_a_repeat_is_already_present(self):
        bucket = FakeBucket(page_size=1)
        bucket.fail('put_object', after=True)
        _, bridge, adapter = build(bucket)
        with self.assertRaises(Indeterminate) as caught:
            adapter.create_release(release(), PROVENANCE)
        self.assertIn('write_accepted=unknown', str(caught.exception))
        self.assertEqual(bridge.puts, 1)  # the adapter never retries inside the call
        self.assertEqual(stored(bucket), BODY)  # the write had landed
        self.assertEqual(adapter.create_release(release(), PROVENANCE), CreateOutcome.ALREADY_PRESENT)
        self.assertEqual(len(keys(bucket, RELEASE_KEY)), 1)

    def test_a_lost_response_after_the_effect_then_a_divergent_repeat_is_a_conflict(self):
        bucket = FakeBucket(page_size=1)
        bucket.fail('put_object', after=True)
        _, _, adapter = build(bucket)
        with self.assertRaises(Indeterminate):
            adapter.create_release(release(), PROVENANCE)
        with self.assertRaises(RecordConflict):
            adapter.create_release(replace(release(), source_sha='c' * 40), PROVENANCE)
        self.assertEqual(stored(bucket), BODY)

    def test_a_lost_response_before_the_effect_stores_nothing_and_a_repeat_creates(self):
        bucket = FakeBucket(page_size=1)
        bucket.fail('put_object', WriteResponseLost(False))
        _, bridge, adapter = build(bucket)
        with self.assertRaises(Indeterminate):
            adapter.create_release(release(), PROVENANCE)
        self.assertEqual(keys(bucket), ())
        self.assertEqual(adapter.create_release(release(), PROVENANCE), CreateOutcome.CREATED)
        self.assertEqual(bridge.puts, 2)  # one per call, none hidden inside the first

    def test_a_refused_or_failed_write_stores_nothing_and_is_classified(self):
        for status, code, expected in ((403, 'AccessDenied', AccessDenied),
                                       (500, 'InternalError', Indeterminate),
                                       (503, 'SlowDown', Indeterminate),
                                       (404, 'NoSuchBucket', Indeterminate)):
            with self.subTest(status=status, code=code):
                bucket = FakeBucket(page_size=1)
                bucket.fail('put_object', S3Error(status, code))
                _, bridge, adapter = build(bucket)
                with self.assertRaises(expected):
                    adapter.create_release(release(), PROVENANCE)
                self.assertEqual((bridge.puts, keys(bucket)), (1, ()))


class ReadBackMustProveTheBytesTests(unittest.TestCase):
    def refused(self, **hooks):
        bucket = FakeBucket(page_size=1)
        _, _, adapter = build(bucket, **hooks)
        with self.assertRaises(RecordIntegrityError):
            adapter.create_release(release(), PROVENANCE)
        return bucket

    def test_a_truncated_read_back_is_an_integrity_error_and_the_record_is_not_touched(self):
        bucket = self.refused(read_back=lambda body: body[:len(body) // 2])
        self.assertEqual(stored(bucket), BODY)

    def test_a_valid_but_different_read_back_is_an_integrity_error(self):
        bucket = self.refused(read_back=lambda body: OTHER_SHA)
        self.assertEqual(stored(bucket), BODY)

    def test_a_write_that_returns_no_version_id_is_not_proven(self):
        self.refused(put_result=lambda version: None)

    def test_a_returned_version_id_that_is_not_the_listed_one_is_not_proven(self):
        self.refused(put_result=lambda version: 'v-other')


    def test_an_accepted_write_that_the_listing_does_not_show_is_an_integrity_error(self):
        bucket = FakeBucket(page_size=1)
        _, _, adapter = build(bucket, listing_after_put=lambda: ListingPage((), False, None, None))
        with self.assertRaises(RecordIntegrityError):
            adapter.create_release(release(), PROVENANCE)
        self.assertEqual(stored(bucket), BODY)

    def test_a_denied_listing_after_an_accepted_write_is_indeterminate_not_access_denied(self):
        def denied():
            raise StorageError(403, 'AccessDenied')
        bucket = FakeBucket(page_size=1)
        _, _, adapter = build(bucket, listing_after_put=denied)
        with self.assertRaises(Indeterminate) as caught:
            adapter.create_release(release(), PROVENANCE)
        self.assertNotIsInstance(caught.exception, AccessDenied)
        self.assertIn('write_accepted=True', str(caught.exception))
        self.assertEqual(stored(bucket), BODY)


class StoredStateIsNotACompatibleRecordTests(unittest.TestCase):
    """What already sits under the key decides the result, and is never overwritten."""

    def seeded(self, body=BODY, bucket=None):
        bucket = FakeBucket(page_size=1) if bucket is None else bucket
        bucket.put_object(RELEASE_KEY, body)
        _, bridge, adapter = build(bucket)
        return bucket, bridge, adapter

    def test_a_partial_stored_record_is_an_integrity_error_not_a_conflict_nor_overwritten(self):
        for name, body in (('truncated', BODY[:len(BODY) // 2]), ('empty', b''),
                           ('not json', b'\x00\xff'), ('open object', b'{"record": "release"')):
            with self.subTest(name):
                bucket, bridge, adapter = self.seeded(body)
                with self.assertRaises(RecordIntegrityError):
                    adapter.create_release(release(), PROVENANCE)
                self.assertEqual((bridge.puts, stored(bucket), len(keys(bucket, RELEASE_KEY))),
                                 (0, body, 1))

    def test_a_valid_record_of_another_release_under_this_key_is_a_conflict(self):
        other = encode_release(replace(release(OTHER_REF), source_sha='a' * 40),
                               {**PROVENANCE, 'source_attempt': '2'})
        bucket, bridge, adapter = self.seeded(other)
        with self.assertRaises(RecordConflict):
            adapter.create_release(release(), PROVENANCE)
        self.assertEqual((bridge.puts, stored(bucket)), (0, other))

    def test_a_stored_approval_of_another_environment_is_a_conflict(self):
        bucket = FakeBucket(page_size=1)
        foreign = encode_approval(approval(environment=HOM), APPROVER)
        bucket.put_object(APPROVAL_KEY, foreign)
        _, bridge, adapter = build(bucket)
        with self.assertRaises(RecordConflict):
            adapter.create_approval(approval(), APPROVER)
        self.assertEqual((bridge.puts, stored(bucket, APPROVAL_KEY)), (0, foreign))

    def test_a_current_delete_marker_is_refused_even_though_s3_would_accept_the_write(self):
        bucket = FakeBucket(page_size=1)
        bucket.put_object(RELEASE_KEY, BODY)
        bucket.delete_object(RELEASE_KEY)
        _, bridge, adapter = build(bucket)
        with self.assertRaises(RecordIntegrityError):
            adapter.create_release(release(), PROVENANCE)
        self.assertEqual((bridge.puts, keys(bucket, RELEASE_KEY)),
                         (0, ((RELEASE_KEY, True), (RELEASE_KEY, False))))

    def test_a_null_version_is_refused_identical_or_not(self):
        for body in (BODY, OTHER_SHA):
            with self.subTest(identical=body == BODY):
                bucket, bridge, adapter = self.seeded(body, FakeBucket(versioning='Suspended', page_size=1))
                with self.assertRaises(RecordIntegrityError):
                    adapter.create_release(release(), PROVENANCE)
                self.assertEqual((bridge.puts, stored(bucket)), (0, body))

    def test_more_than_one_version_under_the_key_is_refused_without_a_write(self):
        bucket, bridge, adapter = self.seeded()
        bucket.put_object(RELEASE_KEY, OTHER_SHA)
        with self.assertRaises(RecordIntegrityError):
            adapter.create_release(release(), PROVENANCE)
        self.assertEqual((bridge.puts, len(keys(bucket, RELEASE_KEY))), (0, 2))


class EnvironmentBindingTests(unittest.TestCase):
    def test_a_repeat_in_the_other_environment_is_a_distinct_create_once(self):
        bucket = FakeBucket(page_size=1)
        _, _, dev = build(bucket, DEV)
        _, _, hom = build(bucket, HOM)
        self.assertEqual(dev.create_release(release(), PROVENANCE), CreateOutcome.CREATED)
        self.assertEqual(hom.create_release(release(), PROVENANCE), CreateOutcome.CREATED)
        self.assertEqual(hom.create_release(release(), PROVENANCE), CreateOutcome.ALREADY_PRESENT)
        self.assertEqual({key for key, _ in keys(bucket)},
                         {RELEASE_KEY, RELEASE_KEY.replace('v2/DEV/', 'v2/HOM/')})


if __name__ == '__main__':
    unittest.main()
