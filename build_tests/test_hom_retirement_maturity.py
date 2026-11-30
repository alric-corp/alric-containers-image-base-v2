"""Offline R3 tests with independent ledger clients and a version-bound service clock."""
from datetime import UTC, datetime, timedelta
from email.utils import format_datetime
from unittest import TestCase
from unittest.mock import Mock, patch

from build_tests.test_hom_retention import sample
from distroless_factory.lifecycle.hom_promotion import PromotionHold
from distroless_factory.lifecycle.hom_retention import EXPIRE_PREFIXES, LEDGER_PREFIX
from retention import MATURE_TAG, RetentionLedger, binding, reconcile_records
from storage import canonical
from tests.reference_s3.model import FakeBucket
from tests.unit.adapters.model_transport import ModelTransport


SCOPE = {'Bucket': 'local-hom-test', 'ExpectedBucketOwner': '222222222222'}


class VersionedBucket(FakeBucket):
    def __init__(self):
        super().__init__(page_size=3)
        self.now = datetime(2026, 1, 1, tzinfo=UTC)
        self.created = {}
        self.tags = {}

    def put_object(self, key, raw, **kwargs):
        version = super().put_object(key, raw, **kwargs)
        self.created[key, version] = self.now
        return version


class VersionClient:
    def __init__(self, bucket, scope=SCOPE):
        self.bucket = bucket
        self.scope = scope

    def check(self, key, version, scope):
        if scope != self.scope:
            raise AssertionError('version call missing expected bucket or owner')
        self.bucket.get_object(key, version_id=version)

    def head_object(self, *, Key, VersionId, **scope):
        self.check(Key, VersionId, scope)
        return {'VersionId': VersionId, 'LastModified': self.bucket.created[Key, VersionId],
                'ResponseMetadata': {'HTTPHeaders': {'date': format_datetime(self.bucket.now, usegmt=True)}}}

    def get_object_tagging(self, *, Key, VersionId, **scope):
        self.check(Key, VersionId, scope)
        return {'VersionId': VersionId, 'TagSet': self.bucket.tags.get((Key, VersionId), [])}

    def put_object_tagging(self, *, Key, VersionId, Tagging, **scope):
        self.check(Key, VersionId, scope)
        self.bucket.tags[Key, VersionId] = Tagging['TagSet']
        return {'VersionId': VersionId}


class RetirementMaturityTests(TestCase):
    def setUp(self):
        self.bucket = VersionedBucket()
        self.before_write = Mock()
        self.writer = RetentionLedger(ModelTransport(self.bucket), scope=SCOPE,
                                      s3=Mock(wraps=VersionClient(self.bucket)), before_write=self.before_write)
        self.reader = RetentionLedger(ModelTransport(self.bucket), scope=SCOPE, s3=Mock(wraps=VersionClient(self.bucket)))
        snapshot = self.reader.load()
        for n in range(1, 5):
            item = sample(n)
            self.writer.reserve(self.reader, snapshot, item)
            keys = [prefix + item.op + '.json' for prefix in EXPIRE_PREFIXES]
            for key in keys:
                self.writer.transport.put_if_absent(key, key.encode())
            records = self.reader.objects(keys)
            self.writer.append(self.reader, snapshot, 'complete', {'operation': item.op, 'records': records})
        self.old = sample(1)
        self.bucket.now += timedelta(days=200)
        self.retired_at = self.bucket.now
        self.signal = snapshot.signal(self.old.op)
        self.writer.append(self.reader, snapshot, 'retire', self.signal)
        self.event = LEDGER_PREFIX + f'{snapshot.sequence:016d}.json'
        self.before_write.reset_mock()

    def reconcile(self):
        reconcile_records(self.reader.load(), self.writer, self.reader, artifacts=('go',))

    def test_90_days_from_retirement_exact_versions_only_and_retry_after_expiry(self):
        self.bucket.now += timedelta(days=90, seconds=-1)
        self.reconcile()
        self.assertFalse(self.bucket.tags)
        self.assertFalse(self.reader.load().matured)
        self.before_write.assert_not_called()
        self.bucket.now += timedelta(seconds=1)
        self.reconcile()
        snapshot = self.reader.load()
        key, version, checksum = snapshot.matured[self.old.release]
        self.assertEqual(key, self.event)
        self.assertEqual(binding(self.reader.transport.get_version(key, version), version), [version, checksum])
        self.assertEqual({(key, bound[0]): [MATURE_TAG] for key, bound in self.signal['records'].items()},
                         self.bucket.tags)
        self.assertEqual(snapshot.windows['go'], [sample(n).op for n in (4, 3, 2)])
        self.assertEqual(self.before_write.call_count, 4)  # one journal entry and three exact version writes
        self.assertFalse(self.reader.s3.put_object_tagging.called)
        for old_pin in ({}, {'retention_profile': 'D59-v1'}):
            with self.assertRaisesRegex(PromotionHold, 'cannot downgrade'):
                self.reader.load_for(old_pin)
        binds = self.signal['records']
        for key in binds:
            self.bucket.delete_object(key)
        self.reconcile()
        for key in binds:
            self.bucket.versions[key][:] = [v for v in self.bucket.versions[key] if v.delete_marker]
        self.reconcile()
        for key in binds:
            del self.bucket.versions[key]
        self.reconcile()
        self.assertEqual(self.before_write.call_count, 4)
        self.assertEqual(self.reader.load().sequence, snapshot.sequence)
        with self.assertRaises(PromotionHold):
            snapshot.admission(self.old)

    def test_later_time_does_not_validate_a_premature_or_forged_journal_event(self):
        version, = self.reader._versions(self.event)
        correct = [version.key, *binding(self.reader._read(version), version.version_id)]
        body = {'release': self.old.release, 'retirement': correct}
        self.bucket.now += timedelta(days=89)
        snapshot = self.reader.load()
        with self.assertRaisesRegex(PromotionHold, 'unproven'):
            self.writer.append(self.reader, snapshot, 'records_mature', body)
        self.assertEqual(self.reader.load().sequence, snapshot.sequence)
        # Insert the early event as malformed existing history, using an ordinary conditional write.
        self.writer.transport.put_if_absent(LEDGER_PREFIX + f'{snapshot.sequence + 1:016d}.json',
                                            canonical({'kind': 'records_mature', 'body': body}))
        self.bucket.now += timedelta(days=10)
        with self.assertRaisesRegex(PromotionHold, 'unproven'):
            self.reader.load()
        self.assertFalse(self.bucket.tags)

    def test_unexpected_tags_or_history_fail_before_mature_authorization(self):
        self.bucket.now += timedelta(days=91)
        key, bound = next(iter(self.signal['records'].items()))
        current_key, current = next(iter(self.reader.load().completed[sample(4).op].items()))
        for subject, value in (((key, bound[0]), [MATURE_TAG]),
                               ((current_key, current[0]), [{'Key': 'unrelated', 'Value': 'keep'}])):
            with self.subTest(subject=subject):
                self.bucket.tags[subject] = value
                with self.assertRaises(PromotionHold):
                    self.reconcile()
                self.assertFalse(self.reader.load().matured)
                self.bucket.tags.clear()
        self.bucket.put_object(key, b'replacement')
        with self.assertRaisesRegex(PromotionHold, 'ambiguous'):
            self.reconcile()
        self.assertFalse(self.reader.load().matured)

    def test_lost_tag_response_resumes_same_event_and_rejects_replacement_versions(self):
        self.bucket.now += timedelta(days=90)
        send = VersionClient(self.bucket).put_object_tagging

        def lost(**params):
            send(**params)
            raise TimeoutError('lost version tag response')

        self.writer.s3.put_object_tagging.side_effect = lost
        with self.assertRaises(TimeoutError):
            self.reconcile()
        sequence = self.reader.load().sequence
        self.assertEqual(len(self.bucket.tags), 1)
        self.writer.s3.put_object_tagging.side_effect = None
        self.reconcile()
        self.assertEqual(len(self.bucket.tags), 3)
        self.assertEqual(sequence, self.reader.load().sequence)
        key = next(iter(self.signal['records']))
        self.bucket.put_object(key, b'another generation')
        with self.assertRaisesRegex(PromotionHold, 'unexpected version'):
            self.reconcile()

    def test_time_and_object_identity_must_be_observed_on_the_exact_version(self):
        self.bucket.now += timedelta(days=90)
        snapshot = self.reader.load()
        valid = VersionClient(self.bucket).head_object
        cases = ({'VersionId': 'wrong'}, {'LastModified': datetime(2025, 1, 1)},
                 {'ResponseMetadata': {}}, {'ResponseMetadata': {'HTTPHeaders': {'date': 'invalid'}}},
                 {'LastModified': self.bucket.now + timedelta(seconds=1)})
        for mutation in cases:
            with self.subTest(mutation=mutation):
                self.reader.s3.head_object.side_effect = lambda **kwargs: valid(**kwargs) | mutation
                with self.assertRaises(PromotionHold):
                    self.reconcile()
        self.reader.s3.head_object.side_effect = None
        body = self.reader.maturity(snapshot, self.old.release)
        for reference in ([self.event, 'another-version', body['retirement'][2]],
                          [self.event, body['retirement'][1], 'f' * 64]):
            with self.subTest(reference=reference), self.assertRaisesRegex(PromotionHold, 'unproven'):
                self.writer.append(self.reader, snapshot, 'records_mature', body | {'retirement': reference})
        self.assertFalse(self.bucket.tags)

    def test_unrelated_or_partial_recovery_scope_cannot_arm_retired_records(self):
        self.bucket.now += timedelta(days=91)
        for scope in (('another',), ('go', 'another')):
            reconcile_records(self.reader.load(), self.writer, self.reader, artifacts=scope)
        self.assertFalse(self.reader.load().matured)
        self.assertFalse(self.bucket.tags)

    def test_failed_release_and_interrupted_window_never_arm_its_object_versions(self):
        self.bucket.now += timedelta(days=90)
        with patch.object(self.writer, 'before_write', side_effect=PromotionHold('window closed')):
            with self.assertRaisesRegex(PromotionHold, 'window closed'):
                self.reconcile()
        self.assertFalse(self.reader.load().matured)
        self.writer.append(self.reader, self.reader.load(), 'failed', {'release': self.old.release,
                                                                     'operation': self.old.op})
        self.reconcile()
        self.assertFalse(self.reader.load().matured)
        self.assertFalse(self.bucket.tags)
