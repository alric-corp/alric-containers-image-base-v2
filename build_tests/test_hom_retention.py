"""D59 proof with version histories, immutable journal and exact lifecycle selectors."""
from dataclasses import replace
import unittest

from build_tests import test_promote_hom as fixtures
from distroless_factory.adapters.s3_receipts import S3TerminalReceipts
from distroless_factory.lifecycle.hom_promotion import PromotionHold
from distroless_factory.lifecycle.hom_retention import Activation, LEDGER_PREFIX, Retention
from distroless_factory.lifecycle.identity import OperationId
from distroless_factory.lifecycle.model import Environment
from distroless_factory.lifecycle.ports import CreateOutcome, RecordConflict, RecordIntegrityError
from retention import EXPIRE_ECR, KEEP_TAG, RetentionLedger, ecr_rules, tag_manifest
from storage import Journal, canonical
from tests.reference_s3.model import FakeBucket
from tests.unit.adapters.model_transport import ModelTransport
from tests.unit.adapters.test_s3_receipts import RECEIPT


def sample(n, *, members=None):
    idx = f'sha256:{n:064x}'
    return Activation(f'{n:064x}', f'op-promote-r{n}-a1', {'go': idx}, {'go': members or [idx]}, f'{n:064x}')


class RetentionRulesTests(unittest.TestCase):
    def setUp(self):
        self.current = Retention()
        self.shared = 'sha256:' + 'f' * 64

    def add(self, n, *, complete=True):
        item = sample(n, members=[sample(n).indexes['go'], self.shared])
        self.current.reserve(item)
        if complete:
            self.current.complete(item.op, {f'v2/HOM/receipts/go1-26/{item.op}.json': ['v1', 'a' * 64]})
        return item

    def test_fourth_complete_release_retires_exclusive_members_only_in_lock_order(self):
        a, b, c, d = [self.add(n) for n in (5, 4, 3, 2)]
        self.add(1, complete=False)
        self.assertEqual(self.current.windows['go'], [d.op, c.op, b.op])
        self.current.checked_stable({'go': (d.release, d.indexes['go'])})
        with self.assertRaisesRegex(PromotionHold, 'stable differs'):
            self.current.checked_stable({'go': (a.release, a.indexes['go'])})
        signal = self.current.signal(a.op)
        self.assertEqual(signal['manifests'], {'go': [a.indexes['go']]})
        self.current.retire(signal)
        with self.assertRaisesRegex(PromotionHold, 'permanently retired'):
            self.current.admission(replace(sample(8), manifests={'go': [sample(8).indexes['go'], a.indexes['go']]}))
        with self.assertRaisesRegex(PromotionHold, 'outside'):
            self.current.target(a.op)

    def test_pending_or_failed_releases_never_expire_and_reused_operation_is_refused(self):
        item = self.add(9, complete=False)
        self.current.apply({'kind':'failed', 'body':{'release': item.release, 'operation': item.op}})
        self.assertEqual(self.current.candidates(), ())
        for candidate in (item, replace(sample(8), op=item.op), replace(item, op='op-promote-r10-a1')):
            with self.assertRaisesRegex(PromotionHold, 'FAILED veto'):
                self.current.admission(candidate)

    def test_partial_multi_repo_release_is_protected_and_not_a_whole_recovery_target(self):
        item = self.add(8, complete=False)
        self.current.reserved.clear()
        partial = replace(item, indexes=item.indexes | {'second': self.shared},
                          manifests=item.manifests | {'second': [self.shared]})
        self.current.reserve(partial)
        self.current.complete(item.op, {'v2/HOM/approvals/approved': ['v1', 'a' * 64]})
        for n in (9, 10, 11):
            self.add(n)
        self.assertFalse(self.current.candidates())
        with self.assertRaisesRegex(PromotionHold, 'outside'):
            self.current.target(item.op)

    def test_unresolved_recovery_and_corrupt_signal_fail_closed(self):
        a, b, c, d = [self.add(n) for n in (1, 2, 3, 4)]
        signal = self.current.signal(a.op)
        with self.assertRaisesRegex(PromotionHold, 'does not match'):
            self.current.retire(signal | {'manifests': {'go': [d.indexes['go']]}})
        self.current.recovery_intent('op-recover-r9-a1', c.op)
        with self.assertRaisesRegex(PromotionHold, 'unresolved'):
            self.current.signal(a.op)


    def test_retired_identity_with_an_entirely_new_closure_is_still_forbidden(self):
        old, *other = [self.add(n) for n in range(1, 5)]
        self.current.retire(self.current.signal(old.op))
        with self.assertRaisesRegex(PromotionHold, 'permanently retired'):
            self.current.admission(replace(sample(9), release=old.release))

    def test_two_releases_cannot_share_a_historical_key(self):
        old = self.add(1)
        new = self.add(2, complete=False)
        with self.assertRaisesRegex(PromotionHold, 'shared between releases'):
            self.current.complete(new.op, self.current.completed[old.op])


class RetentionPersistenceTests(unittest.TestCase):
    def setUp(self):
        self.bucket = FakeBucket()
        self.transport = ModelTransport(self.bucket)
        self.writer = RetentionLedger(self.transport)
        self.reader = RetentionLedger(ModelTransport(self.bucket))
        self.lock = fixtures.ConditionalBucket()

    def test_response_lost_after_create_once_never_releases_shared_lock(self):
        store = self.transport
        class Lost:
            def put_if_absent(self, key, body):
                store.put_if_absent(key, body)
                raise TimeoutError('simulated lost S3 response')
        journal = Journal(self.lock, store, bucket='demo', account='222222222222')
        with self.assertRaises(TimeoutError), journal.exclusive():
            RetentionLedger(Lost()).reserve(self.reader, self.reader.load(), sample(1))
        self.assertEqual(self.reader.load().reserved, {sample(1).op: sample(1)})
        with self.assertRaisesRegex(PromotionHold, 'lock is held'), journal.exclusive():
            self.fail('another writer entered after response loss')

    def test_gaps_and_markers_corrupt_the_durable_journal(self):
        self.transport.put_if_absent(LEDGER_PREFIX + '0000000000000002.json', b'{}')
        with self.assertRaisesRegex(PromotionHold, 'gap'):
            self.reader.load()
        self.bucket.delete_object(LEDGER_PREFIX + '0000000000000002.json')
        with self.assertRaisesRegex(PromotionHold, 'ambiguous'):
            self.reader.load()

    def test_expiration_intermediate_states_do_not_hide_other_history_or_reopen_operation(self):
        adapter = S3TerminalReceipts(self.transport)
        hom = Environment.HOM
        old = replace(RECEIPT, environment=hom)
        current = replace(old, op_id=OperationId.parse('op-promote-r999-a1'))
        for receipt in (old, current):
            self.assertEqual(adapter.create(receipt), CreateOutcome.CREATED)
        key = f'v2/HOM/receipts/{old.unit}/{old.op_id}.json'
        expected = self.reader.objects([key])
        hooked = S3TerminalReceipts(self.transport, hom_expiration=lambda prefix:
                                   {k:v for k,v in expected.items() if k.startswith(prefix)})
        for phase in ('current', 'marker-and-old-version', 'marker-only', 'fully-expired'):
            with self.subTest(phase=phase):
                if phase == 'marker-and-old-version':
                    self.bucket.delete_object(key)
                elif phase == 'marker-only':
                    self.bucket.versions[key][:] = [v for v in self.bucket.versions[key] if v.delete_marker]
                elif phase == 'fully-expired':
                    del self.bucket.versions[key]
                self.assertEqual(hooked.history(hom, old.unit), (current,))
                self.assertIsNone(hooked.read(hom, old.unit, old.op_id))
                with self.assertRaises(RecordConflict):
                    hooked.create(old)
        self.bucket.delete_object(f'v2/HOM/receipts/{current.unit}/{current.op_id}.json')
        with self.assertRaises(RecordIntegrityError):
            hooked.history(hom, old.unit)

    def test_wrong_version_or_hash_cannot_hide_retired_receipts(self):
        old = replace(RECEIPT, environment=Environment.HOM)
        store = S3TerminalReceipts(self.transport)
        store.create(old)
        key = f'v2/HOM/receipts/{old.unit}/{old.op_id}.json'
        version, checksum = self.reader.objects([key])[key]
        for invalid in ([version, '0' * 64], ['another-version', checksum]):
            with self.subTest(invalid=invalid):
                adapter = S3TerminalReceipts(self.transport, hom_expiration=lambda _: {key: invalid})
                with self.assertRaises(RecordIntegrityError):
                    adapter.read(Environment.HOM, old.unit, old.op_id)

    def test_ledger_readback_requires_the_version_returned_by_create(self):
        from unittest.mock import patch
        create = self.transport.put_if_absent
        def wrong_version(key, raw):
            create(key, raw)
            return 'another-version'
        with patch.object(self.transport, 'put_if_absent', side_effect=wrong_version):
            with self.assertRaisesRegex(RuntimeError, 'not independently confirmed'):
                self.writer.reserve(self.reader, self.reader.load(), sample(1))

    def test_dev_never_consults_hom_retirement_authority(self):
        def unexpected(*_):
            self.fail('DEV entered HOM expiration scope')
        adapter = S3TerminalReceipts(self.transport, hom_expiration=unexpected)
        adapter.create(RECEIPT)
        self.bucket.delete_object(f'v2/DEV/receipts/{RECEIPT.unit}/{RECEIPT.op_id}.json')
        with self.assertRaises(RecordIntegrityError):
            adapter.history(Environment.DEV, RECEIPT.unit)


class SelectorsTests(unittest.TestCase):
    def test_shapes_do_not_use_manifest_count_push_order_or_generic_s3_selection(self):
        ecr, = ecr_rules()['rules']
        self.assertEqual(ecr['selection']['tagStatus'], 'tagged')
        self.assertEqual(ecr['selection']['tagPrefixList'], [EXPIRE_ECR])
        self.assertNotIn(KEEP_TAG, ecr['selection']['tagPrefixList'])
        self.assertTrue(LEDGER_PREFIX.startswith('v2/HOM/releases/'))

    def test_ecr_mark_checks_account_bytes_and_immutable_tag_readback(self):
        class Registry(fixtures.Registry):
            tags = {}
            def describe_images(self, *, imageIds, **scope):
                self.check(scope)
                identity, = imageIds
                digest = identity.get('imageDigest', self.tags.get(identity.get('imageTag')))
                if digest not in self.manifests:
                    raise fixtures.S3Error('ImageNotFoundException')
                return {'imageDetails': [dict(scope, imageDigest=digest,
                                              imageTags=[t for t, d in self.tags.items() if d == digest])]}
            def batch_get_image(self, *, imageIds, **scope):
                return super().batch_get_image(imageIds, [], **scope)
            def put_image(self, imageManifest, imageManifestMediaType, imageDigest, *, imageTag, **scope):
                self.check(scope)
                self.assert_binding(imageManifest, imageDigest)
                self.tags[imageTag] = imageDigest
            @staticmethod
            def assert_binding(text, digest):
                assert fixtures.sha(text.encode()) == digest
        reg = Registry('222222222222', 'repo')
        digest = reg.seed()
        tag_manifest(reg, reg, reg.account, reg.repo, digest, expire=False)
        tag_manifest(reg, reg, reg.account, reg.repo, digest, expire=True)
        self.assertEqual(reg.tags[EXPIRE_ECR + digest[7:]], digest)
        with self.assertRaisesRegex(PromotionHold, 'already carries'):
            tag_manifest(reg, reg, reg.account, reg.repo, digest, expire=False)

    def test_oci_media_type_may_be_supplied_by_ecr_for_a_manifest_without_one(self):
        registry = fixtures.Registry('222222222222', 'repo')
        manifest = {'schemaVersion': 2, 'layers': [], 'config': {}}
        digest = registry.store(manifest, fixtures.MANIFEST, True)['digest']
        fetch = registry.batch_get_image
        def get_image(**kwargs):
            reply = fetch(**kwargs)
            reply['images'][0]['imageManifestMediaType'] = fixtures.MANIFEST
            return reply
        registry.batch_get_image = get_image
        tag_manifest(registry, registry, registry.account, registry.repo, digest, expire=False)
        self.assertEqual(registry.tags[registry.repo][KEEP_TAG + '-' + digest[7:]], digest)
