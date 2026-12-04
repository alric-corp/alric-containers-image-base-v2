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
from tests.unit.adapters.test_s3_receipts import EVENT, RECEIPT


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

    def test_no_expiration_requires_every_sealed_receipt_and_its_original_bytes(self):
        old = replace(RECEIPT, environment=Environment.HOM)
        adapter = S3TerminalReceipts(self.transport)
        adapter.create(old)
        key = f'v2/HOM/receipts/{old.unit}/{old.op_id}.json'
        snap = Retention()
        item = sample(1)
        snap.reserve(item)
        snap.complete(item.op, self.reader.objects([key]))
        for n in range(2, 5):
            new = sample(n)
            snap.reserve(new)
            snap.complete(new.op, {f'v2/HOM/evidence/test{n}': [str(n), 'f' * 64]})
        snap.retire(snap.signal(item.op))
        guarded = S3TerminalReceipts(self.transport, hom_sealed=snap.sealed)
        self.assertEqual(guarded.history(Environment.HOM, old.unit), (old,))
        version, checksum = snap.completed[item.op][key]
        for invalid in (['different', checksum], [version, 'f' * 64]):
            snap.completed[item.op][key] = invalid
            with self.assertRaises(RecordIntegrityError):
                guarded.read(Environment.HOM, old.unit, old.op_id)
        snap.completed[item.op][key] = [version, checksum]
        self.bucket.delete_object(key)
        with self.assertRaises(RecordIntegrityError):
            guarded.history(Environment.HOM, old.unit)
        del self.bucket.versions[key]
        for read in (lambda: guarded.read(Environment.HOM, old.unit, old.op_id),
                     lambda: guarded.history(Environment.HOM, old.unit),
                     lambda: guarded.create(old)):
            with self.assertRaisesRegex(RecordIntegrityError, 'sealed HOM record is missing'):
                read()
        self.assertNotIn(key, self.bucket.versions)

    def test_durable_maturity_still_requires_live_seals_and_fences_reuse_in_both_namespaces(self):
        from distroless_factory.adapters.s3_receipts import _record_key

        store = S3TerminalReceipts(self.transport)
        hom = Environment.HOM
        old = replace(RECEIPT, environment=hom)
        event = replace(EVENT, environment=hom)
        live = replace(old, op_id=OperationId.parse('op-promote-r201-a1'))
        store.create(old)
        store.create(live)
        store.record(event)
        sealed = self.reader.objects([_record_key(r) for r in (old, live, event)])
        matured = {key: sealed[key] for key in (_record_key(old), _record_key(event))}
        def scope(prefix):
            return tuple({key: value for key, value in records.items() if key.startswith(prefix)}
                         for records in (sealed, matured))
        reader = S3TerminalReceipts(self.reader.transport, hom_history=scope)
        live_key = _record_key(live)
        for key in matured:
            self.bucket.delete_object(key)
        self.assertEqual(reader.history(hom, old.unit), (live,))
        self.assertEqual(reader.evidence(hom, old.unit, old.op_id), ())
        for key in matured:
            del self.bucket.versions[key]
        with self.assertRaises(RecordConflict):
            reader.create(old)
        with self.assertRaises(RecordConflict):
            reader.record(event)
        version, checksum = sealed[live_key]
        for invalid in ([version, '0' * 64], ['another-version', checksum]):
            sealed[live_key] = invalid
            with self.assertRaises(RecordIntegrityError):
                reader.history(hom, old.unit)
        sealed[live_key] = [version, checksum]
        del self.bucket.versions[live_key]
        with self.assertRaisesRegex(RecordIntegrityError, 'sealed HOM record is missing'):
            reader.history(hom, old.unit)
        mismatched = S3TerminalReceipts(self.transport, hom_history=lambda prefix: ({}, matured))
        with self.assertRaisesRegex(RecordIntegrityError, 'lacks a sealed binding'):
            mismatched.read(hom, old.unit, old.op_id)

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


class RecoverySendTests(unittest.TestCase):
    def setUp(self):
        from tests.unit.drivers.aws_offline import OfflineTestCase
        harness = OfflineTestCase()
        harness.setUp()
        self.addCleanup(harness.doCleanups)
        self.session = harness.session()

    def test_clock_expires_after_adapter_fetch_and_before_signed_put_image(self):
        from distroless_factory.adapters.ecr_registry import EcrImageRegistry, RegistryDestination
        from distroless_factory.drivers import ecr
        from storage import RecoveryWrites
        from tests.unit.drivers import test_ecr_driver as wire
        import json
        opened = True
        seen = []
        RecoveryWrites(self.session, lambda: opened)
        client = ecr.new_ecr_client(self.session, wire.REGION)
        tx = ecr.Boto3EcrTransport(client, region=wire.REGION)
        registry = EcrImageRegistry((RegistryDestination(Environment.HOM, wire.ACCOUNT, wire.REGION,
                                                          (('go1-26', wire.REPO),), tx),))
        digest = fixtures.sha(wire.MANIFEST.encode())
        def fetch_then_close(request, event_name, **kwargs):
            nonlocal opened
            seen.append(event_name)
            opened = False
            body = {'images': [{'registryId': wire.ACCOUNT, 'repositoryName': wire.REPO,
                                'imageId': {'imageDigest': digest}, 'imageManifestMediaType': wire.OCI_INDEX,
                                'imageManifest': wire.MANIFEST}], 'failures': []}
            return wire.canned(200, json.dumps(body).encode(), wire.JSON_HEADERS)
        client.meta.events.register('before-send.ecr', fetch_then_close)
        with self.assertRaisesRegex(PromotionHold, 'before send'):
            registry.write_stable(Environment.HOM, wire.candidate('go1-26', digest))
        self.assertEqual(seen, ['before-send.ecr.BatchGetImage'])

    def test_clock_expires_after_receipt_version_listing_before_s3_put(self):
        from distroless_factory.drivers import s3
        from storage import RecoveryWrites
        from tests.unit.drivers import aws_offline as wire
        opened = True
        seen = []
        RecoveryWrites(self.session, lambda: opened)
        client = s3.new_s3_client(self.session, wire.REGION)
        tx = s3.S3Transport(client, bucket=wire.BUCKET, expected_owner=wire.OWNER, region=wire.REGION)
        def list_then_close(request, event_name, **kwargs):
            nonlocal opened
            seen.append(event_name)
            opened = False
            return wire.canned_response(200, wire.list_versions_xml(is_truncated=False))
        client.meta.events.register('before-send.s3', list_then_close)
        with self.assertRaisesRegex(PromotionHold, 'before send'):
            S3TerminalReceipts(tx).create(replace(RECEIPT, environment=Environment.HOM))
        self.assertEqual(seen, ['before-send.s3.ListObjectVersions'])

    def test_closed_s3_send_allows_only_lock_release_with_its_confirmed_etag(self):
        from distroless_factory.drivers import s3
        from storage import LOCK, RecoveryWrites, canonical
        from tests.unit.drivers.aws_offline import BUCKET, CannedResponder, REGION
        gate = RecoveryWrites(self.session, lambda: False)
        client = s3.new_s3_client(self.session, REGION)
        wire = CannedResponder().respond(200).register(client)
        with self.assertRaisesRegex(PromotionHold, 'before send'):
            client.put_object_tagging(Bucket=BUCKET, Key='v2/HOM/receipts/test', VersionId='example',
                                      Tagging={'TagSet': [{'Key': 'factory-hom-retire', 'Value': 'r3-mature-v1'}]})
        nonce = '1' * 32
        params = dict(Bucket=BUCKET, Key=LOCK, Body=canonical({'state': 'idle', 'nonce': nonce}), IfMatch='"held"')
        with self.assertRaisesRegex(PromotionHold, 'before send'):
            client.put_object(**params)
        with gate.releasing('"held"', nonce) as checksum:
            params.update(checksum)
            for changed in ({'IfMatch': '"another"'}, {'Key': 'v2/HOM/state/go.json'}, {'ChecksumSHA256': 'AAA='}):
                with self.assertRaisesRegex(PromotionHold, 'before send'):
                    client.put_object(**(params | changed))
            client.put_object(**params)
        with self.assertRaisesRegex(PromotionHold, 'before send'):
            client.put_object(**params)
        self.assertEqual(wire.sent, 1)
