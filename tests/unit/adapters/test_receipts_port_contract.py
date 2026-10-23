"""The common receipt-port contract, plus the caller's three retry layers.

The same common battery runs against the application fake and the adapter over
KI-04. Storage-only invariants belong in test_s3_receipts, not in the fake.
"""
from dataclasses import replace
from datetime import timedelta
import unittest
from unittest.mock import Mock, patch

from distroless_factory.adapters.receipt_codec import decode_receipt, encode_receipt
from distroless_factory.adapters.s3_receipts import ListedVersion, ListingPage, S3TerminalReceipts
from distroless_factory.lifecycle.identity import OperationId
from distroless_factory.lifecycle.model import DerivedEvidence, EvidenceKind, TerminalReceipt, TerminalStatus
from distroless_factory.lifecycle.ports import (
    AccessDenied, CreateOutcome, Indeterminate, RecordConflict, TerminalReceipts,
)
from distroless_factory.lifecycle.usecases import EndCause, UnitOutcome, execute_promotion, plan_promotion
from tests.reference_s3.model import FakeBucket, S3Error, WriteResponseLost
from tests.unit.adapters.model_transport import ModelTransport
from tests.unit.lifecycle.usecase_fakes import DEV, GO, HOM, NOW, OP, OTHER, PY, World, context, release


def receipt(*, unit=GO, environment=DEV, op_id=OP, candidate=None):
    candidate = release(units=(GO, PY)) if candidate is None else candidate
    return TerminalReceipt(unit, op_id, environment, candidate.ref, TerminalStatus.PROMOTED, NOW,
                           tuple((name, candidate.image(name).digest) for name in unit.unit.members))


def event(record, kind=EvidenceKind.COMPLETED):
    return DerivedEvidence(kind, record.unit, record.op_id, record.environment, record.release,
                           record.completed_at)


class CommonReceiptContract:
    """No storage-specific assertions or assumptions about history ordering."""

    def test_implements_the_complete_port(self):
        self.assertIsInstance(self.port, TerminalReceipts)

    def test_absence_is_confirmed_for_all_read_methods(self):
        self.assertIsNone(self.port.read(DEV, GO, OP))
        self.assertEqual(self.port.history(DEV, GO), ())
        self.assertEqual(self.port.evidence(DEV, GO, OP), ())

    def test_create_then_read_and_identical_retry(self):
        record = receipt()
        self.assertEqual(self.port.create(record), CreateOutcome.CREATED)
        self.assertEqual(self.port.read(DEV, GO, OP), record)
        self.assertEqual(self.port.create(record), CreateOutcome.ALREADY_PRESENT)
        self.assertEqual(self.port.history(DEV, GO), (record,))

    def test_conflicting_create_preserves_original(self):
        record = receipt()
        self.port.create(record)
        with self.assertRaises(RecordConflict):
            self.port.create(replace(record, completed_at=NOW + timedelta(microseconds=1)))
        self.assertEqual(self.port.read(DEV, GO, OP), record)

    def test_history_returns_every_release_and_producer_without_other_identities(self):
        first = receipt()
        other_release = receipt(op_id=OperationId.parse('op-promote-r201-a1'), candidate=release(101))
        other_producer = receipt(op_id=OperationId.parse('op-promote-r202-a1'),
                                 candidate=release(102, producer=OTHER))
        adjacent_attempt = receipt(op_id=OperationId.parse('op-promote-r200-a10'))
        neighbors = (receipt(unit=PY), receipt(environment=HOM))
        for record in (other_producer, *neighbors, adjacent_attempt, other_release, first):
            self.port.create(record)
        self.assertCountEqual(self.port.history(DEV, GO),
                              (first, other_release, other_producer, adjacent_attempt))
        self.assertEqual(self.port.read(DEV, GO, OP), first)
        self.assertEqual(self.port.read(DEV, GO, adjacent_attempt.op_id), adjacent_attempt)
        self.assertEqual(self.port.history(DEV, PY), (neighbors[0],))
        self.assertEqual(self.port.history(HOM, GO), (neighbors[1],))

    def test_record_read_and_identical_retry(self):
        record = receipt()
        self.port.create(record)
        evidence = event(record)
        self.assertEqual(self.port.record(evidence), CreateOutcome.CREATED)
        self.assertEqual(self.port.evidence(DEV, GO, OP), (evidence,))
        self.assertEqual(self.port.record(evidence), CreateOutcome.ALREADY_PRESENT)

    def test_conflicting_event_preserves_original(self):
        record = receipt()
        self.port.create(record)
        evidence = event(record)
        self.port.record(evidence)
        with self.assertRaises(RecordConflict):
            self.port.record(replace(evidence, recorded_at=NOW + timedelta(microseconds=1)))
        self.assertEqual(self.port.evidence(DEV, GO, OP), (evidence,))

    def test_evidence_keeps_every_kind_and_contradictory_release_in_kind_order(self):
        record = receipt()
        self.port.create(record)
        events = (event(record, EvidenceKind.STARTED), event(record),
                  replace(event(record, EvidenceKind.FAILED), release=release(101, producer=OTHER).ref))
        for evidence in reversed(events):
            self.port.record(evidence)
        self.assertEqual(self.port.evidence(DEV, GO, OP), events)

    def test_evidence_neighboring_environments_units_and_attempts_stay_separate(self):
        records = (receipt(), receipt(unit=PY), receipt(environment=HOM),
                   receipt(op_id=OperationId.parse('op-promote-r200-a10')))
        for record in records:
            self.port.create(record)
            self.port.record(event(record))
        for record in records:
            self.assertEqual(self.port.evidence(record.environment, record.unit, record.op_id),
                             (event(record),))

    def test_read_errors_are_not_absence_or_partial_results(self):
        record = receipt()
        self.port.create(record)
        self.port.record(event(record))
        for method, args in (('read', (DEV, GO, OP)), ('history', (DEV, GO)),
                             ('evidence', (DEV, GO, OP))):
            for error_type in (AccessDenied, Indeterminate):
                with self.subTest(method=method, error=error_type.__name__):
                    self.inject(method, error_type)
                    with self.assertRaises(error_type):
                        getattr(self.port, method)(*args)
        self.assertEqual(self.port.read(DEV, GO, OP), record)
        self.assertEqual(self.port.evidence(DEV, GO, OP), (event(record),))

    def test_write_errors_do_not_claim_a_confirmed_result(self):
        record = receipt()
        self.inject('create', AccessDenied)
        with self.assertRaises(AccessDenied):
            self.port.create(record)
        self.assertIsNone(self.port.read(DEV, GO, OP))
        self.port.create(record)
        self.inject('record', Indeterminate)
        with self.assertRaises(Indeterminate):
            self.port.record(event(record))
        self.assertEqual(self.port.evidence(DEV, GO, OP), ())


class ApplicationFakePortContractTests(CommonReceiptContract, unittest.TestCase):
    def setUp(self):
        self.world = World()
        self.port = self.world.ports.receipts

    def inject(self, method, error_type):
        self.world.fail(f'TerminalReceipts.{method}', error_type('Injected common port error.'))


class AdapterPortContractTests(CommonReceiptContract, unittest.TestCase):
    def setUp(self):
        self.bucket = FakeBucket(page_size=1)
        self.port = S3TerminalReceipts(ModelTransport(self.bucket))

    def inject(self, method, error_type):
        status, code = (403, 'AccessDenied') if error_type is AccessDenied else (503, 'SlowDown')
        self.bucket.fail('list_object_versions', S3Error(status, code))


class PublicModelBridgeTests(unittest.TestCase):
    def test_public_operation_arguments_and_projection_exclude_test_only_data(self):
        bucket = FakeBucket(page_size=1)
        bridge = ModelTransport(bucket)
        with patch.object(bucket, 'put_object', wraps=bucket.put_object) as put:
            version_id = bridge.put_if_absent('v2/example', b'object bytes')
            put.assert_called_once_with('v2/example', b'object bytes', if_none_match=True)
        with patch.object(bucket, 'list_object_versions', wraps=bucket.list_object_versions) as listing:
            page = bridge.list_versions('v2/', None, None)
            listing.assert_called_once_with('v2/', key_marker=None, version_id_marker=None)
        self.assertEqual(page, ListingPage((ListedVersion('v2/example', version_id, False),),
                                           False, None, None))
        self.assertFalse(hasattr(page.entries[0], 'body'))
        self.assertFalse(hasattr(page.entries[0], 'is_current'))
        with patch.object(bucket, 'get_object', wraps=bucket.get_object) as get:
            self.assertEqual(bridge.get_version('v2/example', version_id), b'object bytes')
            get.assert_called_once_with('v2/example', version_id=version_id)

    def test_bridge_stays_within_the_models_published_page_limit(self):
        for size in (False, True, 0, -1, 1001, 1.0, None):
            with self.subTest(page_size=size), self.assertRaises(ValueError):
                ModelTransport(FakeBucket(page_size=size))
        for size in (1, 1000):
            with self.subTest(page_size=size):
                self.assertEqual(ModelTransport(FakeBucket(page_size=size)).list_versions('', None, None),
                                 ListingPage((), False, None, None))


class CallerRetryLayerTests(unittest.TestCase):
    """Existing A2-09 policy observed through the adapter and public model API.

Port invocation counts, transport request counts and persisted versions are
separate observations. No transport or adapter retry is added by these tests.
"""

    def setUp(self):
        self.world = World()
        self.world.publish(release(units=(GO,)))
        self.bucket = FakeBucket()
        self.transport = Mock(wraps=ModelTransport(self.bucket))
        self.adapter = S3TerminalReceipts(self.transport)
        self.port = Mock(spec=S3TerminalReceipts, wraps=self.adapter)
        self.ports = replace(self.world.ports, receipts=self.port)
        self.plan = plan_promotion(self.ports, DEV, OP)
        self.port.reset_mock()
        self.transport.reset_mock()

    def execute(self):
        return execute_promotion(self.ports, self.plan, context())

    def persisted(self, prefix):
        # These tests contain at most one receipt/event. Use public enumeration
        # and a version-specific GET, never the model's private server state.
        page = self.bucket.list_object_versions(prefix)
        self.assertFalse(page.is_truncated)
        return tuple((entry.key, self.bucket.get_object(entry.key, version_id=entry.version_id).body)
                     for entry in page.versions)

    def receipt_puts(self):
        return [call.args for call in self.transport.put_if_absent.call_args_list
                if '/receipts/' in call.args[0]]

    def event_puts(self):
        return [call.args for call in self.transport.put_if_absent.call_args_list
                if '/evidence/' in call.args[0]]

    def test_absence_after_lost_create_response_allows_two_calls_two_puts_one_effect(self):
        self.bucket.fail('put_object', WriteResponseLost(False))
        report = self.execute()
        proposals = [call.args[0] for call in self.port.create.call_args_list]
        self.assertEqual(len(proposals), 2)
        self.assertEqual(proposals[0], proposals[1])
        puts = self.receipt_puts()
        self.assertEqual(len(puts), 2)
        self.assertEqual(puts[0], puts[1])
        self.assertEqual(puts[0][1], encode_receipt(proposals[0]))
        stored = self.persisted('v2/DEV/receipts/')
        self.assertEqual(len(stored), 1)
        self.assertEqual(decode_receipt(stored[0][1]), proposals[0])
        self.assertEqual((report.cause, report.unit(GO).outcome),
                         (EndCause.PORT_ERROR, UnitOutcome.PROMOTED))
        self.assertEqual(self.port.record.call_count, 0)
        self.assertEqual(self.event_puts(), [])
        self.assertGreater(self.transport.list_versions.call_count, 2)
        self.assertTrue(all(self.world.state(name).held for name in GO.unit.members))

    def test_identical_receipt_after_lost_response_needs_one_create_one_put_one_effect(self):
        self.bucket.fail('put_object', after=True)
        report = self.execute()
        self.assertEqual(self.port.create.call_count, 1)
        self.assertEqual(len(self.receipt_puts()), 1)
        stored = self.persisted('v2/DEV/receipts/')
        self.assertEqual(len(stored), 1)
        self.assertEqual(decode_receipt(stored[0][1]), self.port.create.call_args.args[0])
        self.assertEqual((report.cause, report.unit(GO).outcome),
                         (EndCause.PORT_ERROR, UnitOutcome.PROMOTED))
        self.assertEqual(self.port.record.call_count, 0)

    def test_unknown_remote_error_retains_the_callers_limit_of_two_creates(self):
        self.bucket.fail('put_object', S3Error(400, 'InvalidRequest'), times=2)
        report = self.execute()
        self.assertEqual(self.port.create.call_count, 2)
        puts = self.receipt_puts()
        self.assertEqual(len(puts), 2)
        self.assertEqual(puts[0], puts[1])
        self.assertEqual(self.persisted('v2/DEV/receipts/'), ())
        self.assertEqual(report.unit(GO).outcome, UnitOutcome.UNRESOLVED)
        self.assertEqual(self.port.record.call_count, 0)

    def test_access_denied_create_is_also_reread_then_retried_on_absence(self):
        self.bucket.fail('put_object', S3Error(403, 'AccessDenied'))
        report = self.execute()
        self.assertEqual(self.port.create.call_count, 2)
        self.assertEqual(len(self.receipt_puts()), 2)
        self.assertEqual(len(self.persisted('v2/DEV/receipts/')), 1)
        self.assertEqual(report.unit(GO).outcome, UnitOutcome.PROMOTED)
        self.assertEqual(self.port.record.call_count, 0)

    def test_lost_record_response_never_inherits_create_retry_policy(self):
        for after in (False, True):
            with self.subTest(effect_before_response_loss=after):
                self.setUp()
                self.bucket.fail('put_object', WriteResponseLost(False), after=after,
                                 when=lambda key, *_: '/evidence/' in key)
                report = self.execute()
                self.assertEqual(self.port.create.call_count, 1)
                self.assertEqual(self.port.record.call_count, 1)
                self.assertEqual(len(self.receipt_puts()), 1)
                self.assertEqual(len(self.event_puts()), 1)
                self.assertEqual(len(self.persisted('v2/DEV/receipts/')), 1)
                self.assertEqual(len(self.persisted('v2/DEV/evidence/')), int(after))
                self.assertEqual(self.port.evidence.call_count, 0)
                self.assertEqual(report.cause, EndCause.PORT_ERROR)
                self.assertTrue(all(self.world.state(name).held for name in GO.unit.members))

    def test_success_has_one_create_one_record_and_one_effect_for_each(self):
        report = self.execute()
        self.assertEqual(self.port.create.call_count, 1)
        self.assertEqual(self.port.record.call_count, 1)
        self.assertEqual(len(self.receipt_puts()), 1)
        self.assertEqual(len(self.event_puts()), 1)
        self.assertEqual(len(self.persisted('v2/DEV/receipts/')), 1)
        self.assertEqual(len(self.persisted('v2/DEV/evidence/')), 1)
        self.assertEqual(report.unit(GO).outcome, UnitOutcome.PROMOTED)
        self.assertTrue(all(not self.world.state(name).held for name in GO.unit.members))


if __name__ == '__main__':
    unittest.main()
