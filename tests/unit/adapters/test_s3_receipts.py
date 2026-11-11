"""Storage-policy tests using KI-04; scripted cases are explicitly defensive.

Model interleavings exercise observations, not valid concurrent Factory writers
under G1, a lock/fencing mechanism or hosted S3 conformance.
"""
from dataclasses import replace
from datetime import datetime, timedelta, timezone
import unittest
from unittest.mock import Mock

from distroless_factory.adapters.receipt_codec import encode_evidence, encode_receipt
from distroless_factory.adapters.s3_receipts import (
    ListedVersion, ListingPage, ResponseLost, S3TerminalReceipts, StorageError,
)
from distroless_factory.lifecycle.identity import OperationId, ProducerIdentity, ReleaseId, ReleaseRef, UnitId
from distroless_factory.lifecycle.model import (
    DerivedEvidence, Environment, EvidenceKind, OperationPhase, TerminalReceipt, TerminalStatus,
)
from distroless_factory.lifecycle.ports import (
    AccessDenied, CreateOutcome, Indeterminate, RecordConflict, RecordIntegrityError,
)
from tests.architecture.test_domain_import import probe
from tests.reference_s3.model import FakeBucket, S3Error, WriteResponseLost
from tests.unit.adapters.model_transport import ModelTransport
from tests.unit.adapters.scripted_transport import ScriptedTransport, Step


ENV = Environment.DEV
UNIT = UnitId.parse('go1-26')
OP = OperationId.parse('op-promote-r200-a1')
REF = ReleaseRef(ProducerIdentity('factory/v2', 101, 10), ReleaseId.parse('r100-a1'))
NOW = datetime(2026, 10, 19, 12, 0, 0, 123456, tzinfo=timezone.utc)
RECEIPT = TerminalReceipt(UNIT, OP, ENV, REF, TerminalStatus.PROMOTED, NOW,
                          (('go1-26', 'sha256:' + 'a' * 64), ('go1-26-dev', 'sha256:' + 'b' * 64)))
EVENT = DerivedEvidence(EvidenceKind.COMPLETED, UNIT, OP, ENV, REF, NOW)
KEY = 'v2/DEV/receipts/go1-26/op-promote-r200-a1.json'
EVENT_KEY = 'v2/DEV/evidence/go1-26/op-promote-r200-a1/COMPLETED.json'
HISTORY = 'v2/DEV/receipts/go1-26/'
EVIDENCE = 'v2/DEV/evidence/go1-26/op-promote-r200-a1/'
EMPTY = ListingPage((), False, None, None)


def page(*entries):
    return ListingPage(tuple(entries), False, None, None)


def arrangement(**kwargs):
    bucket = FakeBucket(**kwargs)
    transport = Mock(wraps=ModelTransport(bucket))
    return bucket, transport, S3TerminalReceipts(transport)


def names(transport):
    return [call[0] for call in transport.mock_calls]


def writes():
    return (('create', RECEIPT, KEY, encode_receipt), ('record', EVENT, EVENT_KEY, encode_evidence))


def failed_with_detail(detail):
    return replace(RECEIPT, status=TerminalStatus.FAILED, digests=(),
                   failed_phase=OperationPhase.READ_BACK, detail=detail)


class UnicodeStorageBoundaryTests(unittest.TestCase):
    def test_surrogate_input_has_no_preliminary_reads_or_writes(self):
        for detail in ('\ud800', '\udfff', '\ud83c\udf0d'):
            with self.subTest(detail=ascii(detail)):
                bucket, transport, adapter = arrangement()
                with self.assertRaises(ValueError):
                    adapter.create(failed_with_detail(detail))
                self.assertEqual(names(transport), [])
                self.assertEqual(bucket.list_object_versions(KEY).versions, ())

    def test_surrogate_input_cannot_match_or_replace_existing_emoji_receipt(self):
        bucket, transport, adapter = arrangement()
        scalar = failed_with_detail('🌍')
        self.assertEqual(adapter.create(scalar), CreateOutcome.CREATED)
        before = bucket.list_object_versions(KEY)
        version = before.versions[0].version_id
        body = bucket.get_object(KEY, version_id=version).body
        for detail in ('\ud800', '\udfff', '\ud83c\udf0d'):
            with self.subTest(detail=ascii(detail)):
                transport.reset_mock()
                with self.assertRaises(ValueError):
                    adapter.create(failed_with_detail(detail))
                self.assertEqual(names(transport), [])
                self.assertEqual(bucket.list_object_versions(KEY), before)
                self.assertEqual(bucket.get_object(KEY, version_id=version).body, body)
        self.assertEqual(adapter.read(ENV, UNIT, OP), scalar)

    def test_valid_unicode_roundtrips_through_storage_exactly(self):
        for detail in ('🌍', 'ação após revisão', '\U00010348\U0001d11e'):
            with self.subTest(detail=detail):
                _, transport, adapter = arrangement()
                receipt = failed_with_detail(detail)
                self.assertEqual(adapter.create(receipt), CreateOutcome.CREATED)
                self.assertEqual(adapter.read(ENV, UNIT, OP), receipt)
                self.assertEqual(adapter.history(ENV, UNIT), (receipt,))
                self.assertEqual(transport.put_if_absent.call_count, 1)

    def test_distinct_valid_unicode_conflicts_and_identical_content_remains_idempotent(self):
        for original, different in (('🌍', '🌎'), ('é', 'e\u0301'), ('🌍', r'\ud83c\udf0d')):
            with self.subTest(original=original, different=different):
                bucket, transport, adapter = arrangement()
                receipt = failed_with_detail(original)
                other = failed_with_detail(different)
                self.assertNotEqual(receipt, other)
                self.assertEqual(adapter.create(receipt), CreateOutcome.CREATED)
                before = bucket.list_object_versions(KEY)
                version = before.versions[0].version_id
                body = bucket.get_object(KEY, version_id=version).body
                transport.reset_mock()
                with self.assertRaises(RecordConflict):
                    adapter.create(other)
                self.assertEqual(names(transport), ['list_versions', 'get_version'])
                self.assertEqual(adapter.create(receipt), CreateOutcome.ALREADY_PRESENT)
                transport.put_if_absent.assert_not_called()
                self.assertEqual(adapter.read(ENV, UNIT, OP), receipt)
                self.assertEqual(bucket.list_object_versions(KEY), before)
                self.assertEqual(bucket.get_object(KEY, version_id=version).body, body)

    def test_persisted_isolated_surrogates_are_integrity_errors_without_writes(self):
        for escaped in (b'\\ud800', b'\\udfff'):
            with self.subTest(escaped=escaped):
                bucket, transport, adapter = arrangement()
                body = encode_receipt(failed_with_detail('placeholder')).replace(
                    b'"detail":"placeholder"', b'"detail":"' + escaped + b'"')
                version = bucket.put_object(KEY, body)
                with self.assertRaises(RecordIntegrityError):
                    adapter.read(ENV, UNIT, OP)
                with self.assertRaises(RecordIntegrityError):
                    adapter.history(ENV, UNIT)
                transport.put_if_absent.assert_not_called()
                self.assertEqual(bucket.get_object(KEY, version_id=version).body, body)

    def test_persisted_valid_json_surrogate_pair_reads_as_supplementary_scalar(self):
        bucket, transport, adapter = arrangement()
        body = encode_receipt(failed_with_detail('placeholder')).replace(
            b'"detail":"placeholder"', b'"detail":"\\ud83c\\udf0d"')
        version = bucket.put_object(KEY, body)
        self.assertEqual(adapter.read(ENV, UNIT, OP), failed_with_detail('🌍'))
        self.assertEqual(adapter.create(failed_with_detail('🌍')), CreateOutcome.ALREADY_PRESENT)
        transport.put_if_absent.assert_not_called()
        self.assertEqual(bucket.get_object(KEY, version_id=version).body, body)

    def test_persisted_noncanonical_emoji_escapes_are_not_normalized(self):
        bucket, transport, adapter = arrangement()
        body = encode_receipt(failed_with_detail('placeholder')).replace(
            b'"detail":"placeholder"', b'"detail":"\\uD83C\\uDF0D"')
        version = bucket.put_object(KEY, body)
        with self.assertRaises(RecordIntegrityError):
            adapter.read(ENV, UNIT, OP)
        transport.put_if_absent.assert_not_called()
        self.assertEqual(bucket.get_object(KEY, version_id=version).body, body)

    def test_defensive_invalid_event_producer_is_rejected_before_transport(self):
        # Event text fields have ASCII domain constraints. Deliberately bypass
        # the frozen model to confirm record still validates before any I/O.
        for text in ('factory/\ud800', 'factory/\udfff', 'factory/\ud83c\udf0d'):
            with self.subTest(repository=ascii(text)):
                producer = ProducerIdentity('factory/v2', 101, 10)
                event = replace(EVENT, release=replace(REF, producer=producer))
                object.__setattr__(producer, 'repository', text)
                bucket, transport, adapter = arrangement()
                with self.assertRaises(ValueError):
                    adapter.record(event)
                self.assertEqual(names(transport), [])
                self.assertEqual(bucket.list_object_versions(EVENT_KEY).versions, ())


class StoragePolicyTests(unittest.TestCase):
    def test_importing_adapters_has_no_external_effect(self):
        report, _ = probe('distroless_factory.adapters.receipt_codec',
                          'distroless_factory.adapters.s3_receipts')
        self.assertEqual(report['effects'], [])

    def test_each_write_verifies_then_idempotent_call_only_reads(self):
        for method, record, key, encode in writes():
            with self.subTest(method=method):
                bucket, transport, adapter = arrangement()
                self.assertEqual(getattr(adapter, method)(record), CreateOutcome.CREATED)
                self.assertEqual(names(transport), ['list_versions', 'put_if_absent', 'list_versions', 'get_version'])
                transport.put_if_absent.assert_called_once_with(key, encode(record))
                version = bucket.list_object_versions(key).versions[0].version_id
                self.assertEqual(bucket.get_object(key, version_id=version).body, encode(record))
                transport.reset_mock()
                self.assertEqual(getattr(adapter, method)(record), CreateOutcome.ALREADY_PRESENT)
                self.assertEqual(names(transport), ['list_versions', 'get_version'])
                transport.get_version.assert_called_once_with(key, version)

    def test_utc_overflow_is_input_error_before_transport(self):
        for method, record, _, _ in writes():
            with self.subTest(method=method):
                moment = datetime(1, 1, 1, tzinfo=timezone(timedelta(hours=1)))
                field = 'completed_at' if method == 'create' else 'recorded_at'
                _, transport, adapter = arrangement()
                with self.assertRaises(ValueError) as caught:
                    getattr(adapter, method)(replace(record, **{field: moment}))
                self.assertIsInstance(caught.exception.__cause__, OverflowError)
                self.assertEqual(names(transport), [])

    def test_wrong_input_type_is_rejected_before_transport(self):
        for method, _, _, _ in writes():
            _, transport, adapter = arrangement()
            with self.subTest(method=method), self.assertRaises(ValueError):
                getattr(adapter, method)(object())
            self.assertEqual(names(transport), [])

    def test_visible_invalid_history_never_puts_or_reads_content(self):
        for method, record, key, encode in writes():
            for invalid in ('marker', 'object-marker', 'marker-recreated', 'same-versions', 'different-versions', 'null'):
                with self.subTest(method=method, invalid=invalid):
                    bucket, transport, adapter = arrangement(page_size=1)
                    if invalid == 'null':
                        bucket.versioning = 'Suspended'
                    if invalid in ('marker', 'marker-recreated'):
                        bucket.delete_object(key)
                    if invalid != 'marker':
                        bucket.put_object(key, encode(record))
                    if invalid == 'object-marker':
                        bucket.delete_object(key)
                    if invalid in ('same-versions', 'different-versions'):
                        bucket.put_object(key, encode(record) if invalid == 'same-versions' else b'invalid')
                    before = bucket.list_object_versions(key)
                    with self.assertRaises(RecordIntegrityError):
                        getattr(adapter, method)(record)
                    self.assertEqual(bucket.list_object_versions(key), before)
                    self.assertTrue(all(name == 'list_versions' for name in names(transport)))

    def test_412_uses_public_reads_and_never_depends_on_diagnostic_text(self):
        for method, record, key, encode in writes():
            for content in ('equal', 'different', 'invalid'):
                with self.subTest(method=method, content=content):
                    bucket, transport, adapter = arrangement()
                    different = replace(record, release=replace(REF, release_id=ReleaseId.parse('r101-a1')))
                    body = {'equal': encode(record), 'different': encode(different), 'invalid': b'{}'}[content]
                    actual_put = transport.put_if_absent._mock_wraps

                    def race(k, proposed):
                        bucket.put_object(k, body)
                        # Public fault removes the model's optional diagnostic entirely.
                        bucket.fail('put_object', S3Error(412, 'PreconditionFailed'))
                        return actual_put(k, proposed)

                    transport.put_if_absent.side_effect = race
                    if content == 'equal':
                        self.assertEqual(getattr(adapter, method)(record), CreateOutcome.ALREADY_PRESENT)
                    else:
                        with self.assertRaises(RecordConflict if content == 'different' else RecordIntegrityError):
                            getattr(adapter, method)(record)
                    self.assertEqual(names(transport), ['list_versions', 'put_if_absent', 'list_versions', 'get_version'])
                    self.assertEqual(len(bucket.list_object_versions(key).versions), 1)

    def test_response_lost_has_no_internal_read_or_retry_and_next_call_observes_effect(self):
        for method, record, key, encode in writes():
            for applied in (False, True):
                with self.subTest(method=method, applied=applied):
                    bucket, transport, adapter = arrangement()
                    if applied:
                        bucket.fail('put_object', after=True)
                    else:
                        bucket.fail('put_object', WriteResponseLost(False))
                    with self.assertRaises(Indeterminate) as caught:
                        getattr(adapter, method)(record)
                    self.assertIsInstance(caught.exception.__cause__, ResponseLost)
                    self.assertEqual(names(transport), ['list_versions', 'put_if_absent'])
                    observed = bucket.list_object_versions(key).versions
                    self.assertEqual(len(observed), int(applied))
                    if observed:
                        self.assertEqual(bucket.get_object(key, version_id=observed[0].version_id).body, encode(record))
                    transport.reset_mock()
                    self.assertEqual(getattr(adapter, method)(record),
                                     CreateOutcome.ALREADY_PRESENT if applied else CreateOutcome.CREATED)
                    self.assertEqual(transport.put_if_absent.call_count, 0 if applied else 1)
                    self.assertEqual(len(bucket.list_object_versions(key).versions), 1)

    def test_remote_put_errors_never_trigger_read_or_retry(self):
        cases = ((403, 'Anything', AccessDenied), (409, 'ConditionalRequestConflict', Indeterminate),
                 (409, 'OperationAborted', Indeterminate), (503, 'SlowDown', Indeterminate),
                 (500, 'InternalError', Indeterminate), (400, 'InvalidArgument', Indeterminate),
                 (301, 'PermanentRedirect', Indeterminate), (404, 'NoSuchBucket', Indeterminate),
                 (412, 'OtherCode', Indeterminate))
        for method, record, key, _ in writes():
            for status, code, expected in cases:
                with self.subTest(method=method, status=status, code=code):
                    bucket, transport, adapter = arrangement()
                    bucket.fail('put_object', S3Error(status, code, 'diagnostic'))
                    with self.assertRaises(expected) as caught:
                        getattr(adapter, method)(record)
                    cause = caught.exception.__cause__
                    self.assertIsInstance(cause, StorageError)
                    self.assertIsInstance(cause.__cause__, S3Error)
                    for value in (method, 'put_if_absent', key, str(status), code, 'write_accepted='):
                        self.assertIn(value, str(caught.exception))
                    self.assertEqual(names(transport), ['list_versions', 'put_if_absent'])
                    self.assertEqual(bucket.list_object_versions(key).versions, ())

    def test_marker_interleaved_before_put_is_detected_after_accepted_write(self):
        for method, record, key, encode in writes():
            with self.subTest(method=method):
                bucket, transport, adapter = arrangement(page_size=1)
                actual_put = transport.put_if_absent._mock_wraps

                def interleave(k, body):
                    bucket.delete_object(k)
                    return actual_put(k, body)

                transport.put_if_absent.side_effect = interleave
                with self.assertRaises(RecordIntegrityError) as caught:
                    getattr(adapter, method)(record)
                self.assertIn('write_accepted=True', str(caught.exception))
                self.assertIn('version_id=', str(caught.exception))
                self.assertEqual(names(transport), ['list_versions', 'put_if_absent', 'list_versions', 'list_versions'])
                self.assertEqual(bucket.get_object(key).body, encode(record))
                first = bucket.list_object_versions(key)
                second = bucket.list_object_versions(key, key_marker=first.next_key_marker,
                                                    version_id_marker=first.next_version_id_marker)
                self.assertFalse(first.versions[0].is_delete_marker)
                self.assertTrue(second.versions[0].is_delete_marker)

    def test_failure_after_acceptance_keeps_effect_and_reports_returned_version(self):
        for method, record, key, encode in writes():
            for operation in ('list_object_versions', 'get_object'):
                for status, code, expected in ((403, 'AccessDenied', Indeterminate),
                                               (503, 'SlowDown', Indeterminate),
                                               (404, 'NoSuchBucket', Indeterminate)):
                    with self.subTest(method=method, operation=operation, status=status):
                        bucket, transport, adapter = arrangement()
                        actual_put = transport.put_if_absent._mock_wraps

                        def arm_after_put(k, body):
                            version = actual_put(k, body)
                            bucket.fail(operation, S3Error(status, code))
                            return version

                        transport.put_if_absent.side_effect = arm_after_put
                        with self.assertRaises(expected) as caught:
                            getattr(adapter, method)(record)
                        version = bucket.list_object_versions(key).versions[0].version_id
                        self.assertIn('write_accepted=True', str(caught.exception))
                        self.assertIn(version, str(caught.exception))
                        self.assertIsInstance(caught.exception.__cause__, StorageError)
                        self.assertEqual(bucket.get_object(key, version_id=version).body, encode(record))
                        self.assertEqual(transport.put_if_absent.call_count, 1)

    def test_disabled_bucket_write_is_persisted_but_not_confirmed_created(self):
        bucket, transport, adapter = arrangement(versioning='Disabled')
        with self.assertRaises(RecordIntegrityError) as caught:
            adapter.create(RECEIPT)
        self.assertIn('write_accepted=True', str(caught.exception))
        self.assertIn('version_id=None', str(caught.exception))
        self.assertEqual(bucket.get_object(KEY, version_id='null').body, encode_receipt(RECEIPT))
        self.assertEqual(transport.put_if_absent.call_count, 1)

    def test_history_and_evidence_enumerate_all_pages_then_get_exact_versions(self):
        bucket, transport, adapter = arrangement(page_size=1)
        receipts = [replace(RECEIPT, op_id=OperationId.parse(f'op-promote-r{run}-a1')) for run in (202, 201, 203)]
        for receipt in receipts:
            key = HISTORY + str(receipt.op_id) + '.json'
            bucket.put_object(key, encode_receipt(receipt))
        events = [replace(EVENT, kind=kind) for kind in reversed(tuple(EvidenceKind))]
        for event in events:
            bucket.put_object(EVIDENCE + event.kind.value + '.json', encode_evidence(event))
        self.assertEqual(adapter.history(ENV, UNIT), tuple(sorted(receipts, key=lambda r: str(r.op_id))))
        self.assertEqual(names(transport), ['list_versions'] * 3 + ['get_version'] * 3)
        self.assertTrue(all(call.args[1] for call in transport.get_version.call_args_list))
        transport.reset_mock()
        self.assertEqual(adapter.evidence(ENV, UNIT, OP), tuple(reversed(events)))
        self.assertEqual(names(transport), ['list_versions'] * 3 + ['get_version'] * 3)

    def test_multiple_versions_cross_pages_and_are_not_chosen_by_id_text(self):
        bucket, transport, adapter = arrangement(page_size=1)
        for _ in range(3):
            bucket.put_object(KEY, encode_receipt(RECEIPT))
        with self.assertRaises(RecordIntegrityError):
            adapter.history(ENV, UNIT)
        self.assertEqual(names(transport), ['list_versions'] * 3)

    def test_literal_null_continuation_is_followed_before_policy_judgment(self):
        bucket, transport, adapter = arrangement(page_size=1, versioning='Suspended')
        bucket.put_object(KEY, encode_receipt(RECEIPT))
        bucket.versioning = 'Enabled'
        other = replace(RECEIPT, op_id=OperationId.parse('op-promote-r201-a1'))
        bucket.put_object(HISTORY + str(other.op_id) + '.json', encode_receipt(other))
        with self.assertRaises(RecordIntegrityError):
            adapter.history(ENV, UNIT)
        self.assertEqual(names(transport), ['list_versions', 'list_versions'])
        self.assertEqual(transport.list_versions.call_args_list[1].args, (HISTORY, KEY, 'null'))

    def test_later_page_error_is_not_partial_result_or_earlier_policy_error(self):
        for read_method in ('history', 'evidence'):
            for status, code, expected in ((403, 'AccessDenied', AccessDenied), (500, 'InternalError', Indeterminate)):
                with self.subTest(method=read_method, status=status):
                    bucket, transport, adapter = arrangement(page_size=1)
                    prefix = HISTORY if read_method == 'history' else EVIDENCE
                    # Invalid first key must not conceal the later-page failure.
                    bucket.put_object(prefix + 'a-invalid.json', b'{}')
                    bucket.put_object(prefix + 'z-invalid.json', b'{}')
                    bucket.fail('list_object_versions', S3Error(status, code), when=lambda p, k, v: k is not None)
                    args = (ENV, UNIT) if read_method == 'history' else (ENV, UNIT, OP)
                    with self.assertRaises(expected):
                        getattr(adapter, read_method)(*args)
                    self.assertEqual(names(transport), ['list_versions', 'list_versions'])

    def test_all_keys_are_judged_before_any_content_read(self):
        bucket, transport, adapter = arrangement(page_size=1)
        bucket.put_object(KEY, b'corrupt early document')
        bad_key = HISTORY + 'op-promote-r201-a1.json'
        bucket.delete_object(bad_key)
        with self.assertRaises(RecordIntegrityError) as caught:
            adapter.history(ENV, UNIT)
        self.assertIn(bad_key, str(caught.exception))
        self.assertEqual(names(transport), ['list_versions', 'list_versions'])

    def test_key_extensions_noncanonical_spellings_and_unknown_kinds_are_not_filtered(self):
        cases = ((KEY + '.bak', 'read'), (KEY + '/child', 'read'),
                 (HISTORY + 'op-promote-r0200-a1.json', 'history'),
                 (HISTORY + 'sub/op-promote-r200-a1.json', 'history'),
                 (HISTORY, 'history'), (EVIDENCE + 'completed.json', 'evidence'),
                 (EVIDENCE + 'UNKNOWN.json', 'evidence'), (EVIDENCE + 'COMPLETED.json.bak', 'record'))
        for key, method in cases:
            with self.subTest(key=key, method=method):
                bucket, transport, adapter = arrangement()
                bucket.put_object(key, b'{}')
                args = {'read': (ENV, UNIT, OP), 'history': (ENV, UNIT),
                        'evidence': (ENV, UNIT, OP), 'record': (EVENT,)}[method]
                with self.assertRaises(RecordIntegrityError):
                    getattr(adapter, method)(*args)
                self.assertEqual(names(transport), ['list_versions'])

    def test_exact_write_key_extension_prevents_any_put(self):
        for method, record, key, encode in writes():
            bucket, transport, adapter = arrangement()
            bucket.put_object(key + '.bak', encode(record))
            with self.subTest(method=method), self.assertRaises(RecordIntegrityError):
                getattr(adapter, method)(record)
            self.assertEqual(names(transport), ['list_versions'])

    def test_key_payload_binding_and_corrupt_persisted_bytes(self):
        for method, record, key, encode in writes():
            changes = ({'environment': Environment.HOM}, {'op_id': OperationId.parse('op-promote-r201-a1')})
            bodies = [encode(replace(record, **change)) for change in changes]
            bodies.extend((b'{}', b'not-json', encode(record) + b'\n'))
            if method == 'record':
                bodies.append(encode(replace(record, kind=EvidenceKind.FAILED)))
                bodies.append(encode_receipt(RECEIPT))
            else:
                bodies.append(encode_evidence(EVENT))
            for body in bodies:
                with self.subTest(method=method, body=body):
                    bucket, transport, adapter = arrangement()
                    bucket.put_object(key, body)
                    with self.assertRaises(RecordIntegrityError):
                        getattr(adapter, method)(record)
                    self.assertEqual(names(transport), ['list_versions', 'get_version'])

    def test_valid_contradictory_producer_release_and_kind_remain_visible(self):
        bucket, _, adapter = arrangement(page_size=1)
        foreign = ReleaseRef(ProducerIdentity('other/project', 999, 888), ReleaseId.parse('r999-a7'))
        receipt = replace(RECEIPT, release=foreign)
        bucket.put_object(KEY, encode_receipt(receipt))
        events = [replace(EVENT, release=foreign, kind=kind) for kind in EvidenceKind]
        for event in events:
            bucket.put_object(EVIDENCE + event.kind.value + '.json', encode_evidence(event))
        self.assertEqual(adapter.read(ENV, UNIT, OP), receipt)
        self.assertEqual(adapter.history(ENV, UNIT), (receipt,))
        self.assertEqual(adapter.evidence(ENV, UNIT, OP), tuple(events))

    def test_read_faults_and_absence_are_distinct(self):
        for status, code, expected in ((403, 'AnyCode', AccessDenied), (404, 'NoSuchVersion', RecordIntegrityError),
                                       (404, 'NoSuchKey', RecordIntegrityError), (405, 'MethodNotAllowed', RecordIntegrityError),
                                       (404, 'NoSuchBucket', Indeterminate), (400, 'InvalidArgument', Indeterminate)):
            with self.subTest(status=status, code=code):
                bucket, transport, adapter = arrangement()
                bucket.put_object(KEY, encode_receipt(RECEIPT))
                bucket.fail('get_object', S3Error(status, code))
                with self.assertRaises(expected) as caught:
                    adapter.read(ENV, UNIT, OP)
                self.assertEqual(names(transport), ['list_versions', 'get_version'])
                self.assertIsInstance(caught.exception.__cause__, StorageError)
                for detail in ('read', 'get_version', KEY, str(status), code, 'write_accepted=False'):
                    self.assertIn(detail, str(caught.exception))
        bucket, transport, adapter = arrangement()
        self.assertIsNone(adapter.read(ENV, UNIT, OP))
        self.assertEqual(names(transport), ['list_versions'])
        bucket.exists = False
        with self.assertRaises(Indeterminate):
            adapter.read(ENV, UNIT, OP)

    def test_read_methods_denial_never_means_absence(self):
        for method, args in (('read', (ENV, UNIT, OP)), ('history', (ENV, UNIT)), ('evidence', (ENV, UNIT, OP))):
            _, transport, adapter = arrangement(list_permission=False)
            with self.subTest(method=method), self.assertRaises(AccessDenied):
                getattr(adapter, method)(*args)
            self.assertEqual(names(transport), ['list_versions'])


class EnumerationIdentityRegressionTests(unittest.TestCase):
    """Close B-CL06-2/B-CL06-3 without changing storage or domain semantics."""

    def test_history_finishes_public_pages_then_reads_versions_in_key_order(self):
        bucket, transport, adapter = arrangement(page_size=1)
        stored = {}
        receipts = []
        for run in (3, 2, 10):
            receipt = replace(RECEIPT, op_id=OperationId.parse(f'op-promote-r{run}-a1'))
            key = HISTORY + str(receipt.op_id) + '.json'
            stored[key] = bucket.put_object(key, encode_receipt(receipt))
            receipts.append(receipt)

        self.assertEqual(adapter.history(ENV, UNIT),
                         tuple(sorted(receipts, key=lambda record: str(record.op_id))))
        self.assertEqual(names(transport), ['list_versions'] * 3 + ['get_version'] * 3)
        self.assertEqual([call.args for call in transport.get_version.call_args_list],
                         [(key, stored[key]) for key in sorted(stored)])
        self.assertEqual([call.args[0] for call in transport.get_version.call_args_list],
                         [HISTORY + f'op-promote-r{run}-a1.json' for run in (10, 2, 3)])

    def test_evidence_reads_in_key_order_but_returns_in_evidence_kind_order(self):
        bucket, transport, adapter = arrangement(page_size=1)
        stored = {}
        events = {}
        for kind in (EvidenceKind.STARTED, EvidenceKind.FAILED, EvidenceKind.COMPLETED):
            event = replace(EVENT, kind=kind)
            key = EVIDENCE + kind.value + '.json'
            stored[key] = bucket.put_object(key, encode_evidence(event))
            events[kind] = event

        self.assertEqual(adapter.evidence(ENV, UNIT, OP),
                         (events[EvidenceKind.STARTED], events[EvidenceKind.COMPLETED],
                          events[EvidenceKind.FAILED]))
        self.assertEqual(names(transport), ['list_versions'] * 3 + ['get_version'] * 3)
        self.assertEqual([call.args for call in transport.get_version.call_args_list],
                         [(EVIDENCE + kind + '.json', stored[EVIDENCE + kind + '.json'])
                          for kind in ('COMPLETED', 'FAILED', 'STARTED')])

    def test_defensive_unordered_pages_are_fully_enumerated_before_key_order_reads(self):
        # The internal contract does not use the order of returned entries.
        # These fixed responses test that rule, not persistence or hosted S3 order.
        receipts = [replace(RECEIPT, op_id=OperationId.parse(f'op-promote-r{run}-a1'))
                    for run in (10, 2, 3)]
        events = [replace(EVENT, kind=kind) for kind in
                  (EvidenceKind.COMPLETED, EvidenceKind.FAILED, EvidenceKind.STARTED)]
        cases = (
            ('history', (ENV, UNIT), HISTORY,
             [(HISTORY + str(record.op_id) + '.json', record, encode_receipt(record))
              for record in receipts], tuple(receipts)),
            ('evidence', (ENV, UNIT, OP), EVIDENCE,
             [(EVIDENCE + record.kind.value + '.json', record, encode_evidence(record))
              for record in events], (events[2], events[0], events[1])),
        )
        for method, args, prefix, rows, expected in cases:
            with self.subTest(method=method):
                # Version identifiers deliberately have a different lexical order.
                entries = [ListedVersion(key, version, False)
                           for (key, _, _), version in zip(rows, ('opaque-z', 'opaque-a', 'opaque-m'))]
                markers = (('opaque-key-a', 'opaque-version-a'),
                           ('opaque-key-b', 'opaque-version-b'))
                steps = [
                    Step('list_versions', (prefix, None, None),
                         ListingPage((entries[2],), True, *markers[0])),
                    Step('list_versions', (prefix, *markers[0]),
                         ListingPage((entries[0],), True, *markers[1])),
                    Step('list_versions', (prefix, *markers[1]), page(entries[1])),
                    *(Step('get_version', (entry.key, entry.version_id), row[2])
                      for entry, row in zip(entries, rows)),
                ]
                transport = ScriptedTransport(steps)
                self.assertEqual(getattr(S3TerminalReceipts(transport), method)(*args), expected)
                transport.assert_finished()
                self.assertEqual([call[0] for call in transport.calls],
                                 ['list_versions'] * 3 + ['get_version'] * 3)

    def test_receipt_payload_for_another_unit_is_rejected_without_filter_or_write(self):
        foreign = replace(RECEIPT, unit=UnitId.parse('python3-13'),
                          digests=(('python3-13', 'sha256:' + 'c' * 64), ('python3-13-dev', 'sha256:' + 'd' * 64)))
        body = encode_receipt(foreign)
        for method, args in (('read', (ENV, UNIT, OP)), ('history', (ENV, UNIT)),
                             ('create', (RECEIPT,))):
            with self.subTest(method=method):
                bucket, transport, adapter = arrangement(page_size=1)
                version = bucket.put_object(KEY, body)
                before = bucket.list_object_versions(KEY)
                with self.assertRaises(RecordIntegrityError):
                    getattr(adapter, method)(*args)
                self.assertEqual(names(transport), ['list_versions', 'get_version'])
                self.assertEqual(bucket.list_object_versions(KEY), before)
                self.assertEqual(bucket.get_object(KEY, version_id=version).body, body)

    def test_event_payload_for_another_unit_is_rejected_without_filter_or_write(self):
        foreign = replace(EVENT, unit=UnitId.parse('python3-13'))
        body = encode_evidence(foreign)
        for method, args in (('evidence', (ENV, UNIT, OP)), ('record', (EVENT,))):
            with self.subTest(method=method):
                bucket, transport, adapter = arrangement(page_size=1)
                version = bucket.put_object(EVENT_KEY, body)
                before = bucket.list_object_versions(EVENT_KEY)
                with self.assertRaises(RecordIntegrityError):
                    getattr(adapter, method)(*args)
                self.assertEqual(names(transport), ['list_versions', 'get_version'])
                self.assertEqual(bucket.list_object_versions(EVENT_KEY), before)
                self.assertEqual(bucket.get_object(EVENT_KEY, version_id=version).body, body)

    def test_evidence_prefix_stored_as_an_object_is_not_filtered_as_a_folder(self):
        bucket, transport, adapter = arrangement(page_size=1)
        body = encode_evidence(EVENT)
        bare_version = bucket.put_object(EVIDENCE, body)
        event_version = bucket.put_object(EVENT_KEY, body)
        first = bucket.list_object_versions(EVIDENCE)
        second = bucket.list_object_versions(EVIDENCE, key_marker=first.next_key_marker,
                                             version_id_marker=first.next_version_id_marker)
        with self.assertRaises(RecordIntegrityError):
            adapter.evidence(ENV, UNIT, OP)
        self.assertEqual(names(transport), ['list_versions', 'list_versions'])
        self.assertEqual(bucket.list_object_versions(EVIDENCE), first)
        self.assertEqual(bucket.list_object_versions(EVIDENCE, key_marker=first.next_key_marker,
                                                    version_id_marker=first.next_version_id_marker), second)
        self.assertEqual(bucket.get_object(EVIDENCE, version_id=bare_version).body, body)
        self.assertEqual(bucket.get_object(EVENT_KEY, version_id=event_version).body, body)


class RemoteBoundaryRegressionTests(unittest.TestCase):
    """CL-06 review backlog: error boundaries and complete public observations."""

    @staticmethod
    def cases():
        return (
            ('read', (ENV, UNIT, OP), KEY, KEY, encode_receipt(RECEIPT)),
            ('history', (ENV, UNIT), KEY, HISTORY, encode_receipt(RECEIPT)),
            ('evidence', (ENV, UNIT, OP), EVENT_KEY, EVIDENCE, encode_evidence(EVENT)),
            ('create', (RECEIPT,), KEY, KEY, encode_receipt(RECEIPT)),
            ('record', (EVENT,), EVENT_KEY, EVENT_KEY, encode_evidence(EVENT)),
        )

    @staticmethod
    def stored_versions(bucket, prefix):
        result, marker = [], (None, None)
        while True:
            observed = bucket.list_object_versions(prefix, key_marker=marker[0],
                                                   version_id_marker=marker[1])
            result.extend((entry.key, entry.version_id, entry.is_delete_marker)
                          for entry in observed.versions)
            if not observed.is_truncated:
                return tuple(result)
            marker = observed.next_key_marker, observed.next_version_id_marker

    def assert_remote_diagnostic(self, error, method, operation, key, accepted, fault,
                                 version=None):
        for text in (method, operation, key, f'write_accepted={accepted}'):
            self.assertIn(text, str(error))
        expected = StorageError if isinstance(fault, S3Error) else ResponseLost
        self.assertIsInstance(error.__cause__, expected)
        self.assertIs(error.__cause__.__cause__, fault)
        if isinstance(fault, S3Error):
            self.assertIn(str(fault.status), str(error))
            self.assertIn(fault.code, str(error))
        else:
            self.assertIn('response lost', str(error))
        if accepted:
            self.assertIn(f'version_id={version!r}', str(error))

    def test_response_lost_during_verification_preserves_the_accepted_write(self):
        for method, record, key, encode in writes():
            for primitive, operation in (('list_object_versions', 'list_versions'),
                                          ('get_object', 'get_version')):
                with self.subTest(method=method, primitive=primitive):
                    bucket = FakeBucket(page_size=1)
                    bridge = ModelTransport(bucket)
                    transport = Mock(wraps=bridge)
                    adapter = S3TerminalReceipts(transport)
                    fault = WriteResponseLost(False)
                    accepted = []

                    def arm_after_put(k, body):
                        version = bridge.put_if_absent(k, body)
                        accepted.append(version)
                        bucket.fail(primitive, fault)
                        return version

                    transport.put_if_absent.side_effect = arm_after_put
                    with self.assertRaises(Indeterminate) as caught:
                        getattr(adapter, method)(record)
                    self.assert_remote_diagnostic(caught.exception, method, operation, key,
                                                   True, fault, accepted[0])
                    expected = ['list_versions', 'put_if_absent', 'list_versions']
                    if operation == 'get_version':
                        expected.append('get_version')
                    self.assertEqual(names(transport), expected)
                    self.assertEqual(self.stored_versions(bucket, key), ((key, accepted[0], False),))
                    self.assertEqual(bucket.get_object(key, version_id=accepted[0]).body, encode(record))

    def test_response_lost_after_412_never_retries_or_hides_the_existing_object(self):
        # The extra writer is an observation interleaving, not a valid G1 writer.
        for method, record, key, encode in writes():
            for primitive, operation in (('list_object_versions', 'list_versions'),
                                          ('get_object', 'get_version')):
                with self.subTest(method=method, primitive=primitive):
                    bucket = FakeBucket(page_size=1)
                    bridge = ModelTransport(bucket)
                    transport = Mock(wraps=bridge)
                    adapter = S3TerminalReceipts(transport)
                    fault = WriteResponseLost(False)
                    existing = []

                    def interleave_then_put(k, body):
                        existing.append(bucket.put_object(k, encode(record)))
                        bucket.fail('put_object', S3Error(412, 'PreconditionFailed'))
                        bucket.fail(primitive, fault)
                        return bridge.put_if_absent(k, body)

                    transport.put_if_absent.side_effect = interleave_then_put
                    with self.assertRaises(Indeterminate) as caught:
                        getattr(adapter, method)(record)
                    self.assert_remote_diagnostic(caught.exception, method, operation, key, False, fault)
                    expected = ['list_versions', 'put_if_absent', 'list_versions']
                    if operation == 'get_version':
                        expected.append('get_version')
                    self.assertEqual(names(transport), expected)
                    self.assertEqual(self.stored_versions(bucket, key), ((key, existing[0], False),))
                    self.assertEqual(bucket.get_object(key, version_id=existing[0]).body, encode(record))

    def test_denied_comparison_is_access_denied_before_or_after_412(self):
        for method, record, key, encode in writes():
            for interleaved in (False, True):
                with self.subTest(method=method, interleaved=interleaved):
                    bucket = FakeBucket()
                    bridge = ModelTransport(bucket)
                    transport = Mock(wraps=bridge)
                    adapter = S3TerminalReceipts(transport)
                    fault = S3Error(403, 'AccessDenied', 'comparison denied')
                    existing = []
                    if interleaved:
                        def interleave_then_put(k, body):
                            existing.append(bucket.put_object(k, encode(record)))
                            bucket.fail('put_object', S3Error(412, 'PreconditionFailed'))
                            bucket.fail('get_object', fault)
                            return bridge.put_if_absent(k, body)
                        transport.put_if_absent.side_effect = interleave_then_put
                    else:
                        existing.append(bucket.put_object(key, encode(record)))
                        bucket.fail('get_object', fault)
                    with self.assertRaises(AccessDenied) as caught:
                        getattr(adapter, method)(record)
                    self.assert_remote_diagnostic(caught.exception, method, 'get_version', key, False, fault)
                    self.assertEqual(names(transport),
                                     ['list_versions', 'put_if_absent', 'list_versions', 'get_version']
                                     if interleaved else ['list_versions', 'get_version'])
                    self.assertEqual(self.stored_versions(bucket, key), ((key, existing[0], False),))
                    self.assertEqual(bucket.get_object(key, version_id=existing[0]).body, encode(record))

    def test_defensive_whitespace_version_identifier_is_opaque_and_not_stripped(self):
        # The transport contract requires nonempty opaque identifiers; this is
        # a defensive type/identity case, not a claim about hosted S3 id syntax.
        for method, record, key, encode in writes():
            for version in (' ', ' \t '):
                for created in (False, True):
                    with self.subTest(method=method, version=repr(version), created=created):
                        listed = page(ListedVersion(key, version, False))
                        steps = ([Step('list_versions', (key, None, None), EMPTY),
                                  Step('put_if_absent', (key, encode(record)), version)] if created else [])
                        steps.extend((Step('list_versions', (key, None, None), listed),
                                      Step('get_version', (key, version), encode(record))))
                        transport = ScriptedTransport(steps)
                        result = getattr(S3TerminalReceipts(transport), method)(record)
                        self.assertEqual(result, CreateOutcome.CREATED if created else CreateOutcome.ALREADY_PRESENT)
                        transport.assert_finished()

    def test_listing_response_loss_and_unclassified_errors_never_become_absence(self):
        for method, args, key, prefix, body in self.cases():
            for error_kind in ('lost', '400', '301'):
                with self.subTest(method=method, error=error_kind):
                    bucket, transport, adapter = arrangement(page_size=1)
                    version = bucket.put_object(key, body)
                    fault = (WriteResponseLost(False) if error_kind == 'lost' else
                             S3Error(int(error_kind), 'InvalidArgument' if error_kind == '400'
                                     else 'PermanentRedirect', 'unclassified remote answer'))
                    bucket.fail('list_object_versions', fault)
                    with self.assertRaises(Indeterminate) as caught:
                        getattr(adapter, method)(*args)
                    self.assert_remote_diagnostic(caught.exception, method, 'list_versions', prefix, False, fault)
                    self.assertEqual(names(transport), ['list_versions'])
                    self.assertEqual(self.stored_versions(bucket, key), ((key, version, False),))
                    self.assertEqual(bucket.get_object(key, version_id=version).body, body)

    def test_version_read_response_loss_and_unclassified_errors_never_return_partial_content(self):
        for method, args, key, prefix, body in self.cases():
            for error_kind in ('lost', '400', '301'):
                with self.subTest(method=method, error=error_kind):
                    bucket, transport, adapter = arrangement(page_size=1)
                    version = bucket.put_object(key, body)
                    fault = (WriteResponseLost(False) if error_kind == 'lost' else
                             S3Error(int(error_kind), 'InvalidArgument' if error_kind == '400'
                                     else 'PermanentRedirect', 'unclassified remote answer'))
                    bucket.fail('get_object', fault)
                    with self.assertRaises(Indeterminate) as caught:
                        getattr(adapter, method)(*args)
                    self.assert_remote_diagnostic(caught.exception, method, 'get_version', key, False, fault)
                    self.assertEqual(names(transport), ['list_versions', 'get_version'])
                    self.assertEqual(self.stored_versions(bucket, key), ((key, version, False),))
                    self.assertEqual(bucket.get_object(key, version_id=version).body, body)

    def test_read_and_evidence_apply_strict_history_before_reading_content(self):
        for method, args, key, prefix, body in self.cases()[:3:2]:
            for invalid in ('null', 'multiple', 'marker', 'historical_marker'):
                with self.subTest(method=method, invalid=invalid):
                    bucket, transport, adapter = arrangement(page_size=1,
                                                              versioning='Suspended' if invalid == 'null' else 'Enabled')
                    bucket.put_object(key, body)
                    if invalid == 'multiple':
                        bucket.put_object(key, body)
                    elif invalid in ('marker', 'historical_marker'):
                        bucket.delete_object(key)
                        if invalid == 'historical_marker':
                            bucket.put_object(key, body)
                    before = self.stored_versions(bucket, key)
                    with self.assertRaises(RecordIntegrityError):
                        getattr(adapter, method)(*args)
                    self.assertEqual(names(transport), ['list_versions'] * len(before))
                    self.assertEqual(self.stored_versions(bucket, key), before)

    def test_later_exact_key_page_failure_precedes_history_judgment_or_writing(self):
        for method, args, key, prefix, body in self.cases():
            if method not in ('read', 'create', 'record'):
                continue
            for status, expected in ((403, AccessDenied), (500, Indeterminate)):
                with self.subTest(method=method, status=status):
                    bucket, transport, adapter = arrangement(page_size=1)
                    bucket.put_object(key, body)
                    bucket.put_object(key, body)
                    before = self.stored_versions(bucket, key)
                    fault = S3Error(status, 'AccessDenied' if status == 403 else 'InternalError')
                    bucket.fail('list_object_versions', fault, when=lambda p, k, v: k is not None)
                    with self.assertRaises(expected) as caught:
                        getattr(adapter, method)(*args)
                    self.assert_remote_diagnostic(caught.exception, method, 'list_versions', key, False, fault)
                    self.assertEqual(names(transport), ['list_versions', 'list_versions'])
                    self.assertEqual(self.stored_versions(bucket, key), before)

    def test_missing_bucket_during_listing_is_never_an_empty_result_or_write_permission(self):
        for method, args, key, prefix, body in self.cases():
            with self.subTest(method=method):
                bucket, transport, adapter = arrangement()
                bucket.exists = False
                with self.assertRaises(Indeterminate) as caught:
                    getattr(adapter, method)(*args)
                self.assertIn('404', str(caught.exception))
                self.assertIn('NoSuchBucket', str(caught.exception))
                for text in (method, 'list_versions', prefix, 'write_accepted=False'):
                    self.assertIn(text, str(caught.exception))
                self.assertIsInstance(caught.exception.__cause__, StorageError)
                self.assertEqual(names(transport), ['list_versions'])

    def test_defensive_well_formed_v2_key_outside_the_requested_prefix_is_not_filtered(self):
        for method, args, key, prefix, body in self.cases():
            with self.subTest(method=method):
                foreign_key = key.replace('/DEV/', '/HOM/', 1)
                transport = ScriptedTransport((Step('list_versions', (prefix, None, None),
                                                     page(ListedVersion(foreign_key, 'opaque', False))),))
                with self.assertRaises(Indeterminate) as caught:
                    getattr(S3TerminalReceipts(transport), method)(*args)
                self.assertIn('entry outside requested prefix', str(caught.exception))
                transport.assert_finished()

    def test_read_history_and_evidence_bind_every_key_identity_dimension(self):
        receipt_changes = (
            {'environment': Environment.HOM},
            {'unit': UnitId('python3-13'), 'digests': (('python3-13', 'sha256:' + 'c' * 64),
                                                        ('python3-13-dev', 'sha256:' + 'd' * 64))},
            {'op_id': OperationId.parse('op-promote-r201-a1')},
        )
        event_changes = (
            {'environment': Environment.HOM}, {'unit': UnitId('python3-13')},
            {'op_id': OperationId.parse('op-promote-r201-a1')}, {'kind': EvidenceKind.FAILED},
        )
        for method, args, key, prefix, _ in self.cases()[:3]:
            for change in event_changes if method == 'evidence' else receipt_changes:
                with self.subTest(method=method, change=change):
                    bucket, transport, adapter = arrangement(page_size=1)
                    body = (encode_evidence(replace(EVENT, **change)) if method == 'evidence'
                            else encode_receipt(replace(RECEIPT, **change)))
                    version = bucket.put_object(key, body)
                    before = self.stored_versions(bucket, key)
                    with self.assertRaises(RecordIntegrityError):
                        getattr(adapter, method)(*args)
                    self.assertEqual(names(transport), ['list_versions', 'get_version'])
                    self.assertEqual(self.stored_versions(bucket, key), before)
                    self.assertEqual(bucket.get_object(key, version_id=version).body, body)

    def test_defensive_first_error_is_selected_by_key_and_stops_later_content_reads(self):
        receipts = [replace(RECEIPT, op_id=OperationId.parse(f'op-promote-r{run}-a1'))
                    for run in (10, 2, 3)]
        events = [replace(EVENT, kind=kind) for kind in
                  (EvidenceKind.COMPLETED, EvidenceKind.FAILED, EvidenceKind.STARTED)]
        cases = (
            ('history', (ENV, UNIT), HISTORY,
             [(HISTORY + str(record.op_id) + '.json', encode_receipt(record)) for record in receipts]),
            ('evidence', (ENV, UNIT, OP), EVIDENCE,
             [(EVIDENCE + record.kind.value + '.json', encode_evidence(record)) for record in events]),
        )
        for method, args, prefix, rows in cases:
            for failure_index in (0, 1):
                for denied in (False, True):
                    with self.subTest(method=method, failure_index=failure_index, denied=denied):
                        entries = [ListedVersion(key, version, False)
                                   for (key, _), version in zip(rows, ('opaque-z', 'opaque-a', 'opaque-m'))]
                        failure = StorageError(403, 'AccessDenied') if denied else b'{}'
                        steps = [Step('list_versions', (prefix, None, None), page(*reversed(entries)))]
                        steps.extend(Step('get_version', (entries[index].key, entries[index].version_id),
                                          failure if index == failure_index else rows[index][1])
                                     for index in range(failure_index + 1))
                        transport = ScriptedTransport(steps)
                        with self.assertRaises(AccessDenied if denied else RecordIntegrityError) as caught:
                            getattr(S3TerminalReceipts(transport), method)(*args)
                        self.assertIn(entries[failure_index].key, str(caught.exception))
                        if denied:
                            self.assertIs(caught.exception.__cause__, failure)
                        transport.assert_finished()
                        self.assertEqual([call[0] for call in transport.calls],
                                         ['list_versions'] + ['get_version'] * (failure_index + 1))


class DefensiveTransportTests(unittest.TestCase):
    """Fixed protocol violations, not a second store or proof of valid G1 concurrency."""

    def test_defensive_malformed_pages_and_entries(self):
        malformed = [None, (), {}, ListingPage([], False, None, None), ListingPage((), 0, None, None),
                     ListingPage((), True, None, None), ListingPage((), True, KEY, None),
                     ListingPage((), True, None, 'v'), ListingPage((), True, '', 'v'),
                     ListingPage((), False, KEY, 'v'), ListingPage((), False, None, 'null'),
                     page(None), page(ListedVersion('', 'v', False)), page(ListedVersion(KEY, '', False)),
                     page(ListedVersion(KEY, None, False)), page(ListedVersion(KEY, 1, False)),
                     page(ListedVersion(KEY, 'v', 0)), page(ListedVersion(1, 'v', False)),
                     page(ListedVersion('v1/other', 'v', False))]
        for response in malformed:
            with self.subTest(response=response):
                transport = ScriptedTransport([Step('list_versions', (KEY, None, None), response)])
                with self.assertRaises(Indeterminate) as caught:
                    S3TerminalReceipts(transport).read(ENV, UNIT, OP)
                for text in ('read', 'list_versions', KEY, 'write_accepted=False'):
                    self.assertIn(text, str(caught.exception))
                transport.assert_finished()

    def test_defensive_marker_cycles_are_detected_without_retry(self):
        for markers in ((('opaque-a', 'x'), ('opaque-a', 'x')),
                        (('opaque-a', 'x'), ('opaque-b', 'y'), ('opaque-a', 'x'))):
            with self.subTest(markers=markers):
                steps, current = [], (None, None)
                for following in markers:
                    steps.append(Step('list_versions', (KEY, *current), ListingPage((), True, *following)))
                    current = following
                transport = ScriptedTransport(steps)
                with self.assertRaisesRegex(Indeterminate, 'cycle'):
                    S3TerminalReceipts(transport).read(ENV, UNIT, OP)
                transport.assert_finished()

    def test_defensive_identical_entry_repeated_is_read_once(self):
        entry = ListedVersion(KEY, 'opaque/version+z', False)
        transport = ScriptedTransport([
            Step('list_versions', (KEY, None, None), ListingPage((entry, entry), True, 'opaque', 'null')),
            Step('list_versions', (KEY, 'opaque', 'null'), page(entry)),
            Step('get_version', (KEY, entry.version_id), encode_receipt(RECEIPT)),
        ])
        self.assertEqual(S3TerminalReceipts(transport).read(ENV, UNIT, OP), RECEIPT)
        transport.assert_finished()

    def test_defensive_same_identity_cannot_be_both_object_and_marker(self):
        entry, marker = ListedVersion(KEY, 'v', False), ListedVersion(KEY, 'v', True)
        for split in (False, True):
            with self.subTest(split=split):
                steps = [Step('list_versions', (KEY, None, None), page(entry, marker))]
                if split:
                    steps = [Step('list_versions', (KEY, None, None), ListingPage((entry,), True, 'cursor', 'v')),
                             Step('list_versions', (KEY, 'cursor', 'v'), page(marker))]
                transport = ScriptedTransport(steps)
                with self.assertRaisesRegex(Indeterminate, 'same version identity'):
                    S3TerminalReceipts(transport).read(ENV, UNIT, OP)
                transport.assert_finished()

    def test_defensive_412_then_empty_is_integrity_error(self):
        for method, record, key, encode in writes():
            with self.subTest(method=method):
                transport = ScriptedTransport([
                    Step('list_versions', (key, None, None), EMPTY),
                    Step('put_if_absent', (key, encode(record)), StorageError(412, 'PreconditionFailed')),
                    Step('list_versions', (key, None, None), EMPTY),
                ])
                with self.assertRaisesRegex(RecordIntegrityError, '412') as caught:
                    getattr(S3TerminalReceipts(transport), method)(record)
                self.assertIsInstance(caught.exception.__cause__, StorageError)
                self.assertEqual(caught.exception.__cause__.status, 412)
                transport.assert_finished()

    def test_defensive_accepted_write_then_empty_or_other_version_or_bytes_is_integrity_error(self):
        for method, record, key, encode in writes():
            for inconsistency in ('empty', 'other-version', 'other-bytes', 'missing-returned-id', 'null-returned-id'):
                with self.subTest(method=method, inconsistency=inconsistency):
                    returned = {'missing-returned-id': None, 'null-returned-id': 'null'}.get(inconsistency, 'accepted')
                    listed = 'different' if inconsistency == 'other-version' else 'accepted'
                    body = encode(replace(record, release=replace(REF, release_id=ReleaseId.parse('r101-a1')))) \
                        if inconsistency == 'other-bytes' else encode(record)
                    steps = [Step('list_versions', (key, None, None), EMPTY),
                             Step('put_if_absent', (key, encode(record)), returned),
                             Step('list_versions', (key, None, None),
                                  EMPTY if inconsistency == 'empty' else page(ListedVersion(key, listed, False)))]
                    if inconsistency != 'empty':
                        steps.append(Step('get_version', (key, listed), body))
                    transport = ScriptedTransport(steps)
                    with self.assertRaises(RecordIntegrityError) as caught:
                        getattr(S3TerminalReceipts(transport), method)(record)
                    self.assertIn('write_accepted=True', str(caught.exception))
                    self.assertIn(f'version_id={returned!r}', str(caught.exception))
                    transport.assert_finished()

    def test_defensive_invalid_get_and_put_return_types_are_indeterminate(self):
        for bad in (None, 'body', bytearray(b'body'), {}, 1):
            transport = ScriptedTransport([
                Step('list_versions', (KEY, None, None), page(ListedVersion(KEY, 'v', False))),
                Step('get_version', (KEY, 'v'), bad),
            ])
            with self.subTest(operation='get', bad=bad), self.assertRaises(Indeterminate):
                S3TerminalReceipts(transport).read(ENV, UNIT, OP)
            transport.assert_finished()
        for bad in (True, 1, b'v', {}, ''):
            transport = ScriptedTransport([
                Step('list_versions', (KEY, None, None), EMPTY),
                Step('put_if_absent', (KEY, encode_receipt(RECEIPT)), bad),
            ])
            with self.subTest(operation='put', bad=bad), self.assertRaises(Indeterminate):
                S3TerminalReceipts(transport).create(RECEIPT)
            transport.assert_finished()

    def test_programming_exceptions_propagate_unchanged_from_each_transport_operation(self):
        for operation in ('list_versions', 'put_if_absent', 'get_version'):
            for error in (TypeError('bug'), ValueError('bug'), RuntimeError('bug')):
                with self.subTest(operation=operation, error=error):
                    bucket, transport, adapter = arrangement()
                    if operation == 'get_version':
                        bucket.put_object(KEY, encode_receipt(RECEIPT))
                    getattr(transport, operation).side_effect = error
                    with self.assertRaises(type(error)) as caught:
                        adapter.create(RECEIPT)
                    self.assertIs(caught.exception, error)


if __name__ == '__main__':
    unittest.main()
