"""G2 §8.1 fixed vectors and strict persisted-record boundaries."""
from dataclasses import replace
from datetime import datetime, timedelta, timezone, tzinfo
import hashlib
import json
import unittest

from distroless_factory.adapters.receipt_codec import (
    decode_evidence, decode_receipt, encode_evidence, encode_receipt,
)
from distroless_factory.adapters.s3_receipts import S3TerminalReceipts
from distroless_factory.lifecycle.identity import (
    OperationId, ProducerIdentity, ReleaseId, ReleaseRef, UnitId,
)
from distroless_factory.lifecycle.model import (
    FAILABLE_PHASES, DerivedEvidence, Environment, EvidenceKind, OperationPhase,
    TerminalReceipt, TerminalStatus,
)
from distroless_factory.lifecycle.ports import CreateOutcome, RecordConflict, RecordIntegrityError
from tests.reference_s3.model import FakeBucket
from tests.unit.adapters.model_transport import ModelTransport

# These bytes, lengths and hashes are literal published contract vectors, not
# generated from the implementation being tested.
V1 = b'{"completed_at":"2026-10-19T12:00:00.123456Z","detail":"","digests":[["go1-26","sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"],["go1-26-dev","sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"]],"environment":"DEV","failed_phase":null,"op_id":"op-promote-r200-a1","record":"terminal-receipt","release":{"producer":{"owner_id":10,"repository":"factory/v2","repository_id":101},"release_id":"r100-a1"},"schema_version":1,"status":"PROMOTED","unit":"go1-26"}'
V2 = b'{"completed_at":"2026-10-19T12:30:00.000000Z","detail":"digest lido ap\\u00f3s a escrita difere","digests":[],"environment":"DEV","failed_phase":"READ_BACK","op_id":"op-promote-r200-a1","record":"terminal-receipt","release":{"producer":{"owner_id":10,"repository":"factory/v2","repository_id":101},"release_id":"r100-a1"},"schema_version":1,"status":"FAILED","unit":"python3-13"}'
V3 = b'{"environment":"DEV","kind":"COMPLETED","op_id":"op-promote-r200-a1","record":"derived-evidence","recorded_at":"2026-10-19T12:00:00.123456Z","release":{"producer":{"owner_id":10,"repository":"factory/v2","repository_id":101},"release_id":"r100-a1"},"schema_version":1,"unit":"go1-26"}'

REF = ReleaseRef(ProducerIdentity('factory/v2', 101, 10), ReleaseId.parse('r100-a1'))
OP = OperationId.parse('op-promote-r200-a1')
NOW = datetime(2026, 10, 19, 12, 0, 0, 123456, tzinfo=timezone.utc)


def promoted():
    return TerminalReceipt(UnitId('go1-26'), OP, Environment.DEV, REF, TerminalStatus.PROMOTED,
                           NOW, (('go1-26', 'sha256:' + 'a' * 64),
                                 ('go1-26-dev', 'sha256:' + 'b' * 64)))


def failed():
    return TerminalReceipt(UnitId('python3-13'), OP, Environment.DEV, REF, TerminalStatus.FAILED,
                           datetime(2026, 10, 19, 9, 30, tzinfo=timezone(timedelta(hours=-3))),
                           failed_phase=OperationPhase.READ_BACK,
                           detail='digest lido após a escrita difere')


def event():
    return DerivedEvidence(EvidenceKind.COMPLETED, UnitId('go1-26'), OP, Environment.DEV, REF, NOW)


def document(body, **changes):
    """Make adversarial stored documents; never an oracle for valid encoding."""
    value = json.loads(body)
    value.update(changes)
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode('ascii')


class MutableOffset(tzinfo):
    """Valid when the domain builds a record; changed before serialization."""
    value = timedelta(0)

    def utcoffset(self, dt):
        if isinstance(self.value, Exception):
            raise self.value
        return self.value


class FoldSensitiveOffset(tzinfo):
    """Synthetic ambiguous local hour, independent of host timezone databases."""

    def utcoffset(self, dt):
        return timedelta(hours=-4-dt.fold)

    def dst(self, dt):
        return timedelta(0)


class FixedVectorsTests(unittest.TestCase):
    def test_promoted_vector(self):
        self.assertEqual(len(V1), 504)
        self.assertEqual(hashlib.sha256(V1).hexdigest(),
                         'd2fd23840107c32d7612e2cab7faaca8ad2989dcf41074014e0f29a46b7a06e9')
        self.assertEqual(encode_receipt(promoted()), V1)
        self.assertEqual(decode_receipt(V1), promoted())

    def test_failed_vector(self):
        self.assertEqual(len(V2), 378)
        self.assertEqual(hashlib.sha256(V2).hexdigest(),
                         '8025d70f7b8d1cb41fbf24b51455e9fdfca216d60905edd81ff9e68a451240d9')
        self.assertEqual(encode_receipt(failed()), V2)
        self.assertEqual(decode_receipt(V2), failed())

    def test_evidence_vector(self):
        self.assertEqual(len(V3), 284)
        self.assertEqual(hashlib.sha256(V3).hexdigest(),
                         'bb0a4ebc471cafe8bc467845c4ac3ca06ccb646b322d6c18229d9f69ccf24757')
        self.assertEqual(encode_evidence(event()), V3)
        self.assertEqual(decode_evidence(V3), event())

    def test_same_instant_in_another_offset_has_identical_bytes(self):
        other = NOW.astimezone(timezone(timedelta(hours=-3, minutes=-30)))
        self.assertEqual(encode_receipt(replace(promoted(), completed_at=other)), V1)
        self.assertEqual(encode_evidence(replace(event(), recorded_at=other)), V3)

    def test_fold_sensitive_instants_keep_their_utc_bytes_despite_python_equality(self):
        offset = FoldSensitiveOffset()
        for fold, expected_time in ((0, b'2026-11-01T05:30:00.123456Z'),
                                    (1, b'2026-11-01T06:30:00.123456Z')):
            local = datetime(2026, 11, 1, 1, 30, 0, 123456, tzinfo=offset, fold=fold)
            expected_utc = datetime(2026, 11, 1, 5+fold, 30, 0, 123456, tzinfo=timezone.utc)
            for factory, field, vector, encode, decode in (
                (promoted, 'completed_at', V1, encode_receipt, decode_receipt),
                (event, 'recorded_at', V3, encode_evidence, decode_evidence),
            ):
                with self.subTest(fold=fold, record=field):
                    original = replace(factory(), **{field:local})
                    expected = vector.replace(b'2026-10-19T12:00:00.123456Z', expected_time)
                    self.assertEqual(encode(original), expected)
                    decoded = decode(expected)
                    self.assertEqual(getattr(decoded, field), expected_utc)
                    self.assertNotEqual(getattr(decoded, field), local)
                    self.assertEqual(encode(decoded), expected)

    def test_fold_sensitive_receipts_use_bytes_for_storage_identity(self):
        for fold in (0, 1):
            with self.subTest(fold=fold):
                offset = FoldSensitiveOffset()
                local = datetime(2026, 11, 1, 1, 30, 0, 123456, tzinfo=offset, fold=fold)
                original = replace(promoted(), completed_at=local)
                other_fold = replace(original, completed_at=local.replace(fold=1-fold))
                self.assertEqual(original, other_fold)  # Python ignores fold for the same tzinfo.
                self.assertNotEqual(encode_receipt(original), encode_receipt(other_fold))
                bucket = FakeBucket(page_size=1)
                adapter = S3TerminalReceipts(ModelTransport(bucket))
                self.assertEqual(adapter.create(original), CreateOutcome.CREATED)
                observed = adapter.read(Environment.DEV, original.unit, original.op_id)
                self.assertNotEqual(observed, original)  # Cross-zone fold equality differs.
                key = 'v2/DEV/receipts/go1-26/op-promote-r200-a1.json'
                before = bucket.list_object_versions(key)
                self.assertEqual(adapter.create(observed), CreateOutcome.ALREADY_PRESENT)
                self.assertEqual(adapter.create(original), CreateOutcome.ALREADY_PRESENT)
                with self.assertRaises(RecordConflict):
                    adapter.create(other_fold)
                self.assertEqual(bucket.list_object_versions(key), before)
                self.assertEqual(len(before.versions), 1)
                self.assertEqual(bucket.get_object(key, version_id=before.versions[0].version_id).body,
                                 encode_receipt(original))

    def test_all_failable_phases_roundtrip(self):
        for phase in FAILABLE_PHASES:
            with self.subTest(phase=phase):
                value = replace(failed(), failed_phase=phase)
                self.assertEqual(decode_receipt(encode_receipt(value)), value)

    def test_all_evidence_kinds_roundtrip_without_asserting_receipt_agreement(self):
        for kind in EvidenceKind:
            with self.subTest(kind=kind):
                value = replace(event(), kind=kind)
                self.assertEqual(decode_evidence(encode_evidence(value)), value)

    def test_every_environment_and_operation_action_preserve_identity(self):
        for environment in Environment:
            for op in (OP, OperationId.parse('op-recover-r901-a12')):
                with self.subTest(environment=environment, op=op):
                    receipt = replace(promoted(), environment=environment, op_id=op)
                    evidence = replace(event(), environment=environment, op_id=op)
                    self.assertEqual(decode_receipt(encode_receipt(receipt)), receipt)
                    self.assertEqual(decode_evidence(encode_evidence(evidence)), evidence)

    def test_all_valid_text_escape_forms_roundtrip(self):
        detail = 'quote" slash/ backslash\\ \b\f\n\r\t \x00 \x1f \x7f á 🌍'
        receipt = replace(failed(), detail=detail)
        body = encode_receipt(receipt)
        self.assertIn(b'quote\\" slash/ backslash\\\\ \\b\\f\\n\\r\\t \\u0000 \\u001f '
                      b'\\u007f \\u00e1 \\ud83c\\udf0d', body)
        self.assertEqual(decode_receipt(body), receipt)
        self.assertTrue(body.isascii())

    def test_explicit_surrogate_pair_is_rejected_instead_of_aliasing_an_emoji(self):
        scalar = replace(failed(), detail='🌍')
        pair = replace(failed(), detail='\ud83c\udf0d')
        self.assertNotEqual(pair, scalar)
        with self.assertRaises(ValueError):
            encode_receipt(pair)
        self.assertEqual(decode_receipt(encode_receipt(scalar)), scalar)

    def test_unicode_scalars_roundtrip_without_normalizing_distinct_strings(self):
        texts = ('🌍', 'ação', 'a\u0301', 'á', '\U00010000', '\U0010ffff', '\ud7ff', '\ue000')
        bodies = []
        for detail in texts:
            with self.subTest(detail=detail):
                record = replace(failed(), detail=detail)
                body = encode_receipt(record)
                self.assertEqual(decode_receipt(body), record)
                self.assertEqual(decode_receipt(body).detail, detail)
                bodies.append(body)
        self.assertEqual(len(set(bodies)), len(texts))

    def test_minimum_and_maximum_utc_year_use_exact_four_digits(self):
        for instant, expected in ((datetime.min.replace(tzinfo=timezone.utc),
                                   b'0001-01-01T00:00:00.000000Z'),
                                  (datetime.max.replace(tzinfo=timezone.utc),
                                   b'9999-12-31T23:59:59.999999Z')):
            with self.subTest(instant=instant):
                receipt = replace(promoted(), completed_at=instant)
                evidence = replace(event(), recorded_at=instant)
                self.assertIn(expected, encode_receipt(receipt))
                self.assertIn(expected, encode_evidence(evidence))
                self.assertEqual(decode_receipt(encode_receipt(receipt)), receipt)
                self.assertEqual(decode_evidence(encode_evidence(evidence)), evidence)


class InvalidInputTests(unittest.TestCase):
    def test_every_surrogate_code_point_is_rejected_even_inside_other_text(self):
        for code_point in range(0xd800, 0xe000):
            with self.subTest(code_point=f'U+{code_point:04X}'), self.assertRaises(ValueError):
                encode_receipt(replace(failed(), detail='before ' + chr(code_point) + ' after'))

    def test_wrong_caller_record_type_is_value_error(self):
        for encode in (encode_receipt, encode_evidence):
            for value in (None, {}, b'{}', object()):
                with self.subTest(encode=encode.__name__, value=type(value)), self.assertRaises(ValueError):
                    encode(value)

    def test_utc_overflow_is_value_error_with_original_cause(self):
        for instant in (datetime(1, 1, 1, tzinfo=timezone(timedelta(hours=1))),
                        datetime(9999, 12, 31, 23, 59, 59,
                                 tzinfo=timezone(timedelta(hours=-1)))):
            for encode, value in ((encode_receipt, replace(promoted(), completed_at=instant)),
                                  (encode_evidence, replace(event(), recorded_at=instant))):
                with self.subTest(instant=instant, encode=encode.__name__):
                    with self.assertRaises(ValueError) as raised:
                        encode(value)
                    self.assertIsInstance(raised.exception.__cause__, OverflowError)

    def test_offset_becomes_undefined_after_domain_construction(self):
        for encode, factory, field in ((encode_receipt, promoted, 'completed_at'),
                                       (encode_evidence, event, 'recorded_at')):
            offset = MutableOffset()
            value = replace(factory(), **{field: NOW.replace(tzinfo=offset)})
            offset.value = None
            with self.subTest(encode=encode.__name__), self.assertRaises(ValueError):
                encode(value)

    def test_unexpected_timezone_failure_propagates_unchanged(self):
        for encode, factory, field in ((encode_receipt, promoted, 'completed_at'),
                                       (encode_evidence, event, 'recorded_at')):
            offset = MutableOffset()
            value = replace(factory(), **{field: NOW.replace(tzinfo=offset)})
            problem = RuntimeError('caller timezone defect')
            offset.value = problem
            with self.subTest(encode=encode.__name__), self.assertRaises(RuntimeError) as raised:
                encode(value)
            self.assertIs(raised.exception, problem)

    def test_invalid_record_fields_are_checked_before_json_encoding(self):
        for field, bad in (('detail', object()), ('status', 'PROMOTED'),
                           ('environment', 'DEV'), ('unit', 'go1-26'),
                           ('op_id', str(OP)), ('release', {}), ('completed_at', None),
                           ('digests', [('go1-26', 'sha256:' + 'a' * 64)])):
            receipt = promoted()
            object.__setattr__(receipt, field, bad)
            with self.subTest(field=field), self.assertRaises(ValueError):
                encode_receipt(receipt)


class InvalidStoredDocumentTests(unittest.TestCase):
    def assert_invalid(self, bodies, decode=decode_receipt):
        for body in bodies:
            with self.subTest(body=repr(body)[:180]), self.assertRaises(RecordIntegrityError):
                decode(body)

    def test_persisted_unpaired_surrogates_are_integrity_errors(self):
        for detail in ('\ud800', '\udbff', '\udc00', '\udfff', '\udc00\ud800',
                       'before \ud800 after', '\ud800x\udc00'):
            with self.subTest(detail=repr(detail)):
                self.assert_invalid((document(V2, detail=detail),))

    def test_persisted_valid_surrogate_escape_pairs_decode_as_unicode_scalars(self):
        original = b'"detail":"digest lido ap\\u00f3s a escrita difere"'
        for escaped, scalar in ((b'\\ud83c\\udf0d', '🌍'),
                                (b'\\ud800\\udc00', '\U00010000'),
                                (b'\\udbff\\udfff', '\U0010ffff')):
            with self.subTest(escaped=escaped):
                body = V2.replace(original, b'"detail":"' + escaped + b'"')
                expected = replace(failed(), detail=scalar)
                self.assertEqual(decode_receipt(body), expected)
                self.assertEqual(encode_receipt(expected), body)

    def test_surrogates_in_nested_or_identity_text_are_never_valid_stored_documents(self):
        for vector, decode in ((V1, decode_receipt), (V3, decode_evidence)):
            for original in (b'"factory/v2"', b'"r100-a1"', b'"go1-26"',
                             b'"DEV"', b'"op-promote-r200-a1"', b'"repository"'):
                with self.subTest(vector=vector, original=original):
                    self.assert_invalid((vector.replace(original, b'"\\ud800"'),), decode)

    def test_invalid_bytes_json_and_top_level_types(self):
        self.assert_invalid((b'', b'{', b'null', b'[]', b'42', V1.decode(), bytearray(V1),
                             b'\xef\xbb\xbf' + V1, V2.replace(b'\\u00f3', 'ó'.encode()),
                             b'[' * 1500 + b']' * 1500))

    def test_duplicate_properties_at_each_object_level(self):
        self.assert_invalid((
            V1.replace(b'"status":"PROMOTED"', b'"status":"PROMOTED","status":"PROMOTED"'),
            V1.replace(b'"release_id":"r100-a1"', b'"release_id":"r100-a1","release_id":"r100-a1"'),
            V1.replace(b'"owner_id":10', b'"owner_id":10,"owner_id":10'),
        ))

    def test_non_json_numbers_and_noninteger_ids(self):
        self.assert_invalid(V1.replace(b'"owner_id":10', b'"owner_id":' + value)
                            for value in (b'NaN', b'Infinity', b'-Infinity', b'true', b'10.0',
                                          b'"10"', b'null', b'-1', b'0'))
        self.assert_invalid(document(V1, schema_version=value)
                            for value in (True, 1.0, '1', None, 0, 2))

    def test_missing_and_additional_fields_at_every_object_level(self):
        invalid = []
        for vector in (V1, V3):
            original = json.loads(vector)
            for field in original:
                missing = dict(original)
                del missing[field]
                invalid.append((vector, json.dumps(missing).encode()))
            for path in ((), ('release',), ('release', 'producer')):
                value = json.loads(vector)
                nested = value
                for name in path:
                    nested = nested[name]
                nested['unexpected'] = 'x'
                invalid.append((vector, json.dumps(value).encode()))
        for vector, body in invalid:
            self.assert_invalid((body,), decode_receipt if vector is V1 else decode_evidence)

    def test_receipt_wrong_json_field_types(self):
        for field, values in (('unit', (None, True, [])), ('op_id', (123, {})),
                              ('environment', (None, [])), ('release', (None, [])),
                              ('status', (1, {})), ('completed_at', (None, 123)),
                              ('failed_phase', (False, [])), ('detail', (None, 123)),
                              ('digests', ({}, None, [1], [['go1-26', 1]], [['a', 'b', 'c']]))):
            with self.subTest(field=field):
                self.assert_invalid(document(V1, **{field: value}) for value in values)

    def test_invalid_vocabularies_identities_and_model_invariants(self):
        self.assert_invalid((document(V1, environment='dev'), document(V1, unit='ruby3'),
                             document(V1, op_id='op-promote-r0200-a1'),
                             document(V1, op_id='op-unknown-r200-a1'),
                             document(V1, status='COMPLETE'), document(V1, digests=[]),
                             document(V1, digests=list(reversed(json.loads(V1)['digests']))),
                             document(V1, detail='unexpected failure'),
                             document(V1, failed_phase='READ_BACK'),
                             document(V2, detail=' '), document(V2, failed_phase='RECEIPT')))
        self.assert_invalid((V1.replace(b'r100-a1', b'r0100-a1'),
                             V1.replace(b'factory/v2', b'invalid'),
                             V1.replace(b'"repository_id":101', b'"repository_id":true')))

    def test_stored_timestamp_is_exact_and_valid_not_implicitly_utc(self):
        self.assert_invalid(document(V1, completed_at=value) for value in (
            '2026-10-19T12:00:00Z', '2026-10-19T12:00:00.123Z',
            '2026-10-19T12:00:00.123456+00:00', '2026-10-19T12:00:00.123456',
            '2026-10-19T12:00:00.123456z', '2026-10-19 12:00:00.123456Z',
            '2026-02-29T12:00:00.123456Z', '2026-10-19T12:00:60.123456Z',
            '0000-01-01T00:00:00.000000Z', '10000-01-01T00:00:00.000000Z'))

    def test_key_order_is_strict_even_with_canonical_separators_at_every_level(self):
        for vector, decode in ((V1, decode_receipt), (V3, decode_evidence)):
            for path in ((), ('release',), ('release', 'producer')):
                with self.subTest(vector=vector, path=path):
                    value = json.loads(vector)
                    node = value
                    for name in path:
                        node = node[name]
                    reordered = dict(reversed(tuple(node.items())))
                    if path:
                        parent = value
                        for name in path[:-1]:
                            parent = parent[name]
                        parent[path[-1]] = reordered
                    else:
                        value = reordered
                    body = json.dumps(value, ensure_ascii=True, separators=(',', ':')).encode('ascii')
                    self.assertEqual(json.loads(body), json.loads(vector))
                    self.assertNotEqual(body, vector)
                    self.assertTrue(body.isascii())
                    self.assertNotIn(b': ', body)
                    self.assertNotIn(b', ', body)
                    with self.assertRaises(RecordIntegrityError):
                        decode(body)

    def test_noncanonical_representations_are_not_normalized(self):
        self.assert_invalid((b' ' + V1, V1 + b'\n', V1.replace(b':', b': ', 1),
                             V1.replace(b'factory/v2', b'factory\\/v2'),
                             V1.replace(b'"DEV"', b'"\\u0044EV"'),
                             V2.replace(b'\\u00f3', b'\\u00F3'),
                             V1.replace(b'"schema_version":1', b'"schema_version":1e0'),
                             json.dumps(json.loads(V1), sort_keys=False).encode()))

    def test_record_spaces_cannot_be_cross_decoded(self):
        self.assert_invalid((V3,))
        self.assert_invalid((V1,), decode_evidence)

    def test_evidence_types_kinds_and_timestamp_are_strict(self):
        self.assert_invalid((document(V3, kind='completed'), document(V3, kind=None),
                             document(V3, recorded_at=123),
                             document(V3, recorded_at='2026-10-19T12:00:00Z'),
                             document(V3, schema_version=True),
                             document(V3, record='terminal-receipt')),
                            decode_evidence)

    def test_stored_invalidity_retains_the_validation_cause(self):
        with self.assertRaises(RecordIntegrityError) as raised:
            decode_receipt(document(V1, completed_at='not a timestamp'))
        self.assertIsInstance(raised.exception.__cause__, ValueError)


if __name__ == '__main__':
    unittest.main()
