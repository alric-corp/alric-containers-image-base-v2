"""Release records of two or more units (CL-12 recorte DEV §4; F-1 of the R2, #117).

One release holds several complete units. The number of units decides the schema: one unit is
schema 1, with the bytes it always had; two or more are schema 2, with ``units`` and one
``provenance.signatures`` entry per unit. The literal documents below are written by hand and are
independent of the production encoder.

What is real: the codec, ``S3ReleaseRecords``, the catalog, the files of ``policies/`` and the use
cases ``plan_promotion`` and ``execute_promotion``. What is a double: the bucket is the KI-04
reference model, and the states, the receipts, the registry, the verifier and the clock are the
use-case fakes of ``tests/unit``. Nothing here proves S3, ECR, cosign or a workflow run, and no
build produces a release of several units yet (F-2): the records are written through the adapter.

Every digest, run number and signature reference here is a synthetic fixture (``digest(n)`` is the
number ``n`` in 64 hex digits): none names a real image, a real signature or a real run.
"""
from dataclasses import fields, replace
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import unittest

from distroless_factory.adapters.file_policies import FilePolicies
from distroless_factory.adapters.release_codec import decode_release, encode_release
from distroless_factory.adapters.s3_releases import S3ReleaseRecords
from distroless_factory.catalog.units import canonical_units
from distroless_factory.drivers.policy_files import PolicyDirectory
from distroless_factory.lifecycle.identity import (
    BuildTag, OperationId, ProducerIdentity, ReleaseId, ReleaseRef, UnitId,
)
from distroless_factory.lifecycle.model import (
    Approval, BlockReason, Eligibility, Environment, Gate, ImageCandidate, Release,
)
from distroless_factory.lifecycle.ports import (
    CreateOutcome, RecordConflict, RecordIntegrityError, ReleaseRecords,
)
from distroless_factory.lifecycle.usecases import (
    Attempt, PlanStatus, UnitOutcome, execute_promotion, plan_promotion,
)
from tests.reference_s3.model import FakeBucket
from tests.unit.adapters.model_transport import ModelTransport
from tests.unit.lifecycle.usecase_fakes import World, context

DEV = Environment.DEV
POLICIES = Path(__file__).resolve().parents[3] / 'policies'
PRODUCER = ProducerIdentity('alric-corp/alric-containers-image-base-v2', 1424800881, 178685987)
RID = ReleaseId.parse('r42346308351-a1')
REF = ReleaseRef(PRODUCER, RID)
OLD_REF = ReleaseRef(PRODUCER, ReleaseId.parse('r42346308300-a1'))
STAMP = '071126-0300'
RELEASE_KEY = 'v2/DEV/releases/1424800881-178685987/r42346308351-a1.json'
OLD_KEY = 'v2/DEV/releases/1424800881-178685987/r42346308300-a1.json'
GO, PY = UnitId('go1-26'), UnitId('python3-14')
OP = OperationId.parse('op-promote-r200-a1')
APPROVER = 'TomasAlric:12345'
# The clock of the use-case fakes is 2026-10-19T12:00Z, and the DEV soak of policies/ is 0.
APPROVED_AT = datetime(2026, 10, 19, 11, 0, 0, tzinfo=timezone.utc)
SIGN_RUN = 'sign-dev/run-42346309999'

UNITS = {unit.unit_id: unit for unit in canonical_units()}


def digest(number):
    return 'sha256:' + format(number, '064x')


def release_of(*unit_ids, ref=REF, first=1):
    """A Release of the named catalog units, every member with a digest of its own."""
    tag = BuildTag(STAMP, ref.release_id)
    members = [name for unit_id in unit_ids for name in UNITS[unit_id].members]
    return Release(ref, 'a' * 40, tuple(ImageCandidate(name, digest(first + index), tag)
                                        for index, name in enumerate(members)))


def provenance(signatures=None, ref=REF, **single):
    """The provenance of a record: ``signatures`` for two or more units, ``signature`` for one."""
    build = ref.release_id.build
    common = {'source_run': str(build.run), 'source_attempt': str(build.attempt),
              'build_evidence': f'run-{build.run}/build-2', 'scan_evidence': 'trivy-0.72.0/4-scans-zero'}
    return {**common, 'signatures': signatures} if signatures is not None else {**common, **single}


# A-1 of Q-2, the decision in force: the go1-26 unit names its sign-dev run, the python3-14 unit names none.
A1 = {'go1-26': SIGN_RUN, 'python3-14': None}
# A-2: the two units name a run, here the same one.
A2 = {'go1-26': SIGN_RUN, 'python3-14': SIGN_RUN}

REF_BYTES = (
    b'{"producer":{"owner_id":178685987,'
    b'"repository":"alric-corp/alric-containers-image-base-v2",'
    b'"repository_id":1424800881},"release_id":"r42346308351-a1"}'
)
TWO_UNITS_BYTES = (
    b'{"images":['
    b'{"artifact":"go1-26","build_tag":"071126-0300-r42346308351-a1","digest":"sha256:' + b'0' * 63 + b'1"},'
    b'{"artifact":"go1-26-dev","build_tag":"071126-0300-r42346308351-a1","digest":"sha256:' + b'0' * 63 + b'2"},'
    b'{"artifact":"python3-14","build_tag":"071126-0300-r42346308351-a1","digest":"sha256:' + b'0' * 63 + b'3"},'
    b'{"artifact":"python3-14-dev","build_tag":"071126-0300-r42346308351-a1","digest":"sha256:' + b'0' * 63 + b'4"}'
    b'],"provenance":{"build_evidence":"run-42346308351/build-2",'
    b'"scan_evidence":"trivy-0.72.0/4-scans-zero",'
    b'"signatures":{"go1-26":"sign-dev/run-42346309999","python3-14":null},'
    b'"source_attempt":"1","source_run":"42346308351"},'
    b'"record":"release","ref":' + REF_BYTES + b',"schema_version":2,"source_sha":"' + b'a' * 40
    + b'","units":["go1-26","python3-14"]}'
)
TWO_UNITS_SHA256 = 'a04a5be62915c39699a0be0455cd1281cc30798016f9ea4492ef9c8e3d2e4a20'
# The record of one unit, as every record stored so far: schema 1, ``unit`` and one ``signature``.
OLD_BYTES = (
    b'{"images":['
    b'{"artifact":"go1-26","build_tag":"071126-0300-r42346308300-a1","digest":"sha256:' + b'0' * 62 + b'65"},'
    b'{"artifact":"go1-26-dev","build_tag":"071126-0300-r42346308300-a1","digest":"sha256:' + b'0' * 62 + b'66"}'
    b'],"provenance":{"build_evidence":"run-42346308300/build-2",'
    b'"scan_evidence":"trivy-0.72.0/4-scans-zero","signature":"cosign:pending",'
    b'"source_attempt":"1","source_run":"42346308300"},'
    b'"record":"release","ref":' + REF_BYTES.replace(b'r42346308351', b'r42346308300')
    + b',"schema_version":1,"source_sha":"' + b'a' * 40 + b'","unit":"go1-26"}'
)


def old_release():
    return release_of('go1-26', ref=OLD_REF, first=0x65)


def stored(value):
    """Canonical bytes of a document built by hand: the shapes the encoder refuses to produce."""
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode('ascii')


def two_units_document():
    return json.loads(TWO_UNITS_BYTES)


def arrangement():
    bucket = FakeBucket(page_size=1)
    return bucket, S3ReleaseRecords(ModelTransport(bucket), DEV)


def versions(bucket, key):
    return len(bucket.list_object_versions(key).versions)


class TwoUnitRecordTests(unittest.TestCase):
    """§4.8-2: a release of go1-26 and python3-14, schema 2, create-once and read back."""

    def test_two_units_encode_to_the_fixed_schema_2_document(self):
        self.assertEqual(hashlib.sha256(TWO_UNITS_BYTES).hexdigest(), TWO_UNITS_SHA256)
        item = release_of('go1-26', 'python3-14')
        self.assertEqual(encode_release(item, provenance(A1)), TWO_UNITS_BYTES)
        value = two_units_document()
        self.assertEqual(sorted(value), ['images', 'provenance', 'record', 'ref', 'schema_version',
                                         'source_sha', 'units'])
        self.assertEqual((value['schema_version'], value['units']), (2, ['go1-26', 'python3-14']))
        self.assertEqual([image['artifact'] for image in value['images']],
                         ['go1-26', 'go1-26-dev', 'python3-14', 'python3-14-dev'])
        self.assertEqual(sorted(value['provenance']), ['build_evidence', 'scan_evidence', 'signatures',
                                                       'source_attempt', 'source_run'])

    def test_the_literal_document_decodes_and_encodes_back_to_the_same_bytes(self):
        record = decode_release(TWO_UNITS_BYTES)
        self.assertEqual(record.release, release_of('go1-26', 'python3-14'))
        self.assertEqual(record.provenance, provenance(A1))
        self.assertEqual([str(unit) for unit in record.release.units], ['go1-26', 'python3-14'])
        self.assertEqual(encode_release(record.release, record.provenance), TWO_UNITS_BYTES)

    def test_two_units_are_created_once_and_read_back_byte_for_byte(self):
        bucket, adapter = arrangement()
        item = release_of('go1-26', 'python3-14')
        self.assertEqual(adapter.create_release(item, provenance(A1)), CreateOutcome.CREATED)
        self.assertEqual(bucket.get_object(RELEASE_KEY).body, TWO_UNITS_BYTES)
        record = adapter.release_record(REF)
        self.assertEqual((record.release, record.provenance), (item, provenance(A1)))
        self.assertEqual(adapter.release(REF), item)
        self.assertEqual(adapter.release_ids(PRODUCER), (RID,))
        # The identical second write is idempotent: no new version, the same bytes.
        self.assertEqual(adapter.create_release(item, provenance(A1)), CreateOutcome.ALREADY_PRESENT)
        self.assertEqual(versions(bucket, RELEASE_KEY), 1)
        self.assertEqual(bucket.get_object(RELEASE_KEY).body, TWO_UNITS_BYTES)

    def test_a_divergent_second_write_is_a_conflict_and_changes_nothing(self):
        item = release_of('go1-26', 'python3-14')
        swapped = replace(item, images=tuple(
            replace(image, digest=digest(9)) if image.artifact == 'python3-14-dev' else image
            for image in item.images))
        divergent = {'another digest of one member': (swapped, provenance(A1)),
                     'another source commit': (replace(item, source_sha='b' * 40), provenance(A1)),
                     'a reference where there was none': (item, provenance(A2)),
                     'another reference': (item, provenance({**A1, 'go1-26': 'sign-dev/run-1'})),
                     'the reference on the other unit': (item, provenance({'go1-26': None, 'python3-14': SIGN_RUN})),
                     'one unit more': (release_of('go1-26', 'python3-13', 'python3-14'),
                                       provenance({**A1, 'python3-13': None})),
                     'one unit less': (release_of('go1-26'), provenance(signature=SIGN_RUN))}
        for name, (other, other_provenance) in divergent.items():
            with self.subTest(divergent=name):
                bucket, adapter = arrangement()
                adapter.create_release(item, provenance(A1))
                with self.assertRaises(RecordConflict):
                    adapter.create_release(other, other_provenance)
                self.assertEqual(versions(bucket, RELEASE_KEY), 1)
                self.assertEqual(bucket.get_object(RELEASE_KEY).body, TWO_UNITS_BYTES)

    def test_three_units_and_the_whole_catalog_round_trip_in_canonical_order(self):
        every = [unit.unit_id for unit in canonical_units()]
        for unit_ids in (['go1-26', 'python3-13', 'python3-14'], every):
            with self.subTest(units=len(unit_ids)):
                item = release_of(*unit_ids)
                given = provenance({unit_id: None if unit_id.startswith('python') else SIGN_RUN
                                    for unit_id in unit_ids})
                body = encode_release(item, given)
                value = json.loads(body)
                self.assertEqual((value['schema_version'], value['units']), (2, unit_ids))
                self.assertEqual(len(value['images']), sum(len(UNITS[unit_id].members) for unit_id in unit_ids))
                self.assertEqual(list(value['provenance']['signatures']), sorted(unit_ids))
                bucket, adapter = arrangement()
                self.assertEqual(adapter.create_release(item, given), CreateOutcome.CREATED)
                self.assertEqual(bucket.get_object(RELEASE_KEY).body, body)
                record = adapter.release_record(REF)
                self.assertEqual((record.release, record.provenance), (item, given))
                self.assertEqual(adapter.create_release(item, given), CreateOutcome.ALREADY_PRESENT)

    def test_the_units_come_from_the_members_whatever_order_the_signatures_are_given_in(self):
        item = release_of('go1-26', 'python3-14')
        reordered = provenance({'python3-14': None, 'go1-26': SIGN_RUN})
        self.assertEqual(encode_release(item, reordered), TWO_UNITS_BYTES)

    def test_every_unit_may_name_a_run_and_two_units_may_name_the_same_one(self):
        item = release_of('go1-26', 'python3-14')
        for name, signatures in (('A-2, the same run', A2),
                                 ('A-2, a run each', {'go1-26': SIGN_RUN, 'python3-14': 'sign-dev/run-2'}),
                                 ('only the second unit', {'go1-26': None, 'python3-14': SIGN_RUN})):
            with self.subTest(signatures=name):
                record = decode_release(encode_release(item, provenance(signatures)))
                self.assertEqual(record.provenance['signatures'], signatures)


class SchemaRuleTests(unittest.TestCase):
    """§4.2: the number of units decides the schema, and the reading is total."""

    def refused(self, value, reason):
        with self.assertRaisesRegex(RecordIntegrityError, reason):
            decode_release(stored(value))
        # The adapter refuses the same stored bytes and writes nothing.
        bucket, adapter = arrangement()
        bucket.put_object(RELEASE_KEY, stored(value))
        with self.assertRaisesRegex(RecordIntegrityError, reason):
            adapter.release_record(REF)
        self.assertEqual(versions(bucket, RELEASE_KEY), 1)

    def one_unit_as_schema_2(self):
        value = json.loads(encode_release(release_of('go1-26'), provenance(signature=SIGN_RUN)))
        del value['unit'], value['provenance']['signature']
        value.update(schema_version=2, units=['go1-26'])
        value['provenance']['signatures'] = {'go1-26': SIGN_RUN}
        return value

    def test_schema_2_with_one_unit_is_refused(self):
        self.refused(self.one_unit_as_schema_2(), 'a schema 2 release record carries two or more units')

    def test_schema_1_with_two_units_is_refused(self):
        value = two_units_document()
        del value['units'], value['provenance']['signatures']
        value['schema_version'] = 1
        value['provenance']['signature'] = SIGN_RUN
        for unit_id in ('go1-26', 'python3-14'):
            with self.subTest(unit=unit_id):
                self.refused({**value, 'unit': unit_id},
                             'the release unit must be the single canonical unit the members cover')

    def test_units_out_of_canonical_order_are_refused(self):
        value = two_units_document()
        self.refused({**value, 'units': ['python3-14', 'go1-26']},
                     'units must be the units the members cover, in canonical order')

    def test_units_different_from_the_units_the_members_cover_are_refused(self):
        value = two_units_document()
        for name, units in (('another unit', ['go1-26', 'python3-13']),
                            ('one unit less', ['go1-26']), ('one unit more', ['go1-26', 'python3-13', 'python3-14']),
                            ('a unit twice', ['go1-26', 'go1-26', 'python3-14']), ('no unit', []),
                            ('the members', ['go1-26', 'go1-26-dev', 'python3-14', 'python3-14-dev']),
                            ('a text', 'go1-26 python3-14'), ('an object', {'go1-26': 1, 'python3-14': 2}),
                            ('null', None), ('numbers', [1, 2])):
            with self.subTest(units=name):
                self.refused({**value, 'units': units},
                             'units must be the units the members cover, in canonical order')

    def test_unit_or_signature_in_schema_2_are_refused(self):
        value = two_units_document()
        self.refused({**value, 'unit': 'go1-26'}, 'unexpected or missing fields')
        unit_only = {key: item for key, item in value.items() if key != 'units'}
        self.refused({**unit_only, 'unit': 'go1-26'}, 'unexpected or missing fields')
        shape = 'the provenance of a release of two or more units must carry exactly'
        both = {**value['provenance'], 'signature': SIGN_RUN}
        self.refused({**value, 'provenance': both}, shape)
        single = {key: item for key, item in both.items() if key != 'signatures'}
        self.refused({**value, 'provenance': single}, shape)

    def test_units_or_signatures_in_schema_1_are_refused(self):
        value = json.loads(encode_release(release_of('go1-26'), provenance(signature=SIGN_RUN)))
        self.refused({**value, 'units': ['go1-26']}, 'unexpected or missing fields')
        shape = 'provenance must carry exactly source_run, source_attempt, build_evidence, scan_evidence and signature'
        both = {**value['provenance'], 'signatures': {'go1-26': SIGN_RUN}}
        self.refused({**value, 'provenance': both}, shape)
        plural = {key: item for key, item in both.items() if key != 'signature'}
        self.refused({**value, 'provenance': plural}, shape)

    def test_any_other_schema_version_is_refused(self):
        for value in (two_units_document(), self.one_unit_as_schema_2()):
            for version in (3, 0, -1, '2', 2.0, True, None, [2]):
                with self.subTest(units=len(value['units']), version=repr(version)):
                    self.refused({**value, 'schema_version': version}, 'unsupported schema_version')
            with self.subTest(units=len(value['units']), version='absent'):
                self.refused({key: item for key, item in value.items() if key != 'schema_version'},
                             'unsupported schema_version')

    def test_a_set_of_top_level_fields_other_than_the_one_of_the_schema_is_refused(self):
        value = two_units_document()
        for absent in sorted(value):
            if absent == 'schema_version':
                continue
            with self.subTest(absent=absent):
                self.refused({key: item for key, item in value.items() if key != absent},
                             'unexpected or missing fields')
        self.refused({**value, 'environment': 'DEV'}, 'unexpected or missing fields')

    def test_bytes_that_are_not_the_canonical_representation_are_refused(self):
        for name, body in (('a final line break', TWO_UNITS_BYTES + b'\n'),
                           ('a space', TWO_UNITS_BYTES.replace(b'"units":[', b'"units": [')),
                           ('another key order', json.dumps(two_units_document()).encode('ascii'))):
            with self.subTest(body=name):
                with self.assertRaisesRegex(RecordIntegrityError, 'not in canonical representation'):
                    decode_release(body)


class SignatureReferenceTests(unittest.TestCase):
    """§4.3: one entry per unit, a reference or null, and at least one reference."""

    def refused(self, signatures, reason):
        """The encoder refuses the caller's value and the reader refuses the stored document."""
        item = release_of('go1-26', 'python3-14')
        with self.assertRaisesRegex(ValueError, reason):
            encode_release(item, provenance(signatures))
        value = two_units_document()
        value['provenance']['signatures'] = signatures
        with self.assertRaisesRegex(RecordIntegrityError, reason):
            decode_release(stored(value))
        bucket, adapter = arrangement()
        with self.assertRaisesRegex(ValueError, reason):
            adapter.create_release(item, provenance(signatures))
        self.assertEqual(list(bucket.versions), [])

    def test_a_missing_signatures_key_is_refused(self):
        for name, signatures in (('the unit without a run', {'go1-26': SIGN_RUN}),
                                 ('the unit with the run', {'python3-14': None}), ('no key', {})):
            with self.subTest(signatures=name):
                self.refused(signatures, 'provenance.signatures must carry exactly one key per unit of the release')

    def test_an_extra_signatures_key_is_refused(self):
        for name, signatures in (('a unit the release does not have', {**A1, 'python3-13': None}),
                                 ('a member name', {**A1, 'go1-26-dev': SIGN_RUN}),
                                 ('another unit in place of one', {'go1-26': SIGN_RUN, 'python3-13': None})):
            with self.subTest(signatures=name):
                self.refused(signatures, 'provenance.signatures must carry exactly one key per unit of the release')

    def test_signatures_with_every_value_null_are_refused(self):
        self.refused({'go1-26': None, 'python3-14': None},
                     'provenance.signatures must name at least one signature reference')

    def test_a_value_that_is_neither_a_reference_nor_null_is_refused(self):
        for value in ('', ' ', 'a\nb', 'café', 'x' * 513, 0, False, ['run'], {'run': 1}):
            with self.subTest(value=ascii(value)):
                self.refused({'go1-26': SIGN_RUN, 'python3-14': value},
                             r'provenance\.signatures\[python3-14\] must match')

    def test_signatures_that_are_not_an_object_are_refused(self):
        for value in (SIGN_RUN, [SIGN_RUN, None], [['go1-26', SIGN_RUN], ['python3-14', None]]):
            with self.subTest(value=repr(value)):
                item = release_of('go1-26', 'python3-14')
                with self.assertRaisesRegex(ValueError, 'exactly one key per unit'):
                    encode_release(item, provenance(value))

    def test_the_two_forms_are_never_exchanged_nor_combined_when_encoding(self):
        two, one = release_of('go1-26', 'python3-14'), release_of('go1-26')
        plural = 'the provenance of a release of two or more units must carry exactly'
        single = 'provenance must carry exactly source_run, source_attempt, build_evidence, scan_evidence and signature'
        with self.assertRaisesRegex(ValueError, plural):
            encode_release(two, provenance(signature=SIGN_RUN))
        with self.assertRaisesRegex(ValueError, plural):
            encode_release(two, {**provenance(A1), 'signature': SIGN_RUN})
        with self.assertRaisesRegex(ValueError, single):
            encode_release(one, provenance({'go1-26': SIGN_RUN}))
        with self.assertRaisesRegex(ValueError, single):
            encode_release(one, {**provenance(signature=SIGN_RUN), 'signatures': {'go1-26': SIGN_RUN}})

    def test_the_run_and_attempt_still_bind_the_release_id(self):
        item = release_of('go1-26', 'python3-14')
        for bad in ({'source_run': '999'}, {'source_attempt': '2'}):
            with self.subTest(bad=bad):
                with self.assertRaisesRegex(ValueError, 'must equal the release id run/attempt'):
                    encode_release(item, {**provenance(A1), **bad})


class OldRecordCompatibilityTests(unittest.TestCase):
    """§4.8-1 and §4.7: a stored record of one unit keeps its bytes next to a record of two units."""

    def test_an_old_record_and_a_two_unit_record_are_read_side_by_side(self):
        bucket, adapter = arrangement()
        bucket.put_object(OLD_KEY, OLD_BYTES)
        adapter.create_release(release_of('go1-26', 'python3-14'), provenance(A1))
        self.assertEqual(adapter.release_ids(PRODUCER), (OLD_REF.release_id, RID))
        old = adapter.release_record(OLD_REF)
        self.assertEqual(old.release, old_release())
        self.assertEqual(old.provenance, provenance(ref=OLD_REF, signature='cosign:pending'))
        self.assertEqual(encode_release(old.release, old.provenance), OLD_BYTES)
        self.assertEqual([str(unit) for unit in adapter.release(REF).units], ['go1-26', 'python3-14'])
        # Nothing was converted: the old record keeps its only version and its bytes.
        self.assertEqual((versions(bucket, OLD_KEY), bucket.get_object(OLD_KEY).body), (1, OLD_BYTES))

    def test_writing_the_old_record_again_is_already_present_with_the_same_bytes(self):
        bucket, adapter = arrangement()
        bucket.put_object(OLD_KEY, OLD_BYTES)
        outcome = adapter.create_release(old_release(), provenance(ref=OLD_REF, signature='cosign:pending'))
        self.assertEqual(outcome, CreateOutcome.ALREADY_PRESENT)
        self.assertEqual((versions(bucket, OLD_KEY), bucket.get_object(OLD_KEY).body), (1, OLD_BYTES))

    def test_no_path_writes_an_existing_record_again_with_other_bytes(self):
        # The one-unit release in the form of two or more units is refused by the encoder, before
        # the storage is touched; it never becomes a second representation of the stored record.
        bucket, adapter = arrangement()
        bucket.put_object(OLD_KEY, OLD_BYTES)
        with self.assertRaises(ValueError):
            adapter.create_release(old_release(), provenance({'go1-26': 'cosign:pending'}, ref=OLD_REF))
        self.assertEqual((versions(bucket, OLD_KEY), bucket.get_object(OLD_KEY).body), (1, OLD_BYTES))

    def test_a_new_release_of_one_unit_is_still_written_in_schema_1(self):
        for unit in canonical_units():
            with self.subTest(unit=unit.unit_id):
                value = json.loads(encode_release(release_of(unit.unit_id), provenance(signature=SIGN_RUN)))
                self.assertEqual((value['schema_version'], value['unit']), (1, unit.unit_id))
                self.assertNotIn('units', value)
                self.assertEqual(value['provenance']['signature'], SIGN_RUN)
                self.assertNotIn('signatures', value['provenance'])


class Destination:
    """The DEV destination of the doubles: the records over the model bucket, the rest the fakes."""

    def __init__(self):
        self.bucket, self.records = arrangement()
        self.world = World()
        self.ports = replace(self.world.ports, releases=self.records,
                             policies=FilePolicies(PolicyDirectory(POLICIES)))

    def register(self, item, given, approved=True):
        self.records.create_release(item, given)
        if approved:
            self.records.create_approval(Approval(item.ref, DEV, APPROVED_AT), APPROVER)
        return item

    def stable(self):
        return {artifact: value for (environment, artifact), value in self.world.stable.items()
                if environment is DEV}


class PlanOverTheStoredRecordsTests(unittest.TestCase):
    """§4.8-5: the plan reads, through the adapter, a two-unit release and an old one-unit record."""

    def arrange(self):
        destination = Destination()
        destination.bucket.put_object(OLD_KEY, OLD_BYTES)
        destination.records.create_approval(Approval(OLD_REF, DEV, APPROVED_AT), APPROVER)
        item = destination.register(release_of('go1-26', 'python3-14'), provenance(A1))
        return destination, item

    def test_the_real_policies_accept_the_producer_and_the_two_units(self):
        provider = FilePolicies(PolicyDirectory(POLICIES))
        self.assertEqual(provider.accepted_producers(), (PRODUCER,))
        policy = provider.promotion(DEV)
        self.assertTrue(policy.enabled)
        self.assertTrue({GO, PY} <= set(policy.units))

    def test_one_plan_reads_the_two_unit_release_and_the_old_record_of_the_same_producer(self):
        destination, item = self.arrange()
        plan = plan_promotion(destination.ports, DEV, OP)
        self.assertEqual(plan.status, PlanStatus.EXECUTABLE)
        self.assertEqual({decision.release for decision in plan.decisions}, {OLD_REF, REF})
        # The newest eligible release wins, with its two units; the old record is read, not selected.
        self.assertEqual((plan.release, plan.operation.units), (item, (GO, PY)))
        self.assertEqual({unit: decision.status for unit, decision in plan.units},
                         {GO: Eligibility.ELIGIBLE, PY: Eligibility.ELIGIBLE})
        self.assertEqual(destination.world.writes(), [])

    def test_the_pinned_plan_of_each_release_reads_its_own_record(self):
        destination, item = self.arrange()
        plan = plan_promotion(destination.ports, DEV, OP, requested=REF)
        self.assertEqual((plan.status, plan.release, plan.operation.units), (PlanStatus.EXECUTABLE, item, (GO, PY)))
        plan = plan_promotion(destination.ports, DEV, OP, requested=OLD_REF)
        self.assertEqual((plan.status, plan.release, plan.operation.units),
                         (PlanStatus.EXECUTABLE, old_release(), (GO,)))

    def test_a_two_unit_release_without_an_approval_is_blocked_whole(self):
        destination = Destination()
        destination.register(release_of('go1-26', 'python3-14'), provenance(A1), approved=False)
        plan = plan_promotion(destination.ports, DEV, OP, requested=REF)
        self.assertEqual(plan.status, PlanStatus.BLOCKED)
        self.assertEqual(plan.decisions[0].reasons, (BlockReason.APPROVAL_MISSING,))

    def test_a_stored_record_that_does_not_decode_fails_the_whole_plan_closed(self):
        # §4.2, order of deployment: a reader that refuses a stored record refuses every plan.
        destination, _ = self.arrange()
        value = two_units_document()
        value['ref']['release_id'] = 'r42346308352-a1'
        for image in value['images']:
            image['build_tag'] = '071126-0300-r42346308352-a1'
        value['provenance']['source_run'] = '42346308352'
        value['schema_version'] = 3
        destination.bucket.put_object(RELEASE_KEY.replace('308351', '308352'), stored(value))
        with self.assertRaises(RecordIntegrityError):
            plan_promotion(destination.ports, DEV, OP)
        self.assertEqual(destination.world.writes(), [])


class TwoUnitPromotionExampleTests(unittest.TestCase):
    """The R2 example over the doubles: one release, one approval, go1-26 promoted and a local failure
    of python3-14. The registry and the verifier are the fakes: no ECR result is asserted here."""

    def arrange(self, signatures=None):
        destination = Destination()
        item = destination.register(release_of('go1-26', 'python3-14'), provenance(signatures or A1))
        return destination, item

    def run_example(self, destination):
        plan = plan_promotion(destination.ports, DEV, OP, requested=REF)
        self.assertEqual((plan.status, plan.operation.units), (PlanStatus.EXECUTABLE, (GO, PY)))
        return plan, execute_promotion(destination.ports, plan, context(op_id=plan.op_id))

    def go_only(self, destination, item, report):
        """go1-26 is PROMOTED, at stable with the registered digests; python3-14 is never PROMOTED."""
        self.assertEqual(report.attempt, Attempt.CONCLUDED)
        self.assertEqual(report.promoted, (GO,))
        self.assertEqual(report.unit(GO).outcome, UnitOutcome.PROMOTED)
        stable = destination.stable()
        for name in UNITS['go1-26'].members:
            self.assertEqual(stable[name], item.image(name).digest)
        receipts = {unit: receipt.status.value
                    for (_, unit, _), receipt in destination.world.receipts.items()}
        self.assertEqual(receipts.get(GO), 'PROMOTED')
        self.assertNotEqual(receipts.get(PY), 'PROMOTED')
        return receipts, stable

    def test_both_units_of_the_one_release_are_promoted_under_the_one_approval(self):
        destination, item = self.arrange()
        plan, report = self.run_example(destination)
        self.assertEqual((report.attempt, report.promoted), (Attempt.CONCLUDED, (GO, PY)))
        self.assertEqual(destination.stable(), {image.artifact: image.digest for image in item.images})
        self.assertEqual([key for key in destination.bucket.versions if '/approvals/' in key],
                         [RELEASE_KEY.replace('/releases/', '/approvals/')])

    def test_a_local_failure_of_python_is_isolated_and_go_is_promoted(self):
        destination, item = self.arrange()
        destination.world.lost_writes = {'python3-14-dev'}      # the stable write of one member is lost
        plan, report = self.run_example(destination)
        self.assertEqual(plan.release, item)
        self.assertEqual(report.unit(PY).outcome, UnitOutcome.FAILED)
        receipts, stable = self.go_only(destination, item, report)
        self.assertEqual(receipts.get(PY), 'FAILED')
        # The failed unit is not whole at stable: the member whose write was lost is absent, and
        # its members stay held by this operation (the conservative hold of a local failure).
        self.assertNotIn('python3-14-dev', stable)
        for name in UNITS['python3-14'].members:
            self.assertEqual(destination.world.state(name).hold.operation, plan.op_id)
        for name in UNITS['go1-26'].members:
            self.assertIsNone(destination.world.state(name).hold)

    def test_a_gate_refusal_of_python_is_local_and_go_is_promoted(self):
        destination, item = self.arrange()
        destination.world.gate_failures['python3-14', Gate.TRUST] = 'Signature not trusted.'
        plan, report = self.run_example(destination)
        self.assertEqual(report.unit(PY).outcome, UnitOutcome.REFUSED)
        receipts, stable = self.go_only(destination, item, report)
        # Nothing was written for the refused unit: no receipt and no member at stable.
        self.assertNotIn(PY, receipts)
        self.assertEqual(sorted(stable), sorted(UNITS['go1-26'].members))

    def test_a_null_reference_neither_grants_nor_removes_trust(self):
        # python3-14 names no run (A-1) and the verifier passes it: it is promoted like go1-26.
        destination, item = self.arrange(A1)
        _, report = self.run_example(destination)
        self.assertEqual(report.promoted, (GO, PY))

    def test_a_reference_is_no_proof_of_signature_for_its_unit_or_for_another(self):
        # The two units name the same run (A-2) and the verifier refuses TRUST for python3-14: the
        # reference of python3-14 does not pass it, and the one of go1-26 does not pass it either.
        destination, item = self.arrange(A2)
        destination.world.gate_failures['python3-14', Gate.TRUST] = 'Signature not trusted.'
        _, report = self.run_example(destination)
        self.assertEqual((report.unit(GO).outcome, report.unit(PY).outcome),
                         (UnitOutcome.PROMOTED, UnitOutcome.REFUSED))
        # And the unit that names a run is refused when the verifier refuses it, whatever it names.
        destination, item = self.arrange(A1)
        destination.world.gate_failures['go1-26', Gate.TRUST] = 'Signature not trusted.'
        _, report = self.run_example(destination)
        self.assertEqual((report.unit(GO).outcome, report.unit(PY).outcome),
                         (UnitOutcome.REFUSED, UnitOutcome.PROMOTED))

    def test_the_lifecycle_port_never_hands_the_references_to_a_reader(self):
        # §4.8-8: the port of the lifecycle returns the pure Release, which has no provenance field,
        # and it has no method that returns the record with its references.
        destination, item = self.arrange()
        read = destination.ports.releases.release(REF)
        self.assertIs(type(read), Release)
        self.assertEqual([field.name for field in fields(Release)], ['ref', 'source_sha', 'images'])
        self.assertFalse(hasattr(ReleaseRecords, 'release_record'))
        lifecycle = Path(__file__).resolve().parents[3] / 'src' / 'distroless_factory' / 'lifecycle'
        sources = sorted(lifecycle.rglob('*.py'))
        self.assertTrue(sources)
        for source in sources:
            with self.subTest(source=source.name):
                text = source.read_text(encoding='utf-8')
                self.assertNotIn('signatures', text)
                self.assertNotIn('provenance', text)


if __name__ == '__main__':
    unittest.main()
