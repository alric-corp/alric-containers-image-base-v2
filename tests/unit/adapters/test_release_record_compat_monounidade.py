"""Fixed schema-1 vectors complement the existing codec, adapter and CLI tests.

Literal documents and their hashes are independent of the production encoder. The
existing suites retain the create-once, read-back, provenance, schema and multi-unit
refusals; these tests add only uncovered persisted-byte compatibility cases.
"""
import hashlib
import json
import unittest

from distroless_factory.adapters.release_codec import (
    decode_release, encode_approval, encode_release,
)
from distroless_factory.adapters.s3_receipts import ListedVersion, ListingPage
from distroless_factory.adapters.s3_releases import S3ReleaseRecords
from distroless_factory.catalog.units import canonical_units
from distroless_factory.lifecycle.identity import BuildTag
from distroless_factory.lifecycle.model import ImageCandidate, Release
from distroless_factory.lifecycle.ports import RecordIntegrityError
from tests.unit.adapters.test_s3_releases import (
    APPROVAL_KEY, APPROVER, DEV, PRODUCER, PROVENANCE, REF, RELEASE_KEY,
    approval, arrangement, names,
)
from tests.unit.adapters.scripted_transport import ScriptedTransport, Step


RELEASE_SHA256 = {
    'dotnet10': '2108a79e67f2774ecc96bb75e8887984286a512a7705fbe9c1b95f62afd48de1',
    'go1-25': '67d4886f8eeb97a56dfb70134ba2e0867122966a4f36b5f66c47350996ffa6e4',
    'go1-26': 'e23bc4ddbab793d2b22e1cbaa7153ffa51b15f5cea436ca961f2c3986fa90db9',
    'go1-27': '8178b340fa8cee09b15dd4ee75e090f9a87dbb9cda1b9c67476da178a48e18e1',
    'java21': 'd2aa5cdca8ac878a8e29707560f39732f09a04ab51514fa6971a68b2a81c61c4',
    'java25': '73a5d08bb085649202f20657cb208f8820d4bb4d9c9edacbc2d0f219501c3c55',
    'nodejs22': '322bac122d74b7e1eee7a82c3334797c32727a68e1807e337f4bd100cffcd88c',
    'nodejs24': '50bebecd496b326b1015320feb9946c1a863e80de4f1a0a75571ae4efbda91d5',
    'nodejs26': 'a6625882b0162f82aa8a21fc63b60022262d85cdfaa747369c19bd5c4e0bea82',
    'python3-13': 'c47ab3936ca111c60e53a7d6ac667411966485b913931ce4925e6f908e674a17',
    'python3-14': 'c0be892254e4833301f435e20c39d05d5ba55909ef02ba3e467c2d38d3c0e1ff',
    'python3-15': 'fe4026cc85d2ec6c38fe6f474b64f41bb1a4aa0ece60bb24640a0d5b684e06f6',
}
REF_BYTES = (
    b'{"producer":{"owner_id":178685987,'
    b'"repository":"alric-corp/alric-containers-image-base-v2",'
    b'"repository_id":1424800881},"release_id":"r42346308351-a1"}'
)
PROVENANCE_BYTES = (
    b'{"build_evidence":"run-42346308351/build-2",'
    b'"scan_evidence":"trivy-0.72.0/4-scans-zero","signature":"cosign:pending",'
    b'"source_attempt":"1","source_run":"42346308351"}'
)
APPROVAL_BYTES = (
    b'{"approved_at":"2026-11-07T06:00:00.000000Z",'
    b'"approver":"alric-corp/owner:Tomas","environment":"DEV",'
    b'"record":"approval","release":' + REF_BYTES + b',"schema_version":1}'
)
APPROVAL_SHA256 = 'a60bfa57c1b693341ed790fb874efd490caaf83c26989715705c4ed5952f44f0'


def literal_release(unit):
    """The fixed schema-1 document, with catalog names and numbered member digests."""
    images = []
    for index, member in enumerate(unit.members, 1):
        images.append(
            b'{"artifact":"' + member.encode('ascii')
            + b'","build_tag":"071126-0300-r42346308351-a1","digest":"sha256:'
            + format(index, '064x').encode('ascii') + b'"}'
        )
    return (
        b'{"images":[' + b','.join(images) + b'],"provenance":' + PROVENANCE_BYTES
        + b',"record":"release","ref":' + REF_BYTES
        + b',"schema_version":1,"source_sha":"' + b'a' * 40
        + b'","unit":"' + unit.unit_id.encode('ascii') + b'"}'
    )


def unit_release(unit):
    return Release(REF, 'a' * 40, tuple(
        ImageCandidate(member, 'sha256:' + format(index, '064x'),
                       BuildTag('071126-0300', REF.release_id))
        for index, member in enumerate(unit.members, 1)
    ))


class SingleUnitRecordCompatibilityTests(unittest.TestCase):
    def test_current_single_unit_records_match_fixed_bytes_for_each_catalog_unit(self):
        # caracteriza o comportamento atual; a multiunidade vem da F-1 (#117), depois da F-0
        self.assertEqual(set(RELEASE_SHA256), {unit.unit_id for unit in canonical_units()})
        for unit in canonical_units():
            with self.subTest(unit=unit.unit_id):
                expected = literal_release(unit)
                self.assertEqual(hashlib.sha256(expected).hexdigest(), RELEASE_SHA256[unit.unit_id])
                self.assertEqual(encode_release(unit_release(unit), PROVENANCE), expected)

    def test_current_literal_records_are_listed_and_read_without_rewriting(self):
        # caracteriza o comportamento atual; a multiunidade vem da F-1 (#117), depois da F-0
        for unit in canonical_units():
            with self.subTest(unit=unit.unit_id):
                body = literal_release(unit)
                bucket, transport, adapter = arrangement(page_size=1)
                bucket.put_object(RELEASE_KEY, body)
                record = adapter.release_record(REF)
                self.assertEqual(record.release, unit_release(unit))
                self.assertEqual(record.provenance, PROVENANCE)
                self.assertEqual(encode_release(record.release, record.provenance), body)
                self.assertEqual(adapter.release_ids(PRODUCER), (REF.release_id,))
                self.assertEqual(bucket.get_object(RELEASE_KEY).body, body)
                self.assertEqual(len(bucket.list_object_versions(RELEASE_KEY).versions), 1)
                self.assertNotIn('put_if_absent', names(transport))

    def test_current_approval_record_has_fixed_bytes_and_approver(self):
        # caracteriza o comportamento atual; a multiunidade vem da F-1 (#117), depois da F-0
        self.assertEqual(hashlib.sha256(APPROVAL_BYTES).hexdigest(), APPROVAL_SHA256)
        self.assertEqual(encode_approval(approval(), APPROVER), APPROVAL_BYTES)
        bucket, transport, adapter = arrangement(page_size=1)
        bucket.put_object(RELEASE_KEY, literal_release(canonical_units()[0]))
        bucket.put_object(APPROVAL_KEY, APPROVAL_BYTES)
        record = adapter.approval_record(REF, DEV)
        self.assertEqual((record.approval, record.approver), (approval(), APPROVER))
        self.assertEqual(record.approval.release, adapter.release_record(REF).release.ref)
        self.assertEqual(bucket.get_object(APPROVAL_KEY).body, APPROVAL_BYTES)
        self.assertNotIn('put_if_absent', names(transport))

    def test_current_unit_cannot_disagree_with_complete_member_coverage(self):
        # caracteriza o comportamento atual; a multiunidade vem da F-1 (#117), depois da F-0
        units = canonical_units()
        for index, unit in enumerate(units):
            with self.subTest(unit=unit.unit_id):
                # All members are valid and complete; only the claimed unit is different.
                value = json.loads(literal_release(unit))
                value['unit'] = units[(index + 1) % len(units)].unit_id
                body = json.dumps(value, sort_keys=True, separators=(',', ':'),
                                  ensure_ascii=True, allow_nan=False).encode('ascii')
                with self.assertRaises(RecordIntegrityError):
                    decode_release(body)
                bucket, transport, adapter = arrangement(page_size=1)
                bucket.put_object(RELEASE_KEY, body)
                with self.assertRaises(RecordIntegrityError):
                    adapter.release_record(REF)
                self.assertEqual(bucket.get_object(RELEASE_KEY).body, body)
                self.assertNotIn('put_if_absent', names(transport))

    def test_current_accepted_write_requires_the_exact_readback_bytes(self):
        # caracteriza o comportamento atual; a multiunidade vem da F-1 (#117), depois da F-0
        unit = canonical_units()[0]
        body = literal_release(unit)
        cases = (
            (RELEASE_KEY, body, body.replace(b'a' * 40, b'b' * 40),
             lambda adapter: adapter.create_release(unit_release(unit), PROVENANCE)),
            (APPROVAL_KEY, APPROVAL_BYTES, APPROVAL_BYTES.replace(b'owner:Tomas', b'owner:Mallory'),
             lambda adapter: adapter.create_approval(approval(), APPROVER)),
        )
        for key, requested, persisted, create in cases:
            with self.subTest(record=key.split('/')[2]):
                # A valid document under the reported version still has to equal the request.
                transport = ScriptedTransport((
                    Step('list_versions', (key, None, None), ListingPage((), False, None, None)),
                    Step('put_if_absent', (key, requested), 'v1'),
                    Step('list_versions', (key, None, None),
                         ListingPage((ListedVersion(key, 'v1', False),), False, None, None)),
                    Step('get_version', (key, 'v1'), persisted),
                ))
                adapter = S3ReleaseRecords(transport, DEV)
                with self.assertRaisesRegex(
                        RecordIntegrityError, 'accepted write version or bytes differ.*write_accepted=True'):
                    create(adapter)
                self.assertEqual([call[0] for call in transport.calls],
                                 ['list_versions', 'put_if_absent', 'list_versions', 'get_version'])
                transport.assert_finished()


if __name__ == '__main__':
    unittest.main()
