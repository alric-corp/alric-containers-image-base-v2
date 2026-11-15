"""CL-12 (recorte DEV) release and approval record vectors and strict boundaries.

Encoding validates caller input before storage; decoding reads only the exact canonical
representation, including the domain invariants of ``Release`` and ``Approval`` and the
adapter-level provenance and approver fields. The ``stored`` builder is adversarial and is
never the oracle for valid encoding.
"""
from dataclasses import replace
from datetime import datetime, timezone
import json
import unittest

from distroless_factory.adapters.release_codec import (
    decode_approval, decode_release, encode_approval, encode_release,
)
from distroless_factory.lifecycle.identity import BuildTag, ProducerIdentity, ReleaseId, ReleaseRef
from distroless_factory.lifecycle.model import Approval, Environment, ImageCandidate, Release
from distroless_factory.lifecycle.ports import RecordIntegrityError

PRODUCER = ProducerIdentity('alric-corp/alric-containers-image-base-v2', 1424800881, 178685987)
RID = ReleaseId.parse('r42346308351-a1')
REF = ReleaseRef(PRODUCER, RID)
TAG = BuildTag('071126-0300', RID)
GO_DIGEST = 'sha256:f88cbc7c748a4437c0ec845d3e848db9ce2f95d5e75f48fb1960b546d98caeff'
DEV_DIGEST = 'sha256:bbfbafce6b25678f74332f0781d8659cfab92c6dd37fafef9674e9dcab7d84c7'
PROVENANCE = {'source_run': '42346308351', 'source_attempt': '1',
              'build_evidence': 'run-42346308351/build-2', 'scan_evidence': 'trivy-0.72.0/4-scans-zero',
              'signature': 'cosign:pending'}
APPROVED_AT = datetime(2026, 11, 7, 6, 0, 0, tzinfo=timezone.utc)
APPROVER = 'alric-corp/owner:Tomas'


def release():
    return Release(REF, 'a' * 40,
                   (ImageCandidate('go1-26', GO_DIGEST, TAG), ImageCandidate('go1-26-dev', DEV_DIGEST, TAG)))


def approval():
    return Approval(REF, Environment.DEV, APPROVED_AT)


def stored(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode('ascii')


class ReleaseRecordTests(unittest.TestCase):
    def test_release_round_trips_release_and_provenance(self):
        body = encode_release(release(), PROVENANCE)
        record = decode_release(body)
        self.assertEqual(record.release, release())
        self.assertEqual(record.provenance, PROVENANCE)
        self.assertEqual([str(unit) for unit in record.release.units], ['go1-26'])
        # canonical: re-encoding the decoded record gives the same bytes
        self.assertEqual(encode_release(record.release, record.provenance), body)

    def test_release_record_is_the_single_canonical_unit_covering_the_members(self):
        body = encode_release(release(), PROVENANCE)
        value = json.loads(body)
        self.assertEqual(value['unit'], 'go1-26')
        self.assertEqual(value['record'], 'release')
        self.assertEqual(value['schema_version'], 1)
        self.assertEqual([image['artifact'] for image in value['images']], ['go1-26', 'go1-26-dev'])

    def test_provenance_run_and_attempt_must_equal_the_release_id(self):
        for bad in ({**PROVENANCE, 'source_run': '999'}, {**PROVENANCE, 'source_attempt': '2'}):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    encode_release(release(), bad)

    def test_provenance_must_carry_exactly_the_five_fields(self):
        for bad in ({k: v for k, v in PROVENANCE.items() if k != 'signature'},
                    {**PROVENANCE, 'extra': 'x'}):
            with self.subTest(bad=sorted(bad)):
                with self.assertRaises(ValueError):
                    encode_release(release(), bad)

    def test_provenance_pointers_reject_blank_multiline_and_non_ascii(self):
        for field in ('build_evidence', 'scan_evidence', 'signature'):
            for value in ('', ' ', 'a\nb', 'café', 'x' * 513):
                with self.subTest(field=field, value=ascii(value)):
                    with self.assertRaises(ValueError):
                        encode_release(release(), {**PROVENANCE, field: value})

    def test_release_rejects_a_multi_unit_selection(self):
        # The id of this test is kept; what it holds changed with the F-1 (#117): the selection of two
        # units is refused in the form of one unit only. CL-12 recorte DEV §4.2: it is written in schema 2,
        # with one ``signatures`` entry per unit. What is still refused is the form of one unit, the
        # single ``signature``; tests/unit/adapters/test_release_record_multiunidade.py has the rest.
        multi = Release(REF, 'a' * 40, (
            ImageCandidate('go1-26', GO_DIGEST, TAG), ImageCandidate('go1-26-dev', DEV_DIGEST, TAG),
            ImageCandidate('python3-14', 'sha256:' + '1' * 64, TAG),
            ImageCandidate('python3-14-dev', 'sha256:' + '2' * 64, TAG)))
        self.assertEqual(len(multi.units), 2)
        with self.assertRaisesRegex(ValueError, 'a release of two or more units must carry exactly'):
            encode_release(multi, PROVENANCE)
        plural = {key: value for key, value in PROVENANCE.items() if key != 'signature'}
        plural['signatures'] = {'go1-26': 'cosign:pending', 'python3-14': None}
        self.assertEqual(json.loads(encode_release(multi, plural))['schema_version'], 2)

    def test_decode_rejects_non_canonical_and_tampered_documents(self):
        good = encode_release(release(), PROVENANCE)
        bad_bodies = [
            good + b'\n',
            good.replace(b'"schema_version":1', b'"schema_version":2'),
            good.replace(b'"record":"release"', b'"record":"approval"'),
            good.replace(b'"go1-26-dev"', b'"go1-26dev"'),  # breaks the unit coverage
            stored({'record': 'release', 'schema_version': 1}),  # missing fields
            b'{', b'null', b'{}',
        ]
        for body in bad_bodies:
            with self.subTest(body=body[:40]):
                with self.assertRaises(RecordIntegrityError):
                    decode_release(body)

    def test_decode_rejects_a_build_tag_that_does_not_bind_the_release_id(self):
        other_tag = BuildTag('071126-0300', ReleaseId.parse('r999-a1'))
        # The domain Release refuses this directly, so build the bad document by hand.
        good = json.loads(encode_release(release(), PROVENANCE))
        good['images'][0]['build_tag'] = str(other_tag)
        with self.assertRaises(RecordIntegrityError):
            decode_release(stored(good))


class ApprovalRecordTests(unittest.TestCase):
    def test_approval_round_trips_approval_and_approver(self):
        body = encode_approval(approval(), APPROVER)
        record = decode_approval(body)
        self.assertEqual(record.approval, approval())
        self.assertEqual(record.approver, APPROVER)
        self.assertEqual(encode_approval(record.approval, record.approver), body)

    def test_approval_binds_the_exact_release_and_environment(self):
        value = json.loads(encode_approval(approval(), APPROVER))
        self.assertEqual(value['record'], 'approval')
        self.assertEqual(value['environment'], 'DEV')
        self.assertEqual(value['release']['release_id'], 'r42346308351-a1')
        self.assertEqual(value['approver'], APPROVER)
        self.assertEqual(value['approved_at'], '2026-11-07T06:00:00.000000Z')

    def test_approver_rejects_blank_multiline_and_over_long(self):
        for bad in ('', ' ', 'a\nb', 'x' * 257, 'café'):
            with self.subTest(approver=ascii(bad)):
                with self.assertRaises(ValueError):
                    encode_approval(approval(), bad)

    def test_decode_rejects_non_canonical_and_tampered_approvals(self):
        good = encode_approval(approval(), APPROVER)
        for body in (good + b'\n', good.replace(b'"DEV"', b'"HOM"').replace(b'approved', b'approvd'),
                     good.replace(b'"record":"approval"', b'"record":"release"'),
                     stored({'record': 'approval', 'schema_version': 1}), b'{}', b'null'):
            with self.subTest(body=body[:40]):
                with self.assertRaises(RecordIntegrityError):
                    decode_approval(body)

    def test_hom_approval_round_trips_too(self):
        hom = replace(approval(), environment=Environment.HOM)
        self.assertEqual(decode_approval(encode_approval(hom, APPROVER)).approval, hom)


if __name__ == '__main__':
    unittest.main()
