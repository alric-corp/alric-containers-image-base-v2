"""The DEV record writer of the release wrapper: register-release (CL-12 recorte DEV §2).

The writer composes a records-only path (no registry or verifier backend) and emits one JSON
report. Here the records-only composition is a stand-in over the KI-04 reference model, so no
AWS, session or preflight runs for real; the create-once and read-back semantics are the
adapter's own, proven over the model. The writer of a DEV approval given by a person
(``approve``, CL-12 recorte DEV §3) was retired by #219, slice 1b-2; the end of this file keeps
what it shared with the commands that remain.
"""
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timezone
import io
import json
import tempfile
import unittest

from distroless_factory.adapters.release_codec import encode_release
from distroless_factory.adapters.s3_releases import S3ReleaseRecords
from distroless_factory.cli import main
from distroless_factory.lifecycle.identity import (
    BuildTag, ProducerIdentity, ReleaseId, ReleaseRef,
)
from distroless_factory.lifecycle.model import Environment, ImageCandidate, Release
from tests.reference_s3.model import FakeBucket
from tests.unit.adapters.model_transport import ModelTransport

PRODUCER = ProducerIdentity('alric-corp/alric-containers-image-base-v2', 1424800881, 178685987)
RID = ReleaseId.parse('r42346308351-a1')
REF = ReleaseRef(PRODUCER, RID)
GO_DIGEST = 'sha256:' + 'f' * 64
DEV_DIGEST = 'sha256:' + 'b' * 64
STAMP = '071126-0300'
CALLER = 'arn:aws:sts::712107929769:assumed-role/itau-github-repo-factory-distroless-v2/github-r1-a1'
STARTED = datetime(2026, 11, 7, 7, 0, 0, tzinfo=timezone.utc)
FINISHED = datetime(2026, 11, 7, 7, 0, 1, tzinfo=timezone.utc)

RECORD = {
    'producer': {'repository': PRODUCER.repository, 'repository_id': PRODUCER.repository_id,
                 'owner_id': PRODUCER.owner_id},
    'release_id': 'r42346308351-a1', 'source_sha': 'a' * 40, 'build_tag_stamp': STAMP,
    'members': [{'artifact': 'go1-26', 'digest': GO_DIGEST}, {'artifact': 'go1-26-dev', 'digest': DEV_DIGEST}],
    'provenance': {'source_run': '42346308351', 'source_attempt': '1', 'build_evidence': 'build-ref',
                   'scan_evidence': 'scan-ref', 'signature': 'sig-ref'},
}


def release():
    return Release(REF, 'a' * 40,
                   (ImageCandidate('go1-26', GO_DIGEST, BuildTag(STAMP, RID)),
                    ImageCandidate('go1-26-dev', DEV_DIGEST, BuildTag(STAMP, RID))))


def stand_in(adapter, *, caller=CALLER, producers=(PRODUCER,)):
    def make_records(config, environment):
        make_records.calls.append((config, environment))
        return adapter, 'cfgsha256', caller, producers
    make_records.calls = []
    return make_records


def wall_clock():
    moments = iter((STARTED, FINISHED))
    return lambda: next(moments)


def run(argv, make_records):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(argv, make_records=make_records, wall_clock=wall_clock())
    return code, json.loads(out.getvalue()), err.getvalue()


def write_record(value):
    handle = tempfile.NamedTemporaryFile('w', suffix='.json', delete=False)
    handle.write(json.dumps(value))
    handle.close()
    return handle.name


class RegisterReleaseTests(unittest.TestCase):
    def adapter(self):
        return S3ReleaseRecords(ModelTransport(FakeBucket(page_size=1)), Environment.DEV)

    def test_register_is_create_once_and_reads_back(self):
        adapter = self.adapter()
        record = write_record(RECORD)
        code, report, _ = run(['register-release', '--config', 'c.toml', '--env', 'DEV', '--record', record],
                              stand_in(adapter))
        self.assertEqual(code, 0)
        self.assertEqual(report['record'], 'release-record-report')
        self.assertEqual(report['write']['outcome'], 'CREATED')
        self.assertEqual(report['write']['read_back'],
                         {'release_id': 'r42346308351-a1', 'unit': 'go1-26',
                          'digests': {'go1-26': GO_DIGEST, 'go1-26-dev': DEV_DIGEST}})
        self.assertEqual(report['provenance']['caller_arn'], CALLER)
        self.assertEqual(adapter.release(REF), release())
        # A second identical register is idempotent.
        code, report, _ = run(['register-release', '--config', 'c.toml', '--env', 'DEV', '--record', record],
                              stand_in(adapter))
        self.assertEqual((code, report['write']['outcome']), (0, 'ALREADY_PRESENT'))

    def test_a_second_register_of_different_content_is_refused(self):
        adapter = self.adapter()
        run(['register-release', '--config', 'c.toml', '--env', 'DEV', '--record', write_record(RECORD)],
            stand_in(adapter))
        other = {**RECORD, 'source_sha': 'c' * 40}
        code, report, _ = run(['register-release', '--config', 'c.toml', '--env', 'DEV',
                               '--record', write_record(other)], stand_in(adapter))
        self.assertEqual(code, 3)  # NOT_CONCLUDED from the RecordConflict
        self.assertIn('RecordConflict', report['write']['detail'])

    def test_a_malformed_record_is_invalid_invocation(self):
        for bad in ('{not json', json.dumps({'producer': {}}), json.dumps({**RECORD, 'release_id': 'nope'})):
            with self.subTest(bad=bad[:20]):
                code, report, _ = run(['register-release', '--config', 'c.toml', '--env', 'DEV',
                                       '--record', write_record_raw(bad)], stand_in(self.adapter()))
                self.assertEqual(code, 2)
                self.assertIn('RELEASE', report['write']['detail'])

    def test_a_read_back_mismatch_is_not_concluded(self):
        # The adapter accepts the write but a tampering read returns another release: the writer
        # refuses rather than claim success (request and read-back are different).
        adapter = self.adapter()
        competing = encode_release(Release(REF, 'd' * 40,
                                           (ImageCandidate('go1-26', GO_DIGEST, BuildTag(STAMP, RID)),
                                            ImageCandidate('go1-26-dev', DEV_DIGEST, BuildTag(STAMP, RID)))),
                                   RECORD['provenance'])
        # Pre-seed a different valid body so create_release hits a conflict read-back.
        bucket = FakeBucket(page_size=1)
        bucket.put_object('v2/DEV/releases/1424800881-178685987/r42346308351-a1.json', competing)
        adapter = S3ReleaseRecords(ModelTransport(bucket), Environment.DEV)
        code, report, _ = run(['register-release', '--config', 'c.toml', '--env', 'DEV',
                               '--record', write_record(RECORD)], stand_in(adapter))
        self.assertEqual(code, 3)
        self.assertIn('RecordConflict', report['write']['detail'])


class CompositionRefusalTests(unittest.TestCase):
    def test_a_records_only_refusal_surfaces_as_its_exit_code(self):
        # The records-only composition (preflight mismatch, missing env, profile) raises _Stop;
        # the writer flow reports it as the refusal's exit code, writing nothing.
        from distroless_factory.cli import INVALID_INVOCATION, NOT_CONCLUDED, _Stop

        def refusing(code, kind):
            def make_records(config, environment):
                raise _Stop(code, kind, f'{kind.lower()} refused')
            return make_records
        for code, kind in ((INVALID_INVOCATION, 'PREFLIGHT'), (NOT_CONCLUDED, 'PREFLIGHT'),
                           (INVALID_INVOCATION, 'CONFIGURATION')):
            with self.subTest(kind=kind, code=code):
                got, report, _ = run(['register-release', '--config', 'c.toml', '--env', 'DEV',
                                      '--record', write_record(RECORD)], refusing(code, kind))
                self.assertEqual(got, code)
                self.assertIn(kind, report['write']['detail'])
                self.assertIsNone(report['write']['outcome'])


def write_record_raw(text):
    handle = tempfile.NamedTemporaryFile('w', suffix='.json', delete=False)
    handle.write(text)
    handle.close()
    return handle.name


# --- what the retired approve shared with what remains (#219, slice 1b-2) -------------------------
# The writer of an approval given by a person (approve, mechanism A of CL-12 recorte DEV §3) was
# retired, and the tests that asserted that mechanism left with it. These three held rules that the
# command line still has, so each stays, on a path that remains: the instant of an approval is the one
# of approve-by-policy, the reference of a release is resolved by the same function for that command,
# and a stored release that is not one catalog unit is refused by the adapter whichever writer reads it.

from distroless_factory import cli  # noqa: E402
from distroless_factory.catalog.units import canonical_units  # noqa: E402

LONG_REF = 'alric-corp/alric-containers-image-base-v2@r42346308351-a1'
RELEASE_KEY = 'v2/DEV/releases/1424800881-178685987/r42346308351-a1.json'
OUTSIDE = 'ruby3-4'                      # an artifact name the catalog does not have
GO_UNIT = next(unit for unit in canonical_units() if unit.unit_id == 'go1-26')
PAIR = next(unit for unit in canonical_units() if len(unit.members) == 2 and unit != GO_UNIT)


def digest(number):
    return 'sha256:' + format(number, '064x')


def raw_release(artifacts, unit_id):
    """Canonical bytes of a release record written by hand: shapes encode_release refuses to produce."""
    value = json.loads(encode_release(release(), RECORD['provenance']))
    tag = value['images'][0]['build_tag']
    value['images'] = [{'artifact': name, 'build_tag': tag, 'digest': digest(index + 1)}
                       for index, name in enumerate(artifacts)]
    value['unit'] = unit_id
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode('ascii')


def policy_argv(approved_at, release_text='r42346308351-a1'):
    return ['approve-by-policy', '--config', 'c.toml', '--env', 'DEV', '--op-id', 'op-promote-r1-a1',
            '--release', release_text, '--approved-at', approved_at, '--evidence', 'evidence.json']


class ApprovalInstantTests(unittest.TestCase):
    def test_a_naive_approved_at_is_refused_by_argparse(self):
        # The rule of the instant (an RFC 3339 date-time with an offset) is the one of approve-by-policy.
        composed = []
        err = io.StringIO()
        with self.assertRaises(SystemExit) as caught:
            with redirect_stderr(err):
                main(policy_argv('2026-11-07T06:00:00'), compose=composed.append, wall_clock=wall_clock())
        self.assertEqual(caught.exception.code, 2)
        self.assertIn("'2026-11-07T06:00:00' needs an offset; a local date-time is refused", err.getvalue())
        self.assertEqual(composed, [])
        # The same instant with an offset is taken, as the moment it names.
        args = cli.parser().parse_args(policy_argv('2026-11-07T06:00:00+00:00'))
        self.assertEqual(args.approved_at, datetime(2026, 11, 7, 6, 0, 0, tzinfo=timezone.utc))


class ReleaseReferenceTests(unittest.TestCase):
    """The --release of approve-by-policy, resolved against the accepted producers (cli._release_ref)."""

    def test_approve_resolves_a_short_release_via_the_accepted_producer(self):
        # The id of this test is kept from approve; the function is the one approve-by-policy calls.
        for text in ('r42346308351-a1', LONG_REF):
            with self.subTest(release=text):
                self.assertEqual(cli._release_ref(text, (PRODUCER,)), REF)

    def test_a_release_of_another_producer_or_of_two_is_refused(self):
        other = ProducerIdentity('another-owner/another-repository', 7, 9)
        for text, producers, count in (('another-owner/another-repository@r42346308351-a1', (PRODUCER,), 0),
                                       (LONG_REF, (other,), 0), ('r42346308351-a1', (PRODUCER, other), 2),
                                       ('r42346308351-a1', (), 0)):
            with self.subTest(release=text, producers=len(producers)):
                with self.assertRaises(cli._Stop) as caught:
                    cli._release_ref(text, producers)
                self.assertEqual((caught.exception.code, caught.exception.kind), (cli.INVALID_INVOCATION, 'RELEASE'))
                self.assertEqual(caught.exception.detail,
                                 f'--release {text}: {count} accepted producer(s) match, exactly one is needed')
        self.assertEqual(cli._release_ref(LONG_REF, (other, PRODUCER)), REF)


class StoredReleaseShapeTests(unittest.TestCase):
    def test_a_stored_release_that_is_not_one_catalog_unit_is_refused_by_the_adapter(self):
        # These shapes cannot be registered: ImageCandidate, Release and the record codec refuse
        # them. Put in the bucket by hand, they are an integrity error of the adapter's read (exit
        # 3): register-release of the release of that key reads the stored version before it
        # compares, and nothing is written. Until #219 slice 1b-2 the same read was shown through
        # approve, which is retired.
        first, second = canonical_units()[:2]
        shapes = {'an artifact outside the catalog': ((OUTSIDE,), OUTSIDE, 'is not a catalog artifact'),
                  'an incomplete unit': ((PAIR.runtime,), PAIR.unit_id, 'requires missing artifacts'),
                  'two units': (first.members + second.members, first.unit_id, 'the single canonical unit')}
        for name, (artifacts, unit_id, reason) in shapes.items():
            with self.subTest(shape=name):
                bucket = FakeBucket(page_size=1)
                stored = raw_release(artifacts, unit_id)
                bucket.put_object(RELEASE_KEY, stored)
                adapter = S3ReleaseRecords(ModelTransport(bucket), Environment.DEV)
                code, report, _ = run(['register-release', '--config', 'c.toml', '--env', 'DEV',
                                       '--record', write_record(RECORD)], stand_in(adapter))
                self.assertEqual((code, report['outcome']), (3, 'NOT_CONCLUDED'))
                self.assertIn('RecordIntegrityError', report['write']['detail'])
                self.assertIn(reason, report['write']['detail'])
                self.assertIsNone(report['write']['outcome'])
                self.assertEqual([version.body for version in bucket.versions[RELEASE_KEY]], [stored])
                self.assertEqual(list(bucket.versions), [RELEASE_KEY])


if __name__ == '__main__':
    unittest.main()
