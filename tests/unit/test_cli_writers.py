"""The DEV record writers of the release wrappers: register-release and approve (CL-12 recorte DEV).

The writers compose a records-only path (no registry or verifier backend) and emit one JSON
report. Here the records-only composition is a stand-in over the KI-04 reference model, so no
AWS, session or preflight runs for real; the create-once and read-back semantics are the
adapter's own, proven over the model.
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


LONG_REF = 'alric-corp/alric-containers-image-base-v2@r42346308351-a1'


def approve_argv(release=LONG_REF, approver='TomasAlric:12345', approved_at='2026-11-07T06:17:03+00:00',
                 go=GO_DIGEST, go_dev=DEV_DIGEST):
    """A full approve argv with the two expected member digests (mechanism A binds them)."""
    return ['approve', '--config', 'c.toml', '--env', 'DEV', '--release', release,
            '--approver', approver, '--approved-at', approved_at,
            '--go-digest', go, '--go-dev-digest', go_dev]


class ApproveTests(unittest.TestCase):
    def registered(self):
        adapter = S3ReleaseRecords(ModelTransport(FakeBucket(page_size=1)), Environment.DEV)
        adapter.create_release(release(), RECORD['provenance'])
        return adapter

    def test_approve_binds_the_release_digests_and_reads_back(self):
        adapter = self.registered()
        code, report, _ = run(approve_argv(), stand_in(adapter))
        self.assertEqual(code, 0)
        self.assertEqual(report['write']['outcome'], 'CREATED')
        rb = report['write']['read_back']
        self.assertEqual(rb['approver'], 'TomasAlric:12345')
        self.assertEqual(rb['release_id'], 'r42346308351-a1')
        self.assertEqual(rb['digests'], {'go1-26': GO_DIGEST, 'go1-26-dev': DEV_DIGEST})
        # The binding evidence: the SHA-256 of the re-read Release bytes is reported (CL-12 schema
        # unchanged), equal to the hash of the canonical Release document.
        from distroless_factory.adapters.release_codec import encode_release
        expected = __import__('hashlib').sha256(encode_release(release(), RECORD['provenance'])).hexdigest()
        self.assertEqual(rb['release_sha256'], expected)
        self.assertEqual(adapter.approval(REF, Environment.DEV).release, REF)

    def test_approve_resolves_a_short_release_via_the_accepted_producer(self):
        adapter = self.registered()
        code, report, _ = run(approve_argv(release='r42346308351-a1'), stand_in(adapter))
        self.assertEqual((code, report['write']['outcome']), (0, 'CREATED'))

    def test_approve_of_an_unregistered_release_is_refused(self):
        adapter = self.registered()
        code, report, _ = run(approve_argv(release='alric-corp/alric-containers-image-base-v2@r9999-a1'),
                              stand_in(adapter))
        self.assertEqual(code, 2)
        self.assertIn('no Release is registered', report['write']['detail'])

    def test_approve_of_another_actor_for_the_same_release_is_refused(self):
        adapter = self.registered()
        run(approve_argv(approver='TomasAlric:12345'), stand_in(adapter))
        code, report, _ = run(approve_argv(approver='Mallory:999'), stand_in(adapter))
        self.assertEqual(code, 3)  # RecordConflict on a different approver
        self.assertIn('RecordConflict', report['write']['detail'])

    def test_a_divergent_member_digest_is_refused_before_any_write(self):
        adapter = self.registered()
        code, report, _ = run(approve_argv(go='sha256:' + '1' * 64), stand_in(adapter))
        self.assertEqual(code, 2)
        self.assertIn('differs from the one given', report['write']['detail'])
        self.assertIsNone(adapter.approval(REF, Environment.DEV))  # nothing written

    def test_a_malformed_digest_is_refused_by_argparse(self):
        with self.assertRaises(SystemExit) as caught:
            with redirect_stderr(io.StringIO()):
                main(approve_argv(go='not-a-digest'), make_records=stand_in(self.registered()))
        self.assertEqual(caught.exception.code, 2)

    def test_a_naive_approved_at_is_refused_by_argparse(self):
        with self.assertRaises(SystemExit) as caught:
            with redirect_stderr(io.StringIO()):
                main(approve_argv(approved_at='2026-11-07T06:00:00'), make_records=stand_in(self.registered()))
        self.assertEqual(caught.exception.code, 2)

    def test_approve_refuses_a_registered_release_that_is_not_the_go1_26_unit(self):
        # A release of a different unit (python3-14) registered under the same ref: the approval
        # refuses because the unit is not go1-26.
        from distroless_factory.adapters.release_codec import encode_release as enc
        py = Release(REF, 'a' * 40, (ImageCandidate('python3-14', 'sha256:' + '1' * 64, BuildTag(STAMP, RID)),
                                     ImageCandidate('python3-14-dev', 'sha256:' + '2' * 64, BuildTag(STAMP, RID))))
        bucket = FakeBucket(page_size=1)
        bucket.put_object('v2/DEV/releases/1424800881-178685987/r42346308351-a1.json', enc(py, RECORD['provenance']))
        adapter = S3ReleaseRecords(ModelTransport(bucket), Environment.DEV)
        code, report, _ = run(approve_argv(), stand_in(adapter))
        self.assertEqual(code, 2)
        self.assertIn('not the go1-26 unit', report['write']['detail'])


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


if __name__ == '__main__':
    unittest.main()
