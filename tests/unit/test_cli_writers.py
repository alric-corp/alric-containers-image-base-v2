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


# --- approve for any unit of the catalog (#129) ---------------------------------------------------
# The catalog is the real one, because Release.units reads it directly, and nothing below says how
# many units or members it has: every case is derived from canonical_units(), so the tests follow a
# catalog change (the -dev companion of the Python units, for one).

import hashlib  # noqa: E402
from types import SimpleNamespace  # noqa: E402

from distroless_factory.adapters.release_codec import ReleaseRecord  # noqa: E402
from distroless_factory.catalog.model import SelectionError  # noqa: E402
from distroless_factory.catalog.units import canonical_units, catalog_artifacts, validate_selection  # noqa: E402

RELEASE_KEY = 'v2/DEV/releases/1424800881-178685987/r42346308351-a1.json'
OTHER_RID = ReleaseId.parse('r42346308352-a1')
OTHER_REF = ReleaseRef(PRODUCER, OTHER_RID)
OUTSIDE = 'ruby3-4'                      # an artifact name the catalog does not have
GO_UNIT = next(unit for unit in canonical_units() if unit.unit_id == 'go1-26')
PAIR = next(unit for unit in canonical_units() if len(unit.members) == 2 and unit != GO_UNIT)
OTHER = next(unit for unit in canonical_units() if unit not in (GO_UNIT, PAIR))


def member_argv(pairs, release=LONG_REF, approver='TomasAlric:12345', approved_at='2026-11-07T06:17:03+00:00'):
    """An approve argv in the --member-digest form: one flag per (name, digest), in the order given."""
    argv = ['approve', '--config', 'c.toml', '--env', 'DEV', '--release', release,
            '--approver', approver, '--approved-at', approved_at]
    for name, value in pairs:
        argv += ['--member-digest', f'{name}={value}']
    return argv


def digest(number):
    return 'sha256:' + format(number, '064x')


def provenance(ref):
    build = ref.release_id.build
    return {**RECORD['provenance'], 'source_run': str(build.run), 'source_attempt': str(build.attempt)}


def unit_release(unit, ref=REF, first=1):
    """A Release of one catalog unit, every member with a digest of its own, numbered from ``first``."""
    tag = BuildTag(STAMP, ref.release_id)
    return Release(ref, 'a' * 40, tuple(ImageCandidate(name, digest(first + index), tag)
                                        for index, name in enumerate(unit.members)))


def pairs_of(item):
    return [(image.artifact, image.digest) for image in item.images]


def registered(*releases):
    """The real adapter over a model bucket, with ``releases`` registered through it."""
    bucket = FakeBucket(page_size=1)
    adapter = S3ReleaseRecords(ModelTransport(bucket), Environment.DEV)
    for item in releases:
        adapter.create_release(item, provenance(item.ref))
    return adapter, bucket


def raw_release(artifacts, unit_id):
    """Canonical bytes of a release record written by hand: shapes encode_release refuses to produce."""
    value = json.loads(encode_release(release(), RECORD['provenance']))
    tag = value['images'][0]['build_tag']
    value['images'] = [{'artifact': name, 'build_tag': tag, 'digest': digest(index + 1)}
                       for index, name in enumerate(artifacts)]
    value['unit'] = unit_id
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode('ascii')


def usage_error(case, argv, message):
    """``argv`` is an argparse usage error that says ``message``: exit 2, nothing composed or written."""
    adapter, bucket = registered(release())
    make_records, err = stand_in(adapter), io.StringIO()
    with case.assertRaises(SystemExit) as caught:
        with redirect_stderr(err):
            main(argv, make_records=make_records, wall_clock=wall_clock())
    case.assertEqual(caught.exception.code, 2)
    case.assertIn(message, err.getvalue())
    case.assertEqual(make_records.calls, [])
    case.assertEqual([key for key in bucket.versions if '/approvals/' in key], [])


class ApproveAnyUnitTests(unittest.TestCase):
    def refused(self, argv, adapter, text, *refs):
        """``argv`` exits 2 with ``text`` in the detail and no approval written for any of ``refs``."""
        code, report, _ = run(argv, stand_in(adapter))
        self.assertEqual(code, 2)
        self.assertEqual(report['outcome'], 'INVALID_INVOCATION')
        self.assertIn(text, report['write']['detail'])
        self.assertIsNone(report['write']['outcome'])
        self.assertIsNone(report['write']['read_back'])
        for ref in refs or (REF,):
            self.assertIsNone(adapter.approval(ref, Environment.DEV))
        return report

    def test_every_unit_of_the_catalog_is_approved_with_one_digest_per_member(self):
        for unit in canonical_units():
            with self.subTest(unit=unit.unit_id):
                item = unit_release(unit)
                adapter, _ = registered(item)
                code, report, _ = run(member_argv(pairs_of(item)), stand_in(adapter))
                self.assertEqual((code, report['write']['outcome']), (0, 'CREATED'))
                read_back = report['write']['read_back']
                # Every member of the unit, in catalog order, and no key the report did not have.
                self.assertEqual(list(read_back['digests'].items()), pairs_of(item))
                self.assertEqual(list(read_back['digests']), list(unit.members))
                self.assertEqual(sorted(read_back),
                                 ['approved_at', 'approver', 'digests', 'release_id', 'release_sha256'])
                self.assertEqual(read_back['release_sha256'],
                                 hashlib.sha256(encode_release(item, provenance(REF))).hexdigest())
                record = adapter.approval_record(REF, Environment.DEV)
                self.assertEqual((record.approval.release, record.approver), (REF, 'TomasAlric:12345'))

    def test_a_wrong_digest_of_any_member_of_any_unit_is_refused_before_any_write(self):
        for unit in canonical_units():
            for wrong in unit.members:
                with self.subTest(unit=unit.unit_id, member=wrong):
                    item = unit_release(unit)
                    adapter, _ = registered(item)
                    pairs = [(name, digest(99) if name == wrong else value) for name, value in pairs_of(item)]
                    self.refused(member_argv(pairs), adapter,
                                 f'the registered digest of {wrong} differs from the one given')

    def test_the_units_approved_are_the_units_of_the_catalog_and_their_count_is_its_own(self):
        approved, members = [], []
        for unit in canonical_units():
            item = unit_release(unit)
            code, report, _ = run(member_argv(pairs_of(item)), stand_in(registered(item)[0]))
            if code == 0:
                approved.append(unit.unit_id)
                members.extend(report['write']['read_back']['digests'])
        # No number is written here: the count and the names are the ones the catalog has today.
        self.assertTrue(approved)
        self.assertEqual(len(approved), len(canonical_units()))
        self.assertEqual(approved, [unit.unit_id for unit in canonical_units()])
        self.assertEqual(members, list(catalog_artifacts()))

    def test_the_order_of_the_member_digests_does_not_matter(self):
        item = unit_release(PAIR)
        adapter, _ = registered(item)
        code, report, _ = run(member_argv(list(reversed(pairs_of(item)))), stand_in(adapter))
        self.assertEqual((code, report['write']['outcome']), (0, 'CREATED'))
        self.assertEqual(list(report['write']['read_back']['digests'].items()), pairs_of(item))

    def test_a_member_without_a_digest_is_refused_before_any_write(self):
        item = unit_release(PAIR)
        for absent in PAIR.members:
            with self.subTest(absent=absent):
                adapter, _ = registered(item)
                pairs = [pair for pair in pairs_of(item) if pair[0] != absent]
                report = self.refused(member_argv(pairs), adapter, f"digest missing for ['{absent}']")
                self.assertIn('not a member: []', report['write']['detail'])

    def test_a_name_that_is_not_a_member_of_the_unit_is_refused_before_any_write(self):
        self.assertNotIn(OUTSIDE, catalog_artifacts())
        item = unit_release(PAIR)
        for extra in (OTHER.runtime, OUTSIDE):
            with self.subTest(extra=extra, digests='all the members and one more'):
                adapter, _ = registered(item)
                report = self.refused(member_argv(pairs_of(item) + [(extra, digest(50))]), adapter,
                                      f"not a member: ['{extra}']")
                self.assertIn('digest missing for []', report['write']['detail'])
            with self.subTest(extra=extra, digests='one member replaced by the other name'):
                adapter, _ = registered(item)
                pairs = [(extra, pairs_of(item)[0][1])] + pairs_of(item)[1:]
                report = self.refused(member_argv(pairs), adapter, f"not a member: ['{extra}']")
                self.assertIn(f"digest missing for ['{PAIR.members[0]}']", report['write']['detail'])

    def test_a_member_named_twice_is_a_usage_error(self):
        first, second = pairs_of(release())
        for repeated in ((first, first, second),                       # the same digest twice
                         (first, (first[0], digest(99)), second),      # the right one, then another
                         ((first[0], digest(99)), first, second)):     # another, then the right one
            with self.subTest(repeated=repeated):
                usage_error(self, member_argv(repeated), f'--member-digest names {first[0]} more than once')

    def test_the_digests_of_two_members_swapped_are_refused_before_any_write(self):
        item = unit_release(PAIR)
        adapter, _ = registered(item)
        (first, one), (second, other) = pairs_of(item)
        self.refused(member_argv([(first, other), (second, one)]), adapter,
                     f'the registered digest of {first}, {second} differs from the one given')

    def test_the_digests_of_another_release_are_refused_before_any_write(self):
        ours, theirs = unit_release(PAIR), unit_release(PAIR, OTHER_REF, first=11)
        adapter, _ = registered(ours, theirs)
        named = ', '.join(PAIR.members)
        self.refused(member_argv(pairs_of(theirs)), adapter,
                     f'the registered digest of {named} differs from the one given', REF, OTHER_REF)
        self.refused(member_argv(pairs_of(ours), release=str(OTHER_REF)), adapter,
                     f'the registered digest of {named} differs from the one given', REF, OTHER_REF)

    def test_a_release_that_is_not_registered_is_refused(self):
        item = unit_release(PAIR)
        adapter, _ = registered(item)
        self.refused(member_argv(pairs_of(item), release=str(OTHER_REF)), adapter,
                     'no Release is registered for this identifier', REF, OTHER_REF)
        # The identifier of another producer: no accepted producer answers for it.
        self.refused(member_argv(pairs_of(item), release='another-owner/another-repository@r42346308351-a1'),
                     adapter, '0 accepted producer(s) match, exactly one is needed')
        # The same release id registered by another producer only: for the accepted one it is absent.
        theirs = unit_release(PAIR, ReleaseRef(ProducerIdentity('another-owner/another-repository', 7, 9), RID))
        adapter, bucket = registered(theirs)
        self.refused(member_argv(pairs_of(theirs)), adapter, 'no Release is registered for this identifier')
        self.assertEqual([key for key in bucket.versions if '/approvals/' in key], [])

    def test_a_stored_release_that_is_not_one_catalog_unit_is_refused_by_the_adapter(self):
        # These shapes cannot be registered: ImageCandidate, Release and the record codec refuse
        # them. Put in the bucket by hand, they are an integrity error of the adapter's read
        # (exit 3), before approve has a Release to check, and nothing is written.
        first, second = canonical_units()[:2]
        shapes = {'an artifact outside the catalog': ((OUTSIDE,), OUTSIDE, 'is not a catalog artifact'),
                  'an incomplete unit': ((PAIR.runtime,), PAIR.unit_id, 'requires missing artifacts'),
                  'two units': (first.members + second.members, first.unit_id, 'the single canonical unit')}
        for name, (artifacts, unit_id, reason) in shapes.items():
            with self.subTest(shape=name):
                bucket = FakeBucket(page_size=1)
                bucket.put_object(RELEASE_KEY, raw_release(artifacts, unit_id))
                adapter = S3ReleaseRecords(ModelTransport(bucket), Environment.DEV)
                pairs = [(artifact, digest(index + 1)) for index, artifact in enumerate(artifacts)]
                code, report, _ = run(member_argv(pairs), stand_in(adapter))
                self.assertEqual((code, report['outcome']), (3, 'NOT_CONCLUDED'))
                self.assertIn('RecordIntegrityError', report['write']['detail'])
                self.assertIn(reason, report['write']['detail'])
                self.assertIsNone(report['write']['outcome'])
                self.assertEqual([key for key in bucket.versions if '/approvals/' in key], [])

    def test_a_malformed_member_digest_is_a_usage_error(self):
        name, good = pairs_of(release())[0]
        digest_rule, pair_rule = 'must be sha256:<64 lowercase hex>', 'must be NAME=sha256:<64 lowercase hex>'
        for text, message in ((f'{name}=not-a-digest', digest_rule), (f'{name}=sha256:' + 'F' * 64, digest_rule),
                              (f'{name}=sha256:' + 'f' * 63, digest_rule), (f'{name}=', digest_rule),
                              (f'{name}={good}=', digest_rule), (f'{name}={good} ', digest_rule),
                              (f'={good}', pair_rule), (name, pair_rule), (good, pair_rule), ('', pair_rule)):
            with self.subTest(text=text):
                argv = member_argv(pairs_of(release())[1:]) + ['--member-digest', text]
                usage_error(self, argv, f'argument --member-digest: {text!r} {message}'
                            if message is pair_rule else message)

    def test_the_two_forms_of_approve_are_never_mixed_nor_both_absent(self):
        base = approve_argv()[:-4]                      # the argv without any digest
        go, go_dev = approve_argv()[-4:-2], approve_argv()[-2:]
        member = ['--member-digest', f'go1-26={GO_DIGEST}']
        required = 'one --member-digest NAME=SHA256 per member of the unit is required'
        together = '--go-digest and --go-dev-digest are given together or not at all'
        mixed = '--member-digest is not combined with --go-digest or --go-dev-digest'
        for name, argv, message in (('no digest at all', base, required),
                                    ('only --go-digest', base + go, together),
                                    ('only --go-dev-digest', base + go_dev, together),
                                    ('the two aliases and a member digest', base + go + go_dev + member, mixed),
                                    ('one alias and a member digest', base + go + member, mixed),
                                    ('a member digest and the other alias', base + member + go_dev, mixed)):
            with self.subTest(form=name):
                usage_error(self, argv, message)

    def test_the_aliases_refuse_every_other_unit_with_the_text_of_before(self):
        for unit in canonical_units():
            if unit == GO_UNIT:
                continue
            with self.subTest(unit=unit.unit_id):
                adapter, _ = registered(unit_release(unit))
                report = self.refused(approve_argv(), adapter, 'not the go1-26 unit')
                self.assertEqual(report['write']['detail'], f'RELEASE: --release {LONG_REF}: the registered '
                                 f"unit is ['{unit.unit_id}'], not the go1-26 unit")

    def test_the_aliases_and_the_member_digests_of_go1_26_are_equivalent(self):
        approval_key = RELEASE_KEY.replace('/releases/', '/approvals/')
        wrong = 'sha256:' + '1' * 64
        for name, go, go_dev in (('the digests registered', GO_DIGEST, DEV_DIGEST),
                                 ('the first digest wrong', wrong, DEV_DIGEST),
                                 ('the second digest wrong', GO_DIGEST, wrong),
                                 ('the two digests swapped', DEV_DIGEST, GO_DIGEST)):
            with self.subTest(case=name):
                results = []
                for argv in (approve_argv(go=go, go_dev=go_dev),
                             member_argv(list(zip(GO_UNIT.members, (go, go_dev))))):
                    adapter, bucket = registered(release())
                    code, report, err = run(argv, stand_in(adapter))
                    stored = (bucket.get_object(approval_key).body
                              if adapter.approval(REF, Environment.DEV) is not None else None)
                    results.append((code, report, err, stored))
                self.assertEqual(results[0], results[1])
                self.assertEqual(results[0][0], 0 if (go, go_dev) == (GO_DIGEST, DEV_DIGEST) else 2)
                self.assertEqual(results[0][3] is not None, results[0][0] == 0)


class ReleaseStandIn:
    """What approve reads of a Release, in shapes the pure Release refuses to be built with."""

    def __init__(self, units, artifacts):
        self.ref, self._units = REF, units
        self.images = tuple(SimpleNamespace(artifact=name, digest=digest(index + 1))
                            for index, name in enumerate(artifacts))

    @property
    def units(self):
        if isinstance(self._units, Exception):
            raise self._units
        return self._units


class RecordsStandIn:
    """A records port that answers one prepared release record and keeps every approval written.

    The real adapter refuses, when it reads, a stored release that is not one complete catalog
    unit. The guards approve keeps for a port without that rule are exercised through this one.
    """

    def __init__(self, record):
        self.record, self.written = record, []

    def release_record(self, ref):
        return self.record

    def create_approval(self, approval, approver):
        self.written.append((approval, approver))
        raise AssertionError('approve wrote an approval it had to refuse')


def selection_refusal(names):
    try:
        validate_selection(names)
    except SelectionError as refused:
        return refused
    raise AssertionError(f'{names} is a valid selection')


class ApproveGuardsBeyondTheCodecTests(unittest.TestCase):
    def refused(self, argv, record, text):
        port = RecordsStandIn(record)
        code, report, _ = run(argv, stand_in(port))
        self.assertEqual((code, report['outcome']), (2, 'INVALID_INVOCATION'))
        self.assertIn(text, report['write']['detail'])
        self.assertTrue(report['write']['detail'].startswith(f'RELEASE: --release {LONG_REF}: '))
        self.assertEqual(port.written, [])
        return report

    def two_units(self):
        tag = BuildTag(STAMP, RID)
        units = sorted((GO_UNIT, PAIR), key=canonical_units().index)
        item = Release(REF, 'a' * 40, tuple(ImageCandidate(name, digest(index + 1), tag) for index, name
                                            in enumerate(member for unit in units for member in unit.members)))
        return ReleaseRecord(item, provenance(REF)), [unit.unit_id for unit in units]

    def test_a_release_of_two_units_is_refused_whatever_the_digests_given(self):
        # The id of this test is kept; what it holds changed with the F-1 (#117): "whatever the digests"
        # is now whatever digests of one unit alone. CL-12 recorte DEV §4.4: an approval needs one digest
        # per member of every unit. The digests of one unit alone are refused, with the members
        # missing named; every member given is accepted (tests/unit/test_cli_writers_multiunidade.py).
        record, units = self.two_units()
        every = pairs_of(record.release)
        expected = ' and '.join(name for name, _ in every)
        for name, pairs, missing in (('the members of the first unit', every[:2], every[2:]),
                                     ('the members of the second unit', every[2:], every[:2])):
            with self.subTest(digests=name):
                self.refused(member_argv(pairs), record,
                             f'the units {", ".join(units)} have the members {expected}; digest missing for '
                             f'{[member for member, _ in missing]}, not a member: []')

    def test_the_aliases_refuse_a_release_of_two_units_with_the_text_of_before(self):
        record, units = self.two_units()
        go = dict(pairs_of(record.release))
        self.refused(approve_argv(go=go['go1-26'], go_dev=go['go1-26-dev']), record,
                     f'the registered unit is {units}, not the go1-26 unit')

    def test_a_release_whose_units_the_catalog_refuses_is_an_invalid_invocation(self):
        for names in ([OUTSIDE], [PAIR.runtime]):
            with self.subTest(names=names):
                refusal = selection_refusal(names)
                record = SimpleNamespace(release=ReleaseStandIn(refusal, names), provenance=provenance(REF))
                report = self.refused(member_argv([(name, digest(1)) for name in names]), record,
                                      'the registered release is not made of catalog units')
                self.assertIn(str(refusal), report['write']['detail'])

    def test_a_unit_the_catalog_does_not_have_is_refused(self):
        record = SimpleNamespace(release=ReleaseStandIn([OUTSIDE], [OUTSIDE]), provenance=provenance(REF))
        self.refused(member_argv([(OUTSIDE, digest(1))]), record,
                     f'the registered unit {OUTSIDE} is not in the catalog')

    def test_registered_members_that_are_not_the_ones_of_the_catalog_are_refused(self):
        for name, artifacts in (('a member less', PAIR.members[:1]), ('a member more', PAIR.members + (OUTSIDE,)),
                                ('the members in another order', PAIR.members[::-1])):
            with self.subTest(members=name):
                record = SimpleNamespace(release=ReleaseStandIn([PAIR.unit_id], artifacts),
                                         provenance=provenance(REF))
                self.refused(member_argv([(artifact, digest(index + 1)) for index, artifact in enumerate(artifacts)]),
                             record, f'the members are {list(artifacts)}, not {" and ".join(PAIR.members)}')


if __name__ == '__main__':
    unittest.main()
