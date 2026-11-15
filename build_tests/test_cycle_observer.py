"""Cycle observer (#179): limits, parsing and read classes over the project's offline models.

Every identity, record, run, digest and policy below is SYNTHETIC. The arrangement writes to the
in-memory models before the observer reads them. No AWS, GitHub, hosted run, signature or real
permission is proven here; the real readings are evidence of their own, outside this suite.
"""
import ast
from datetime import datetime, timezone
import importlib.util
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock

from distroless_factory.adapters.health_actions import Response
from distroless_factory.adapters.release_codec import encode_approval, encode_release
from distroless_factory.adapters.receipt_codec import encode_evidence, encode_receipt
from distroless_factory.adapters.s3_receipts import ResponseLost, StorageError
from distroless_factory.adapters.state_codec import encode_state
from distroless_factory.composition import (
    EnvironmentConfiguration, RecordsConfiguration, RegistryConfiguration,
)
from distroless_factory.lifecycle.identity import BuildTag, OperationId, ProducerIdentity, ReleaseId, ReleaseRef, UnitId
from distroless_factory.lifecycle.model import (
    Approval, ArtifactState, DerivedEvidence, Environment, EvidenceKind, ImageCandidate, Release,
    TerminalReceipt, TerminalStatus,
)
from tests.reference_ecr.model import FakeWorld, Hypotheses
from tests.reference_s3.model import FakeBucket
from tests.unit.adapters.ecr_model_transport import EcrModelTransport, Publisher
from tests.unit.adapters.model_transport import ModelTransport

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / 'pipeline/scripts/cycle_observer.py'
SPEC = importlib.util.spec_from_file_location('cycle_observer', SCRIPT)
observer = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(observer)
reader = observer.reader

ACCOUNT, REGION = '111122223333', 'us-east-1'
ROLE, BUCKET = 'synthetic-cycle-role', 'synthetic-cycle-records'
PRODUCER = ProducerIdentity(observer.REPOSITORY, 42, 7)
RID = ReleaseId.parse('r100-a2')
REF = ReleaseRef(PRODUCER, RID)
OP = OperationId.parse('op-promote-r500-a1')
SOURCE_SHA, OPERATION_SHA, READ_SHA = 'a' * 40, 'b' * 40, 'c' * 40
NOW = datetime(2026, 11, 15, 15, 0, tzinfo=timezone.utc)
CREATED = '2026-11-15T12:00:00Z'
CONFIG = EnvironmentConfiguration(Environment.DEV, ACCOUNT, REGION, 'synthetic',
                                  f'arn:aws:iam::{ACCOUNT}:role/{ROLE}', 'policies', 'system', None,
                                  'synthetic-cycle-window', RecordsConfiguration(BUCKET, '', ()),
                                  RegistryConfiguration('image-base-'))
ROLE_CALLER = dict(Account=ACCOUNT, Arn=f'arn:aws:sts::{ACCOUNT}:assumed-role/{ROLE}/synthetic-session',
                   UserId='synthetic')
USER_CALLER = dict(Account=ACCOUNT, Arn=f'arn:aws:iam::{ACCOUNT}:user/synthetic-operator', UserId='synthetic')
BASE = f'/repos/{observer.REPOSITORY}/actions'


def run_document(run, attempt, step, sha, title, conclusion='success', **changes):
    document = dict(id=run, run_attempt=attempt, path=observer.WORKFLOWS[step], head_sha=sha, display_title=title,
                    event='workflow_dispatch', status='completed', conclusion=conclusion, head_branch='develop',
                    created_at=CREATED, run_started_at=CREATED, updated_at=CREATED,
                    repository=dict(full_name=observer.REPOSITORY, id=42, owner=dict(id=7)))
    document.update(changes)
    return document


class FakeActions:
    """The Actions read endpoints over in-memory runs, paged with a ``link`` header (D05)."""

    def __init__(self, page_size=100):
        self.page_size, self.runs, self.jobs, self.artifacts = page_size, [], [], []
        self.calls, self.status, self.headers = [], {}, {}

    def __call__(self, path):
        self.calls.append(path)
        route, _, query = path.partition('?')
        for prefix, status in self.status.items():
            if route.startswith(prefix):
                return Response(status, {}, b'')
        page = int(dict(pair.split('=') for pair in query.split('&'))['page']) if query else 1
        tail = route[len(BASE):]
        if tail.endswith('/jobs'):
            return self.page(path, 'jobs', self.jobs, page)
        if tail.endswith('/artifacts'):
            return self.page(path, 'artifacts', self.artifacts, page)
        if tail.startswith('/workflows/'):
            name = tail.split('/')[2]
            return self.page(path, 'workflow_runs', [run for run in self.runs if run['path'].endswith('/' + name)], page)
        parts = tail.split('/')   # /runs/<id>[/attempts/<n>]
        found = [run for run in self.runs if run['id'] == int(parts[2])
                 and (len(parts) == 3 or run['run_attempt'] == int(parts[4]))]
        if not found:
            return Response(404, {}, b'')
        return Response(200, {}, json.dumps(max(found, key=lambda run: run['run_attempt'])).encode())

    def page(self, path, field, items, number):
        start = (number - 1) * self.page_size
        headers = dict(self.headers)
        if start + self.page_size < len(items) and 'link' not in headers:
            following = path.replace(f'page={number}', f'page={number + 1}')
            headers['link'] = f'<https://api.github.com{following}>; rel="next"'
        body = {'total_count': len(items), field: items[start:start + self.page_size]}
        return Response(200, headers, json.dumps(body).encode())


def fixture(names=('go1-26', 'python3-14'), *, registered=True, approved=True, promoted=True, page_size=100):
    units = tuple(UnitId.parse(name) for name in names)
    request = SimpleNamespace(release_id=RID, source_sha=SOURCE_SHA, units=units, observer_run='r900-a1',
                              observer_sha=READ_SHA)
    bucket, world = FakeBucket(page_size=1), FakeWorld(Hypotheses(accepted_media_types_include_indexes=True))
    publisher, images = Publisher(world, ACCOUNT, REGION), []
    for unit in units:
        for artifact in unit.unit.members:
            repository = 'image-base-' + artifact
            publisher.repository(repository)
            text, digest = publisher.index(repository, 'synthetic-cycle:' + artifact)
            if promoted:
                publisher.point(repository, 'stable', text)
            images.append(ImageCandidate(artifact, digest, BuildTag('151126-1200', RID)))
    release = Release(REF, SOURCE_SHA, tuple(images))
    actions = FakeActions(page_size)
    actions.runs.append(run_document(100, 2, 'build', SOURCE_SHA, 'build-scan-publish DEV synthetic'))
    actions.jobs += [dict(name=name, status='completed', conclusion='success', started_at=CREATED,
                          completed_at=CREATED) for name in observer.BUILD_JOBS]
    actions.artifacts.append(dict(name='publish-evidence-2', size_in_bytes=10, digest='sha256:' + 'd' * 64,
                                  expired=False, created_at=CREATED))
    for unit in units:
        actions.runs.append(run_document(200 + unit.position, 1, 'sign', SOURCE_SHA, f'sign DEV {unit} build 100'))
    if registered:
        provenance = dict(source_run='100', source_attempt='2', build_evidence='synthetic:build',
                          scan_evidence='synthetic:scan')
        if len(units) == 1:
            provenance['signature'] = 'synthetic:not-a-real-signature'
        else:
            provenance['signatures'] = {str(unit): 'synthetic:not-a-real-signature' for unit in units}
        bucket.put_object('v2/DEV/releases/42-7/r100-a2.json', encode_release(release, provenance), if_none_match=True)
        actions.runs.append(run_document(300, 1, 'register', OPERATION_SHA, 'register DEV Release r100-a2', 'failure'))
        actions.runs.append(run_document(301, 1, 'register', OPERATION_SHA, 'register DEV Release r100-a2'))
    if registered and approved:
        bucket.put_object('v2/DEV/approvals/42-7/r100-a2.json',
                          encode_approval(Approval(REF, Environment.DEV, NOW), 'synthetic:owner'), if_none_match=True)
        actions.runs.append(run_document(400, 1, 'approve', OPERATION_SHA, 'approve DEV Release r100-a2'))
    if registered and approved and promoted:
        actions.runs.append(run_document(500, 1, 'promote', OPERATION_SHA, 'promote DEV r100-a2 window synthetic'))
        actions.runs.append(run_document(600, 1, 'independent_read', READ_SHA, 'independent DEV release r100-a2'))
        for unit in units:
            digests = tuple((image.artifact, image.digest) for image in images if image.artifact in unit.unit.members)
            receipt = TerminalReceipt(unit, OP, Environment.DEV, REF, TerminalStatus.PROMOTED, NOW, digests)
            event = DerivedEvidence(EvidenceKind.COMPLETED, unit, OP, Environment.DEV, REF, NOW)
            bucket.put_object(f'v2/DEV/receipts/{unit}/{OP}.json', encode_receipt(receipt), if_none_match=True)
            bucket.put_object(f'v2/DEV/evidence/{unit}/{OP}/COMPLETED.json', encode_evidence(event), if_none_match=True)
            for artifact, digest in digests:
                bucket.put_object(f'v2/DEV/state/{artifact}.json',
                                  encode_state(ArtifactState(Environment.DEV, artifact, REF, digest)))
    s3, ecr = Mock(wraps=ModelTransport(bucket)), Mock(wraps=EcrModelTransport(world.client(ACCOUNT, REGION)))
    s3.region = ecr.region = REGION   # Mock wraps does not forward non-callable attributes
    return SimpleNamespace(request=request, bucket=bucket, release=release, images=images, actions=actions,
                           s3=s3, ecr=ecr, identity=Mock(return_value=dict(ROLE_CALLER)))


def run(f, binding=None, **kwargs):
    return observer.observe(f.request, CONFIG, PRODUCER, binding=binding or observer.ROLE, identity=f.identity,
                            s3=f.s3, ecr=f.ecr, github=f.actions, **kwargs)


def classes(report, service=None, operation=None):
    return [row['result'] for row in report['reads']
            if (service is None or row['service'] == service) and (operation is None or row['operation'] == operation)]


def step(report, name, unit=0):
    return report['units'][unit]['steps'][name]


class CompleteCycleTests(unittest.TestCase):
    def test_finished_cycle_gives_every_step_its_runs_records_digests_and_sha_roles(self):
        f = fixture()
        report = run(f)
        self.assertEqual((report['exit_code'], report['complete'], report['consistent']), (0, True, True),
                         json.dumps(report, indent=1))
        self.assertEqual(set(classes(report)), {reader.FOUND})
        self.assertEqual({row['service'] for row in report['reads']}, {'sts', 'github', 's3', 'ecr'})
        self.assertEqual([unit['unit'] for unit in report['units']], ['go1-26', 'python3-14'])
        for position, unit in enumerate(report['units']):
            self.assertEqual(tuple(unit['steps']), observer.STEPS)
            self.assertEqual([run_['run'] for run_ in step(report, 'build', position)['runs']], [100])
            self.assertEqual(step(report, 'build', position)['runs'][0]['linked_by'], ['RUN_ID'])
            self.assertEqual(step(report, 'scan', position)['job']['conclusion'], 'success')
            self.assertEqual(step(report, 'publish', position)['job']['name'], 'Publish the unit by digest to DEV ECR')
            for artifact, image in step(report, 'publish', position)['images'].items():
                self.assertEqual(image['digest'], {i.artifact: i.digest for i in f.images}[artifact])
                self.assertEqual(image['digest_origin'], 'RELEASE_RECORD')
                self.assertEqual(set(image['platforms']), reader.PLATFORMS)
                self.assertEqual(set(image['manifests'].values()), {reader.FOUND})
            promote = step(report, 'promote', position)
            self.assertEqual([r['op_id'] for r in promote['receipts']], [str(OP)])
            self.assertEqual(promote['runs'][0]['linked_by'], ['RUN_NAME_LABEL', 'RECEIPT_OP_ID'])
            self.assertTrue(all(state['current_is_release'] for state in promote['states'].values()))
            self.assertTrue(all(stable['is_release_digest'] for stable in promote['stable'].values()))
        self.assertEqual(report['sha_roles'], dict(
            source=dict(expected=SOURCE_SHA, build_run_head=SOURCE_SHA, release_record=SOURCE_SHA),
            observer=READ_SHA, sign=[SOURCE_SHA], register=[OPERATION_SHA], approve=[OPERATION_SHA],
            promote=[OPERATION_SHA], independent_read=[READ_SHA]))
        self.assertEqual(report['temporal_consistency'], 'SEQUENTIAL_NON_ATOMIC')
        for row in report['reads']:
            self.assertLessEqual(row['started_at'], row['completed_at'])

    def test_every_run_of_a_step_is_reported_the_failed_one_too(self):
        report = run(fixture(('go1-26',)))
        self.assertEqual([(r['run'], r['conclusion']) for r in step(report, 'register')['runs']],
                         [(300, 'failure'), (301, 'success')])

    def test_sign_runs_are_linked_per_unit_by_the_exact_label(self):
        f = fixture(('python3-13',))
        f.actions.runs.append(run_document(250, 1, 'sign', SOURCE_SHA, 'sign DEV python3-13-dev build 100'))
        f.actions.runs.append(run_document(251, 1, 'sign', SOURCE_SHA, 'sign DEV python3-13 build 1000'))
        report = run(f)
        self.assertEqual([r['run'] for r in step(report, 'sign')['runs']], [200 + f.request.units[0].position])

    def test_observation_never_authorizes_and_never_calls_a_writer(self):
        f = fixture()
        report = run(f)
        self.assertIs(report['grants_promotion_authorization'], False)
        self.assertIs(report['signature_verification_performed'], False)
        self.assertIs(report['iam_read_only'], False)
        self.assertFalse([call for call in f.s3.mock_calls if call[0] not in ('get', 'get_version', 'list_versions')])
        self.assertFalse([call for call in f.ecr.mock_calls if call[0] not in ('get_manifest', 'describe_tag')])
        names = {node.attr for node in ast.walk(ast.parse(SCRIPT.read_text(encoding='utf-8')))
                 if isinstance(node, ast.Attribute)}
        self.assertFalse(names & {'put', 'put_if_absent', 'put_image', 'write_stable', 'promote', 'approve',
                                  'register', 'delete_object', 'put_role_policy'})

    def test_every_catalog_unit_is_observed_by_its_own_members(self):
        from distroless_factory.catalog.units import canonical_units
        for unit in canonical_units():
            with self.subTest(unit=unit.unit_id):
                report = run(fixture((unit.unit_id,)))
                self.assertEqual(report['exit_code'], 0)
                self.assertEqual(report['units'][0]['members'], list(unit.members))


class AbsenceTests(unittest.TestCase):
    def test_cycle_in_progress_is_complete_information_with_confirmed_absences(self):
        f = fixture(registered=False, promoted=False)
        report = run(f)
        self.assertEqual((report['exit_code'], report['complete'], report['consistent']), (0, True, True))
        self.assertEqual(step(report, 'register')['record']['read'], reader.ABSENT)
        self.assertEqual(step(report, 'approve')['record']['read'], reader.ABSENT)
        for name in ('register', 'approve', 'promote', 'independent_read'):
            self.assertEqual((step(report, name)['runs_read'], step(report, name)['runs']), (reader.ABSENT, []))
        promote = step(report, 'promote')
        self.assertEqual((promote['history_read'], promote['receipts']), (reader.ABSENT, []))
        self.assertEqual({state['read'] for state in promote['states'].values()}, {reader.ABSENT})
        self.assertEqual({(s['read'], s['digest'], s['is_release_digest']) for s in promote['stable'].values()},
                         {(reader.ABSENT, None, False)})
        described = [row for row in report['reads'] if row['operation'] == 'DescribeImages']
        self.assertEqual({(row['result'], row['reason']) for row in described},
                         {(reader.ABSENT, 'ADAPTER_CONFIRMED_ABSENCE')})

    def test_only_the_absence_the_adapter_concluded_is_reclassified_in_the_journal(self):
        f = fixture(('go1-26',), registered=False, promoted=False)
        f.ecr.describe_tag.side_effect = StorageError(400, 'RepositoryNotFoundException')
        report = run(f)
        self.assertEqual({s['read'] for s in step(report, 'promote')['stable'].values()}, {reader.UNKNOWN})
        self.assertEqual(set(classes(report, 'ecr', 'DescribeImages')), {reader.UNKNOWN})
        self.assertEqual(report['exit_code'], 1)

    def test_without_a_release_record_the_published_digest_is_not_read_never_absent(self):
        f = fixture(registered=False, promoted=False)
        report = run(f)
        for image in step(report, 'publish')['images'].values():
            self.assertEqual((image['read'], image['reason'], image['digest']), ('NOT_READ', 'NO_DIGEST_SOURCE', None))
        self.assertEqual(step(report, 'sign')['signature'], dict(read='NOT_READ', reason='NO_RELEASE_RECORD'))
        self.assertEqual(f.ecr.get_manifest.mock_calls, [])
        self.assertEqual(step(report, 'publish')['evidence_artifacts']['artifacts'][0]['archive_digest'],
                         'sha256:' + 'd' * 64)

    def test_state_of_an_older_release_is_a_fact_not_a_contradiction(self):
        f = fixture(('go1-26',), approved=False, promoted=False)
        other = ReleaseRef(PRODUCER, ReleaseId.parse('r50-a1'))
        f.bucket.put_object('v2/DEV/state/go1-26.json',
                            encode_state(ArtifactState(Environment.DEV, 'go1-26', other, 'sha256:' + 'e' * 64)))
        report = run(f)
        state = step(report, 'promote')['states']['go1-26']
        self.assertEqual((state['current'], state['current_is_release']), ('r50-a1', False))
        self.assertEqual(report['exit_code'], 0)

    def test_a_missing_job_in_a_complete_listing_is_absent_and_an_unread_listing_is_not(self):
        f = fixture(('go1-26',))
        f.actions.jobs = [job for job in f.actions.jobs if job['name'].startswith('Build')]
        self.assertEqual(step(run(f), 'publish')['job'], dict(read=reader.ABSENT))
        f = fixture(('go1-26',))
        f.actions.status[f'{BASE}/runs/100/attempts/2/jobs'] = 500
        report = run(f)
        self.assertEqual(step(report, 'publish')['job'], dict(read=reader.UNKNOWN))
        self.assertEqual(report['exit_code'], 1)


class ClassTests(unittest.TestCase):
    def test_github_statuses_keep_denied_and_indeterminate_apart_and_404_is_never_absence(self):
        for status, expected in ((401, reader.DENIED), (403, reader.DENIED), (404, reader.UNKNOWN),
                                 (429, reader.UNKNOWN), (500, reader.UNKNOWN)):
            with self.subTest(status=status):
                f = fixture(('go1-26',))
                f.actions.status[f'{BASE}/workflows/approve-dev.yml/runs'] = status
                report = run(f)
                approve = step(report, 'approve')
                self.assertEqual((approve['runs_read'], approve['runs']), (expected, []))
                self.assertEqual((report['complete'], report['exit_code']), (False, 1))
                self.assertNotIn(reader.ABSENT, classes(report, 'github'))
                self.assertEqual(approve['record']['read'], reader.FOUND)   # the other sources are still read

    def test_s3_error_pairs_keep_denied_incomplete_and_indeterminate_apart(self):
        # (the class of the fact, by its port; the class of the request, in the journal)
        for error, expected, request in ((StorageError(403, 'AccessDenied'), reader.DENIED, reader.DENIED),
                                         (ResponseLost('synthetic'), reader.UNKNOWN, reader.INCOMPLETE),
                                         (StorageError(500, 'InternalError'), reader.UNKNOWN, reader.UNKNOWN),
                                         (StorageError(404, 'NoSuchBucket'), reader.UNKNOWN, reader.UNKNOWN)):
            with self.subTest(error=type(error).__name__, status=getattr(error, 'status', None)):
                f = fixture(('go1-26',))
                f.s3.get.side_effect = error
                report = run(f)
                self.assertEqual(step(report, 'register')['record'], dict(read=expected))
                current = {row['result'] for row in report['reads'] if row['operation'] == 'GetObject'
                           and 'version_id_sha256' not in row}   # the reads of a current object, the ones failed
                self.assertEqual(current, {request})
                self.assertEqual((report['complete'], report['exit_code']), (False, 1))
                self.assertNotIn(reader.ABSENT, classes(report, 's3'))

    def test_denied_ecr_reading_is_denied_not_absent(self):
        f = fixture(('go1-26',))
        f.ecr.describe_tag.side_effect = StorageError(403, 'AccessDeniedException')
        report = run(f)
        self.assertEqual({s['read'] for s in step(report, 'promote')['stable'].values()}, {reader.DENIED})
        self.assertEqual(report['exit_code'], 1)

    def test_empty_answers_are_incomplete_never_absence(self):
        for source in ('identity', 's3.get', 'ecr.get_manifest'):
            with self.subTest(source=source):
                f = fixture(('go1-26',))
                target = f
                for name in source.split('.'):
                    target = getattr(target, name)
                target.side_effect, target.return_value = None, None
                report = run(f)
                self.assertEqual(report['exit_code'], 1)
                self.assertIn(reader.INCOMPLETE, classes(report))
        f = fixture(('go1-26',))
        f.actions = Mock(return_value=None)
        report = run(f)
        self.assertEqual(set(classes(report, 'github')), {reader.INCOMPLETE})

    def test_a_run_of_another_repository_or_workflow_is_not_a_fact_of_this_cycle(self):
        for change in (dict(path='.github/workflows/promote-dev.yml'),
                       dict(repository=dict(full_name=observer.REPOSITORY, id=43, owner=dict(id=7))),
                       dict(repository=dict(full_name='other/repo', id=42, owner=dict(id=7))),
                       dict(repository=dict(full_name=observer.REPOSITORY, id=42, owner=dict(id=8)))):
            with self.subTest(change=sorted(change)):
                f = fixture(('go1-26',))
                f.actions.runs[0].update(change)
                report = run(f)
                row = next(row for row in report['reads'] if row['operation'] == 'build_attempt')
                self.assertEqual((row['result'], row.get('reason')), (reader.UNKNOWN, 'RECORD_INTEGRITY'))
                self.assertEqual(step(report, 'build')['runs'], [])
                self.assertEqual(report['exit_code'], 1)

    def test_reversed_reading_interval_is_never_a_complete_observation(self):
        f = fixture(('go1-26',))
        moments = iter(['2026-11-15T15:01:00+00:00', '2026-11-15T15:02:00+00:00'])
        report = run(f, clock=lambda: next(moments, '2026-11-15T15:00:00+00:00'))
        self.assertEqual(report['reads'][0]['reason'], 'INVALID_READING_INTERVAL')
        self.assertEqual(report['exit_code'], 1)


class PaginationTests(unittest.TestCase):
    def test_listings_follow_every_page_of_github_and_of_s3(self):
        f = fixture(page_size=1)
        other, older = ReleaseRef(PRODUCER, ReleaseId.parse('r50-a1')), OperationId.parse('op-promote-r60-a1')
        unit = f.request.units[0]
        f.bucket.put_object(f'v2/DEV/receipts/{unit}/{older}.json', encode_receipt(TerminalReceipt(
            unit, older, Environment.DEV, other, TerminalStatus.PROMOTED, NOW,
            tuple((artifact, 'sha256:' + 'e' * 64) for artifact in unit.unit.members))), if_none_match=True)
        report = run(f)
        self.assertEqual([r['op_id'] for r in step(report, 'promote')['receipts']], [str(OP)])   # not r50-a1's
        self.assertEqual(report['exit_code'], 0, json.dumps(report['reads'], indent=1))
        self.assertTrue(any('page=2' in call for call in f.actions.calls))
        self.assertEqual([r['run'] for r in step(report, 'register')['runs']], [300, 301])
        self.assertEqual(len(step(report, 'publish')['evidence_artifacts']['artifacts']), 1)
        self.assertTrue(any(row.get('is_truncated') for row in report['reads']))   # FakeBucket(page_size=1)

    def test_listing_is_filtered_from_the_creation_of_the_build_run(self):
        f = fixture(('go1-26',))
        run(f)
        listed = [call for call in f.actions.calls if '/workflows/' in call]
        self.assertEqual(len(listed), 5)
        self.assertTrue(all(call.endswith('&created=%3E%3D2026-11-15T12%3A00%3A00Z') for call in listed))

    def test_cut_changed_capped_or_malformed_listing_is_incomplete_never_a_shorter_list(self):
        # Each case is arranged so that only its own rule can refuse it (the count of the items read
        # agrees with the last total wherever the case is not the cut one).
        def register_pages(f, answer):
            original = f.actions.page
            f.actions.page = lambda path, field, items, number: answer(original(path, field, items, number), number) \
                if 'release-register' in path else original(path, field, items, number)

        def body(response, **changes):
            return Response(200, response.headers, json.dumps(dict(json.loads(response.body), **changes)).encode())

        def changed(f):   # two pages of one item: the first counts 3, the last counts the 2 that were read
            register_pages(f, lambda response, number: body(response, total_count=3 if number == 1 else 2))

        def cut(f):       # one page, one item, two counted, and no continuation
            register_pages(f, lambda response, number: Response(200, {}, response.body))

        def capped(f):    # a filtered listing over the cap, with every counted item on the page
            register_pages(f, lambda response, number: body(response, total_count=1001, workflow_runs=[
                run_document(1000 + n, 1, 'register', OPERATION_SHA, 'other') for n in range(1001)]))

        def malformed(f):    # every item on one page, and a link header out of the D05 form
            register_pages(f, lambda response, number: Response(200, {'link': 'not a link header'}, response.body))

        def other_page(f):   # every item on one page, and a continuation that asks for another page
            register_pages(f, lambda response, number: Response(
                200, {'link': '<https://api.github.com/x?per_page=100&page=7>; rel="next"'}, response.body))

        def two_next(f):     # every item on one page, and two continuations
            register_pages(f, lambda response, number: Response(200, {'link': ', '.join(
                ['<https://api.github.com/x?per_page=100&page=2>; rel="next"'] * 2)}, response.body))

        for arrange, page_size in ((changed, 1), (cut, 1), (capped, 100), (malformed, 100), (other_page, 100),
                                   (two_next, 100)):
            with self.subTest(case=arrange.__name__):
                f = fixture(('go1-26',), page_size=page_size)
                control = run(f)
                self.assertEqual(step(control, 'register')['runs_read'], reader.FOUND)   # complete before the case
                f = fixture(('go1-26',), page_size=page_size)
                arrange(f)
                report = run(f)
                register = step(report, 'register')
                self.assertEqual((register['runs_read'], register['runs']), (reader.INCOMPLETE, []))
                self.assertEqual(report['exit_code'], 1)
                for name in ('sign', 'approve', 'promote'):   # the other listings are not touched by the case
                    self.assertEqual(step(report, name)['runs_read'], reader.FOUND)

    def test_request_budget_ends_in_incomplete_and_is_never_exceeded(self):
        f = fixture(('go1-26',))
        report = run(f, budget=4)
        self.assertEqual(len(f.actions.calls), 4)
        self.assertIn(reader.INCOMPLETE, classes(report, 'github'))
        self.assertEqual(report['exit_code'], 1)

    def test_promote_run_named_only_by_a_receipt_is_read_by_its_exact_attempt(self):
        f = fixture(('go1-26',))
        f.actions.runs[-2]['display_title'] = 'promote DEV another label'
        report = run(f)
        promote = step(report, 'promote')
        self.assertEqual(promote['runs_read'], reader.ABSENT)
        self.assertEqual([(r['run'], r['linked_by']) for r in promote['runs']], [(500, ['RECEIPT_OP_ID'])])
        self.assertIn(f'{BASE}/runs/500/attempts/1', f.actions.calls)

    def test_receipt_of_an_earlier_attempt_is_not_confused_with_the_latest_attempt_of_the_run(self):
        f = fixture(('go1-26',))
        latest = run_document(500, 2, 'promote', OPERATION_SHA, 'promote DEV r100-a2 window synthetic', 'failure')
        f.actions.runs.append(latest)   # the listing gives the latest attempt of a run, as GitHub does
        listed = f.actions.page
        f.actions.page = lambda path, field, items, number: listed(
            path, field, [run_ for run_ in items if run_ is not f.actions.runs[-3]], number)
        report = run(f)
        runs = step(report, 'promote')['runs']
        self.assertEqual([(r['run'], r['attempt'], r['conclusion'], r['linked_by']) for r in runs],
                         [(500, 2, 'failure', ['RUN_NAME_LABEL']), (500, 1, 'success', ['RECEIPT_OP_ID'])])
        self.assertEqual(runs[0]['earlier_attempts_not_read'], 1)
        self.assertEqual(report['exit_code'], 0)


class IdentityTests(unittest.TestCase):
    def test_role_binding_requires_the_pipeline_role_and_reads_nothing_after_a_mismatch(self):
        for caller in (USER_CALLER, dict(ROLE_CALLER, Account='999988887777'),
                       dict(ROLE_CALLER, Arn=f'arn:aws:sts::{ACCOUNT}:assumed-role/other-role/s'), None):
            with self.subTest(caller=caller and caller['Arn']):
                f = fixture(('go1-26',))
                f.identity.return_value = caller
                report = run(f)
                self.assertEqual(report['exit_code'], 1)
                self.assertEqual(len(report['reads']), 1)
                self.assertEqual((f.s3.mock_calls, f.ecr.mock_calls, f.actions.calls), ([], [], []))
                self.assertIs(report['identity']['proves_pipeline_role_permission'], False)
                self.assertEqual(report['units'], [])

    def test_local_binding_needs_the_same_account_and_never_claims_the_role(self):
        f = fixture(('go1-26',))
        f.identity.return_value = dict(USER_CALLER)
        report = run(f, observer.LOCAL)
        self.assertEqual(report['exit_code'], 0)
        self.assertEqual(report['identity'], dict(binding='LOCAL_PRINCIPAL', judgement='MISMATCH',
                                                  account_matches_expected=True,
                                                  proves_pipeline_role_permission=False))
        f = fixture(('go1-26',))
        f.identity.return_value = dict(USER_CALLER, Account='999988887777',
                                       Arn='arn:aws:iam::999988887777:user/synthetic-operator')
        report = run(f, observer.LOCAL)
        self.assertEqual((report['exit_code'], len(report['reads'])), (1, 1))
        self.assertEqual(report['reads'][0]['reason'], 'DESTINATION_MISMATCH')
        self.assertEqual((f.s3.mock_calls, f.actions.calls), ([], []))

    def test_role_binding_with_the_role_is_the_only_one_that_speaks_for_the_role(self):
        self.assertIs(run(fixture(('go1-26',)))['identity']['proves_pipeline_role_permission'], True)
        f = fixture(('go1-26',))
        self.assertIs(run(f, observer.LOCAL)['identity']['proves_pipeline_role_permission'], False)


class ConsistencyTests(unittest.TestCase):
    def test_contradicting_sources_are_reported_and_never_exit_zero(self):
        f = fixture(('go1-26',))
        f.request.source_sha = 'f' * 40
        report = run(f)
        failed = {row['check'] for row in report['checks'] if not row['matches']}
        self.assertEqual(failed, {'build_run_head_is_source_sha', 'release_source_sha'})
        self.assertEqual((report['complete'], report['consistent'], report['exit_code']), (True, False, 1))

    def test_unit_outside_the_release_and_wrong_provenance_are_contradictions(self):
        f = fixture(('go1-26',))
        f.request.units = (UnitId.parse('go1-26'), UnitId.parse('python3-14'))
        failed = {row['check'] for row in run(f)['checks'] if not row['matches']}
        self.assertEqual(failed, {'unit_in_release:python3-14'})
        f = fixture(('go1-26',))
        f.request.release_id = ReleaseId.parse('r100-a2')
        f.actions.runs[0]['head_sha'] = OPERATION_SHA
        failed = {row['check'] for row in run(f)['checks'] if not row['matches']}
        self.assertEqual(failed, {'build_run_head_is_source_sha'})


def policy(**changes):
    statements = [
        dict(Sid='RecordsBucket', Effect='Allow', Resource=f'arn:aws:s3:::{BUCKET}',
             Action=['s3:GetBucketPolicy', 's3:GetBucketVersioning', 's3:ListBucket', 's3:ListBucketVersions']),
        dict(Sid='RecordsRead', Effect='Allow', Resource=f'arn:aws:s3:::{BUCKET}/v2/*',
             Action=['s3:GetObject', 's3:GetObjectVersion']),
        dict(Sid='ImageBaseRepositories', Effect='Allow',
             Resource=f'arn:aws:ecr:{REGION}:{ACCOUNT}:repository/image-base-*',
             Action=['ecr:BatchGetImage', 'ecr:DescribeImages', 'ecr:DescribeRepositories', 'ecr:PutImage']),
    ]
    for sid, change in changes.items():
        if change is None:
            statements = [statement for statement in statements if statement['Sid'] != sid]
        elif sid in [statement['Sid'] for statement in statements]:
            next(statement for statement in statements if statement['Sid'] == sid).update(change)
        else:
            statements.append(dict(change, Sid=sid))
    return dict(Version='2012-10-17', Statement=statements)


class PermissionTests(unittest.TestCase):
    ARTIFACTS = ('go1-26', 'go1-26-dev')

    def results(self, document, seen=None):
        report = observer.permissions(document, CONFIG, self.ARTIFACTS, seen)
        return report, {row['action']: row['result'] for row in report['requirements']}

    def test_policy_that_covers_every_reading_has_no_gap(self):
        report, results = self.results(policy(), ['s3 GetObject', 'ecr DescribeImages', 'sts GetCallerIdentity'])
        self.assertEqual(set(results.values()), {'COVERED'})
        self.assertEqual((report['gap'], report['exit_code'], report['unmapped_operations']), (False, 0, []))
        self.assertEqual(report['evaluated'], 'IDENTITY_POLICY_TEXT_ONLY')

    def test_each_missing_action_or_resource_is_the_gap_and_only_it(self):
        cases = {
            's3:ListBucketVersions': policy(RecordsBucket=dict(Action=['s3:ListBucket'])),
            's3:GetObjectVersion': policy(RecordsRead=dict(Action='s3:GetObject')),
            'ecr:BatchGetImage': policy(ImageBaseRepositories=dict(Action=['ecr:DescribeImages'])),
            'ecr:DescribeImages': policy(ImageBaseRepositories=dict(Action=['ecr:BatchGetImage'])),
        }
        for action, document in cases.items():
            with self.subTest(action=action):
                report, results = self.results(document)
                self.assertEqual({name for name, result in results.items() if result != 'COVERED'}, {action})
                self.assertEqual((results[action], report['gap'], report['exit_code']), ('MISSING', True, 1))
        _, results = self.results(policy(RecordsRead=dict(Resource=f'arn:aws:s3:::{BUCKET}/v2/DEV/state/*')))
        self.assertEqual(results['s3:GetObject'], 'MISSING')   # four of the five record spaces are left out
        _, results = self.results(policy(ImageBaseRepositories=dict(
            Resource=f'arn:aws:ecr:sa-east-1:{ACCOUNT}:repository/image-base-*')))
        self.assertEqual((results['ecr:BatchGetImage'], results['ecr:DescribeImages']), ('MISSING', 'MISSING'))

    def test_wildcards_match_as_iam_patterns_and_actions_ignore_case(self):
        _, results = self.results(policy(RecordsRead=dict(Action=['S3:getobject*'])))
        self.assertEqual((results['s3:GetObject'], results['s3:GetObjectVersion']), ('COVERED', 'COVERED'))
        _, results = self.results(policy(ImageBaseRepositories=dict(
            Resource=f'arn:aws:ecr:{REGION}:{ACCOUNT}:repository/image-base-go1-26')))
        self.assertEqual(results['ecr:DescribeImages'], 'MISSING')   # go1-26-dev is not go1-26

    def test_deny_condition_and_negated_elements_are_never_read_as_covered(self):
        _, results = self.results(policy(DenyRead=dict(Effect='Deny', Action='s3:GetObject', Resource='*')))
        self.assertEqual(results['s3:GetObject'], 'DENIED')
        _, results = self.results(policy(RecordsRead=dict(Condition={'Bool': {'aws:SecureTransport': 'true'}})))
        self.assertEqual(results['s3:GetObject'], 'NOT_EVALUATED')
        _, results = self.results(policy(Other=dict(Effect='Deny', NotAction='s3:PutObject', Resource='*')))
        self.assertEqual(set(results.values()), {'NOT_EVALUATED'})

    def test_operation_without_a_mapped_requirement_is_a_gap_of_the_comparison(self):
        report, _ = self.results(policy(), ['s3 GetObject', 'ecr ListImages'])
        self.assertEqual((report['unmapped_operations'], report['gap'], report['exit_code']),
                         (['ecr ListImages'], True, 1))

    def test_canonical_hash_ignores_order_and_scalar_or_list_form(self):
        first = policy()
        second = dict(Statement=list(reversed([dict(statement, Action=list(reversed(statement['Action'])),
                                                    Resource=[statement['Resource']])
                                               for statement in first['Statement']])), Version='2012-10-17')
        self.assertEqual(observer.canonical_policy(first), observer.canonical_policy(second))
        self.assertNotEqual(observer.canonical_policy(first), observer.canonical_policy(policy(RecordsRead=None)))
        with self.assertRaises(ValueError):
            observer.permissions(dict(Statement='x'), CONFIG, self.ARTIFACTS)


class BoundaryTests(unittest.TestCase):
    def test_reused_pieces_exist_with_the_contract_this_layer_relies_on(self):
        for name in ('Trace', 'ReadTransport', '_child', '_now', '_interval', 'PLATFORMS', 'IncompleteRead',
                     'GitHubReadError', 'FOUND', 'ABSENT', 'DENIED', 'INCOMPLETE', 'UNKNOWN', 'REPOSITORY'):
            self.assertTrue(hasattr(reader, name), name)
        self.assertEqual(set(reader.ReadTransport.METHODS), {'get', 'get_version', 'list_versions', 'get_manifest',
                                                             'describe_tag'})
        from distroless_factory.drivers import sts
        self.assertEqual(observer.NOT_THE_PROFILE, sts._NOT_THE_PROFILE)
        mapped = {(service, operation) for service, operation, _, _ in observer.IAM_REQUIREMENTS}
        self.assertEqual(mapped, {(service, operation) for service in ('s3', 'ecr')
                                  for operation in observer.READ_OPERATIONS[service]})

    def test_github_transport_refuses_every_endpoint_outside_the_read_list_before_any_request(self):
        get = observer.github_transport('synthetic-token')
        for path in (f'{BASE}/workflows/promote-dev.yml/dispatches', f'{BASE}/runs/1/rerun', f'{BASE}/runs/1/cancel',
                     f'{BASE}/artifacts/1/zip', '/repos/other/repo/actions/runs/1', f'{BASE}/runs/1/approve',
                     f'{BASE}/variables', f'{BASE}/runs/1?x=;'):
            with self.subTest(path=path), self.assertRaises(ValueError):
                get(path)

    def test_invalid_invocations_exit_2_without_a_report(self):
        with tempfile.TemporaryDirectory() as folder:
            out = Path(folder) / 'report.json'
            base = ['observe', '--config', str(Path(folder) / 'missing.toml'), '--config-sha256', 'a' * 64,
                    '--release', 'r1-a1', '--source-sha', SOURCE_SHA, '--units', 'go1-26', '--out', str(out)]
            for argv in (base + ['--identity', 'local'], base + ['--identity', 'role', '--profile', 'default'],
                         base + ['--identity', 'role'], [], ['permissions']):
                with self.subTest(argv=argv[-2:]):
                    self.assertEqual(observer.main(argv), 2)
            self.assertFalse(out.exists())

    def test_a_report_that_would_carry_an_identifier_is_not_written(self):
        with tempfile.TemporaryDirectory() as folder:
            out = Path(folder) / 'report.json'
            for document in (dict(value=f'arn:aws:iam::{ACCOUNT}:role/x'), dict(value=BUCKET), dict(value=ACCOUNT)):
                with self.assertRaises(ValueError):
                    observer._write(out, document, (ACCOUNT, BUCKET))
            self.assertFalse(out.exists())
            observer._write(out, dict(value='closed'), (ACCOUNT, BUCKET))
            self.assertEqual(json.loads(out.read_text()), dict(value='closed'))


if __name__ == '__main__':
    unittest.main()
