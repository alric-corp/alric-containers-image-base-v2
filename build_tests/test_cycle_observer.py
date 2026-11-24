"""Cycle observer (#179): limits, parsing and read classes over the project's offline models.

Every identity, record, run, digest and policy below is SYNTHETIC. The arrangement writes to the
in-memory models before the observer reads them. No AWS, GitHub, hosted run, signature or real
permission is proven here; the real readings are evidence of their own, outside this suite.
"""
import ast
import contextlib
import copy
from datetime import datetime, timezone
import errno
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
from urllib.error import HTTPError, URLError

from distroless_factory.adapters.health_actions import Response
from distroless_factory.adapters.release_codec import encode_approval, encode_release
from distroless_factory.adapters.receipt_codec import encode_evidence, encode_receipt
from distroless_factory.adapters.s3_receipts import ResponseLost, StorageError
from distroless_factory.adapters.state_codec import encode_state
from distroless_factory.composition import (
    ACCOUNTS, EnvironmentConfiguration, RecordsConfiguration, RegistryConfiguration,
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


def fixture(names=('go1-26', 'python3-14'), *, registered=True, approved=True, promoted=True, page_size=100,
            account=ACCOUNT, smoked=True):
    units = tuple(UnitId.parse(name) for name in names)
    request = SimpleNamespace(release_id=RID, source_sha=SOURCE_SHA, units=units, observer_run='r900-a1',
                              observer_sha=READ_SHA)
    bucket, world = FakeBucket(page_size=1), FakeWorld(Hypotheses(accepted_media_types_include_indexes=True))
    publisher, images = Publisher(world, account, REGION), []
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
    actions.jobs += [dict(id=700 + number, name=name, status='completed', conclusion='success', started_at=CREATED,
                          completed_at=CREATED) for number, name in enumerate(observer.BUILD_JOBS)]
    actions.artifacts.append(dict(id=800, name='publish-evidence-2', size_in_bytes=10, digest='sha256:' + 'd' * 64,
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
    if registered and smoked:   # one consumer smoke run for each unit, named by the unit and the release
        for unit in units:
            actions.runs.append(run_document(350 + unit.position, 1, 'consumer_smoke', OPERATION_SHA,
                                             f'consumer smoke DEV {unit} r100-a2'))
    if registered and approved:
        bucket.put_object('v2/DEV/approvals/42-7/r100-a2.json',
                          encode_approval(Approval(REF, Environment.DEV, NOW), 'synthetic:policy'), if_none_match=True)
        actions.runs.append(run_document(400, 1, 'approve', OPERATION_SHA, 'approve DEV Release r100-a2 by policy'))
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
    s3, ecr = Mock(wraps=ModelTransport(bucket)), Mock(wraps=EcrModelTransport(world.client(account, REGION)))
    s3.region = ecr.region = REGION   # Mock wraps does not forward non-callable attributes
    return SimpleNamespace(request=request, bucket=bucket, release=release, images=images, actions=actions,
                           s3=s3, ecr=ecr, identity=Mock(return_value=dict(ROLE_CALLER)))


class FakeAnswer:
    """What ``opener.open`` gives back: a status, headers and a body read with a bound."""

    def __init__(self, status, body, headers):
        self.status, self.body, self.headers = status, body, headers

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return False

    def read(self, limit):
        return self.body[:limit]


class FailingFile:
    """A real file that fails at one stage of its life, after really writing its first 20 characters."""

    def __init__(self, file, stage, before_failure=lambda: None):
        self.file, self.stage, self.before_failure = file, stage, before_failure

    def write(self, text):
        if self.stage == 'write':
            self.file.write(text[:20])
            self.file.flush()
            self.before_failure()   # what another operation does to the same name in the meantime
            raise OSError('synthetic: the write failed')
        return self.file.write(text)

    def flush(self):
        self.file.flush()
        if self.stage == 'flush':
            raise OSError('synthetic: the flush failed')

    def fileno(self):
        return self.file.fileno()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.file.close()
        if self.stage == 'close':
            raise OSError('synthetic: the close failed')
        return False


def staged(folder, name):
    """The files a call is preparing for ``name``: inside its reservations beside the destination."""
    return sorted(Path(folder).glob(f'.{name}.*.staging/{name}'))


def hidden(folder):
    """What a call left beside its destinations, apart from them: reservations and staging files."""
    return sorted(path.name for path in Path(folder).glob('.*'))


def unremovable(*names, calls=('unlink', 'rmdir')):
    """``os.unlink`` and ``os.rmdir`` as on a volume that became read-only, for what is inside the
    reservations of the destinations named; anything else is removed as it is."""
    def refusing(real):
        def remove(path, *args, **kwargs):
            if any(part.startswith(f'.{name}.') and part.endswith('.staging')
                   for name in names for part in Path(path).parts):
                raise OSError(errno.EROFS, 'synthetic: the reservation cannot be removed')
            return real(path, *args, **kwargs)
        return remove
    return {call: refusing(getattr(os, call)) for call in calls}


def of_the_call(file, folder, name):
    """Whether an open file is the one a call is preparing for ``name``."""
    return any(os.path.samestat(os.fstat(file.fileno()), os.stat(path)) for path in staged(folder, name))


# A process that dies while it writes: no clean-up runs. argv: script, document, report, where it dies.
KILLED = '''
import importlib.util, os, sys
spec = importlib.util.spec_from_file_location('cycle_observer', sys.argv[1])
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
real, opened, where = os.fdopen, [], sys.argv[4]
class Dying:
    def __init__(self, file):
        self.file = file
    def __enter__(self):
        return self
    def __exit__(self, *_):
        return False
    def write(self, text):
        self.file.write(text[:len(text) // 2])
        self.file.flush()
        os._exit(9)
def fdopen(descriptor, *args, **kwargs):
    opened.append(1)
    file = real(descriptor, *args, **kwargs)
    return Dying(file) if str(len(opened)) == where else file
os.fdopen = fdopen
if where == 'between':
    os.replace = lambda *_: os._exit(9)
module._write_both(sys.argv[2], 'document ' * 40, sys.argv[3], dict(value='report ' * 40), ())
'''


class FakeOpener:
    """An opener that never opens a socket: it records the request and answers or raises what it was given."""

    def __init__(self, answer):
        self.answer, self.requests = answer, []

    def open(self, request, timeout=None):
        self.requests.append((request, timeout))
        if isinstance(self.answer, BaseException):
            raise self.answer
        return self.answer


def configuration_file(folder):
    """A DEV configuration file and its accepted producer, written where the test says. The loader only
    takes the reviewed account of DEV, which is read from the composition; everything else is synthetic."""
    folder, reviewed = Path(folder), ACCOUNTS[Environment.DEV][0]
    (folder / 'policies/promotion').mkdir(parents=True)
    (folder / 'policies/producers.json').write_text(json.dumps(dict(
        policy='producers', schema_version=1,
        producers=[dict(repository=observer.REPOSITORY, repository_id=42, owner_id=7)])))
    (folder / 'policies/quarantine.json').write_text(json.dumps(dict(
        policy='quarantine', schema_version=1, entries=[])))
    for environment in ('DEV', 'HOM'):   # the policy directory is only read whole; nothing is promoted here
        (folder / f'policies/promotion/{environment}.json').write_text(json.dumps(dict(
            policy='promotion', schema_version=1, environment=environment, enabled=False, units=[],
            soak_hours=6 if environment == 'HOM' else 0)))
    (folder / 'dev.toml').write_text(f'''schema_version = 1

[environments.DEV]
account = "{reviewed}"
region = "{REGION}"
profile = "synthetic"
role_arn = "arn:aws:iam::{reviewed}:role/{ROLE}"
policies_dir = "policies"
clock = "system"
authorized_window = "synthetic-cycle-window"

[environments.DEV.records]
bucket = "{BUCKET}"
base_prefix = ""
policy_deny_sids = ["DenyInsecureTransport", "DenyUnconditionalRecordWrite",
                    "DenyRecordWriteWithOtherCondition", "DenyRecordDeletion",
                    "DenyVersioningChange", "DenyLifecycleConfiguration"]

[environments.DEV.registry]
repository_prefix = "image-base-"
''')
    return folder / 'dev.toml'


def report_of(document):
    return observer.permissions(document, CONFIG, ('go1-26', 'go1-26-dev'))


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
            smoke = step(report, 'consumer_smoke', position)
            self.assertEqual(sorted(smoke), ['runs', 'runs_read'])
            self.assertEqual((smoke['runs_read'], [(fact['run'], fact['attempt'], fact['conclusion'], fact['linked_by'],
                                                    fact['head_sha']) for fact in smoke['runs']]),
                             (reader.FOUND, [(350 + f.request.units[position].position, 1, 'success', ['RUN_NAME_LABEL'],
                                              OPERATION_SHA)]))
            approve = step(report, 'approve', position)
            self.assertEqual(([fact['run'] for fact in approve['runs']], approve['record']['read'],
                              approve['record']['binds_release']), ([400], reader.FOUND, True))
            promote = step(report, 'promote', position)
            self.assertEqual([r['op_id'] for r in promote['receipts']], [str(OP)])
            self.assertEqual(promote['runs'][0]['linked_by'], ['RUN_NAME_LABEL', 'RECEIPT_OP_ID'])
            self.assertTrue(all(state['current_is_release'] for state in promote['states'].values()))
            self.assertTrue(all(stable['is_release_digest'] for stable in promote['stable'].values()))
        self.assertEqual(report['sha_roles'], dict(
            source=dict(expected=SOURCE_SHA, build_run_head=SOURCE_SHA, release_record=SOURCE_SHA),
            observer=READ_SHA, sign=[SOURCE_SHA], register=[OPERATION_SHA], consumer_smoke=[OPERATION_SHA],
            approve=[OPERATION_SHA], promote=[OPERATION_SHA], independent_read=[READ_SHA]))
        self.assertEqual(observer.STEPS, ('build', 'scan', 'publish', 'sign', 'register', 'consumer_smoke', 'approve',
                                          'promote', 'independent_read'))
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
                                  'register', 'delete_object', 'put_role_policy', 'client', 'create_client',
                                  'attach_role_policy', 'create_policy', 'create_role', 'update_assume_role_policy'})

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
        for name in ('register', 'consumer_smoke', 'approve', 'promote', 'independent_read'):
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
                f.actions.status[f'{BASE}/workflows/approve-policy-dev.yml/runs'] = status
                report = run(f)
                approve = step(report, 'approve')
                self.assertEqual((approve['runs_read'], approve['runs']), (expected, []))
                self.assertEqual((report['complete'], report['exit_code']), (False, 1))
                self.assertNotIn(reader.ABSENT, classes(report, 'github'))
                self.assertEqual(approve['record']['read'], reader.FOUND)   # the other sources are still read
            with self.subTest(status=status, listing='consumer smoke'):
                # A consumer smoke listing that was not read is never "no consumer smoke": the runs are there.
                f = fixture(('go1-26',))
                f.actions.status[f'{BASE}/workflows/consumer-smoke-dev.yml/runs'] = status
                report = run(f)
                smoke = step(report, 'consumer_smoke')
                self.assertEqual((smoke['runs_read'], smoke['runs']), (expected, []))
                self.assertEqual((report['complete'], report['exit_code']), (False, 1))
                self.assertNotIn(reader.ABSENT, classes(report, 'github'))
                self.assertEqual(step(report, 'approve')['runs_read'], reader.FOUND)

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
        self.assertEqual([call.partition('/workflows/')[2].partition('/')[0] for call in listed],
                         ['sign-dev.yml', 'release-register-dev.yml', 'consumer-smoke-dev.yml', 'approve-policy-dev.yml',
                          'promote-dev.yml', 'independent-read-dev.yml'])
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
                for name in ('sign', 'consumer_smoke', 'approve', 'promote'):   # the other listings are not touched
                    self.assertEqual(step(report, name)['runs_read'], reader.FOUND)

    def test_a_listing_with_a_repeated_item_an_oversized_page_or_a_saturated_filter_is_incomplete(self):
        # the rule of health_classification.listing_read: distinct items, pages within the maximum, and a
        # filtered listing that reaches the cap does not say whether there was more
        self.assertEqual((observer.LISTING_CAP, observer.PAGE_MAXIMUM), (1000, 100))
        f = fixture(('go1-26',), page_size=1)
        original = f.actions.page

        def repeated(path, field, items, number):   # the second page gives run 300 again and never 301
            return original(path, field, [items[0]] * len(items), number) if 'release-register' in path \
                else original(path, field, items, number)
        f.actions.page = repeated
        report = run(f)
        register = step(report, 'register')
        self.assertEqual((register['runs_read'], register['runs'], report['exit_code']), (reader.INCOMPLETE, [], 1))
        self.assertEqual(step(report, 'approve')['runs_read'], reader.FOUND)
        for count, expected in ((999, reader.ABSENT), (1000, reader.INCOMPLETE)):
            with self.subTest(filtered=count):
                f = fixture(('go1-26',), promoted=False)
                f.actions.runs = [r for r in f.actions.runs if r['id'] != 400]   # no approve run of this release
                f.actions.runs += [run_document(10_000 + n, 1, 'approve', OPERATION_SHA, 'approve DEV Release other')
                                   for n in range(count)]
                report = run(f, budget=400)
                self.assertEqual(len([r for r in f.actions.runs if 'approve' in r['path']]), count)
                approve = step(report, 'approve')
                self.assertEqual((approve['runs_read'], approve['runs']), (expected, []))
                self.assertEqual(report['complete'], expected == reader.ABSENT)
        f = fixture(('go1-26',))
        f.actions.jobs += [dict(id=900 + n, name=f'other {n}') for n in range(99)]   # 101 jobs on one page
        f.actions.page_size = 200
        report = run(f)
        self.assertEqual((step(report, 'build')['job'], report['exit_code']), (dict(read=reader.INCOMPLETE), 1))
        f = fixture(('go1-26',))
        del f.actions.jobs[0]['id']   # an item that cannot be told from another
        self.assertEqual(step(run(f), 'build')['job'], dict(read=reader.INCOMPLETE))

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


class ProposalTests(unittest.TestCase):
    """The textual proposal: only for a pair the text misses, and the existing policy stays as it is."""
    ARTIFACTS = ('go1-26', 'go1-26-dev')
    EXTRA = dict(DenyRecordDeletion=dict(Effect='Deny', Action='s3:DeleteObject', Resource='*'),
                 ConditionedWrite=dict(Effect='Allow', Action='s3:PutObject', Resource='*',
                                       Condition={'Bool': {'aws:SecureTransport': 'true'}}))

    def test_an_addition_keeps_every_statement_condition_and_deny_and_adds_only_the_missing_pair(self):
        document = policy(ImageBaseRepositories=dict(Action=['ecr:DescribeImages', 'ecr:PutImage']), **self.EXTRA)
        before = copy.deepcopy(document)
        updated, added = observer.propose(document, CONFIG, self.ARTIFACTS)
        report = observer.permissions(document, CONFIG, self.ARTIFACTS)
        self.assertEqual(document, before)   # the given policy is not edited
        self.assertEqual(updated['Statement'][:len(before['Statement'])], before['Statement'])
        self.assertEqual(updated['Version'], before['Version'])
        repositories = sorted(f'arn:aws:ecr:{REGION}:{ACCOUNT}:repository/image-base-{name}' for name in self.ARTIFACTS)
        self.assertEqual(added, [dict(Sid='CycleObserverImageRepository1', Effect='Allow',
                                      Action=['ecr:BatchGetImage'], Resource=repositories)])
        self.assertEqual(updated['Statement'][len(before['Statement']):], added)
        self.assertFalse(observer.permissions(updated, CONFIG, self.ARTIFACTS)['gap'])   # the addition closes it
        proposal = report['proposal']
        self.assertEqual((report['gap'], report['exit_code'], report['missing_actions']),
                         (True, 1, ['ecr:BatchGetImage']))
        self.assertEqual((proposal['applied'], proposal['apply_as']), (False, 'WHOLE_UPDATED_DOCUMENT_BY_THE_OWNER'))
        self.assertEqual(proposal['preserved']['statements'], len(before['Statement']))
        self.assertEqual((proposal['preserved']['deny'], proposal['preserved']['with_condition']), (1, 1))
        self.assertEqual(proposal['preserved']['statement_sha256'], [
            hashlib.sha256(json.dumps(statement, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
            for statement in before['Statement']])
        self.assertEqual(proposal['current_policy_sha256'],
                         hashlib.sha256(observer.canonical_policy(before)).hexdigest())
        self.assertEqual(proposal['proposed_policy_sha256'],
                         hashlib.sha256(observer.canonical_policy(updated)).hexdigest())
        self.assertEqual(proposal['added'], [dict(sid='CycleObserverImageRepository1', effect='Allow',
                                                  actions=['ecr:BatchGetImage'],
                                                  resources=['<image-repository>/image-base-go1-26',
                                                             '<image-repository>/image-base-go1-26-dev'])])
        said = json.dumps(report)
        self.assertFalse([secret for secret in ('arn:aws', ACCOUNT, BUCKET, ROLE) if secret in said])

    def test_only_the_resources_and_actions_that_miss_are_named_grouped_by_what_they_miss(self):
        covered = f'arn:aws:ecr:{REGION}:{ACCOUNT}:repository/image-base-go1-26'
        document = policy(ImageBaseRepositories=dict(Resource=covered), RecordsBucket=None,
                          RecordsRead=dict(Resource=[f'arn:aws:s3:::{BUCKET}/v2/DEV/{space}/*'
                                                     for space in ('releases', 'approvals', 'receipts', 'state')]))
        _, added = observer.propose(document, CONFIG, self.ARTIFACTS)
        self.assertEqual(added, [
            dict(Sid='CycleObserverImageRepository1', Effect='Allow',
                 Action=['ecr:BatchGetImage', 'ecr:DescribeImages'], Resource=[covered + '-dev']),
            dict(Sid='CycleObserverRecordsBucket2', Effect='Allow',
                 Action=['s3:ListBucket', 's3:ListBucketVersions'], Resource=[f'arn:aws:s3:::{BUCKET}']),
            dict(Sid='CycleObserverRecordsObject3', Effect='Allow',
                 Action=['s3:GetObject', 's3:GetObjectVersion'], Resource=[f'arn:aws:s3:::{BUCKET}/v2/DEV/evidence/*']),
        ])
        report = observer.permissions(document, CONFIG, self.ARTIFACTS)
        self.assertEqual([item['resources'] for item in report['proposal']['added']], [
            ['<image-repository>/image-base-go1-26-dev'], ['<records-bucket>'], ['<records-bucket>/v2/DEV/evidence/*']])

    def test_without_a_gap_there_is_no_proposal_and_no_error(self):
        report = observer.permissions(policy(**self.EXTRA), CONFIG, self.ARTIFACTS)
        self.assertIsNone(observer.propose(policy(**self.EXTRA), CONFIG, self.ARTIFACTS))
        self.assertEqual((report['gap'], report['exit_code'], report['proposal'], report['missing_actions'],
                          report['not_proposable']), (False, 0, None, [], []))
        self.assertIn('EFFECTIVE_AUTHORIZATION_OF_THE_ROLE', report['not_verified'])

    def test_a_deny_or_an_unevaluated_statement_is_reported_and_never_proposed_around(self):
        denied = policy(DenyRead=dict(Effect='Deny', Action='s3:GetObject', Resource='*'))
        report = observer.permissions(denied, CONFIG, self.ARTIFACTS)
        self.assertEqual((report['gap'], report['proposal'], report['missing_actions']), (True, None, []))
        self.assertEqual(report['not_proposable'], [dict(action='s3:GetObject', resource_class='records-object',
                                                         reason='EXPLICIT_DENY')])
        unclear = policy(RecordsRead=dict(Condition={'Bool': {'aws:SecureTransport': 'true'}}))
        report = observer.permissions(unclear, CONFIG, self.ARTIFACTS)
        self.assertEqual((report['gap'], report['proposal']), (True, None))
        self.assertEqual({item['reason'] for item in report['not_proposable']}, {'STATEMENT_NOT_EVALUATED'})
        mixed = policy(RecordsRead=dict(Resource=f'arn:aws:s3:::{BUCKET}/v2/DEV/state/*'),
                       DenyReceipts=dict(Effect='Deny', Action='s3:GetObject*',
                                         Resource=f'arn:aws:s3:::{BUCKET}/v2/DEV/receipts/*'))
        report = report_of(mixed)   # denied on one space, missing on three: the row says the worst, both are said
        self.assertEqual({row['result'] for row in report['requirements'] if row['resource_class'] == 'records-object'},
                         {'DENIED'})
        self.assertEqual(report['missing_actions'], ['s3:GetObject', 's3:GetObjectVersion'])
        self.assertEqual([item['resources'] for item in report['proposal']['added']], [[
            f'<records-bucket>/v2/DEV/{space}/*' for space in ('approvals', 'evidence', 'releases')]])
        both = policy(DenyRead=dict(Effect='Deny', Action='s3:GetObject', Resource='*'),
                      ImageBaseRepositories=dict(Action=['ecr:DescribeImages']))
        updated, added = observer.propose(both, CONFIG, self.ARTIFACTS)
        self.assertEqual([statement['Action'] for statement in added], [['ecr:BatchGetImage']])
        self.assertIn(dict(Sid='DenyRead', Effect='Deny', Action='s3:GetObject', Resource='*'), updated['Statement'])
        self.assertEqual(observer.permissions(updated, CONFIG, self.ARTIFACTS)['not_proposable'],
                         report_of(both)['not_proposable'])   # the Deny is still there, and still said

    def test_a_statement_name_already_taken_is_refused_instead_of_replaced(self):
        taken = policy(ImageBaseRepositories=dict(Action=['ecr:DescribeImages']),
                       CycleObserverImageRepository1=dict(Effect='Allow', Action='s3:PutObject', Resource='*'))
        with self.assertRaises(ValueError):
            observer.propose(taken, CONFIG, self.ARTIFACTS)

    def test_a_denial_the_role_met_is_listed_and_a_local_denial_says_nothing_about_the_role(self):
        missing = policy(ImageBaseRepositories=dict(Action=['ecr:DescribeImages']))
        report = observer.permissions(missing, CONFIG, self.ARTIFACTS, denied=['ecr BatchGetImage'],
                                      binding=observer.ROLE)
        row = next(row for row in report['requirements'] if row['action'] == 'ecr:BatchGetImage')
        self.assertEqual((row['result'], row['denied_to_the_role_in_observation']), ('MISSING', True))
        self.assertEqual((report['missing_actions'], report['proposal']['applied']), (['ecr:BatchGetImage'], False))
        covered = observer.permissions(policy(), CONFIG, self.ARTIFACTS, denied=['s3 GetObject'],
                                       binding=observer.ROLE)
        self.assertEqual((covered['gap'], covered['exit_code'], covered['proposal']), (True, 1, None))
        self.assertEqual({item['reason'] for item in covered['not_proposable']}, {'DENIED_OUTSIDE_THIS_TEXT'})
        local = observer.permissions(policy(), CONFIG, self.ARTIFACTS, denied=['s3 GetObject'],
                                     binding=observer.LOCAL)
        self.assertEqual((local['gap'], local['exit_code'], local['not_proposable']), (False, 0, []))
        self.assertEqual(local['observation'], dict(binding=observer.LOCAL, denied=['s3 GetObject'],
                                                    speaks_for_the_role=False))

    def test_the_command_writes_the_document_only_with_a_proposal_and_never_over_a_file(self):
        f = fixture(('go1-26',))
        f.ecr.get_manifest.side_effect = StorageError(403, 'AccessDeniedException', 'synthetic')
        f.actions.status[f'{BASE}/workflows/approve-policy-dev.yml/runs'] = 403   # not a denial of the AWS role
        observation = dict(run(f), guard=dict(seen=['ecr BatchGetImage', 's3 GetObject']))
        self.assertIn(observer.DENIED, classes(observation, 'ecr', 'BatchGetImage'))
        self.assertIn(observer.DENIED, classes(observation, 'github'))
        missing = policy(ImageBaseRepositories=dict(Action=['ecr:DescribeImages']))
        with tempfile.TemporaryDirectory() as folder, contextlib.redirect_stdout(io.StringIO()), \
                contextlib.redirect_stderr(io.StringIO()):
            folder = Path(folder)
            config = configuration_file(folder)
            observation['config_sha256'] = hashlib.sha256(config.read_bytes()).hexdigest()
            for name, document in (('missing', missing), ('covered', policy()), ('observation', observation)):
                # the policy files name the account of the configuration file, as a real inline does
                (folder / f'{name}.json').write_text(
                    json.dumps(document).replace(ACCOUNT, ACCOUNTS[Environment.DEV][0]))
            missing = json.loads((folder / 'missing.json').read_text())

            def command(name, proposal):
                return observer.main(['permissions', '--config', str(config), '--policy-file',
                                      str(folder / f'{name}.json'), '--units', 'go1-26', '--observation',
                                      str(folder / 'observation.json'), '--out', str(folder / f'{name}.out.json'),
                                      '--proposal-file', str(folder / proposal)])
            self.assertEqual(command('missing', 'proposal.json'), 1)
            report = json.loads((folder / 'missing.out.json').read_text())
            self.assertEqual(report['observation'], dict(binding=observer.ROLE, denied=['ecr BatchGetImage'],
                                                         speaks_for_the_role=True))
            self.assertEqual(report['missing_actions'], ['ecr:BatchGetImage'])
            written = json.loads((folder / 'proposal.json').read_text())
            self.assertEqual(written['Statement'][:-1], missing['Statement'])
            self.assertEqual(hashlib.sha256(observer.canonical_policy(written)).hexdigest(),
                             report['proposal']['proposed_policy_sha256'])
            self.assertEqual((folder / 'proposal.json').stat().st_mode & 0o777, 0o600)
            self.assertEqual(command('missing', 'proposal.json'), 2)   # an existing file is never replaced
            self.assertEqual(json.loads((folder / 'proposal.json').read_text()), written)
            local = dict(observation, identity=dict(binding=observer.LOCAL, judgement='MISMATCH',
                                                    account_matches_expected=True,
                                                    proves_pipeline_role_permission=False))
            (folder / 'observation.json').write_text(json.dumps(local))
            self.assertEqual(command('covered', 'none.json'), 0)   # a denial of a local principal is no gap
            said = json.loads((folder / 'covered.out.json').read_text())['observation']
            self.assertEqual((said['speaks_for_the_role'], said['denied']), (False, ['ecr BatchGetImage']))
            (folder / 'covered.out.json').unlink()
            (folder / 'observation.json').write_text(json.dumps(observation))
            # covered by the text and denied to the role: a gap, said, with nothing to add and nothing written
            self.assertEqual(command('covered', 'none.json'), 1)
            self.assertIsNone(json.loads((folder / 'covered.out.json').read_text())['proposal'])
            self.assertFalse((folder / 'none.json').exists())

            # refused before anything is prepared: the report is judged before the document is created,
            # the two are never one file, and a report path that is a directory is not a report path
            def refused(out, proposal, name='missing'):
                code = observer.main(['permissions', '--config', str(config), '--policy-file',
                                      str(folder / f'{name}.json'), '--units', 'go1-26', '--out', str(out),
                                      '--proposal-file', str(proposal)])
                return code, Path(proposal).exists()
            self.assertEqual(refused(folder / 'same.json', folder / 'same.json'), (2, False))
            (folder / 'taken').mkdir()
            self.assertEqual(refused(folder / 'taken', folder / 'left.json'), (2, False))
            named = json.loads((folder / 'missing.json').read_text())
            named['Statement'][0]['Sid'] = ROLE   # a report that would carry the role name
            (folder / 'named.json').write_text(json.dumps(named))
            self.assertEqual(refused(folder / 'named.out.json', folder / 'named.proposal.json', 'named'), (2, False))
            self.assertFalse((folder / 'named.out.json').exists())
            self.assertEqual(hidden(folder), [])

    def test_an_observation_file_is_only_taken_for_this_configuration_and_a_proven_role(self):
        f = fixture(('go1-26',))
        f.s3.get.side_effect = StorageError(403, 'AccessDenied')
        with tempfile.TemporaryDirectory() as folder, contextlib.redirect_stdout(io.StringIO()), \
                contextlib.redirect_stderr(io.StringIO()):
            folder = Path(folder)
            config = configuration_file(folder)
            digest = hashlib.sha256(config.read_bytes()).hexdigest()
            good = dict(run(f), guard=dict(seen=['s3 GetObject']), config_sha256=digest)
            (folder / 'policy.json').write_text(json.dumps(policy()).replace(ACCOUNT, ACCOUNTS[Environment.DEV][0]))

            def command(observation):
                (folder / 'observation.json').write_text(json.dumps(observation))
                out = folder / 'out.json'
                out.unlink(missing_ok=True)
                code = observer.main(['permissions', '--config', str(config), '--policy-file',
                                      str(folder / 'policy.json'), '--units', 'go1-26', '--observation',
                                      str(folder / 'observation.json'), '--out', str(out)])
                return code, json.loads(out.read_text())['observation'] if out.exists() else None
            self.assertEqual(command(good), (1, dict(binding=observer.ROLE, denied=['s3 GetObject'],
                                                     speaks_for_the_role=True)))
            for change in (dict(record='anything'), dict(environment='HOM'), dict(config_sha256='0' * 64),
                           dict(guard=dict(seen='s3 GetObject')), dict(guard=None), dict(reads={}),
                           dict(identity=[]), dict(reads=[*good['reads'], 'row'])):
                with self.subTest(change=sorted(change)):
                    self.assertEqual(command(dict(good, **change)), (2, None))
            self.assertEqual(command([good]), (2, None))

    def test_an_observation_speaks_for_the_role_only_when_its_identity_agrees_in_everything(self):
        f = fixture(('go1-26',))
        f.s3.get.side_effect = StorageError(403, 'AccessDenied')
        with tempfile.TemporaryDirectory() as folder, contextlib.redirect_stdout(io.StringIO()), \
                contextlib.redirect_stderr(io.StringIO()):
            folder = Path(folder)
            config = configuration_file(folder)
            good = dict(run(f), guard=dict(seen=['s3 GetObject']),
                        config_sha256=hashlib.sha256(config.read_bytes()).hexdigest())
            (folder / 'policy.json').write_text(json.dumps(policy()).replace(ACCOUNT, ACCOUNTS[Environment.DEV][0]))
            role = good['identity']
            self.assertEqual(role, dict(binding=observer.ROLE, judgement='MATCH', account_matches_expected=True,
                                        proves_pipeline_role_permission=True))

            def command(**identity):
                (folder / 'observation.json').write_text(json.dumps(dict(good, identity=identity)))
                out = folder / 'out.json'
                out.unlink(missing_ok=True)
                code = observer.main(['permissions', '--config', str(config), '--policy-file',
                                      str(folder / 'policy.json'), '--units', 'go1-26', '--observation',
                                      str(folder / 'observation.json'), '--out', str(out)])
                said = json.loads(out.read_text()) if out.exists() else None
                return code, said and said['observation']['speaks_for_the_role'], said and sorted(
                    {row['operation'] for row in said['requirements'] if row['denied_to_the_role_in_observation']})
            self.assertEqual(command(**role), (1, True, ['s3 GetObject']))   # the control: the judged role
            # an indicator that the judgement, the account or the binding of the same identity contradicts
            contradictions = dict(
                judged_mismatch=dict(role, judgement='MISMATCH'),
                judged_denied=dict(role, judgement='ACCESS_DENIED'),
                other_account=dict(role, account_matches_expected=False),
                mismatch_in_another_account=dict(role, judgement='MISMATCH', account_matches_expected=False),
                local_declared_role=dict(role, binding=observer.LOCAL),
                role_without_its_indicator=dict(role, proves_pipeline_role_permission=False),
            )
            # an identity block that is not the one observe writes
            shapes = dict(
                no_judgement={k: v for k, v in role.items() if k != 'judgement'},
                no_account={k: v for k, v in role.items() if k != 'account_matches_expected'},
                no_indicator={k: v for k, v in role.items() if k != 'proves_pipeline_role_permission'},
                no_binding={k: v for k, v in role.items() if k != 'binding'},
                indicator_one=dict(role, proves_pipeline_role_permission=1),
                indicator_text=dict(role, proves_pipeline_role_permission='true'),
                indicator_null=dict(role, proves_pipeline_role_permission=None),
                account_one=dict(role, account_matches_expected=1),
                account_null=dict(role, account_matches_expected=None),
                judgement_null=dict(role, judgement=None),
                judgement_true=dict(role, judgement=True),
                another_binding=dict(role, binding='OPERATOR'),
                empty={},
            )
            for label, identity in {**contradictions, **shapes}.items():
                with self.subTest(refused=label):
                    self.assertEqual(command(**identity), (2, None, None))
            # a coherent report of a caller that is not the role is taken, and never speaks for the role
            coherent = dict(
                local_principal=dict(binding=observer.LOCAL, judgement='MISMATCH', account_matches_expected=True,
                                     proves_pipeline_role_permission=False),
                the_role_in_local_mode=dict(binding=observer.LOCAL, judgement='MATCH', account_matches_expected=True,
                                            proves_pipeline_role_permission=False),
                role_mode_refused=dict(binding=observer.ROLE, judgement='MISMATCH', account_matches_expected=False,
                                       proves_pipeline_role_permission=False),
            )
            for label, identity in coherent.items():
                with self.subTest(taken=label):
                    self.assertEqual(command(**identity), (0, False, []))

    def gap(self, folder):
        """A configuration and a policy with a gap, and the command over them: (exit, error output)."""
        config = configuration_file(folder)
        missing = policy(ImageBaseRepositories=dict(Action=['ecr:DescribeImages']))
        (folder / 'missing.json').write_text(json.dumps(missing).replace(ACCOUNT, ACCOUNTS[Environment.DEV][0]))

        def command(proposal, out):
            error = io.StringIO()
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(error):
                code = observer.main(['permissions', '--config', str(config), '--policy-file',
                                      str(folder / 'missing.json'), '--units', 'go1-26', '--out', str(out),
                                      '--proposal-file', str(proposal)])
            return code, error.getvalue()
        return command

    def test_a_failure_while_the_proposal_is_created_written_or_closed_leaves_no_file_of_the_call(self):
        real = os.fdopen
        with tempfile.TemporaryDirectory() as folder:
            folder = Path(folder)
            run = self.gap(folder)
            proposal, out = folder / 'proposal.json', folder / 'report.json'

            def command():
                return run(proposal, out)[0], proposal.exists(), out.exists(), hidden(folder)

            def failing(stage):
                def opened(descriptor, *args, **kwargs):
                    if stage == 'open':   # the descriptor exists and no file object ever owns it
                        self.assertTrue(os.fstat(descriptor))
                        raise OSError('synthetic: the file object could not be made')
                    file = real(descriptor, *args, **kwargs)
                    return FailingFile(file, stage) if of_the_call(file, folder, proposal.name) else file
                return opened
            for stage in ('open', 'write', 'flush', 'close'):
                with self.subTest(failure=stage), patch.object(observer.os, 'fdopen', failing(stage)):
                    self.assertEqual(command(), (2, False, False, []))
            self.assertEqual(command(), (1, True, True, []))   # the control: without a failure both are there
            written = proposal.read_bytes()
            self.assertEqual(json.loads(written)['Statement'][-1]['Sid'], 'CycleObserverImageRepository1')
            # a file that was already there is neither truncated nor removed nor replaced, whatever fails
            # afterwards and also when nothing fails; and the report that was there stays as it was
            out.write_bytes(b'the report of an earlier call\n')
            for stage in ('write', 'close', None):
                with self.subTest(existing=stage), \
                        patch.object(observer.os, 'fdopen', failing(stage) if stage else real):
                    self.assertEqual(command(), (2, True, True, []))
                    self.assertEqual((proposal.read_bytes(), out.read_bytes()),
                                     (written, b'the report of an earlier call\n'))
            # a name that is there without a file behind it is not a free name either
            proposal.unlink()
            os.symlink(folder / 'nowhere', proposal)
            self.assertEqual((run(proposal, out)[0], proposal.is_symlink(), hidden(folder)), (2, True, []))

    def test_the_cleanup_never_removes_what_another_operation_put_under_the_same_name(self):
        substitute = json.dumps(dict(published_by='another operation', complete=True)).encode()
        real, real_replace, real_same, write = os.fdopen, os.replace, observer._same, observer._write
        with tempfile.TemporaryDirectory() as folder:
            folder = Path(folder)
            run = self.gap(folder)
            out = folder / 'report.json'

            def renamed(target):   # a complete file of another operation takes the name, as a report does
                (folder / 'other').write_bytes(substitute)
                real_replace(folder / 'other', target)

            def linked(target):    # the name becomes a link to the file of another operation
                (folder / 'theirs').write_bytes(substitute)
                os.symlink(folder / 'theirs', target)

            def interposing(name, act):
                def opened(descriptor, *args, **kwargs):
                    file = real(descriptor, *args, **kwargs)
                    return FailingFile(file, 'write', act) if of_the_call(file, folder, name) else file
                return opened
            # the document is being prepared, another operation puts a file under its name, and the write fails
            for label, act in (('renamed', renamed), ('linked', linked)):
                with self.subTest(interposed=label):
                    proposal = folder / f'{label}.proposal.json'
                    with patch.object(observer.os, 'fdopen', interposing(proposal.name, lambda: act(proposal))):
                        self.assertEqual(run(proposal, out)[0], 2)
                    self.assertEqual((proposal.read_bytes(), proposal.is_symlink(), out.exists(), hidden(folder)),
                                     (substitute, label == 'linked', False, []))
            # the interleaving of the review (6930437412): right after a check of this call answers "still
            # the file of this call", another operation publishes a whole report under the name of the
            # document, with this same code. The document is not put over it, and nothing removes it.
            proposal, busy = folder / 'checked.proposal.json', []

            def checked_then_published(path, created):
                answer = real_same(path, created)
                if answer and not busy:
                    busy.append(path)
                    write(proposal, dict(published_by='another operation'), ())
                return answer
            with patch.object(observer, '_same', checked_then_published):
                self.assertEqual(run(proposal, out)[0], 2)
            self.assertEqual((json.loads(proposal.read_text()), out.exists(), hidden(folder), len(busy)),
                             (dict(published_by='another operation'), False, [], 1))
            # the document was put in place, whole; another operation replaces it; then the report of
            # this call cannot be put in place: what is under the name of the document stays
            proposal = folder / 'late.proposal.json'

            def published_then_fails(source, target):
                if Path(target) != out:
                    return real_replace(source, target)
                self.assertEqual(json.loads(proposal.read_text())['Statement'][-1]['Sid'],
                                 'CycleObserverImageRepository1')
                renamed(proposal)
                raise OSError(28, 'synthetic: no space left on device')
            with patch.object(observer.os, 'replace', published_then_fails):
                self.assertEqual(run(proposal, out)[0], 2)
            self.assertEqual((proposal.read_bytes(), out.exists(), hidden(folder)), (substitute, False, []))
            # a staging file that is no longer the one this call created (a deliberate act inside the
            # reservation) is neither put in place nor removed, and the report that was there stays
            previous = dict(value='previous')
            write(out, previous, (ACCOUNT,))
            create = observer._create

            def replaced_after_closing(path, text):
                created = create(path, text)
                renamed(Path(path))
                return created
            with patch.object(observer, '_create', replaced_after_closing), self.assertRaises(OSError):
                write(out, dict(value='next'), (ACCOUNT,))
            left = staged(folder, out.name)
            self.assertEqual(([path.read_bytes() for path in left], json.loads(out.read_text())),
                             ([substitute], previous))
            # without an identity nothing is removed, and a name that is gone is not an error
            observer._discard(left[0], None)
            self.assertEqual(left[0].read_bytes(), substitute)
            observer._discard(folder / 'never-there', (1, 1))
            observer._unstage((str(folder / 'never-there'), (1, 1), None, None))
            observer._unstage((str(left[0].parent), None, None, None))
            self.assertEqual(left[0].read_bytes(), substitute)
            # a directory that is not the one this call made is left, even empty and under such a name
            another = folder / '.report.json.another.staging'
            another.mkdir()
            observer._unstage((str(another), (1, 1), None, None))
            self.assertTrue(another.is_dir())
            status = os.lstat(another)
            observer._unstage((str(another), (status.st_dev, status.st_ino), None, None))   # the control
            self.assertFalse(another.exists())

    def test_nothing_outside_the_reservations_of_the_call_is_ever_removed(self):
        real, real_unlink, real_rmdir, real_replace = os.fdopen, os.unlink, os.rmdir, os.replace
        with tempfile.TemporaryDirectory() as folder:
            folder = Path(folder)
            run = self.gap(folder)
            removed = []

            def unlink(path, *args, **kwargs):
                removed.append(('file', Path(path)))
                return real_unlink(path, *args, **kwargs)

            def rmdir(path, *args, **kwargs):
                removed.append(('directory', Path(path)))
                return real_rmdir(path, *args, **kwargs)

            def failing(name, stage):
                def opened(descriptor, *args, **kwargs):
                    file = real(descriptor, *args, **kwargs)
                    return FailingFile(file, stage) if of_the_call(file, folder, name) else file
                return opened

            def no_report(source, target):
                if Path(target).name.endswith('report.json'):
                    raise OSError('synthetic: the report could not be put in place')
                return real_replace(source, target)
            cases = [('whole', {}, 1, 3)]
            cases += [(f'document-{stage}', dict(fdopen=failing(f'document-{stage}.proposal.json', stage)), 2, 2)
                      for stage in ('write', 'flush', 'close')]
            cases += [(f'report-{stage}', dict(fdopen=failing(f'report-{stage}.report.json', stage)), 2, 4)
                      for stage in ('write', 'flush', 'close')]
            cases += [('no-report', dict(replace=no_report), 2, 4),
                      ('no-link', dict(link=Mock(side_effect=OSError())), 2, 4)]
            for label, patches, code, removals in cases:
                with self.subTest(case=label):
                    proposal, out = folder / f'{label}.proposal.json', folder / f'{label}.report.json'
                    del removed[:]
                    with contextlib.ExitStack() as stack:
                        stack.enter_context(patch.object(observer.os, 'unlink', unlink))
                        stack.enter_context(patch.object(observer.os, 'rmdir', rmdir))
                        for name, value in patches.items():
                            stack.enter_context(patch.object(observer.os, name, value))
                        self.assertEqual(run(proposal, out)[0], code)
                    for kind, path in removed:
                        reservation = path if kind == 'directory' else path.parent
                        self.assertRegex(reservation.name,
                                         r'^\.' + re.escape(label) + r'\.(proposal|report)\.json\.\w+\.staging$')
                        self.assertEqual(reservation.parent.resolve(), folder.resolve())
                        if kind == 'file':   # a staging file has the name of its destination, inside the reservation
                            self.assertIn(path.name, (proposal.name, out.name))
                    self.assertEqual(len(removed), removals)   # the staged files and the two directories, no more
                    self.assertEqual(hidden(folder), [])

    def test_a_document_whose_report_cannot_be_put_in_place_stays_whole_and_the_error_says_so(self):
        said = 'the proposal document of this call stays at --proposal-file'
        with tempfile.TemporaryDirectory() as folder:
            folder = Path(folder)
            run = self.gap(folder)
            proposal, out = folder / 'proposal.json', folder / 'report.json'
            code, error = run(proposal, out)
            document, report = proposal.read_bytes(), out.read_bytes()
            self.assertEqual((code, error), (1, ''))
            proposal.unlink()
            # the document is put in place whole, by a link; the rename of the report fails
            with patch.object(observer.os, 'replace', Mock(side_effect=OSError('synthetic'))):
                code, error = run(proposal, out)
            self.assertEqual((code, proposal.read_bytes(), out.read_bytes(), hidden(folder)), (2, document, report, []))
            self.assertEqual((proposal.stat().st_mode & 0o777, proposal.stat().st_nlink), (0o600, 1))
            self.assertIn(said, error)
            # every other refusal leaves no document and does not say that one stays
            code, error = run(proposal, out)                       # the document that is there is not replaced
            self.assertEqual((code, proposal.read_bytes(), said in error), (2, document, False))
            proposal.unlink()
            with patch.object(observer.os, 'link', Mock(side_effect=OSError('synthetic: no links here'))):
                code, error = run(proposal, out)                   # a file system without links: nothing published
            self.assertEqual((code, proposal.exists(), out.read_bytes(), said in error, hidden(folder)),
                             (2, False, report, False, []))
            (folder / 'taken').mkdir()
            code, error = run(proposal, folder / 'taken')          # refused before anything is prepared
            self.assertEqual((code, proposal.exists(), said in error, hidden(folder)), (2, False, False, []))

    def test_a_reservation_that_cannot_be_removed_does_not_take_the_notice_of_the_document_that_stays(self):
        fixed = 'cycle observation refused: invalid invocation/configuration or unavailable observer\n'
        said = 'the proposal document of this call stays at --proposal-file: its report could not be put in place\n'
        real_replace = os.replace

        def no_report(source, target):
            if Path(target).name.endswith('.report.json'):
                raise OSError(errno.EROFS, 'synthetic: the report could not be put in place')
            return real_replace(source, target)
        with tempfile.TemporaryDirectory() as folder:
            folder = Path(folder)
            run = self.gap(folder)
            code, error = run(folder / 'whole.proposal.json', folder / 'whole.report.json')
            document = (folder / 'whole.proposal.json').read_bytes()
            self.assertEqual((code, error, hidden(folder)), (1, '', []))
            # the document is in place and the report cannot be: whichever reservation cannot be removed,
            # and whether it is its file or only its directory, the exit is 2 and the error output still
            # says that the document stays
            cases = [('report', ('report',), {}), ('document', ('proposal',), {}), ('both', ('report', 'proposal'), {}),
                     ('directories', ('report', 'proposal'), dict(calls=('rmdir',)))]
            for label, stuck, only in cases:
                with self.subTest(unremovable=label):
                    proposal, out = folder / f'{label}.proposal.json', folder / f'{label}.report.json'
                    names = [f'{label}.{kind}.json' for kind in stuck]
                    with contextlib.ExitStack() as stack:
                        stack.enter_context(patch.object(observer.os, 'replace', no_report))
                        for call, refusing in unremovable(*names, **only).items():
                            stack.enter_context(patch.object(observer.os, call, refusing))
                        code, error = run(proposal, out)
                    self.assertEqual((code, error), (2, fixed + said))
                    self.assertEqual((proposal.read_bytes(), out.exists()), (document, False))
                    # what could not be removed stays inside its reservation, and nowhere else
                    self.assertEqual([len(staged(folder, name)) for name in names], [0 if only else 1] * len(names))
                    self.assertEqual(len([name for name in hidden(folder) if name.startswith(f'.{label}.')]),
                                     len(names))
            # nothing was put in place: a reservation that cannot be removed does not make a document stay
            proposal, out = folder / 'unlinked.proposal.json', folder / 'unlinked.report.json'
            with contextlib.ExitStack() as stack:
                stack.enter_context(patch.object(observer.os, 'link', Mock(side_effect=OSError('synthetic: no links'))))
                for call, refusing in unremovable(proposal.name, out.name).items():
                    stack.enter_context(patch.object(observer.os, call, refusing))
                code, error = run(proposal, out)
            self.assertEqual((code, error, proposal.exists(), out.exists()), (2, fixed, False, False))

    def test_a_reservation_that_cannot_be_removed_does_not_turn_two_files_put_in_place_into_a_refusal(self):
        with tempfile.TemporaryDirectory() as folder:
            folder = Path(folder)
            run = self.gap(folder)
            proposal, out = folder / 'proposal.json', folder / 'report.json'
            code, error = run(proposal, out)
            document, report = proposal.read_bytes(), out.read_bytes()
            self.assertEqual((code, error, hidden(folder)), (1, '', []))
            proposal.unlink()
            out.unlink()
            with contextlib.ExitStack() as stack:
                for call, refusing in unremovable(proposal.name, out.name).items():
                    stack.enter_context(patch.object(observer.os, call, refusing))
                code, error = run(proposal, out)
            # both files are whole and in place: the call says what it found, as when nothing fails
            self.assertEqual((code, error, proposal.read_bytes(), out.read_bytes()), (1, '', document, report))
            # the reservation of the document stays with the other name of that same private file; the one
            # of the report stays empty
            [left] = staged(folder, proposal.name)
            self.assertTrue(left.samefile(proposal))
            self.assertEqual((left.parent.stat().st_mode & 0o777, left.stat().st_mode & 0o777), (0o700, 0o600))
            self.assertEqual((staged(folder, out.name), len(hidden(folder))), ([], 2))

    def test_a_report_that_cannot_be_put_fails_by_that_reason_when_its_reservation_cannot_be_removed(self):
        with tempfile.TemporaryDirectory() as folder:
            out = Path(folder) / 'report.json'
            observer._write(out, dict(value='first'), (ACCOUNT,))
            with contextlib.ExitStack() as stack:
                refused = Mock(side_effect=OSError('synthetic: the rename'))
                stack.enter_context(patch.object(observer.os, 'replace', refused))
                for call, refusing in unremovable(out.name).items():
                    stack.enter_context(patch.object(observer.os, call, refusing))
                with self.assertRaisesRegex(OSError, 'synthetic: the rename'):
                    observer._write(out, dict(value='second'), (ACCOUNT,))
            # the previous report stays; the new one is whole inside the reservation and is not a report
            self.assertEqual(json.loads(out.read_text()), dict(value='first'))
            [left] = staged(folder, out.name)
            self.assertEqual(json.loads(left.read_text()), dict(value='second'))
            # a report that was put in place is the report, whether or not its reservation could be removed
            with contextlib.ExitStack() as stack:
                for call, refusing in unremovable(out.name).items():
                    stack.enter_context(patch.object(observer.os, call, refusing))
                observer._write(out, dict(value='third'), (ACCOUNT,))
            self.assertEqual(json.loads(out.read_text()), dict(value='third'))
            self.assertEqual(len(hidden(folder)), 2)

    def test_a_process_killed_midway_leaves_no_incomplete_file_under_a_final_name(self):
        whole = len('document ' * 40)
        for where, final, reservations in (('1', (None, None), 1), ('2', (None, None), 2),
                                           ('between', (whole, None), 2)):
            with self.subTest(killed=where), tempfile.TemporaryDirectory() as folder:
                folder = Path(folder)
                proposal, out = folder / 'proposal.json', folder / 'report.json'
                done = subprocess.run([sys.executable, '-B', '-c', KILLED, str(SCRIPT), str(proposal), str(out), where],
                                      capture_output=True, text=True, timeout=600,
                                      env=dict(PYTHONPATH=os.pathsep.join(entry for entry in sys.path if entry),
                                               PATH='/usr/bin:/bin'))
                self.assertEqual(done.returncode, 9, done.stderr[-400:])
                # under a final name: nothing, or the whole document; never a part of a file
                self.assertEqual(tuple(path.stat().st_size if path.exists() else None for path in (proposal, out)),
                                 final)
                left = [path for path in folder.iterdir() if path not in (proposal, out)]
                self.assertEqual(len(left), reservations)
                for path in left:   # what a dead process leaves is its reservations, for this user only
                    self.assertRegex(path.name, r'^\.(proposal|report)\.json\.\w+\.staging$')
                    self.assertEqual((path.is_dir(), path.stat().st_mode & 0o777), (True, 0o700))

    def test_a_report_is_put_in_place_whole_or_the_previous_one_stays(self):
        with tempfile.TemporaryDirectory() as folder:
            out = Path(folder) / 'deep' / 'report.json'
            observer._write(out, dict(value='first'), (ACCOUNT,))
            self.assertEqual((json.loads(out.read_text()), out.stat().st_mode & 0o777), (dict(value='first'), 0o600))
            observer._write(out, dict(value='second'), (ACCOUNT,))
            self.assertEqual(json.loads(out.read_text()), dict(value='second'))
            real = os.fdopen
            for stage in ('write', 'flush', 'close'):
                def failing(descriptor, *args, stage=stage, **kwargs):
                    return FailingFile(real(descriptor, *args, **kwargs), stage)
                with self.subTest(failure=stage), self.assertRaises(OSError), \
                        patch.object(observer.os, 'fdopen', failing):
                    observer._write(out, dict(value='third'), (ACCOUNT,))
                self.assertEqual(json.loads(out.read_text()), dict(value='second'))
                self.assertEqual([p.name for p in out.parent.iterdir()], ['report.json'])
            with self.assertRaises(OSError), \
                    patch.object(observer.os, 'replace', Mock(side_effect=OSError('synthetic'))):
                observer._write(out, dict(value='third'), (ACCOUNT,))
            self.assertEqual(json.loads(out.read_text()), dict(value='second'))
            self.assertEqual([p.name for p in out.parent.iterdir()], ['report.json'])

    def test_each_file_is_prepared_in_a_directory_only_this_call_holds(self):
        with tempfile.TemporaryDirectory() as folder:
            folder = Path(folder)
            out = folder / 'report.json'
            # what looks like the reservation of another call, with its file, is neither used nor removed
            theirs = folder / '.report.json.abcdefgh.staging'
            theirs.mkdir()
            (theirs / 'report.json').write_text('of another call')
            real, seen = os.fdopen, []

            def watching(descriptor, *args, **kwargs):
                for path in staged(folder, out.name):
                    if os.path.samestat(os.fstat(descriptor), os.stat(path)):
                        seen.append((path.parent.name, path.parent.stat().st_mode & 0o777, path.stat().st_mode & 0o777,
                                     sorted(item.name for item in path.parent.iterdir())))
                return real(descriptor, *args, **kwargs)
            with patch.object(observer.os, 'fdopen', watching):
                observer._write(out, dict(value='first'), (ACCOUNT,))
                observer._write(out, dict(value='second'), (ACCOUNT,))
            # created for this user only, holding only the file being prepared, under a name of its own
            self.assertEqual([entry[1:] for entry in seen], [(0o700, 0o600, ['report.json'])] * 2)
            self.assertEqual(len({entry[0] for entry in seen} | {theirs.name}), 3)
            self.assertEqual((theirs / 'report.json').read_text(), 'of another call')
            self.assertEqual(sorted(path.name for path in folder.iterdir()), [theirs.name, 'report.json'])
            self.assertEqual(json.loads(out.read_text()), dict(value='second'))
            # a reservation that could not be made is a failure of the call, and nothing is touched
            with patch.object(observer.tempfile, 'mkdtemp', Mock(side_effect=OSError('synthetic'))), \
                    self.assertRaises(OSError):
                observer._write(out, dict(value='third'), (ACCOUNT,))
            self.assertEqual(json.loads(out.read_text()), dict(value='second'))

    def test_a_statement_is_judged_against_every_key_a_reading_may_touch(self):
        space = f'arn:aws:s3:::{BUCKET}/v2/DEV'

        def objects(document):
            report = report_of(document)
            return ({row['action']: row['result'] for row in report['requirements']
                     if row['resource_class'] == 'records-object'}, report)
        both = {'s3:GetObject': 'NOT_EVALUATED', 's3:GetObjectVersion': 'NOT_EVALUATED'}
        # a Deny narrower than the key space is never read as covered, and never proposed around
        for resource in (f'arn:aws:s3:::{BUCKET}/*.json', f'{space}/releases/42-7/*', f'{space}/state/x'):
            with self.subTest(deny=resource.rpartition(BUCKET)[2]):
                results, report = objects(policy(DenyPart=dict(Effect='Deny', Action='s3:GetObject*',
                                                               Resource=resource)))
                self.assertEqual(results, both)
                self.assertEqual((report['gap'], report['exit_code'], report['proposal']), (True, 1, None))
        spaces = [f'{space}/{name}/*' for name in ('releases', 'approvals', 'receipts', 'state')]
        results, report = objects(policy(RecordsRead=dict(Resource=spaces), DenyEvidence=dict(
            Effect='Deny', Action='s3:GetObject*', Resource=f'{space}/evidence/*.json')))
        self.assertEqual((results, report['proposal'], report['missing_actions']), (both, None, []))
        self.assertEqual({item['reason'] for item in report['not_proposable']}, {'STATEMENT_NOT_EVALUATED'})
        # an Allow narrower than the key space is neither covered nor a gap to close with a broader grant
        for resource in (f'{space}/*/*.json', [f'{space}/{name}/x' for name in observer.RECORD_SPACES]):
            with self.subTest(allow=str(resource)[-20:]):
                results, report = objects(policy(RecordsRead=dict(Resource=resource)))
                self.assertEqual((results, report['proposal']), (both, None))
        # narrower in one space and nothing in the others: only the others are a gap to close
        results, report = objects(policy(RecordsRead=dict(Resource=f'{space}/releases/42-7/*')))
        self.assertEqual(results, both)
        self.assertEqual([item['resources'] for item in report['proposal']['added']], [[
            f'<records-bucket>/v2/DEV/{name}/*' for name in ('approvals', 'evidence', 'receipts', 'state')]])
        # every form that takes all the keys under the prefix is covered
        for resource in ('*', 'arn:aws:s3:::*', f'arn:aws:s3:::{BUCKET}/*', f'arn:aws:s3:::{BUCKET}/v2/*',
                         f'{space}/*', f'arn:aws:s3:::{BUCKET}/v2/D?V/*', [f'{space}/{name}*' for name in
                                                                            observer.RECORD_SPACES]):
            with self.subTest(covered=str(resource)[-20:]):
                self.assertEqual(set(objects(policy(RecordsRead=dict(Resource=resource)))[0].values()), {'COVERED'})
        # the two Deny that take a whole space are both named, in whatever order they come
        denies = dict(DenyB=dict(Effect='Deny', Action='s3:GetObject', Resource='*'),
                      DenyA=dict(Effect='Deny', Action='s3:Get*', Resource=f'arn:aws:s3:::{BUCKET}/*'))
        for document in (policy(**denies), policy(**dict(reversed(denies.items())))):
            row = next(row for row in report_of(document)['requirements'] if row['action'] == 's3:GetObject')
            self.assertEqual((row['result'], row['statements']), ('DENIED', ['DenyA', 'DenyB']))

    def test_resources_keep_their_case_and_their_arn_segments_and_principals_are_not_read_as_plain(self):
        def images(document):
            return {row['result'] for row in report_of(document)['requirements']
                    if row['resource_class'] == 'image-repository'}
        exact = f'arn:aws:ecr:{REGION}:{ACCOUNT}:repository/image-base-*'
        self.assertEqual(images(policy(ImageBaseRepositories=dict(Resource=exact))), {'COVERED'})
        self.assertEqual(images(policy(ImageBaseRepositories=dict(Resource=exact.replace('image-base', 'Image-Base')))),
                         {'MISSING'})
        self.assertEqual(images(policy(ImageBaseRepositories=dict(Resource=f'arn:aws:ecr:{REGION}:*:repository/*'))),
                         {'COVERED'})   # a wildcard inside its own segment
        for spanning in ('arn:aws:ecr:*:repository/image-base-*', 'arn:aws:ecr:*', 'arn:*image-base-*'):
            with self.subTest(pattern=spanning):   # a match only by spanning segments is not decided here
                report = report_of(policy(ImageBaseRepositories=dict(Resource=spanning)))
                self.assertEqual(images(policy(ImageBaseRepositories=dict(Resource=spanning))), {'NOT_EVALUATED'})
                self.assertIsNone(report['proposal'])
        self.assertEqual(images(policy(ImageBaseRepositories=dict(Principal='*'))), {'NOT_EVALUATED'})
        folded = policy(ImageBaseRepositories=dict(Action=['ecr:DescribeImageſ', 'ecr:BatchGetImage']))
        self.assertEqual(images(folded),
                         {'MISSING', 'COVERED'})   # an action is compared without case, in ASCII only
        bucket = {row['result'] for row in report_of(policy(RecordsBucket=dict(
            Resource=f'arn:aws:s3:::{BUCKET.upper()}')))['requirements'] if row['resource_class'] == 'records-bucket'}
        self.assertEqual(bucket, {'MISSING'})
        odd = policy()
        odd['Statement'][0]['Sid'], odd['Statement'][1]['Sid'] = None, 7   # no name to sort by: no error
        self.assertEqual(len(hashlib.sha256(observer.canonical_policy(odd)).hexdigest()), 64)
        self.assertFalse(report_of(odd)['gap'])
        twice = observer.propose(policy(ImageBaseRepositories=None), CONFIG, ('go1-26', 'go1-26'))[1]
        self.assertEqual(len(twice[0]['Resource']), 1)   # a repeated artifact is one resource

    def test_the_result_is_compared_with_the_given_policy_before_it_is_returned(self):
        document = policy(ImageBaseRepositories=dict(Action=['ecr:DescribeImages']), **self.EXTRA)
        updated, added = observer.propose(document, CONFIG, self.ARTIFACTS)
        self.assertTrue(observer.preserves(document, updated))
        kept = len(document['Statement'])
        tampered = {
            'a Deny dropped': [s for s in updated['Statement'] if s.get('Effect') != 'Deny'],
            'a statement dropped': updated['Statement'][1:],
            'a statement edited': [dict(updated['Statement'][0], Resource='*'), *updated['Statement'][1:]],
            'a condition dropped': [{k: v for k, v in s.items() if k != 'Condition'} for s in updated['Statement']],
            'statements reordered': [*reversed(updated['Statement'][:kept]), *added],
            'nothing added': updated['Statement'][:kept],
            'a Deny added': [*updated['Statement'][:kept], dict(added[0], Effect='Deny')],
            'a conditioned Allow added': [*updated['Statement'][:kept], dict(added[0], Condition={})],
            'a name taken': [*updated['Statement'][:kept], dict(added[0], Sid='RecordsRead')],
            'a name repeated': [*updated['Statement'], dict(added[0])],
        }
        for label, statements in tampered.items():
            with self.subTest(tampered=label):
                self.assertFalse(observer.preserves(document, dict(updated, Statement=statements)))
        self.assertFalse(observer.preserves(document, dict(updated, Version='2008-10-17')))
        # and the composition itself is checked: a copy that lost its Deny is refused, not returned
        real = copy.deepcopy

        def lossy(value):
            value = real(value)
            return [s for s in value if s.get('Effect') != 'Deny'] if isinstance(value, list) else value
        with patch.object(observer.copy, 'deepcopy', lossy), self.assertRaises(ValueError):
            observer.propose(document, CONFIG, self.ARTIFACTS)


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
        opener = FakeOpener(AssertionError('a request left'))
        with patch.object(observer, 'build_opener', lambda *handlers: opener):
            get = observer.github_transport('synthetic-token')
            for path in (f'{BASE}/workflows/promote-dev.yml/dispatches', f'{BASE}/runs/1/rerun',
                         f'{BASE}/runs/1/cancel', f'{BASE}/artifacts/1/zip', '/repos/other/repo/actions/runs/1',
                         f'{BASE}/runs/1/approve', f'{BASE}/variables', f'{BASE}/runs/1?x=;', f'{BASE}/runs/1/',
                         f'{BASE}/runs/1/logs', f'{BASE}/runs/1\n', f'{BASE}/runs/1?a=1?b=2', f'{BASE}/runs/../1'):
                with self.subTest(path=path), self.assertRaises(ValueError):
                    get(path)
        self.assertEqual(opener.requests, [])

    def test_github_transport_only_sends_a_bounded_get_without_redirect_and_keeps_no_error_text(self):
        path, handlers = f'{BASE}/runs/1/attempts/1/jobs?per_page=100&page=1', []

        def transport(answer):
            opener = FakeOpener(answer)
            with patch.object(observer, 'build_opener', lambda *given: handlers.append(given) or opener):
                return opener, observer.github_transport('synthetic-token')
        opener, get = transport(FakeAnswer(200, b'{"jobs": []}', {'Content-Length': '12', 'Link': '<x>; rel="next"'}))
        self.assertEqual(get(path), Response(200, {'link': '<x>; rel="next"'}, b'{"jobs": []}'))
        (request, timeout), = opener.requests
        self.assertEqual((request.get_method(), request.full_url, request.data, timeout),
                         ('GET', 'https://api.github.com' + path, None, 30))
        self.assertEqual(request.get_header('Authorization'), 'Bearer synthetic-token')
        redirect, = handlers[0]
        self.assertIsInstance(redirect, observer.HTTPRedirectHandler)
        self.assertIsNone(redirect.redirect_request(request, None, 302, 'Found', {}, 'https://elsewhere.invalid/'))
        self.assertEqual(transport(FakeAnswer(200, b'{}', {}))[1](path), Response(200, {}, b'{}'))
        for answer in (FakeAnswer(200, b'{"jobs": []}', {'Content-Length': '13'}),      # a cut body
                       FakeAnswer(200, b'{"jobs": []}', {'Content-Length': 'twelve'}),
                       FakeAnswer(200, b' ' * 4_000_001, {}),                              # beyond the bound
                       URLError('synthetic'), TimeoutError('synthetic'), ConnectionResetError('synthetic')):
            with self.subTest(answer=getattr(answer, 'headers', answer)), self.assertRaises(reader.IncompleteRead):
                transport(answer)[1](path)
        with HTTPError('https://api.github.com' + path, 403, 'synthetic text of the service', {},
                       io.BytesIO(b'synthetic body')) as denied:
            self.assertEqual(transport(denied)[1](path), Response(403, {}, b''))

    def test_the_local_session_is_the_named_profile_pinned_as_the_driver_pins_its_own(self):
        from distroless_factory.drivers import sts
        with tempfile.TemporaryDirectory() as folder:
            config = Path(folder) / 'config'
            config.write_text('[profile synthetic-local]\nregion = sa-east-1\nmax_attempts = 9\n')
            ambient = dict(AWS_CONFIG_FILE=str(config), AWS_SHARED_CREDENTIALS_FILE=str(Path(folder) / 'none'),
                           AWS_PROFILE='another', AWS_ACCESS_KEY_ID='synthetic', AWS_SECRET_ACCESS_KEY='synthetic',
                           AWS_EC2_METADATA_DISABLED='true')
            with patch.dict(os.environ, ambient):
                session = observer.local_session('synthetic-local', REGION)
                core = session._session
                self.assertEqual((session.profile_name, session.region_name), ('synthetic-local', REGION))
                for name, value in sts.session_variables(REGION).items():
                    self.assertEqual(core.get_config_variable(name), value, name)
                pinned = core.get_default_client_config()
                self.assertEqual((pinned.connect_timeout, pinned.read_timeout, pinned.retries),
                                 (sts.CONNECT_TIMEOUT_SECONDS, sts.READ_TIMEOUT_SECONDS, sts.RETRIES))
                providers = {provider.METHOD for provider in core.get_component('credential_provider').providers}
                self.assertFalse(providers & set(observer.NOT_THE_PROFILE))
                # the profile has no credential: none is taken from the environment or from an instance
                self.assertIsNone(session.get_credentials())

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
            for document in (dict(value=f'arn:aws:iam::{ACCOUNT}:role/x'), dict(value=BUCKET), dict(value=ACCOUNT),
                             dict(value='arn:aws:s3:::another-bucket'), dict(nested=[dict(value='x' + BUCKET + 'y')])):
                with self.assertRaises(ValueError):
                    observer._write(out, document, (ACCOUNT, BUCKET))
            self.assertFalse(out.exists())
            observer._write(out, dict(value='closed'), (ACCOUNT, BUCKET))
            self.assertEqual(json.loads(out.read_text()), dict(value='closed'))


# What an import may do: load code. A connection or an AWS SDK at import is refused in a child process.
IMPORT_PROBE = '''
import importlib.util, json, socket, sys
class Refused(socket.socket):
    def __init__(self, *args, **kwargs):
        raise AssertionError('a socket was opened')
socket.socket = Refused
socket.create_connection = socket.getaddrinfo = lambda *args, **kwargs: Refused()
spec = importlib.util.spec_from_file_location('cycle_observer', sys.argv[1])
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
print(json.dumps(sorted(name for name in ('boto3', 'botocore', 'urllib3') if name in sys.modules)))
'''


def ticking():
    """A clock that is part of the capture: the n-th reading is always the same instant."""
    readings = iter(range(10_000))
    return lambda: datetime(2026, 11, 15, 16, 0, next(readings) % 60, tzinfo=timezone.utc).isoformat()


class LiveCollectionTests(unittest.TestCase):
    def sources(self, identity, profile):
        """``live_sources`` over stand-ins of the guard, the sessions and the clients: what it opens, in order."""
        from distroless_factory.drivers import ecr, s3, sts
        order, guard = [], SimpleNamespace(seen=[], refused=[])

        def install(allowed):
            order.append(('guard', {service: set(names) for service, names in allowed.items()}))
            return guard

        def opened(name):
            return lambda *args, **kwargs: order.append((name, args)) or name

        with patch.object(observer, '_sibling', lambda name: SimpleNamespace(install=install)), \
                patch.object(observer, 'local_session', opened('local_session')), \
                patch.object(sts, 'open_session', opened('open_session')), \
                patch.object(sts, 'caller_identity', lambda session, region: session), \
                patch.object(s3, 'new_s3_client', opened('s3_client')), \
                patch.object(ecr, 'new_ecr_client', opened('ecr_client')), \
                patch.object(s3, 'S3Transport', lambda client, **bound: ('s3', client, bound)), \
                patch.object(ecr, 'Boto3EcrTransport', lambda client, **bound: ('ecr', client, bound)):
            result = observer.live_sources(identity, profile, CONFIG, 'synthetic-token')
            return order, guard, result, result[2]()

    def test_importing_the_module_opens_no_socket_and_loads_no_aws_sdk(self):
        done = subprocess.run([sys.executable, '-B', '-c', IMPORT_PROBE, str(SCRIPT)], capture_output=True,
                              text=True, timeout=600,
                              env=dict(PYTHONPATH=os.pathsep.join(entry for entry in sys.path if entry),
                                       PATH='/usr/bin:/bin'))
        self.assertEqual((done.returncode, done.stdout.strip()), (0, '[]'), done.stderr[-400:])
        # by its text too: the SDK is only imported inside the functions of a collection, and the script
        # starts no process and opens no socket of its own
        tree = ast.parse(SCRIPT.read_text(encoding='utf-8'))
        imported = lambda nodes: {name.split('.')[0] for node in nodes for name in (
            [alias.name for alias in node.names] if isinstance(node, ast.Import) else
            [node.module or ''] if isinstance(node, ast.ImportFrom) else [])}
        self.assertFalse(imported(tree.body) & {'boto3', 'botocore', 'urllib3'})
        self.assertFalse([node.module for node in tree.body if isinstance(node, ast.ImportFrom)
                          and (node.module or '').startswith('distroless_factory.drivers')])
        self.assertFalse(imported(ast.walk(tree)) & {'subprocess', 'socket', 'multiprocessing', 'ctypes'})

    def test_role_mode_opens_the_profile_of_the_configuration_and_never_a_local_one(self):
        order, guard, (given, allowed, _, storage, registry, github), session = self.sources('role', '')
        self.assertEqual([name for name, _ in order], ['guard', 'open_session', 's3_client', 'ecr_client'])
        self.assertEqual(order[1][1], (CONFIG.profile, REGION))
        self.assertEqual(order[0][1]['sts'], {'GetCallerIdentity', 'AssumeRoleWithWebIdentity'})
        self.assertEqual((given, session), (guard, 'open_session'))
        self.assertEqual(allowed, observer.READ_OPERATIONS)
        self.assertEqual(storage, ('s3', 's3_client', dict(bucket=BUCKET, expected_owner=ACCOUNT, region=REGION)))
        self.assertEqual(registry, ('ecr', 'ecr_client', dict(region=REGION)))
        with self.assertRaises(ValueError):   # the GitHub side is the read-only transport, closed by path
            github(f'{BASE}/workflows/promote-dev.yml/dispatches')

    def test_local_mode_opens_only_the_named_profile_and_may_not_exchange_a_web_identity(self):
        order, _, (_, allowed, *_), session = self.sources('local', 'default')
        self.assertEqual([name for name, _ in order], ['guard', 'local_session', 's3_client', 'ecr_client'])
        self.assertEqual(order[1][1], ('default', REGION))
        self.assertEqual(order[0][1]['sts'], {'GetCallerIdentity'})
        self.assertEqual(allowed['sts'], {'GetCallerIdentity'})
        self.assertEqual({service: allowed[service] for service in ('s3', 'ecr')},
                         {service: observer.READ_OPERATIONS[service] for service in ('s3', 'ecr')})
        self.assertEqual(session, 'local_session')

    def test_nothing_is_opened_without_one_explicit_mode(self):
        for identity, profile in (('', ''), ('pipeline', ''), ('role', 'default'), ('local', ''), (None, 'default')):
            with self.subTest(identity=identity, profile=profile):
                with patch.object(observer, '_sibling', Mock(side_effect=AssertionError('guard asked'))), \
                        self.assertRaises(ValueError):
                    observer.live_sources(identity, profile, CONFIG, 'synthetic-token')
        with tempfile.TemporaryDirectory() as folder, patch.object(observer, 'live_sources') as live, \
                patch.dict(os.environ, dict(GITHUB_TOKEN='synthetic-token')):
            config, out, policy = configuration_file(folder), Path(folder) / 'report.json', Path(folder) / 'p.json'
            policy.write_text(json.dumps(dict(Version='2012-10-17', Statement=[])))
            observe = ['observe', '--config', str(config), '--config-sha256',
                       hashlib.sha256(config.read_bytes()).hexdigest(), '--release', 'r1-a1',
                       '--source-sha', SOURCE_SHA, '--units', 'go1-26', '--out', str(out)]
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(observer.main(observe), 2)   # no --identity: there is no default mode
                self.assertFalse(out.exists())
                # permissions reads two local files: a gap is its answer (exit 1), and no collector is asked
                self.assertEqual(observer.main(['permissions', '--config', str(config), '--policy-file',
                                                str(policy), '--units', 'go1-26', '--out', str(out)]), 1)
                self.assertTrue(json.loads(out.read_text())['gap'])
                live.assert_not_called()
                # the same invocation with its mode named is the one that reaches the collectors
                self.assertEqual(observer.main(observe + ['--identity', 'role']), 2)   # the stand-in gives none
            self.assertEqual([call.args[:2] + call.args[3:] for call in live.call_args_list],
                             [('role', '', 'synthetic-token')])

    def command(self, folder, f, *extra, identity='role', refused=(), token='synthetic-token', digest=None,
                config=None):
        """``main observe`` with the collectors of the offline models in place of the live ones."""
        folder = Path(folder)
        config = config or (folder / 'dev.toml' if (folder / 'dev.toml').exists() else configuration_file(folder))
        out = folder / 'report.json'
        out.unlink(missing_ok=True)
        guard = SimpleNamespace(seen=[('s3', 'GetObject'), ('sts', 'GetCallerIdentity')], refused=list(refused))
        live = Mock(return_value=(guard, observer.READ_OPERATIONS, f.identity, f.s3, f.ecr, f.actions))
        argv = ['observe', '--config', str(config), '--config-sha256',
                digest or hashlib.sha256(config.read_bytes()).hexdigest(), '--release', 'r100-a2', '--source-sha',
                SOURCE_SHA, '--units', 'go1-26', '--identity', identity, '--out', str(out), *extra]
        environment = dict(GITHUB_TOKEN=token) if token else {}
        with patch.object(observer, 'live_sources', live), patch.dict(os.environ, environment), \
                contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            if not token:
                os.environ.pop('GITHUB_TOKEN', None)
            code = observer.main(argv)
        return code, json.loads(out.read_text()) if out.exists() else None, live

    def test_the_command_binds_the_named_mode_and_writes_a_report_without_identifiers(self):
        reviewed = ACCOUNTS[Environment.DEV][0]
        role = dict(Account=reviewed, Arn=f'arn:aws:sts::{reviewed}:assumed-role/{ROLE}/synthetic', UserId='s')
        user = dict(Account=reviewed, Arn=f'arn:aws:iam::{reviewed}:user/synthetic-operator', UserId='s')
        with tempfile.TemporaryDirectory() as folder:
            f = fixture(('go1-26',), account=reviewed)
            f.identity.return_value = role
            code, report, live = self.command(folder, f)
            self.assertEqual(code, 0)
            self.assertEqual([call.args[:2] + call.args[3:] for call in live.call_args_list],
                             [('role', '', 'synthetic-token')])
            self.assertEqual((report['identity']['binding'], report['identity']['proves_pipeline_role_permission'],
                              report['complete'], report['exit_code']), (observer.ROLE, True, True, 0))
            self.assertEqual(report['guard'], dict(
                allowed={service: sorted(names) for service, names in sorted(observer.READ_OPERATIONS.items())},
                seen=['s3 GetObject', 'sts GetCallerIdentity'], refused=[]))
            self.assertEqual(report['config_sha256'],
                             hashlib.sha256((Path(folder) / 'dev.toml').read_bytes()).hexdigest())
            said = (Path(folder) / 'report.json').read_text()
            self.assertFalse([secret for secret in ('arn:aws', reviewed, BUCKET, ROLE) if secret in said])
            # the local mode never speaks for the role, even when the caller is the role
            f.identity.return_value = user
            code, report, live = self.command(folder, f, '--profile', 'default', identity='local')
            self.assertEqual((code, live.call_args.args[:2]), (0, ('local', 'default')))
            self.assertEqual((report['identity']['binding'], report['identity']['proves_pipeline_role_permission']),
                             (observer.LOCAL, False))
            f.identity.return_value = role
            code, report, _ = self.command(folder, f, '--profile', 'default', identity='local')
            self.assertEqual((code, report['identity']['binding']), (0, observer.LOCAL))
            self.assertIs(report['identity']['proves_pipeline_role_permission'], False)
            # a user is not the role
            f.identity.return_value = user
            code, report, _ = self.command(folder, f)
            self.assertEqual((code, len(report['reads']), report['units']), (1, 1, []))

    def test_the_command_fails_closed_on_a_refused_operation_a_wrong_digest_a_missing_token_or_an_identifier(self):
        reviewed = ACCOUNTS[Environment.DEV][0]
        role = dict(Account=reviewed, Arn=f'arn:aws:sts::{reviewed}:assumed-role/{ROLE}/synthetic', UserId='s')
        with tempfile.TemporaryDirectory() as folder:
            f = fixture(('go1-26',), account=reviewed)
            f.identity.return_value = role
            code, report, _ = self.command(folder, f, refused=[('s3', 'PutObject')])
            self.assertEqual((code, report['complete'], report['exit_code'], report['guard']['refused']),
                             (1, False, 1, ['s3 PutObject']))
            for label, changes in (('digest', dict(digest='a' * 64)), ('token', dict(token=''))):
                with self.subTest(refused=label):
                    code, report, live = self.command(folder, f, **changes)
                    self.assertEqual((code, report), (2, None))
                    live.assert_not_called()
            # an answer that repeats an identifier of the destination is not written: exit 2, no report
            for field, value in (('name', 'evidence-of-' + BUCKET), ('name', 'role-' + ROLE), ('name', reviewed)):
                with self.subTest(identifier=value[:12]):
                    leaking = fixture(('go1-26',), account=reviewed)
                    leaking.identity.return_value = role
                    leaking.actions.artifacts[0][field] = value
                    self.assertEqual(self.command(folder, leaking)[:2], (2, None))
            # the configuration of another destination shape is refused before any collector
            other = Path(folder) / 'other'
            other.mkdir()
            shaped = configuration_file(other)
            shaped.write_text(shaped.read_text().replace('base_prefix = ""', 'base_prefix = "synthetic/"'))
            code, report, live = self.command(folder, f, config=shaped)
            self.assertEqual((code, report), (2, None))
            live.assert_not_called()

    def test_the_same_capture_gives_the_same_bytes_and_a_later_capture_is_another_report(self):
        def capture(clock, **arrangement):
            return json.dumps(run(fixture(**arrangement), clock=clock), sort_keys=True).encode()
        first, again = capture(ticking()), capture(ticking())
        self.assertEqual(first, again)
        later = iter(range(10_000))
        other = capture(lambda: datetime(2026, 11, 16, 9, 0, next(later) % 60, tzinfo=timezone.utc).isoformat())
        self.assertNotEqual(first, other)   # the clock readings are part of the capture
        self.assertNotEqual(first, capture(ticking(), promoted=False))   # and so are the answers
        # the order the caller gives the units or the statements in is not part of the capture
        self.assertEqual(observer._units('python3-14 go1-26'), observer._units('go1-26 python3-14'))
        reversed_units = fixture()
        reversed_units.request.units = tuple(reversed(reversed_units.request.units))
        self.assertEqual(first, json.dumps(run(reversed_units, clock=ticking()), sort_keys=True).encode())
        document = policy()
        swapped = dict(Statement=list(reversed(document['Statement'])), Version=document['Version'])
        self.assertEqual(*(json.dumps(observer.permissions(given, CONFIG, ('go1-26', 'go1-26-dev')), sort_keys=True)
                           for given in (document, swapped)))

    def test_a_complete_collection_is_never_a_concluded_cycle(self):
        stopped = run(fixture(registered=False, approved=False, promoted=False))
        finished = run(fixture())
        for report in (stopped, finished):
            self.assertEqual((report['complete'], report['exit_code'], report['grants_promotion_authorization']),
                             (True, 0, False))
            self.assertEqual(report['complete_means'], 'EVERY_READING_CONCLUDED_NOT_CYCLE_CONCLUDED')
            self.assertFalse({'concluded', 'finished', 'cycle_complete', 'next_action'} & set(report))
        self.assertEqual(step(stopped, 'promote')['runs_read'], observer.ABSENT)
        self.assertEqual(step(finished, 'promote')['runs_read'], observer.FOUND)

    def test_a_missing_receipt_is_an_absence_and_never_a_refusal(self):
        report = run(fixture(promoted=False))
        promote = step(report, 'promote')
        members = report['units'][0]['members']
        # the whole fact, so that nothing beside the absences is said: no status, no outcome, no verdict
        self.assertEqual(promote, dict(
            runs_read=observer.ABSENT, runs=[], history_read=observer.ABSENT, receipts=[],
            states={member: dict(read=observer.ABSENT) for member in members},
            stable={member: dict(read=observer.ABSENT, digest=None, is_release_digest=False) for member in members}))
        self.assertFalse([status.value for status in TerminalStatus if status.value in json.dumps(promote)])
        self.assertEqual((report['complete'], report['consistent']), (True, True))
        self.assertIn('EVIDENCE_ARTIFACT_CONTENT', report['not_verified'])

    def test_promote_runs_named_by_the_qualified_release_are_runs_of_this_cycle_and_approvals_only_by_the_policy_title(self):
        qualified = f'{observer.REPOSITORY}@r100-a2'
        f = fixture(('go1-26',))
        for run_document_ in f.actions.runs:
            title = run_document_['display_title']
            if title.startswith('promote DEV'):
                run_document_['display_title'] = title.replace('r100-a2', qualified)
        # The policy workflow takes the release only as r<run>-a<attempt>, and its whole run name is compared.
        for number, title in enumerate((
                'approve DEV Release other/repo@r100-a2 by policy', 'approve DEV Release r100-a20 by policy',
                f'approve DEV Release {qualified} by policy', 'approve DEV Release r100-a2',
                'approve DEV Release r100-a2 by policy ', 'approve DEV Release r100-a2 by policy again',
                'reapprove DEV Release r100-a2 by policy', 'approve DEV Release r100-a2  by policy',
                'approve DEV release r100-a2 by policy', 'approve DEV Release r100-a1 by policy',
                'approve DEV Release r10-a2 by policy', 'approve DEV Release r100-a2 by policy\n'), 401):
            f.actions.runs.append(run_document(number, 1, 'approve', OPERATION_SHA, title))
        report = run(f)
        self.assertEqual([fact['run'] for fact in step(report, 'approve')['runs']], [400])
        promote = step(report, 'promote')
        self.assertEqual((promote['runs_read'], [fact['run'] for fact in promote['runs']]), (observer.FOUND, [500]))
        self.assertEqual(promote['runs'][0]['linked_by'], ['RUN_NAME_LABEL', 'RECEIPT_OP_ID'])
        self.assertEqual(report['exit_code'], 0)
        # a promotion still running has no receipt: its run is found by the label, in either form
        running = fixture(('go1-26',), promoted=False)
        running.actions.runs.append(run_document(500, 1, 'promote', OPERATION_SHA,
                                                 f'promote DEV {qualified} window synthetic', None,
                                                 status='in_progress'))
        promote = step(run(running), 'promote')
        self.assertEqual((promote['runs_read'], promote['runs'][0]['status'], promote['receipts']),
                         (observer.FOUND, 'in_progress', []))
        # Every approval run of the release is a fact, the refused ones too: the observer does not choose one.
        several = fixture(('go1-26',))
        several.actions.runs = [r for r in several.actions.runs if r['id'] != 400]
        for number, conclusion in ((410, 'failure'), (411, 'failure'), (412, 'success'), (413, 'success')):
            several.actions.runs.append(run_document(number, 1, 'approve', OPERATION_SHA,
                                                     'approve DEV Release r100-a2 by policy', conclusion))
        self.assertEqual([(fact['run'], fact['conclusion']) for fact in step(run(several), 'approve')['runs']],
                         [(410, 'failure'), (411, 'failure'), (412, 'success'), (413, 'success')])

    def test_a_consumer_smoke_run_is_of_this_cycle_only_by_the_exact_name_of_its_unit_and_release(self):
        f = fixture(('go1-26', 'python3-14'))
        own = {str(unit): 350 + unit.position for unit in f.request.units}
        qualified = f'{observer.REPOSITORY}@r100-a2'
        for number, title in enumerate((
                'consumer smoke DEV go1-26 r100-a20', 'consumer smoke DEV go1-26 r100-a1', 'consumer smoke DEV go1-26 r10-a2',
                'consumer smoke DEV go1-26 r1000-a2', 'consumer smoke DEV go1-2 r100-a2', 'consumer smoke DEV go1-26-dev r100-a2',
                'consumer smoke DEV go1-261 r100-a2', 'consumer smoke DEV go1 r100-a2', f'consumer smoke DEV go1-26 {qualified}',
                'consumer smoke DEV go1-26  r100-a2', 'consumer smoke DEV  go1-26 r100-a2', 'consumer smoke DEV go1-26 r100-a2 ',
                ' consumer smoke DEV go1-26 r100-a2', 'consumer smoke DEV go1-26 r100-a2 again',
                'consumer smoke DEV go1-26 python3-14 r100-a2', 'consumer smoke DEV r100-a2', 'consumer smoke DEV go1-26',
                'consumer smoke DEV  r100-a2', 'consumer smoke dev go1-26 r100-a2', 'smoke DEV go1-26 r100-a2',
                'consumer smoke DEV java21 r100-a2', 'consumer smoke DEV python3-13 r100-a2',
                'consumer smoke DEV go1-26 r100-a2\n', 'approve DEV Release r100-a2 by policy'), 3000):
            f.actions.runs.append(run_document(number, 1, 'consumer_smoke', OPERATION_SHA, title))
        report = run(f)
        self.assertEqual(report['exit_code'], 0)
        for position, unit in enumerate(report['units']):
            smoke = step(report, 'consumer_smoke', position)
            self.assertEqual((unit['unit'], smoke['runs_read'], [fact['run'] for fact in smoke['runs']]),
                             (unit['unit'], observer.FOUND, [own[unit['unit']]]))
        # The run of one unit is never listed under the other, and no run is listed under the approval.
        self.assertEqual(set(own.values()) & {fact['run'] for fact in step(report, 'approve')['runs']}, set())
        self.assertNotEqual(own['go1-26'], own['python3-14'])
        # A title that is the one of the unit and release is taken whatever the run says of itself.
        self.assertEqual(observer._labels('consumer_smoke', RID, f.request.units[0], observer.REPOSITORY),
                         (('consumer smoke DEV go1-26 r100-a2',), False))
        self.assertEqual(observer._labels('approve', RID, f.request.units[0], observer.REPOSITORY),
                         (('approve DEV Release r100-a2 by policy',), False))

    def test_every_consumer_smoke_run_of_a_unit_is_a_fact_and_none_is_chosen(self):
        """Two runs of one unit, a failed one, one in flight and a second attempt: each is listed as it is."""
        f = fixture(('go1-26',))
        first = 350 + f.request.units[0].position
        title = 'consumer smoke DEV go1-26 r100-a2'
        f.actions.runs.append(run_document(3601, 1, 'consumer_smoke', READ_SHA, title))
        f.actions.runs.append(run_document(3602, 1, 'consumer_smoke', OPERATION_SHA, title, 'failure'))
        f.actions.runs.append(run_document(3603, 1, 'consumer_smoke', OPERATION_SHA, title, None, status='in_progress'))
        f.actions.runs.append(run_document(3604, 2, 'consumer_smoke', OPERATION_SHA, title))
        report = run(f)
        smoke = step(report, 'consumer_smoke')
        self.assertEqual([(fact['run'], fact['attempt'], fact['status'], fact['conclusion'], fact['head_sha'],
                           fact['earlier_attempts_not_read']) for fact in smoke['runs']],
                         [(first, 1, 'completed', 'success', OPERATION_SHA, 0),
                          (3601, 1, 'completed', 'success', READ_SHA, 0),
                          (3602, 1, 'completed', 'failure', OPERATION_SHA, 0),
                          (3603, 1, 'in_progress', None, OPERATION_SHA, 0),
                          (3604, 2, 'completed', 'success', OPERATION_SHA, 1)])
        self.assertEqual({tuple(fact['linked_by']) for fact in smoke['runs']}, {('RUN_NAME_LABEL',)})
        # Nothing in the step says which run counts, that the consumer smoke passed, or what comes next.
        self.assertEqual(sorted(smoke), ['runs', 'runs_read'])
        self.assertFalse({'result', 'passed', 'chosen', 'smoke_runs', 'verdict', 'next_action'} & set(json.dumps(smoke).split('"')))
        self.assertEqual(report['sha_roles']['consumer_smoke'], sorted({OPERATION_SHA, READ_SHA}))
        self.assertIn('RUN_NAME_LABEL_AS_PROOF', report['not_verified'])
        self.assertIn('EVIDENCE_ARTIFACT_CONTENT', report['not_verified'])
        # A release with its record and its approval and no consumer smoke run: a confirmed absence, a fact as it is.
        without = run(fixture(('go1-26',), smoked=False))
        self.assertEqual((step(without, 'consumer_smoke'), without['complete'], without['exit_code']),
                         (dict(runs_read=observer.ABSENT, runs=[]), True, 0))
        self.assertEqual(step(without, 'approve')['record']['read'], observer.FOUND)

    def test_the_labels_are_the_run_names_the_two_workflow_files_render_and_the_ones_of_the_real_runs(self):
        workflows = ROOT / '.github/workflows'
        unit = UnitId.parse('go1-26')
        release = ReleaseId.parse('r44981190456-a1')
        for name, file in (('consumer_smoke', 'consumer-smoke-dev.yml'), ('approve', 'approve-policy-dev.yml')):
            self.assertEqual(observer.WORKFLOWS[name], f'.github/workflows/{file}')
            lines = [line for line in (workflows / file).read_text(encoding='utf-8').split('\n')
                     if line.startswith('run-name: ')]
            self.assertEqual(len(lines), 1, file)
            rendered = lines[0][len('run-name: '):].replace('${{ inputs.unit }}', str(unit)).replace(
                '${{ inputs.release }}', str(release))
            self.assertNotIn('${{', rendered)
            self.assertEqual(observer._labels(name, release, unit, observer.REPOSITORY), ((rendered,), False))
        # The titles of the real runs of release r44981190456-a1 (2026-11-22), as the Actions API gives them: the two
        # consumer smoke runs of the unit and release, and the five approval runs, share one title each.
        smoke, approve = (observer._labels(name, release, unit, observer.REPOSITORY)[0] for name in ('consumer_smoke', 'approve'))
        self.assertEqual((smoke, approve), (('consumer smoke DEV go1-26 r44981190456-a1',),
                                            ('approve DEV Release r44981190456-a1 by policy',)))
        # And the real consumer smoke runs of another release of the unit, and of another unit, have other titles.
        for other in ('consumer smoke DEV go1-26 r43020204883-a1', 'consumer smoke DEV python3-13 r44539660562-a1'):
            self.assertNotIn(other, smoke)

    def test_the_runs_of_the_workflow_of_the_human_approver_are_not_read(self):
        f = fixture(('go1-26',))
        old = run_document(450, 1, 'approve', OPERATION_SHA, 'approve DEV Release r100-a2',
                           path='.github/workflows/approve-dev.yml')
        f.actions.runs.append(old)
        report = run(f)
        self.assertFalse([call for call in f.actions.calls if 'approve-dev.yml' in call])
        self.assertEqual([fact['run'] for fact in step(report, 'approve')['runs']], [400])
        self.assertNotIn('approve-dev.yml', json.dumps(report))
        self.assertNotIn('approve-dev.yml', SCRIPT.read_text(encoding='utf-8'))
        self.assertEqual(sorted(set(report['workflows'].values())), sorted(
            f'.github/workflows/{name}' for name in (
                'build-scan-publish-dev.yml', 'sign-dev.yml', 'release-register-dev.yml', 'consumer-smoke-dev.yml',
                'approve-policy-dev.yml', 'promote-dev.yml', 'independent-read-dev.yml')))
        # The record of an approval is read whoever wrote it: the observer reads no approver from it.
        self.assertEqual(sorted(step(report, 'approve')['record']), ['approved_at', 'binds_release', 'read'])
        # The real transport reads the listing of the two workflows, and no other kind of address of them.
        for name in ('consumer-smoke-dev.yml', 'approve-policy-dev.yml'):
            self.assertIsNotNone(observer._PATH.fullmatch(f'{BASE}/workflows/{name}/runs?per_page=100&page=1'))
            self.assertIsNone(observer._PATH.fullmatch(f'{BASE}/workflows/{name}/dispatches'))

    def test_a_sign_run_of_several_units_is_a_run_of_each_unit_it_names_and_of_no_other(self):
        f = fixture(('go1-26', 'python3-14'))
        f.actions.runs = [r for r in f.actions.runs if 'sign-dev' not in r['path']]
        for run_id, title in ((250, 'sign DEV go1-26 python3-14 build 100'), (251, 'sign DEV go1-26  java21 build 100'),
                              (252, 'sign DEV go1-26-dev python3-14x build 100'), (253, 'sign DEV go1-26 build 1000'),
                              (254, 'sign DEV  build 100'), (255, 'resign DEV go1-26 build 100')):
            f.actions.runs.append(run_document(run_id, 1, 'sign', SOURCE_SHA, title))
        report = run(f)
        self.assertEqual([fact['run'] for fact in step(report, 'sign', 0)['runs']], [250, 251])
        self.assertEqual([fact['run'] for fact in step(report, 'sign', 1)['runs']], [250])
        self.assertEqual(report['exit_code'], 0)

    def test_a_reading_the_journal_lowered_gives_no_fact_of_its_value(self):
        for path, where in ((f'{BASE}/workflows/sign-dev.yml/runs', lambda r: step(r, 'sign')),
                            (f'{BASE}/workflows/approve-policy-dev.yml/runs', lambda r: step(r, 'approve')),
                            (f'{BASE}/workflows/consumer-smoke-dev.yml/runs', lambda r: step(r, 'consumer_smoke')),
                            (f'{BASE}/runs/100/attempts/2/jobs', None)):
            with self.subTest(path=path.rpartition('/actions')[2]):
                f, steps, back = fixture(('go1-26',)), iter(range(10_000)), []
                if 'approve' in path:
                    f.actions.runs = [run for run in f.actions.runs if 'approve' not in run['path']]
                actions = f.actions

                def answering(asked, actions=actions, path=path, back=back):
                    if asked.startswith(path):
                        back.append(True)   # the clock steps back while this answer is on its way
                    return actions(asked)

                def clock(steps=steps, back=back):
                    second = next(steps)
                    return datetime(2026, 11, 15, 15 if back and back.pop() else 16, second // 60, second % 60,
                                    tzinfo=timezone.utc).isoformat()
                f.actions = answering
                report = run(f, clock=clock)
                lowered = [row for row in report['reads'] if row.get('reason') == 'INVALID_READING_INTERVAL']
                self.assertTrue(lowered)
                self.assertEqual((report['complete'], report['exit_code']), (False, 1))
                if where is None:
                    self.assertEqual([step(report, name)['job'] for name in ('build', 'scan', 'publish')],
                                     [dict(read=observer.UNKNOWN)] * 3)
                else:
                    self.assertEqual((where(report)['runs_read'], where(report)['runs']), (observer.UNKNOWN, []))

    def test_an_answer_of_another_shape_or_a_failed_record_reading_says_what_was_not_read(self):
        f = fixture(('go1-26',))
        f.actions.jobs.append(dict(id=799, name=['not', 'text'], status='completed'))
        report = run(f)
        self.assertEqual((report['exit_code'], step(report, 'build')['job']['read']), (0, observer.FOUND))
        f = fixture(('go1-26',))
        f.s3.get.side_effect = StorageError(403, 'AccessDenied')
        report = run(f)
        self.assertEqual(step(report, 'register')['record'], dict(read=observer.DENIED))
        self.assertEqual(step(report, 'sign')['signature'], dict(read=observer.NOT_READ,
                                                                 reason='RELEASE_RECORD_NOT_READ'))
        self.assertEqual({image['reason'] for image in step(report, 'publish')['images'].values()},
                         {'DIGEST_SOURCE_NOT_READ'})
        absent = run(fixture(('go1-26',), registered=False, approved=False, promoted=False))
        self.assertEqual(step(absent, 'sign')['signature']['reason'], 'NO_RELEASE_RECORD')
        self.assertEqual({image['reason'] for image in step(absent, 'publish')['images'].values()},
                         {'NO_DIGEST_SOURCE'})

    def test_each_step_names_the_workflow_its_runs_are_bound_to(self):
        report = run(fixture())
        self.assertEqual(list(report['workflows']), list(observer.STEPS))
        self.assertEqual({report['workflows'][name] for name in ('build', 'scan', 'publish')},
                         {observer.WORKFLOWS['build']})
        self.assertEqual(observer.LISTED, ('sign', 'register', 'consumer_smoke', 'approve', 'promote', 'independent_read'))
        self.assertEqual(observer.LISTED, tuple(name for name in observer.STEPS if name not in ('build', 'scan', 'publish')))
        for name in observer.LISTED:
            self.assertEqual(report['workflows'][name], observer.WORKFLOWS[name])
        self.assertEqual((report['workflows']['consumer_smoke'], report['workflows']['approve']),
                         ('.github/workflows/consumer-smoke-dev.yml', '.github/workflows/approve-policy-dev.yml'))


if __name__ == '__main__':
    unittest.main()
