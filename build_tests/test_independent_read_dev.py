"""F-4 local: canonical codecs, FakeBucket/ModelTransport and existing ECR model.

All identities, records, signatures/references and images below are SYNTHETIC.
Arrangement writes to in-memory models occur before observing the read-only collector.
No AWS, hosted run, cryptographic signature or R2 operation is proven here.
"""
from dataclasses import replace
from datetime import datetime, timezone
from contextlib import nullcontext
import importlib.util
import json
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from distroless_factory.adapters.release_codec import encode_approval, encode_release
from distroless_factory.adapters.receipt_codec import encode_evidence, encode_receipt
from distroless_factory.adapters.s3_receipts import ListingPage, ResponseLost, StorageError
from distroless_factory.adapters.state_codec import encode_state
from distroless_factory.catalog.units import canonical_units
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
SPEC = importlib.util.spec_from_file_location('independent_read_dev', ROOT / 'pipeline/scripts/independent_read_dev.py')
reader = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(reader)
ACCOUNT, REGION = '111122223333', 'us-east-1'
ROLE, BUCKET = 'synthetic-f4-role', 'synthetic-f4-records'
PRODUCER = ProducerIdentity(reader.REPOSITORY, 42, 7)
RID = ReleaseId.parse('r100-a2')
REF = ReleaseRef(PRODUCER, RID)
OP = OperationId.parse('op-promote-r200-a3')
SOURCE_SHA, OPERATION_SHA, COLLECTOR_SHA = 'a' * 40, 'b' * 40, 'c' * 40
NOW = datetime(2026, 11, 15, 15, 0, tzinfo=timezone.utc)
CONFIG = EnvironmentConfiguration(Environment.DEV, ACCOUNT, REGION, 'synthetic',
                                  f'arn:aws:iam::{ACCOUNT}:role/{ROLE}', 'policies', 'system', None,
                                  'synthetic-f4-window', RecordsConfiguration(BUCKET, '', ()),
                                  RegistryConfiguration('image-base-'))


def fixture(names=('go1-26', 'python3-14'), operation=True):
    request = SimpleNamespace(release_id=RID, source_sha=SOURCE_SHA, units=tuple(UnitId.parse(n) for n in names),
                              operation=str(OP) if operation else '', operation_sha=OPERATION_SHA if operation else '',
                              collector_run='r300-a1', collector_sha=COLLECTOR_SHA)
    bucket, world = FakeBucket(page_size=1), FakeWorld(Hypotheses(accepted_media_types_include_indexes=True))
    publisher = Publisher(world, ACCOUNT, REGION)
    images = []
    for unit in request.units:
        for artifact in unit.unit.members:
            repository = 'image-base-' + artifact
            publisher.repository(repository)
            text, digest = publisher.index(repository, 'synthetic-f4:' + artifact)
            publisher.point(repository, 'stable', text)
            images.append(ImageCandidate(artifact, digest, BuildTag('151126-1200', RID)))
    release = Release(REF, SOURCE_SHA, tuple(images))
    provenance = dict(source_run='100', source_attempt='2', build_evidence='synthetic:build', scan_evidence='synthetic:scan')
    if len(request.units) == 1:
        provenance['signature'] = 'synthetic:not-a-real-signature'
    else:
        provenance['signatures'] = {str(u): 'synthetic:not-a-real-signature' for u in request.units}
    bucket.put_object('v2/DEV/releases/42-7/r100-a2.json', encode_release(release, provenance), if_none_match=True)
    bucket.put_object('v2/DEV/approvals/42-7/r100-a2.json',
                      encode_approval(Approval(REF, Environment.DEV, NOW), 'synthetic:owner'), if_none_match=True)
    for unit in request.units:
        digests = tuple((image.artifact, image.digest) for image in images if image.artifact in unit.unit.members)
        receipt = TerminalReceipt(unit, OP, Environment.DEV, REF, TerminalStatus.PROMOTED, NOW, digests)
        event = DerivedEvidence(EvidenceKind.COMPLETED, unit, OP, Environment.DEV, REF, NOW)
        bucket.put_object(f'v2/DEV/receipts/{unit}/{OP}.json', encode_receipt(receipt), if_none_match=True)
        bucket.put_object(f'v2/DEV/evidence/{unit}/{OP}/COMPLETED.json', encode_evidence(event), if_none_match=True)
        for artifact, digest in digests:
            bucket.put_object(f'v2/DEV/state/{artifact}.json',
                              encode_state(ArtifactState(Environment.DEV, artifact, REF, digest)))

    def github(path):
        operation_read = '/runs/200/' in path
        return dict(id=200 if operation_read else 100, run_attempt=3 if operation_read else 2,
                    event='workflow_dispatch', head_repository=dict(id=42),
                    head_sha=OPERATION_SHA if operation_read else SOURCE_SHA, status='completed', conclusion='success',
                    path='.github/workflows/promote-dev.yml' if operation_read else '.github/workflows/build-scan-publish-dev.yml',
                    repository=dict(full_name=reader.REPOSITORY, id=42, owner=dict(id=7)))

    return SimpleNamespace(request=request, bucket=bucket, release=release, world=world,
                           s3=Mock(wraps=ModelTransport(bucket)),
                           ecr=Mock(wraps=EcrModelTransport(world.client(ACCOUNT, REGION))),
                           github=Mock(side_effect=github), identity=Mock(return_value=dict(
                               Account=ACCOUNT, Arn=f'arn:aws:sts::{ACCOUNT}:assumed-role/{ROLE}/synthetic-session',
                               UserId='synthetic-user')))


def run(f):
    # Mock wraps does not forward non-callable attributes.
    f.ecr.region = REGION
    return reader.collect(f.request, CONFIG, PRODUCER, identity=f.identity, s3=f.s3, ecr=f.ecr,
                          github_get=f.github)


class CollectionTests(unittest.TestCase):
    def test_multirelease_all_members_platforms_records_and_links(self):
        f = fixture()
        report = run(f)
        self.assertEqual(report['exit_code'], 0, json.dumps(report, indent=2))
        self.assertTrue(report['complete'])
        self.assertEqual([m['member'] for m in report['members']], [i.artifact for i in f.release.images])
        self.assertEqual([len(m['platforms']) for m in report['members']], [2] * 4)
        self.assertEqual({row['result'] for row in report['reads']}, {reader.FOUND})
        self.assertEqual({row['service'] for row in report['reads']}, {'sts', 'github', 's3', 'ecr'})
        self.assertTrue(any(row.get('version_id_sha256') for row in report['reads']))
        self.assertFalse([call for call in f.s3.mock_calls if call[0].startswith(('put', 'delete'))])
        self.assertFalse([call for call in f.ecr.mock_calls if call[0] not in ('get_manifest', 'describe_tag')])
        for row in report['reads']:
            self.assertEqual(row['source_sha'], SOURCE_SHA)
            self.assertEqual(row['region'], REGION)
            self.assertLessEqual(row['started_at'], row['completed_at'])
        self.assertFalse(report['iam_read_only'])
        self.assertEqual(report['temporal_consistency'], 'SEQUENTIAL_NON_ATOMIC')
        self.assertEqual(report['collector']['sha'], COLLECTOR_SHA)
        self.assertNotEqual(SOURCE_SHA, OPERATION_SHA)

    def test_every_catalog_unit_uses_its_members_without_a_workflow_list(self):
        for unit in canonical_units():
            with self.subTest(unit=unit.unit_id):
                report = run(fixture((unit.unit_id,), operation=False))
                self.assertEqual(report['exit_code'], 0)
                self.assertEqual([m['member'] for m in report['members']], list(unit.members))

    def test_release_scope_never_claims_or_reads_unrequested_operational_state(self):
        report = run(fixture(operation=False))
        self.assertEqual(report['exit_code'], 0)
        self.assertFalse({r['operation'] for r in report['reads']} & {'receipt', 'events', 'approval_record', 'state', 'stable'})

    def test_historical_monounit_and_optional_started_event_remain_valid(self):
        f = fixture(('go1-26',))
        event = DerivedEvidence(EvidenceKind.STARTED, f.request.units[0], OP, Environment.DEV, REF, NOW)
        f.bucket.put_object(f'v2/DEV/evidence/go1-26/{OP}/STARTED.json', encode_evidence(event), if_none_match=True)
        report = run(f)
        self.assertEqual(report['exit_code'], 0)
        self.assertTrue(any(r.get('is_truncated') for r in report['reads']))

    def test_empty_identity_or_github_response_is_not_resource_absence(self):
        for source in ('identity', 'github'):
            f = fixture()
            mock = getattr(f, source)
            mock.side_effect = None
            mock.return_value = None
            report = run(f)
            self.assertEqual(report['exit_code'], 1)
            self.assertIn(reader.INCOMPLETE, [r['result'] for r in report['reads']])
            self.assertNotIn(reader.ABSENT, [r['result'] for r in report['reads']])

    def test_reversed_read_interval_prevents_a_complete_result(self):
        f = fixture(operation=False)
        f.ecr.region = REGION
        moments = iter(['2026-11-15T15:01:00+00:00', '2026-11-15T15:02:00+00:00'])
        report = reader.collect(f.request, CONFIG, PRODUCER, identity=f.identity, s3=f.s3, ecr=f.ecr,
                                github_get=f.github, clock=lambda: next(moments, '2026-11-15T15:00:00+00:00'))
        self.assertEqual(report['exit_code'], 1)
        self.assertEqual(report['reads'][0]['reason'], 'INVALID_READING_INTERVAL')

    def test_absent_release_is_named_and_never_success(self):
        f = fixture()
        f.s3.get.side_effect = StorageError(404, 'NoSuchKey')
        report = run(f)
        self.assertFalse(report['complete'])
        self.assertEqual(report['exit_code'], 1)
        self.assertEqual(report['reads'][-1]['result'], reader.ABSENT)
        self.assertEqual(f.ecr.mock_calls, [])

    def test_no_response_and_truncated_body_are_incomplete_never_absent(self):
        for answer in (ResponseLost('synthetic'), None, 'not bytes'):
            with self.subTest(answer=type(answer).__name__):
                f = fixture()
                if isinstance(answer, Exception):
                    f.s3.get.side_effect = answer
                else:
                    f.s3.get.return_value = answer
                report = run(f)
                self.assertEqual(report['exit_code'], 1)
                self.assertIn(reader.INCOMPLETE, [r['result'] for r in report['reads']])
                self.assertNotIn(reader.ABSENT, [r['result'] for r in report['reads']])

    def test_error_pairs_keep_denied_incomplete_and_unknown_apart(self):
        for error, expected in ((StorageError(403, 'AccessDenied'), reader.DENIED),
                                (StorageError(404, 'NoSuchBucket'), reader.UNKNOWN),
                                (StorageError(401, 'NoSuchKey'), reader.UNKNOWN),
                                (StorageError(500, 'NoSuchKey'), reader.UNKNOWN)):
            with self.subTest(status=error.status):
                f = fixture()
                f.s3.get.side_effect = error
                report = run(f)
                self.assertEqual(report['exit_code'], 1)
                self.assertEqual([r for r in report['reads'] if r['raw']][-1]['result'], expected)
                self.assertNotIn(reader.ABSENT, [r['result'] for r in report['reads']])

    def test_wrong_account_or_role_stops_before_all_data_reads(self):
        for answer in ({}, dict(Account='999988887777', Arn='arn:aws:sts::999988887777:assumed-role/other/session', UserId='u')):
            f = fixture()
            f.identity.return_value = answer
            report = run(f)
            self.assertEqual(report['exit_code'], 1)
            self.assertEqual(report['reads'][0]['result'], reader.UNKNOWN)
            self.assertEqual(f.s3.mock_calls + f.ecr.mock_calls + f.github.mock_calls, [])

    def test_partial_or_contradictory_terminal_history_cannot_confirm_absence(self):
        for page in (ListingPage((), True, None, None), ListingPage((), False, 'contradiction', 'v2')):
            f = fixture()
            f.s3.list_versions.return_value = page
            report = run(f)
            self.assertEqual(report['exit_code'], 1)
            histories = [r for r in report['reads'] if r['operation'] == 'ListObjectVersions']
            self.assertTrue(histories)
            self.assertEqual({r['result'] for r in histories}, {reader.INCOMPLETE})
            self.assertNotIn(reader.ABSENT, [r['result'] for r in report['reads']])

    def test_image_absence_never_hides_other_units_observations(self):
        f = fixture()
        original = f.ecr.get_manifest._mock_wraps

        def fail_python(account, repo, digest, types):
            if repo == 'image-base-python3-14':
                from distroless_factory.adapters.ecr_registry import ManifestFetch, FetchFailure
                return ManifestFetch((), (FetchFailure(digest, None, 'ImageNotFound', None),))
            return original(account, repo, digest, types)

        f.ecr.get_manifest.side_effect = fail_python
        report = run(f)
        self.assertEqual(report['exit_code'], 1)
        self.assertEqual(len(report['members']), 4)
        indexes = [r for r in report['reads'] if r['operation'] == 'index_by_digest']
        self.assertEqual([r['result'] for r in indexes], [reader.FOUND, reader.FOUND, reader.ABSENT, reader.FOUND])
        self.assertTrue(any(r['subject'] == 'go1-26:linux/arm64' and r['result'] == reader.FOUND for r in report['reads']))

    def test_ecr_denial_or_repository_error_is_not_image_absence(self):
        for error, expected in ((StorageError(403, 'AccessDeniedException'), reader.DENIED),
                                (StorageError(400, 'RepositoryNotFoundException'), reader.UNKNOWN),
                                (StorageError(500, 'ImageNotFoundException'), reader.UNKNOWN)):
            f = fixture()
            original = f.ecr.get_manifest._mock_wraps
            def fail_python(account, repo, digest, types, error=error):
                if repo == 'image-base-python3-14':
                    raise error
                return original(account, repo, digest, types)
            f.ecr.get_manifest.side_effect = fail_python
            report = run(f)
            self.assertEqual(report['exit_code'], 1)
            index = next(r for r in report['reads'] if r['operation'] == 'index_by_digest' and r['subject'] == 'python3-14')
            self.assertEqual(index['result'], expected)
            self.assertNotIn(reader.ABSENT, [r['result'] for r in report['reads']])

    def test_persisted_bytes_and_destination_echo_must_match_digest(self):
        for change in ('registry_id', 'repository', 'manifest', 'digest'):
            f = fixture()
            original = f.ecr.get_manifest._mock_wraps

            def corrupt(*args, field=change):
                fetch = original(*args)
                return replace(fetch, images=(replace(fetch.images[0], **{field: 'synthetic-corrupt'}),))

            f.ecr.get_manifest.side_effect = corrupt
            self.assertEqual(run(f)['exit_code'], 1)

    def test_source_repository_sha_attempt_and_workflow_are_checked(self):
        for field, value in (('head_sha', 'd' * 40), ('run_attempt', 1), ('path', 'other.yml'),
                             ('repository', None), ('head_repository', dict(id=99)), ('event', 'pull_request'),
                             ('repository', dict(full_name='fork/repo', id=42, owner=dict(id=7)))):
            with self.subTest(field=field):
                f = fixture()
                original = f.github.side_effect
                f.github.side_effect = lambda path, field=field, value=value: {**original(path), field: value}
                self.assertEqual(run(f)['exit_code'], 1)

    def test_source_and_operation_run_failures_are_not_accepted_by_exit_only(self):
        f = fixture()
        f.github.side_effect = reader.GitHubReadError(404)
        report = run(f)
        self.assertEqual(report['exit_code'], 1)
        self.assertNotIn(reader.ABSENT, [r['result'] for r in report['reads']])
        self.assertEqual(len(report['members']), 4)

    def test_interleaved_state_change_is_a_divergence_not_atomic_snapshot(self):
        f = fixture()
        state = ArtifactState(Environment.DEV, 'python3-14',
                              ReleaseRef(PRODUCER, ReleaseId.parse('r101-a1')), 'sha256:' + 'd' * 64)
        f.bucket.put_object('v2/DEV/state/python3-14.json', encode_state(state))
        report = run(f)
        self.assertEqual(report['exit_code'], 1)
        self.assertFalse(next(c for c in report['checks'] if c['check'] == 'state_links:python3-14')['matches'])
        self.assertEqual(report['temporal_consistency'], 'SEQUENTIAL_NON_ATOMIC')

    def test_report_does_not_publish_account_role_bucket_or_exception_text(self):
        for failure in (False, True):
            f = fixture()
            if failure:
                f.s3.get.side_effect = StorageError(403, 'AccessDenied', f'{ACCOUNT} {ROLE} {BUCKET} credential=SYNTHETIC')
            text = json.dumps(run(f))
            for secret in (ACCOUNT, ROLE, BUCKET, 'arn:aws', 'SYNTHETIC', 'synthetic-session'):
                self.assertNotIn(secret, text)
            self.assertIn('[REDACTED]', text)


class GuardTests(unittest.TestCase):
    def test_transport_facade_exposes_only_existing_read_methods(self):
        trace = reader.Trace(fixture().request, REGION)
        for name in ('put', 'put_if_absent', 'put_image', 'delete', 'repair', 'describe_repository'):
            with self.subTest(name=name), self.assertRaises(RuntimeError):
                getattr(reader.ReadTransport(object(), trace), name)

    def test_writes_of_s3_ecr_and_iam_are_refused_before_signing(self):
        import botocore.session
        spec = importlib.util.spec_from_file_location('f4_test_guard', ROOT / 'pipeline/scripts/health_collect_guard.py')
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        # Scoped patch restores Session.create_client after this test; no client exists before install.
        with patch.object(botocore.session.Session, 'create_client', botocore.session.Session.create_client):
            module.install(reader.READ_OPERATIONS)
            session = botocore.session.Session()
            session.set_credentials('SYNTHETIC', 'SYNTHETIC')
            for service, method, params in (
                    ('s3', 'put_object', dict(Bucket=BUCKET, Key='x', Body=b'synthetic')),
                    ('ecr', 'put_image', dict(repositoryName='synthetic', imageManifest='{}')),
                    ('ecr', 'batch_delete_image', dict(repositoryName='synthetic', imageIds=[dict(imageTag='x')])),
                    ('iam', 'get_role', dict(RoleName=ROLE)),
                    ('iam', 'create_role', dict(RoleName=ROLE, AssumeRolePolicyDocument='{}'))):
                with self.subTest(service=service, method=method):
                    client = session.create_client(service, region_name=REGION)
                    signed = Mock(side_effect=AssertionError('must not sign'))
                    client.meta.events.register('before-sign', signed)
                    with self.assertRaises(module.WriteRefused):
                        getattr(client, method)(**params)
                    signed.assert_not_called()


class GitHubAndInputTests(unittest.TestCase):
    def test_the_production_get_is_bounded_exact_attempt_only_and_never_redirects(self):
        response = SimpleNamespace(status=200, headers={}, read=Mock(return_value=b'{"id":100}'))
        opener = Mock()
        opener.open.return_value = nullcontext(response)
        with patch.object(reader, 'build_opener', return_value=opener):
            get = reader.github_reader('synthetic-token')
            self.assertEqual(get(f'/repos/{reader.REPOSITORY}/actions/runs/100/attempts/2'), {'id': 100})
            request = opener.open.call_args.args[0]
            self.assertEqual(request.get_method(), 'GET')
            self.assertTrue(request.full_url.startswith('https://api.github.com/repos/'))
            response.read.assert_called_once_with(2_000_001)
            for path in ('https://other.invalid', f'/repos/{reader.REPOSITORY}/actions/runs',
                         '/repos/other/repo/actions/runs/100/attempts/2'):
                with self.assertRaises(ValueError):
                    get(path)
        self.assertIsNone(reader._NoRedirect().redirect_request(None, None, None, None, None, None))

    def test_partial_or_unreadable_http_bodies_never_mean_absent(self):
        cases = ((b'{}', {'Content-Length': '3'}), (b'{}', {'Link': '<next>; rel="next"'}),
                 (b'{', {}), (b'[]', {}), (b'x' * 2_000_001, {}))
        for body, headers in cases:
            response = SimpleNamespace(status=200, headers=headers, read=lambda n, b=body: b)
            opener = Mock()
            opener.open.return_value = nullcontext(response)
            with patch.object(reader, 'build_opener', return_value=opener), self.assertRaises(reader.IncompleteRead):
                reader.github_reader('synthetic')(f'/repos/{reader.REPOSITORY}/actions/runs/100/attempts/2')

    def test_http_denial_and_404_remain_distinct_from_absence(self):
        for status, expected in ((403, reader.DENIED), (404, reader.UNKNOWN)):
            f = fixture(operation=False)
            f.github.side_effect = reader.GitHubReadError(status)
            report = run(f)
            self.assertEqual(report['exit_code'], 1)
            self.assertEqual(next(r for r in report['reads'] if r['service'] == 'github')['result'], expected)

    def test_catalog_and_operation_validation_happen_before_aws_setup(self):
        argv = ['--config', 'synthetic.toml', '--config-sha256', 'd' * 64, '--window', 'synthetic-window',
                '--release', str(RID), '--source-sha', SOURCE_SHA, '--units', 'go1-26 python3-14',
                '--collector-run', 'r300-a1', '--collector-sha', COLLECTOR_SHA, '--out', 'synthetic.json']
        self.assertEqual(len(reader.arguments(argv).units), 2)
        for value in ('not-a-unit', 'go1-26 go1-26', 'go1-26-dev', ''):
            broken = list(argv)
            broken[broken.index('--units') + 1] = value
            with self.subTest(units=value), self.assertRaises(ValueError):
                reader.arguments(broken)
        with self.assertRaises(ValueError):
            reader.arguments(argv + ['--operation', 'op-recover-r200-a1', '--operation-sha', OPERATION_SHA])


if __name__ == '__main__':
    unittest.main()
