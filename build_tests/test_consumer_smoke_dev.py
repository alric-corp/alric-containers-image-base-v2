"""D8 (#210): the reader of the consumer smoke, offline, over the S3 and ECR models of the repository.

Every identity, record, digest and token below is SYNTHETIC. The arrangement writes to in-memory
models before the reader observes them; the reader itself reaches only ``get`` (S3) and
``get_manifest`` (ECR). The guard is exercised on real botocore clients, with the HTTP send replaced
by a failure, so a refused operation is shown to stop before anything is sent. No AWS, no network, no
Docker, no hosted run. What is not proven here: the real IAM of the role, the real registry, the Docker
daemon of the runners and the runners themselves.
"""
import base64
from dataclasses import replace
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from distroless_factory.adapters.s3_receipts import StorageError
from distroless_factory.adapters.s3_releases import S3ReleaseRecords, _record_key
from distroless_factory.catalog.model import ReleaseUnit
from distroless_factory.catalog.units import canonical_units
from distroless_factory.composition import (
    ACCOUNTS, EnvironmentConfiguration, RecordsConfiguration, RegistryConfiguration,
)
from distroless_factory.lifecycle.identity import BuildTag, ProducerIdentity, ReleaseId, ReleaseRef, UnitId
from distroless_factory.lifecycle.model import Environment, ImageCandidate, Release

ROOT = Path(__file__).resolve().parents[1]
# The fixtures of tests/ come from this checkout, as the build_tests step of the CI does; appended, so the
# installed package keeps first place. Without it, the module imports only when another one put the root
# on the path before it, which depends on the order of discovery.
if str(ROOT) not in sys.path:
    sys.path.append(str(ROOT))

from tests.reference_ecr.model import FakeWorld, Hypotheses
from tests.reference_s3.model import FakeBucket
from tests.unit.adapters.ecr_model_transport import (
    EcrModelTransport, Publisher, image_document, index_document, sha256,
)
from tests.unit.adapters.model_transport import ModelTransport

SCRIPT = ROOT / 'pipeline/scripts/consumer_smoke_dev.py'
SPEC = importlib.util.spec_from_file_location('consumer_smoke_dev', SCRIPT)
reader = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(reader)
GUARD_SPEC = importlib.util.spec_from_file_location('consumer_smoke_guard_test', ROOT / 'pipeline/scripts/health_collect_guard.py')
guard_module = importlib.util.module_from_spec(GUARD_SPEC)
GUARD_SPEC.loader.exec_module(guard_module)

ACCOUNT, REGION = '111122223333', 'us-east-1'
OTHER_ACCOUNT = '444455556666'
ROLE, BUCKET = 'synthetic-d8-role', 'synthetic-d8-records'
HOST = f'{ACCOUNT}.dkr.ecr.{REGION}.amazonaws.com'
PRODUCER = ProducerIdentity(reader.REPOSITORY, 42, 7)
RID = ReleaseId.parse('r100-a2')
REF = ReleaseRef(PRODUCER, RID)
SOURCE_SHA = 'a' * 40
CONFIG = EnvironmentConfiguration(Environment.DEV, ACCOUNT, REGION, 'synthetic',
                                  f'arn:aws:iam::{ACCOUNT}:role/{ROLE}', 'policies', 'system', None,
                                  'synthetic-d8-window', RecordsConfiguration(BUCKET, '', ()),
                                  RegistryConfiguration('image-base-'))
UNITS = [unit for unit in canonical_units() if unit.dev is not None]
UNIT = UNITS[0]
OTHER = next(unit for unit in UNITS if unit != UNIT)
IDENTITY = dict(run='r300-a1', sha='c' * 40, window='synthetic-d8-window', config_sha256='d' * 64,
                release=str(RID), unit=UNIT.unit_id)


def caller(account=ACCOUNT, role=ROLE):
    return dict(Account=account, Arn=f'arn:aws:sts::{account}:assumed-role/{role}/synthetic-session',
                UserId='synthetic-user')


def fixture(released=(UNIT,), published=None, account=ACCOUNT, producer=PRODUCER):
    """A release record of ``released`` units and, in the registry, an index of two platforms per member.

    The record is written by the create-once writer of the adapter, so it sits at the canonical key of
    ``producer``; the reader never writes.
    """
    ref = ReleaseRef(producer, RID)
    bucket, world = FakeBucket(page_size=1), FakeWorld(Hypotheses(accepted_media_types_include_indexes=True))
    publisher = Publisher(world, account, REGION)
    images = []
    for unit in released:
        for artifact in unit.members:
            repository = 'image-base-' + artifact
            publisher.repository(repository)
            if published is None or artifact in published:
                _, digest = publisher.index(repository, 'synthetic-d8:' + artifact)
            else:
                digest = 'sha256:' + hashlib.sha256(artifact.encode()).hexdigest()
            images.append(ImageCandidate(artifact, digest, BuildTag('191126-1200', RID)))
    release = Release(ref, SOURCE_SHA, tuple(images))
    provenance = dict(source_run='100', source_attempt='2', build_evidence='synthetic:build',
                      scan_evidence='synthetic:scan')
    if len(released) == 1:
        provenance['signature'] = 'synthetic:not-a-real-signature'
    else:
        provenance['signatures'] = {unit.unit_id: 'synthetic:not-a-real-signature' for unit in released}
    S3ReleaseRecords(ModelTransport(bucket), Environment.DEV).create_release(release, provenance)
    return SimpleNamespace(bucket=bucket, world=world, publisher=publisher, release=release,
                           key=_record_key(Environment.DEV, 'releases', ref),
                           s3=Mock(wraps=ModelTransport(bucket)),
                           ecr=Mock(wraps=EcrModelTransport(world.client(account, REGION))),
                           identity=Mock(return_value=caller(account)))


def request(unit=UNIT, platform='linux/amd64', members=None):
    return SimpleNamespace(release_id=RID, unit=UnitId.parse(unit.unit_id),
                           members=unit.members if members is None else members, platform=platform)


def resolve(f, **changes):
    return reader.resolve(request(**changes), CONFIG, PRODUCER, identity=f.identity, s3=f.s3, ecr=f.ecr)


def platform_children(f, artifact, digest):
    """{platform: child digest} of the index the model stores for ``digest``."""
    found = f.world.client(ACCOUNT, REGION).batch_get_image(
        repositoryName='image-base-' + artifact, imageIds=[{'imageDigest': digest}],
        acceptedMediaTypes=['application/vnd.oci.image.index.v1+json'])
    document = json.loads(found['images'][0]['imageManifest'])
    return {f'{m["platform"]["os"]}/{m["platform"]["architecture"]}': m['digest'] for m in document['manifests']}


class ResolutionTests(unittest.TestCase):
    def test_every_catalog_unit_resolves_its_members_by_the_digest_of_the_record_on_both_platforms(self):
        for unit in UNITS:
            for platform in reader.PLATFORMS:
                with self.subTest(unit=unit.unit_id, platform=platform):
                    f = fixture((unit,))
                    resolution = resolve(f, unit=unit, platform=platform)
                    images = {image.artifact: image.digest for image in f.release.images}
                    self.assertEqual([m['artifact'] for m in resolution['members']], list(unit.members))
                    self.assertEqual({m['artifact']: m['role'] for m in resolution['members']},
                                     {unit.runtime: 'RUNTIME_IMAGE', unit.dev: 'DEV_IMAGE'})
                    for member in resolution['members']:
                        self.assertEqual(member['index_digest'], images[member['artifact']])
                        self.assertEqual(member['repository'], 'image-base-' + member['artifact'])
                        children = platform_children(f, member['artifact'], member['index_digest'])
                        self.assertEqual(member['platform_digest'], children[platform])
                        self.assertRegex(member['config_digest'], r'^sha256:[0-9a-f]{64}$')
                    self.assertEqual((resolution['release'], resolution['unit'], resolution['platform']),
                                     (str(RID), unit.unit_id, platform))
                    self.assertNotIn(ACCOUNT, json.dumps(resolution))

    def test_a_unit_of_a_release_of_several_units_resolves_only_its_members(self):
        f = fixture((UNIT, OTHER))
        resolution = resolve(f, unit=OTHER)
        self.assertEqual([m['artifact'] for m in resolution['members']], list(OTHER.members))
        asked = {call.args[1] for call in f.ecr.get_manifest.call_args_list}
        self.assertEqual(asked, {'image-base-' + artifact for artifact in OTHER.members})

    def test_only_get_and_get_manifest_reach_the_transports(self):
        f = fixture()
        resolve(f)
        self.assertEqual({call[0] for call in f.s3.mock_calls}, {'get'})
        self.assertEqual({call[0] for call in f.ecr.mock_calls}, {'get_manifest'})

    def test_a_caller_that_is_not_the_configured_role_reads_nothing_else(self):
        for answer in (caller(OTHER_ACCOUNT), caller(role='synthetic-other-role'), None, {'Account': ACCOUNT}):
            with self.subTest(answer=answer):
                f = fixture()
                f.identity.return_value = answer
                with self.assertRaisesRegex(reader.Refused, 'caller identity is (MISMATCH|NOT_CONCLUDED)'):
                    resolve(f)
                self.assertEqual((f.s3.mock_calls, f.ecr.mock_calls), ([], []))

    def test_an_identity_read_that_fails_is_refused_by_its_type_only(self):
        f = fixture()
        f.identity.side_effect = RuntimeError(f'arn:aws:iam::{ACCOUNT}:role/{ROLE} denied')
        with self.assertRaises(reader.Refused) as caught:
            resolve(f)
        self.assertEqual(str(caught.exception), 'the caller identity did not conclude: RuntimeError')
        self.assertEqual((f.s3.mock_calls, f.ecr.mock_calls), ([], []))

    def test_an_absent_release_record_is_refused_and_no_digest_is_invented(self):
        f = fixture()
        f.s3.get.side_effect = StorageError(404, 'NoSuchKey')
        with self.assertRaisesRegex(reader.Refused, 'release record r100-a2 is absent'):
            resolve(f)
        self.assertEqual(f.ecr.mock_calls, [])

    def test_a_denied_or_lost_record_read_is_not_absence(self):
        for error in (StorageError(403, 'AccessDenied'), StorageError(500, 'InternalError')):
            with self.subTest(status=error.status):
                f = fixture()
                f.s3.get.side_effect = error
                with self.assertRaisesRegex(reader.Refused, 'did not conclude'):
                    resolve(f)
                self.assertEqual(f.ecr.mock_calls, [])

    def test_a_release_of_another_unit_is_refused(self):
        f = fixture((UNIT,))
        with self.assertRaisesRegex(reader.Refused, f'does not have the unit {OTHER.unit_id}; it has {UNIT.unit_id}'):
            resolve(f, unit=OTHER)
        self.assertEqual(f.ecr.mock_calls, [])

    def test_a_member_absent_from_the_record_is_refused_with_its_name(self):
        f = fixture()
        runtime_only = SimpleNamespace(units=(UnitId.parse(UNIT.unit_id),), source_sha=SOURCE_SHA,
                                       images=tuple(i for i in f.release.images if i.artifact == UNIT.runtime))
        with patch('distroless_factory.adapters.s3_releases.S3ReleaseRecords.release_record',
                   return_value=SimpleNamespace(release=runtime_only)):
            with self.assertRaisesRegex(reader.Refused, f'has no digest for {UNIT.dev}$'):
                resolve(f)
        self.assertEqual(f.ecr.mock_calls, [])

    def test_members_that_are_not_the_catalog_members_are_refused_before_any_read(self):
        for members in ((UNIT.runtime,), (UNIT.dev, UNIT.runtime), UNIT.members + ('extra',), OTHER.members):
            with self.subTest(members=members):
                f = fixture()
                with self.assertRaisesRegex(reader.Refused, 'are not the members of'):
                    resolve(f, members=members)
                f.identity.assert_not_called()

    def test_a_platform_outside_the_smoke_is_refused_before_any_read(self):
        f = fixture()
        for platform in ('linux/arm64/v8', 'linux/386', 'windows/amd64', ''):
            with self.subTest(platform=platform), self.assertRaisesRegex(reader.Refused, 'not a platform'):
                resolve(f, platform=platform)
        f.identity.assert_not_called()

    def test_a_unit_without_a_dev_image_has_no_smoke(self):
        with self.assertRaisesRegex(reader.Refused, 'has no dev image'):
            reader.roles_of(ReleaseUnit('synthetic1-0'))
        self.assertEqual(reader.roles_of(UNIT), {UNIT.runtime: 'RUNTIME_IMAGE', UNIT.dev: 'DEV_IMAGE'})

    def test_an_index_of_the_record_absent_from_the_registry_is_refused(self):
        f = fixture(published=(UNIT.runtime,))
        with self.assertRaisesRegex(reader.Refused, f'{UNIT.dev}: the index sha256:[0-9a-f]{{64}} of the record '
                                                    'is absent from the registry'):
            resolve(f)

    def test_a_digest_that_differs_from_the_record_never_falls_back_to_a_tag(self):
        # The registry has an index of the dev member under the tag stable, but not the digest of the record.
        f = fixture(published=(UNIT.runtime,))
        text, _ = f.publisher.index('image-base-' + UNIT.dev, 'synthetic-d8:stable-elsewhere')
        f.publisher.point('image-base-' + UNIT.dev, 'stable', text)
        with self.assertRaisesRegex(reader.Refused, 'absent from the registry'):
            resolve(f)
        self.assertEqual({call[0] for call in f.ecr.mock_calls}, {'get_manifest'})
        self.assertTrue(all(call.args[2] != 'stable' for call in f.ecr.get_manifest.call_args_list))

    def test_index_bytes_that_do_not_hash_to_the_digest_are_refused(self):
        f = fixture()
        inner = EcrModelTransport(f.world.client(ACCOUNT, REGION))

        def altered(registry_id, repository, digest, media_types):
            fetch = inner.get_manifest(registry_id, repository, digest, media_types)
            image = fetch.images[0]
            forged = replace(image, manifest=image.manifest.replace('synthetic-d8', 'forged-d8'))
            return replace(fetch, images=(forged,))
        f.ecr = Mock(wraps=SimpleNamespace(get_manifest=altered))
        with self.assertRaisesRegex(reader.Refused, 'did not conclude: RecordIntegrityError'):
            resolve(f)

    def test_a_platform_manifest_whose_bytes_differ_is_refused(self):
        f = fixture()
        inner = EcrModelTransport(f.world.client(ACCOUNT, REGION))
        indexes = {image.digest for image in f.release.images}

        def altered(registry_id, repository, digest, media_types):
            fetch = inner.get_manifest(registry_id, repository, digest, media_types)
            if digest in indexes:
                return fetch
            forged = replace(fetch.images[0], manifest=image_document('forged'))
            return replace(fetch, images=(forged,))
        f.ecr = Mock(wraps=SimpleNamespace(get_manifest=altered))
        with self.assertRaisesRegex(reader.Refused, 'the bytes read are not the manifest'):
            resolve(f)

    def test_an_index_with_one_platform_is_refused_on_either_runner(self):
        bucket_fixture = fixture(published=(UNIT.dev,))
        repository = 'image-base-' + UNIT.runtime
        _, child = bucket_fixture.publisher.image(repository, 'synthetic-d8:only-amd64')
        text = index_document([child], 'synthetic-d8:one-platform')
        bucket_fixture.publisher.client.put_image(repositoryName=repository, imageManifest=text, imageDigest=sha256(text))
        images = tuple(ImageCandidate(i.artifact, sha256(text) if i.artifact == UNIT.runtime else i.digest, i.build_tag)
                       for i in bucket_fixture.release.images)
        release = Release(REF, SOURCE_SHA, images)
        bucket = FakeBucket(page_size=1)
        S3ReleaseRecords(ModelTransport(bucket), Environment.DEV).create_release(
            release, dict(source_run='100', source_attempt='2', build_evidence='synthetic:b',
                          scan_evidence='synthetic:s', signature='synthetic:sig'))
        bucket_fixture.s3 = Mock(wraps=ModelTransport(bucket))
        for platform in reader.PLATFORMS:
            with self.subTest(platform=platform):
                with self.assertRaisesRegex(reader.Refused, 'lists linux/amd64, not exactly linux/amd64, linux/arm64'):
                    resolve(bucket_fixture, platform=platform)

    def test_a_record_with_an_uppercase_digest_is_refused(self):
        f = fixture()
        stored = ModelTransport(f.bucket).get(f.key)
        digest = f.release.images[0].digest
        upper = stored.replace(digest.encode(), ('sha256:' + digest[7:].upper()).encode())
        self.assertNotEqual(upper, stored)
        f.s3.get.side_effect = lambda k: upper
        with self.assertRaisesRegex(reader.Refused, 'release record r100-a2 did not conclude: RecordIntegrityError'):
            resolve(f)
        self.assertEqual(f.ecr.mock_calls, [])


class FacadeAndGuardTests(unittest.TestCase):
    """Counter-proof 4 of #210: every write, and every read that is not one of the smoke, is refused."""

    def test_the_closed_list_is_the_one_the_request_names(self):
        self.assertEqual(reader.READ_OPERATIONS, {
            'sts': frozenset({'GetCallerIdentity', 'AssumeRoleWithWebIdentity'}),
            's3': frozenset({'GetObject'}),
            'ecr': frozenset({'BatchGetImage', 'GetAuthorizationToken'})})

    def test_the_facades_have_no_method_but_the_reads(self):
        s3, ecr = reader.ReadOnlyS3(Mock()), reader.ReadOnlyEcr(Mock(), REGION)
        for facade, names in ((s3, ('put_if_absent', 'put', 'delete', 'list_versions', 'get_version')),
                              (ecr, ('put_image', 'describe_tag', 'describe_repository', 'create_repository',
                                     'tag_resource', 'batch_delete_image'))):
            for name in names:
                with self.subTest(method=name), self.assertRaises(reader.NotARead):
                    getattr(facade, name)
        self.assertIsNone(getattr(ecr, 'put_image', None))   # an AttributeError: never a callable write

    def test_every_operation_outside_the_list_is_refused_by_the_guard_of_the_process(self):
        import botocore.session
        session = botocore.session.get_session()
        guard = guard_module.Guard(reader.READ_OPERATIONS)
        refused = 0
        for service in ('ecr', 's3', 'sts'):
            client = session.create_client(service, region_name=REGION, aws_access_key_id='synthetic',
                                           aws_secret_access_key='synthetic')
            model = client.meta.service_model
            for name in model.operation_names:
                operation = model.operation_model(name)
                with self.subTest(service=service, operation=name):
                    if name in reader.READ_OPERATIONS[model.service_name if service != 'sts' else 'sts']:
                        guard.check(model=operation)
                    else:
                        with self.assertRaises(guard_module.WriteRefused):
                            guard.check(model=operation)
                        refused += 1
        self.assertGreater(refused, 100)
        for looks_like_a_read in (('ecr', 'DescribeImages'), ('ecr', 'TagResource'), ('ecr', 'CreateRepository'),
                                  ('s3', 'ListObjectVersions'), ('s3', 'PutObjectTagging'), ('ecr', 'PutImage')):
            self.assertIn(looks_like_a_read, guard.refused)

    def test_a_refused_call_of_a_real_client_is_never_sent(self):
        import botocore.session
        session = botocore.session.get_session()
        guard = guard_module.Guard(reader.READ_OPERATIONS)
        calls = (('ecr', 'put_image', dict(repositoryName='image-base-synthetic', imageManifest='{}')),
                 ('ecr', 'create_repository', dict(repositoryName='image-base-synthetic')),
                 ('ecr', 'tag_resource', dict(resourceArn='arn:aws:ecr:us-east-1:111122223333:repository/x',
                                              tags=[{'Key': 'k', 'Value': 'v'}])),
                 ('s3', 'put_object', dict(Bucket=BUCKET, Key='v2/DEV/releases/x.json', Body=b'{}')),
                 ('s3', 'delete_object', dict(Bucket=BUCKET, Key='v2/DEV/releases/x.json')))
        for service, method, arguments in calls:
            with self.subTest(method=method):
                client = guard.attach(session.create_client(service, region_name=REGION, aws_access_key_id='synthetic',
                                                            aws_secret_access_key='synthetic'))
                client._endpoint.http_session.send = Mock(side_effect=AssertionError('sent'))
                with self.assertRaises(guard_module.WriteRefused):
                    getattr(client, method)(**arguments)
                client._endpoint.http_session.send.assert_not_called()

    def test_the_guard_is_installed_before_the_drivers_are_imported(self):
        source = SCRIPT.read_text(encoding='utf-8')
        body = source[source.index('def resolve_main'):]
        self.assertLess(body.index('guard = _guard()'), body.index('from distroless_factory.drivers import'))
        self.assertNotRegex(source.split('def resolve_main')[0], r'(?m)^(from|import) .*(boto|drivers)')


class RegistryPasswordTests(unittest.TestCase):
    @staticmethod
    def client(token='AWS:synthetic-password', endpoint='https://' + HOST, count=1):
        """A stand-in of the ECR client that answers GetAuthorizationToken."""
        encoded = base64.b64encode(token.encode()).decode() if isinstance(token, str) else token
        data = [dict(authorizationToken=encoded, proxyEndpoint=endpoint)] * count
        return SimpleNamespace(get_authorization_token=Mock(return_value=dict(authorizationData=data)))

    def test_the_password_of_the_configured_registry(self):
        self.assertEqual(reader.registry_password(self.client(), HOST), 'synthetic-password')
        self.assertEqual(reader.registry_host(CONFIG), HOST)

    def test_a_token_of_another_registry_or_of_another_form_is_refused(self):
        cases = {'another account': self.client(endpoint=f'https://{OTHER_ACCOUNT}.dkr.ecr.{REGION}.amazonaws.com'),
                 'another region': self.client(endpoint=f'https://{ACCOUNT}.dkr.ecr.eu-west-1.amazonaws.com'),
                 'no token': self.client(count=0), 'two tokens': self.client(count=2),
                 'not base64': self.client(token='%%%'), 'another user': self.client(token='root:secret'),
                 'no password': self.client(token='AWS:'), 'no colon': self.client(token='AWS'),
                 'a newline': self.client(token='AWS:pass\nword')}
        for case, client in cases.items():
            with self.subTest(case=case), self.assertRaises(reader.Refused):
                reader.registry_password(client, HOST)

    def test_a_failed_request_is_refused_by_its_type_only(self):
        client = SimpleNamespace(get_authorization_token=Mock(side_effect=RuntimeError(f'account {ACCOUNT}')))
        with self.assertRaises(reader.Refused) as caught:
            reader.registry_password(client, HOST)
        self.assertNotIn(ACCOUNT, str(caught.exception))


TEMPLATE = '''schema_version = 1

[environments.DEV]
account = "{account}"
region = "{region}"
profile = "factory-v2-dev-operator"
role_arn = "arn:aws:iam::{account}:role/{role}"
policies_dir = "policies"
clock = "system"
authorized_window = "{window}"

[environments.DEV.records]
bucket = "{bucket}"
base_prefix = ""
policy_deny_sids = ["DenyInsecureTransport"]

[environments.DEV.registry]
repository_prefix = "{prefix}"
'''


class ResolveCommandTests(unittest.TestCase):
    """The command of the workflow step, end to end over the models, with the drivers replaced.

    The configuration is checked by the composition against its reviewed account table (O-12), so these
    cases use the DEV account of that table, read from the code and never written here.
    """

    def setUp(self):
        self.account = ACCOUNTS[Environment.DEV][0]
        self.host = f'{self.account}.dkr.ecr.{REGION}.amazonaws.com'
        holder = tempfile.TemporaryDirectory()
        self.addCleanup(holder.cleanup)
        self.root = Path(holder.name)
        shutil.copytree(ROOT / 'policies', self.root / 'policies')
        self.config = self.root / 'dev.toml'
        self.write_config()
        self.producer = reader._producer(SimpleNamespace(policies_dir='policies'), str(self.config))

    def write_config(self, **changes):
        values = dict(account=self.account, region=REGION, role=ROLE, window='synthetic-d8-window', bucket=BUCKET,
                      prefix='image-base-')
        values.update(changes)
        self.config.write_text(TEMPLATE.format(**values), encoding='utf-8')
        self.digest = hashlib.sha256(self.config.read_bytes()).hexdigest()

    def argv(self, **changes):
        values = {'config': str(self.config), 'config-sha256': self.digest, 'window': 'synthetic-d8-window',
                  'release': str(RID), 'unit': UNIT.unit_id, 'members': ' '.join(UNIT.members),
                  'platform': 'linux/arm64', 'out': str(self.root / 'smoke')}
        values.update(changes)
        argv = ['resolve']
        for name, value in values.items():
            argv += ['--' + name, value]
        return argv + ['--registry-password']

    def drivers(self, f, password_client=None):
        """Patches of the driver functions the command calls, over the models of ``f``."""
        from distroless_factory.drivers import ecr, s3, sts
        client = password_client or RegistryPasswordTests.client(endpoint='https://' + self.host)
        return [patch.object(sts, 'open_session', return_value='synthetic-session'),
                patch.object(sts, 'caller_identity', side_effect=lambda session, region: f.identity()),
                patch.object(s3, 'new_s3_client', return_value='synthetic-s3-client'),
                patch.object(s3, 'S3Transport', return_value=f.s3),
                patch.object(ecr, 'new_ecr_client', return_value=client),
                patch.object(ecr, 'Boto3EcrTransport', return_value=f.ecr),
                patch.object(reader, '_guard', return_value=SimpleNamespace(seen=[('sts', 'GetCallerIdentity')],
                                                                           refused=[]))]

    def run_command(self, argv, patches=()):
        stdout, stderr = io.StringIO(), io.StringIO()
        for active in patches:
            active.start()
            self.addCleanup(active.stop)
        code = reader.main(argv, stdout, stderr)
        return code, stdout.getvalue(), stderr.getvalue()

    def test_a_resolved_unit_writes_the_public_resolution_the_private_references_and_the_password_on_stdout(self):
        f = fixture(account=self.account, producer=self.producer)
        code, out, err = self.run_command(self.argv(), self.drivers(f))
        self.assertEqual(code, 0, err)
        self.assertEqual(out, 'synthetic-password')     # nothing but the password, for --password-stdin
        resolution = json.loads((self.root / 'smoke/resolution.json').read_text())
        self.assertTrue(resolution['resolved'])
        self.assertEqual(resolution['platform'], 'linux/arm64')
        public = (self.root / 'smoke/resolution.json').read_text()
        for identifier in (self.account, self.host, BUCKET, ROLE, 'synthetic-password'):
            self.assertNotIn(identifier, public)
        lines = (self.root / 'smoke/private/images.tsv').read_text().splitlines()
        self.assertEqual([line.split('\t')[:2] for line in lines],
                         [['RUNTIME_IMAGE', UNIT.runtime], ['DEV_IMAGE', UNIT.dev]])
        images = {image.artifact: image.digest for image in f.release.images}
        for line in lines:
            role, artifact, reference = line.split('\t')
            self.assertEqual(reference, f'{self.host}/image-base-{artifact}@{images[artifact]}')

    def test_a_refused_resolution_writes_its_reason_and_never_a_password(self):
        f = fixture((OTHER,), account=self.account, producer=self.producer)
        client = RegistryPasswordTests.client(endpoint='https://' + self.host)
        code, out, err = self.run_command(self.argv(), self.drivers(f, client))
        self.assertEqual(code, 1)
        self.assertEqual(out, '')
        client.get_authorization_token.assert_not_called()
        resolution = json.loads((self.root / 'smoke/resolution.json').read_text())
        self.assertFalse(resolution['resolved'])
        self.assertIn('does not have the unit', resolution['reason'])
        self.assertFalse((self.root / 'smoke/private/images.tsv').exists())

    def test_a_token_of_another_registry_fails_after_the_reads_and_writes_no_reference(self):
        f = fixture(account=self.account, producer=self.producer)
        client = RegistryPasswordTests.client(endpoint=f'https://{OTHER_ACCOUNT}.dkr.ecr.{REGION}.amazonaws.com')
        code, out, _ = self.run_command(self.argv(), self.drivers(f, client))
        self.assertEqual((code, out), (1, ''))
        self.assertFalse((self.root / 'smoke/private/images.tsv').exists())

    def test_the_configuration_of_another_window_digest_or_destination_is_refused_before_aws(self):
        # Counter-proof 2 of #210: nothing reaches the guard, the session or a client.
        cases = {'another digest': dict(argv={'config-sha256': 'e' * 64}),
                 'no digest': dict(argv={'config-sha256': ''}),
                 'another window': dict(argv={'window': 'synthetic-other-window'}),
                 'the window of the configuration differs': dict(config={'window': 'synthetic-other-window'}),
                 'another region': dict(config={'region': 'eu-west-1'}),
                 'another prefix': dict(config={'prefix': 'image-other-'}),
                 'no configuration file': dict(argv={'config': str(self.root / 'absent.toml')}),
                 'a unit outside the catalog': dict(argv={'unit': 'ruby3-4'}),
                 'a member, not a unit': dict(argv={'unit': UNIT.dev})}
        for case, change in cases.items():
            with self.subTest(case=case):
                self.write_config(**change.get('config', {}))
                f = fixture(account=self.account, producer=self.producer)
                guard = Mock(side_effect=AssertionError('the guard was reached'))
                with patch.object(reader, '_guard', guard):
                    code, out, err = self.run_command(self.argv(**change.get('argv', {})))
                self.assertEqual((code, out), (2, ''), err)
                self.assertIn('refused before AWS', err)
                guard.assert_not_called()
                f.identity.assert_not_called()
                self.write_config()

    def test_a_configuration_of_another_environment_is_refused(self):
        # A window of HOM: a configuration the composition accepts, with no DEV environment in it.
        account, region = ACCOUNTS[Environment.HOM]
        self.config.write_text(TEMPLATE.format(account=account, region=region, role=ROLE, window='synthetic-d8-window',
                                               bucket=BUCKET, prefix='image-base-').replace('environments.DEV',
                                                                                            'environments.HOM'))
        digest = hashlib.sha256(self.config.read_bytes()).hexdigest()
        guard = Mock(side_effect=AssertionError('the guard was reached'))
        with patch.object(reader, '_guard', guard):
            code, out, err = self.run_command(self.argv(**{'config-sha256': digest}))
        self.assertEqual((code, out), (2, ''))
        self.assertIn('refused before AWS', err)
        guard.assert_not_called()

    def test_the_registry_host_command_checks_the_same_configuration(self):
        code, out, _ = self.run_command(['registry-host', '--config', str(self.config), '--config-sha256', self.digest,
                                         '--window', 'synthetic-d8-window'])
        self.assertEqual((code, out), (0, self.host + '\n'))
        code, out, _ = self.run_command(['registry-host', '--config', str(self.config), '--config-sha256', 'e' * 64,
                                         '--window', 'synthetic-d8-window'])
        self.assertEqual((code, out), (2, ''))


class SmokeDirectoryTests(unittest.TestCase):
    KNOWN = tuple(unit.unit_id for unit in canonical_units())

    def setUp(self):
        holder = tempfile.TemporaryDirectory()
        self.addCleanup(holder.cleanup)
        self.root = Path(holder.name) / 'smoke'
        self.root.mkdir()

    def declare(self, directory, *lines):
        (self.root / directory).mkdir(exist_ok=True)
        (self.root / directory / reader.DECLARATION).write_text(''.join(line + '\n' for line in lines))

    def test_the_one_directory_that_declares_the_unit(self):
        self.declare('alpha', '# the smoke of two units', UNIT.unit_id, '', OTHER.unit_id)
        (self.root / 'beta').mkdir()
        for unit in (UNIT, OTHER):
            self.assertEqual(reader.smoke_directory(self.root, unit.unit_id, self.KNOWN), 'alpha')

    def test_a_unit_without_a_smoke_fails_closed_listing_the_covered_units(self):
        self.declare('alpha', OTHER.unit_id)
        with self.assertRaisesRegex(reader.Refused, f'{UNIT.unit_id} has no smoke; the smokes cover: {OTHER.unit_id}$'):
            reader.smoke_directory(self.root, UNIT.unit_id, self.KNOWN)
        empty = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, empty)
        with self.assertRaisesRegex(reader.Refused, 'the smokes cover: no unit$'):
            reader.smoke_directory(empty, UNIT.unit_id, self.KNOWN)

    def test_malformed_declarations_are_refused(self):
        cases = {'two directories': (('alpha', UNIT.unit_id), ('beta', UNIT.unit_id)),
                 'a name outside the catalog': (('alpha', 'ruby3-4'),),
                 'a member, not a unit': (('alpha', UNIT.dev),),
                 'a unit twice': (('alpha', UNIT.unit_id, UNIT.unit_id),),
                 'no unit': (('alpha', '# nothing'),),
                 'not a name': (('alpha', UNIT.unit_id + ' x'),)}
        for case, declarations in cases.items():
            with self.subTest(case=case):
                shutil.rmtree(self.root)
                self.root.mkdir()
                for directory, *lines in declarations:
                    self.declare(directory, *lines)
                with self.assertRaises(reader.Refused):
                    reader.smoke_directory(self.root, UNIT.unit_id, self.KNOWN)

    def test_symbolic_links_are_refused(self):
        self.declare('alpha', UNIT.unit_id)
        (self.root / 'beta').mkdir()
        os.symlink(self.root / 'alpha' / reader.DECLARATION, self.root / 'beta' / reader.DECLARATION)
        with self.assertRaisesRegex(reader.Refused, 'symbolic link'):
            reader.smoke_directory(self.root, UNIT.unit_id, self.KNOWN)
        os.unlink(self.root / 'beta' / reader.DECLARATION)
        os.symlink(self.root / 'alpha', self.root / 'gamma')
        with self.assertRaisesRegex(reader.Refused, 'symbolic link'):
            reader.smoke_directory(self.root, UNIT.unit_id, self.KNOWN)

    def test_a_unit_outside_the_catalog_is_refused_whatever_is_declared(self):
        self.declare('alpha', UNIT.unit_id)
        with self.assertRaisesRegex(reader.Refused, 'not a unit of the catalog'):
            reader.smoke_directory(self.root, 'ruby3-4', self.KNOWN)

    def test_the_declarations_of_this_commit_are_well_formed(self):
        reader.declarations(ROOT / 'tools/smoke', self.KNOWN)

    def test_the_command_prints_the_directory_or_fails_with_the_covered_units(self):
        self.declare('alpha', UNIT.unit_id)
        stdout, stderr = io.StringIO(), io.StringIO()
        self.assertEqual(reader.main(['smoke-dir', '--root', str(self.root), '--unit', UNIT.unit_id], stdout, stderr), 0)
        self.assertEqual(stdout.getvalue(), 'alpha\n')
        stdout, stderr = io.StringIO(), io.StringIO()
        self.assertEqual(reader.main(['smoke-dir', '--root', str(self.root), '--unit', OTHER.unit_id], stdout, stderr), 1)
        self.assertIn(f'the smokes cover: {UNIT.unit_id}', stderr.getvalue())


def resolution_document(platform='linux/amd64', resolved=True, unit=UNIT):
    members = [dict(artifact=artifact, role=role, repository='image-base-' + artifact,
                    index_digest='sha256:' + hashlib.sha256(('index:' + artifact).encode()).hexdigest(),
                    platform_digest='sha256:' + hashlib.sha256((platform + artifact).encode()).hexdigest(),
                    config_digest='sha256:' + hashlib.sha256(('config:' + artifact).encode()).hexdigest())
               for artifact, role in ((unit.runtime, 'RUNTIME_IMAGE'), (unit.dev, 'DEV_IMAGE'))]
    return dict(record='consumer-smoke-resolution-dev', schema_version=1, environment='DEV', release=str(RID),
                unit=unit.unit_id, platform=platform, resolved=resolved, reason=None if resolved else 'synthetic',
                members=members if resolved else [], guard=dict(seen=[['s3', 'GetObject']], refused=[]))


ALL_SUCCESS = {step: 'success' for step in reader.STEPS}


class ReportTests(unittest.TestCase):
    def setUp(self):
        holder = tempfile.TemporaryDirectory()
        self.addCleanup(holder.cleanup)
        self.facts = Path(holder.name)

    def facts_of(self, resolution, platform='linux/amd64', machine=None, code='0',
                 stdout='{"status": "ok", "result": 55}\n', iid='sha256:' + 'e' * 64, os_arch=None):
        for member in resolution['members']:
            reference = f'{HOST}/{member["repository"]}@{member["index_digest"]}'
            inspect = [dict(Id='sha256:' + 'f' * 64, RepoDigests=[reference], Os=(os_arch or platform).split('/')[0],
                            Architecture=(os_arch or platform).split('/')[1])]
            (self.facts / f'inspect-{member["artifact"]}.json').write_text(json.dumps(inspect))
        if iid is not None:
            (self.facts / 'consumer.iid').write_text(iid)
        (self.facts / 'uname-m').write_text((machine or reader.MACHINES[platform]) + '\n')
        if code is not None:
            (self.facts / 'app.exit-code').write_text(code + '\n')
        (self.facts / 'app.stdout').write_text(stdout)
        (self.facts / 'app.stderr').write_text('')

    def report(self, resolution, platform='linux/amd64', steps=None):
        return reader.build_report(IDENTITY, platform, resolution, self.facts, steps or dict(ALL_SUCCESS), 'java')

    def test_a_platform_where_everything_holds_passes_with_no_account_data(self):
        for platform in reader.PLATFORMS:
            with self.subTest(platform=platform):
                resolution = resolution_document(platform)
                self.facts_of(resolution, platform)
                report = self.report(resolution, platform)
                self.assertEqual((report['result'], report['reasons']), ('PASSED', []))
                self.assertEqual(report['runner']['uname_m'], reader.MACHINES[platform])
                self.assertEqual(report['consumer']['image_id'], 'sha256:' + 'e' * 64)
                self.assertEqual(report['app']['exit_code'], 0)
                self.assertEqual([m['pulled']['repo_digests'] for m in report['members']],
                                 [[f'{m["repository"]}@{m["index_digest"]}'] for m in resolution['members']])
                body = json.dumps(report)
                self.assertNotIn(ACCOUNT, body)
                self.assertNotIn('.dkr.ecr.', body)

    def test_each_fault_fails_the_platform_with_its_own_reason(self):
        resolution = resolution_document()
        faults = {
            'a step failed': (dict(steps={**ALL_SUCCESS, 'pull-build': 'failure'}), 'the step pull-build ended failure'),
            'a step skipped': (dict(steps={**ALL_SUCCESS, 'run': 'skipped'}), 'the step run ended skipped'),
            'a step without outcome': (dict(steps={**ALL_SUCCESS, 'resolve': ''}), 'ended without an outcome'),
            'the smoke failed': (dict(facts=dict(code='1')), 'the smoke ended with 1, not 0'),
            'no exit code': (dict(facts=dict(code=None)), 'the smoke ended with no exit code'),
            'no status ok': (dict(facts=dict(stdout='{"status": "failed"}\n')), 'status ok'),
            'not JSON': (dict(facts=dict(stdout='ok\n')), 'status ok'),
            'no consumer image': (dict(facts=dict(iid=None)), 'there is no consumer image ID'),
            'another runner': (dict(facts=dict(machine='aarch64')), 'the runner is aarch64, not x86_64'),
            'an image of another platform': (dict(facts=dict(os_arch='linux/arm64')), 'is linux/arm64, not linux/amd64'),
        }
        for case, (change, reason) in faults.items():
            with self.subTest(case=case):
                for path in self.facts.iterdir():
                    path.unlink()
                self.facts_of(resolution, **change.get('facts', {}))
                report = self.report(resolution, steps=change.get('steps'))
                self.assertEqual(report['result'], 'FAILED')
                self.assertTrue(any(reason in item for item in report['reasons']), report['reasons'])

    def test_a_local_image_that_is_not_the_digest_of_the_record_fails(self):
        resolution = resolution_document()
        self.facts_of(resolution)
        member = resolution['members'][1]
        inspect = json.loads((self.facts / f'inspect-{member["artifact"]}.json').read_text())
        inspect[0]['RepoDigests'] = [f'{HOST}/{member["repository"]}@sha256:' + '0' * 64]
        (self.facts / f'inspect-{member["artifact"]}.json').write_text(json.dumps(inspect))
        report = self.report(resolution)
        self.assertEqual(report['result'], 'FAILED')
        self.assertIn(f'{member["artifact"]}: the local image is not {member["repository"]}@{member["index_digest"]}, '
                      'the digest of the record', report['reasons'])

    def test_a_missing_or_unresolved_resolution_and_a_missing_pull_fail(self):
        self.facts_of(resolution_document())
        self.assertIn('there is no resolution of the members', self.report(None)['reasons'])
        self.assertIn('the members were not resolved: synthetic', self.report(resolution_document(resolved=False))['reasons'])
        self.assertIn('the resolution is of another platform', self.report(resolution_document('linux/arm64'))['reasons'])
        other = resolution_document(unit=OTHER)
        self.assertIn('the resolution is of another unit', self.report(other)['reasons'])
        resolution = resolution_document()
        (self.facts / f'inspect-{UNIT.dev}.json').unlink()
        self.assertIn(f'{UNIT.dev}: no local image was inspected after the pull', self.report(resolution)['reasons'])

    def test_the_command_writes_the_report_and_ends_with_the_result(self):
        resolution = resolution_document()
        self.facts_of(resolution)
        path = self.facts / 'resolution.json'
        path.write_text(json.dumps(resolution))
        out = self.facts / 'out' / 'consumer-smoke-amd64.json'
        argv = ['report', '--run', 'r300-a1', '--sha', 'c' * 40, '--window', 'synthetic-d8-window',
                '--config-sha256', 'd' * 64, '--release', str(RID), '--unit', UNIT.unit_id, '--resolution', str(path),
                '--facts', str(self.facts), '--platform', 'linux/amd64',
                '--steps', ' '.join(f'{k}={v}' for k, v in ALL_SUCCESS.items()), '--smoke-dir', 'java', '--out', str(out)]
        stdout, stderr = io.StringIO(), io.StringIO()
        self.assertEqual(reader.main(argv, stdout, stderr), 0, stderr.getvalue())
        self.assertEqual(json.loads(out.read_text())['result'], 'PASSED')
        (self.facts / 'app.exit-code').write_text('3\n')
        self.assertEqual(reader.main(argv, io.StringIO(), io.StringIO()), 1)
        self.assertEqual(json.loads(out.read_text())['result'], 'FAILED')
        for steps in ('smoke-dir=success', 'smoke-dir=success smoke-dir=success resolve=success pull-build=success '
                      'run=success', 'nonsense'):
            changed = argv[:argv.index('--steps') + 1] + [steps] + argv[argv.index('--steps') + 2:]
            self.assertEqual(reader.main(changed, io.StringIO(), io.StringIO()), 2)


class SummaryTests(unittest.TestCase):
    """Counter-proof 7 of #210: a failure on one platform never becomes a success nor leaves the summary."""

    def report(self, platform, result='PASSED', **changes):
        return dict(record='consumer-smoke-dev', **{**IDENTITY, **changes}, platform=platform, result=result,
                    members=[dict(artifact=UNIT.runtime, index_digest='sha256:' + '1' * 64)])

    def summary(self, reports):
        return reader.build_summary(IDENTITY, reader.PLATFORMS, [(f'r{n}', r) for n, r in enumerate(reports)])

    def test_both_platforms_passed(self):
        summary = self.summary([self.report(p) for p in reader.PLATFORMS])
        self.assertEqual((summary['result'], summary['platforms']),
                         ('PASSED', {'linux/amd64': 'PASSED', 'linux/arm64': 'PASSED'}))

    def test_a_failed_or_missing_platform_fails_the_run_and_stays_named(self):
        failed = self.summary([self.report('linux/amd64'), self.report('linux/arm64', 'FAILED')])
        self.assertEqual((failed['result'], failed['platforms']['linux/arm64']), ('FAILED', 'FAILED'))
        missing = self.summary([self.report('linux/amd64')])
        self.assertEqual((missing['result'], missing['platforms']['linux/arm64']), ('FAILED', 'MISSING'))
        nothing = self.summary([])
        self.assertEqual(nothing['platforms'], {'linux/amd64': 'MISSING', 'linux/arm64': 'MISSING'})
        self.assertEqual(nothing['result'], 'FAILED')

    def test_reports_of_another_run_release_or_unit_and_repeated_platforms_do_not_count(self):
        for change in (dict(run='r999-a1'), dict(release='r101-a1'), dict(unit=OTHER.unit_id), dict(sha='b' * 40)):
            with self.subTest(change=change):
                summary = self.summary([self.report('linux/amd64'), self.report('linux/arm64', **change)])
                self.assertEqual((summary['result'], summary['platforms']['linux/arm64']), ('FAILED', 'MISSING'))
        repeated = self.summary([self.report('linux/amd64'), self.report('linux/amd64'), self.report('linux/arm64')])
        self.assertEqual(repeated['result'], 'FAILED')
        self.assertIn('linux/amd64: more than one report', repeated['reasons'])
        stray = self.summary([self.report(p) for p in reader.PLATFORMS] + [self.report('linux/386'), None])
        self.assertEqual(stray['result'], 'FAILED')

    def test_platforms_that_consumed_different_indexes_fail(self):
        other = self.report('linux/arm64')
        other['members'] = [dict(artifact=UNIT.runtime, index_digest='sha256:' + '2' * 64)]
        summary = self.summary([self.report('linux/amd64'), other])
        self.assertEqual(summary['result'], 'FAILED')
        self.assertIn('the platforms consumed different index digests', summary['reasons'])

    def test_the_command_reads_the_downloaded_reports(self):
        holder = tempfile.TemporaryDirectory()
        self.addCleanup(holder.cleanup)
        root = Path(holder.name)
        for platform in reader.PLATFORMS:
            arch = platform.split('/')[1]
            folder = root / f'factory-v2-dev-consumer-smoke-platform-{arch}-r300-a1'
            folder.mkdir()
            (folder / f'consumer-smoke-{arch}.json').write_text(json.dumps(self.report(platform)))
            (folder / f'resolution-{arch}.json').write_text('{}')
        argv = ['summary', '--run', 'r300-a1', '--sha', 'c' * 40, '--window', 'synthetic-d8-window',
                '--config-sha256', 'd' * 64, '--release', str(RID), '--unit', UNIT.unit_id, '--reports', str(root),
                '--platforms', 'linux/amd64 linux/arm64', '--out', str(root / 'summary.json')]
        self.assertEqual(reader.main(argv, io.StringIO(), io.StringIO()), 0)
        (root / 'factory-v2-dev-consumer-smoke-platform-arm64-r300-a1/consumer-smoke-arm64.json').unlink()
        self.assertEqual(reader.main(argv, io.StringIO(), io.StringIO()), 1)
        self.assertEqual(json.loads((root / 'summary.json').read_text())['platforms']['linux/arm64'], 'MISSING')
        for platforms in ('', 'linux/amd64 linux/amd64', 'linux/386'):
            changed = argv[:argv.index('--platforms') + 1] + [platforms] + argv[argv.index('--platforms') + 2:]
            self.assertEqual(reader.main(changed, io.StringIO(), io.StringIO()), 2)


class PurityTests(unittest.TestCase):
    def test_the_module_reads_no_clock_and_opens_no_socket_on_import(self):
        source = SCRIPT.read_text(encoding='utf-8')
        self.assertNotRegex(source, r'(?m)^\s*(import time|from time|import datetime|from datetime)')
        program = ('import socket, sys, importlib.util\n'
                   'def refuse(*a, **k):\n    raise SystemExit("socket opened")\n'
                   'socket.socket = refuse\nsocket.create_connection = refuse\n'
                   'spec = importlib.util.spec_from_file_location("m", sys.argv[1])\n'
                   'spec.loader.exec_module(importlib.util.module_from_spec(spec))\nprint("imported")\n')
        done = subprocess.run([sys.executable, '-I', '-c', program, str(SCRIPT)], capture_output=True, text=True)
        self.assertEqual((done.returncode, done.stdout), (0, 'imported\n'), done.stderr)

    def test_an_unknown_command_is_a_usage_error(self):
        stderr = io.StringIO()
        self.assertEqual(reader.main([], io.StringIO(), stderr), 2)
        self.assertEqual(reader.main(['push'], io.StringIO(), io.StringIO()), 2)
        self.assertIn('usage', stderr.getvalue())

    def test_socket_is_untouched_by_the_tests(self):
        self.assertTrue(callable(socket.socket))


if __name__ == '__main__':
    unittest.main()
