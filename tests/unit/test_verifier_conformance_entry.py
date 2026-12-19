"""pipeline/scripts/verifier_conformance_entry.py: the protected entry of the verifier conformance (M3-11, #35).

Offline. The composition, the verifier and the pre-fetch are stand-ins; the AWS guard is proved on real
botocore clients whose send is replaced, so nothing reaches a network. What is proved, by requirement of the
admission #35/7646754674:

1. the run is bound to the SHA, the configuration, the identity and the exact digests: a different one of each
   refuses with exit 2 and writes nothing, and the verifier is never called;
2. the reads are the nominal ones: another registry, repository or bucket is refused before it is signed;
3. a write is refused (S3 PutObject, ECR PutImage, an attempt inside the verifier call), the receipt is not
   written, and the lists of operations hold only reads;
4. the verdict needs TRUST and SCAN PASSED on every member digest; FAILED is not conform, Indeterminate is not
   concluded, a missing gate is not concluded.

Not covered: the real services, the workflow (tests/contracts/test_verifier_conformance_workflow.py), the tools.
"""
import contextlib
import importlib.util
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest

import botocore.session
from botocore.config import Config

from distroless_factory.adapters.verifier_report import VerifierEvidenceError
from distroless_factory.composition import PreflightRefused
from distroless_factory.lifecycle.model import Gate, GateResult, GateStatus
from distroless_factory.lifecycle.ports import Indeterminate
from tests.unit.lifecycle.usecase_fakes import GO, PY, release

ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = ROOT / 'pipeline' / 'scripts'
DEV_TOML = ROOT / 'tests' / 'fixtures' / 'config' / 'dev.toml'
ACCOUNT, BUCKET = '712107929769', '712107929769-distroless-v2-records-dev'
OP = 'op-promote-r900-a1'
SHA = 'c' * 40
DIGEST = 'sha256:' + '0' * 64
KEY = 'v2/DEV/releases/1-2/r900-a1.json'


def load(name):
    spec = importlib.util.spec_from_file_location(name, SCRIPTS / f'{name}.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class Offline:
    """Real botocore clients (so the real event system and handlers run) that can never send."""

    def __init__(self, sent):
        self.sent = sent

    def client(self, service):
        session = botocore.session.get_session()
        client = session.create_client(
            service, region_name='us-east-1', aws_access_key_id='AKIDEXAMPLE', aws_secret_access_key='secret',
            config=Config(retries={'max_attempts': 1}))
        client.meta.events.register_last('before-send', self._never)
        return client

    def _never(self, request=None, **_):
        self.sent.append(request.url)
        raise ConnectionError('offline')


class GuardCase(unittest.TestCase):
    """Each test installs the guard on a fresh process-wide state and puts the botocore method back."""

    def setUp(self):
        self.entry = load('verifier_conformance_entry')
        self.base = self.entry.base
        self.original = botocore.session.Session.create_client
        self.installed = self.base._INSTALLED
        self.base._INSTALLED = None
        self.sent = []
        self.offline = Offline(self.sent)

    def tearDown(self):
        botocore.session.Session.create_client = self.original
        self.base._INSTALLED = self.installed

    def guard(self, allowed=None, repositories=('image-base-go1-26',), bucket=BUCKET, digests=(DIGEST,), key=KEY):
        guard = self.entry.install_guard(self.entry.COMPOSITION_READS if allowed is None else allowed,
                                         account=ACCOUNT, repositories=repositories, bucket=bucket, digests=digests)
        if key is not None:
            guard.allow_release_record(key)
        return guard

    def refused(self, call):
        with self.assertRaises(self.base.WriteRefused):
            call()
        self.assertEqual(self.sent, [])


class TestReads(GuardCase):
    def test_a_nominal_read_reaches_the_send_and_is_the_only_thing_that_does(self):
        self.guard()
        ecr, s3 = self.offline.client('ecr'), self.offline.client('s3')
        for call in (lambda: ecr.batch_get_image(registryId=ACCOUNT, repositoryName='image-base-go1-26',
                                                 imageIds=[{'imageDigest': DIGEST}]),
                     lambda: s3.get_object(Bucket=BUCKET, Key=KEY)):
            with self.assertRaises(ConnectionError):
                call()
        self.assertEqual(len(self.sent), 2)

    def test_another_registry_repository_or_bucket_is_refused_before_it_is_sent(self):
        self.guard()
        ecr, s3 = self.offline.client('ecr'), self.offline.client('s3')
        ids = [{'imageDigest': DIGEST}]
        self.refused(lambda: ecr.batch_get_image(registryId='999999999999', repositoryName='image-base-go1-26', imageIds=ids))
        self.refused(lambda: ecr.batch_get_image(registryId=ACCOUNT, repositoryName='image-base-other', imageIds=ids))
        self.refused(lambda: ecr.batch_get_image(imageIds=ids, repositoryName='image-base-go1-26'))   # no registry at all
        self.refused(lambda: s3.get_object(Bucket='another-bucket', Key=KEY))
        self.assertEqual(sorted(self.base.installed().refused)[:1], [('ecr', 'BatchGetImage')])

    def test_the_s3_read_is_the_one_record_of_the_release_and_nothing_else(self):
        self.guard()
        s3 = self.offline.client('s3')
        self.refused(lambda: s3.get_object(Bucket=BUCKET, Key='v2/DEV/states/go1-26.json'))          # a state of another thing
        self.refused(lambda: s3.get_object(Bucket=BUCKET, Key='v2/DEV/releases/1-2/r901-a1.json'))   # another release
        self.refused(lambda: s3.get_object(Bucket=BUCKET, Key=KEY, VersionId='v1'))                  # a version
        self.refused(lambda: s3.list_object_versions(Bucket=BUCKET, Prefix=''))                      # a listing with no prefix
        self.refused(lambda: s3.list_object_versions(Bucket=BUCKET, Prefix='v2/DEV/releases/'))      # not on the list at all

    def test_no_s3_read_is_accepted_until_the_record_key_is_set(self):
        self.guard(key=None)
        self.refused(lambda: self.offline.client('s3').get_object(Bucket=BUCKET, Key=KEY))

    def test_an_image_is_read_by_the_digest_of_the_dispatch_never_by_tag_or_another_digest(self):
        self.guard()
        ecr = self.offline.client('ecr')
        repo = dict(registryId=ACCOUNT, repositoryName='image-base-go1-26')
        self.refused(lambda: ecr.batch_get_image(imageIds=[{'imageTag': 'stable'}], **repo))
        self.refused(lambda: ecr.batch_get_image(imageIds=[{'imageDigest': DIGEST, 'imageTag': 'stable'}], **repo))
        self.refused(lambda: ecr.batch_get_image(imageIds=[{'imageDigest': 'sha256:' + '5' * 64}], **repo))
        self.refused(lambda: ecr.batch_get_image(imageIds=[{'imageDigest': 'sha256:abc'}], **repo))
        self.refused(lambda: ecr.describe_images(**repo))
        self.refused(lambda: ecr.describe_repositories(registryId=ACCOUNT, repositoryNames=['image-base-go1-26']))

    def test_the_prefetch_walks_down_by_digest_but_never_by_tag_and_has_no_s3(self):
        self.guard(self.entry.PREFETCH_READS, bucket=None, digests=None, key=None)
        s3, ecr = self.offline.client('s3'), self.offline.client('ecr')
        repo = dict(registryId=ACCOUNT, repositoryName='image-base-go1-26')
        self.refused(lambda: s3.get_object(Bucket=BUCKET, Key=KEY))
        self.refused(lambda: ecr.describe_images(**repo))
        self.refused(lambda: ecr.batch_get_image(imageIds=[{'imageTag': 'latest'}], **repo))
        self.refused(lambda: ecr.get_download_url_for_layer(layerDigest='latest', **repo))
        self.refused(lambda: ecr.list_image_referrers(subjectId={'imageDigest': 'sha256:zz'}, **repo))
        for call in (lambda: ecr.batch_get_image(imageIds=[{'imageDigest': 'sha256:' + '7' * 64}], **repo),
                     lambda: ecr.get_download_url_for_layer(layerDigest='sha256:' + '8' * 64, **repo),
                     lambda: ecr.list_image_referrers(subjectId={'imageDigest': 'sha256:' + '9' * 64}, **repo)):
            with self.assertRaises(ConnectionError):
                call()
        self.assertEqual(len(self.sent), 3)

    def test_a_second_installation_is_refused(self):
        self.guard()
        with self.assertRaises(RuntimeError):
            self.guard()


class TestNoWrites(GuardCase):
    def test_the_lists_hold_reads_only(self):
        allowed = ('Get', 'List', 'Describe', 'BatchGet', 'AssumeRoleWithWebIdentity')
        for table in (self.entry.COMPOSITION_READS, self.entry.PREFETCH_READS):
            self.assertEqual(set(table) - {'s3', 'ecr', 'sts'}, set())
            for service, operations in table.items():
                for operation in operations:
                    self.assertTrue(operation.startswith(allowed), (service, operation))
        self.assertEqual(self.entry.COMPOSITION_READS['s3'], {'GetObject'})
        self.assertEqual(self.entry.COMPOSITION_READS['sts'], self.base.READ_OPERATIONS['sts'])
        self.assertEqual(self.entry.COMPOSITION_READS['ecr'], {'BatchGetImage'})
        self.assertEqual(self.entry.PREFETCH_READS['ecr'],
                         {'BatchGetImage', 'GetDownloadUrlForLayer', 'ListImageReferrers'})

    def test_a_write_is_refused_even_on_the_nominal_repository_and_bucket(self):
        self.guard()
        s3, ecr = self.offline.client('s3'), self.offline.client('ecr')
        self.refused(lambda: s3.put_object(Bucket=BUCKET, Key='k', Body=b'x'))
        self.refused(lambda: s3.delete_object(Bucket=BUCKET, Key='k'))
        self.refused(lambda: ecr.put_image(registryId=ACCOUNT, repositoryName='image-base-go1-26',
                                           imageManifest='{}', imageDigest='sha256:' + '2' * 64))
        self.refused(lambda: ecr.batch_delete_image(registryId=ACCOUNT, repositoryName='image-base-go1-26',
                                                    imageIds=[{'imageTag': 'stable'}]))

    def test_a_write_attempted_inside_the_verifier_call_ends_the_step_refused_with_no_receipt(self):
        out = Path(tempfile.mkdtemp()) / 'receipt.json'
        world = World(self)
        world.verify = lambda *_: self.offline.client('s3').put_object(Bucket=BUCKET, Key='k', Body=b'x')
        code = world.run('verify', out=out, guard_installer=self.entry.install_guard)
        self.assertEqual((code, out.exists(), self.sent), (2, False, []))


class FakeGuard:
    """What the steps ask of a guard, without botocore: the lists seen and the one key opened."""

    def __init__(self):
        self.seen, self.refused, self.keys = [], [], []

    def allow_release_record(self, key):
        self.keys.append(key)


class FakeRecorder:
    """What the verify step asks of a recorder: what it saw of each member, E-1 to E-5 and the runs by tool."""

    def __init__(self):
        self.installed = self.uninstalled = 0
        self.began = []
        self.bad = {}          # (artifact, name) -> False
        self.runs = {'cosign': 1, 'trivy': 1}

    def install(self):
        self.installed += 1

    def uninstall(self):
        self.uninstalled += 1

    def begin(self, artifact, digest):
        self.began.append((artifact, digest))

    def end(self):
        pass

    def observation(self, artifact, digest):
        found = {name: self.bad.get((artifact, name), True) for name in ('E1', 'E2', 'E3', 'E4', 'E5')}
        return {**found, 'runs': dict(self.runs)}


def good_evidence():
    return {'cause': None, 'cosign': {'executed': 'v3.1.3', 'pinned': 'v3.1.3', 'source': 'RUNNING_TOOL'},
            'trivy': {'executed': '0.76.2', 'pinned': '0.76.2', 'source': 'RUNNING_TOOL'},
            'vulnerability_db': {'digest': None, 'downloaded_at': 't', 'source': 'RUNNING_TOOL',
                                 'updated_at': 't', 'version': '2'},
            'scan': {'classes': {}, 'secrets': 0, 'severities': {}}}


class World:
    """The stand-in composition of one DEV plan, and the arguments of one step."""

    def __init__(self, case, units=(GO, PY), producer_count=1):
        self.case, self.entry = case, case.entry
        self.release = release(run=900, units=units)
        self.digests = {image.artifact: image.digest for image in self.release.images}
        self.units = ' '.join(sorted(str(unit) for unit in self.release.units))
        self.config_sha256 = self.entry.hashlib.sha256(DEV_TOML.read_bytes()).hexdigest()
        self.registered = SimpleNamespace(release=self.release)
        self.verified, self.gate_status = [], {}
        self.after = None
        self.recorder = FakeRecorder()
        self.evidence = good_evidence
        self.channel = 'PROVIDED'
        self.config_sha256_seen = None
        self.producers = (self.release.ref.producer,) * producer_count
        self.refuse_identity = False
        self.verify = None

    def args(self, step, **override):
        digests = ' '.join(f'{name}={digest}' for name, digest in sorted(self.digests.items()))
        values = {'config': str(DEV_TOML), 'config-sha256': self.config_sha256, 'sha': SHA, 'window': 'dev-2026102401',
                  'release': 'r900-a1', 'source-sha': self.release.source_sha, 'units': self.units, 'digests': digests,
                  'op-id': OP}
        values.update({key.replace('_', '-'): value for key, value in override.items()})
        argv = [step]
        for key, value in values.items():
            argv += ['--' + key, str(value)]
        return argv

    def composed(self):
        world = self
        log = SimpleNamespace(calls=[])

        def deliver_plan(plan):
            log.plan = plan

        def report():
            return {'channel': world.channel, 'calls': log.calls}

        log.deliver_plan, log.report = deliver_plan, report

        class Verifier:
            def verify(self, environment, producer, image):
                world.verified.append(image.artifact)
                if world.verify is not None:
                    world.verify(environment, producer, image)
                gates = tuple(GateResult(gate, image.artifact, image.digest,
                                         world.gate_status.get((image.artifact, gate), GateStatus.PASSED),
                                         'a failure' if world.gate_status.get((image.artifact, gate)) else '')
                              for gate in (Gate.TRUST, Gate.SCAN))
                log.calls.append({'image': {'artifact': image.artifact, 'digest': image.digest}, 'result': 'x',
                                  'evidence': world.evidence(),
                                  'gates': [{'gate': g.gate.value, 'status': g.status.value} for g in gates]})
                if world.after is not None:
                    world.after()
                return gates

        class Forbidden:
            def __getattr__(self, name):
                raise AssertionError(f'the entry used a port it must not: {name}')

        policies = SimpleNamespace(accepted_producers=lambda: world.producers)
        releases = SimpleNamespace(release_record=lambda ref: world.registered)
        ports = SimpleNamespace(policies=policies, releases=releases, verifier=Verifier(), states=Forbidden(),
                                receipts=Forbidden(), registry=Forbidden())
        from distroless_factory.lifecycle.model import Environment
        return SimpleNamespace(ports=ports, config_sha256=world.config_sha256_seen or world.config_sha256, verifier_log=log,
                               configuration=SimpleNamespace(environment=Environment.DEV))

    def compose(self, invocation):
        if self.refuse_identity:
            raise PreflightRefused(SimpleNamespace(result='MISMATCH', detail='a different role'), config_sha256=self.config_sha256, policies=(), configuration=None)
        self.invocation = invocation
        return self.composed()

    def run(self, step, out=None, ready=None, **override):
        guard_installer = override.pop('guard_installer', lambda *a, **k: FakeGuard())
        argv = self.args(step, **override)
        if step == 'ready':
            argv += ['--out', str(out)]
        else:
            argv += ['--ready', str(ready)]
        if step == 'verify':
            argv += ['--out', str(out)]
        if step == 'prefetch':
            argv += ['--layouts', str(Path(tempfile.mkdtemp()))]
        err = io.StringIO()
        with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
            self.code = self.entry.main(argv, compose=self.compose, guard_installer=guard_installer,
                                        prefetch_main=getattr(self, 'prefetch_main', None), recorder=self.recorder)
        self.stderr = err.getvalue()
        return self.code


class Steps(unittest.TestCase):
    def setUp(self):
        self.entry = load('verifier_conformance_entry')
        self.dir = Path(tempfile.mkdtemp())
        self.world = World(self)

    def ready(self, world=None):
        world = world or self.world
        out = self.dir / f'ready-{len(list(self.dir.iterdir()))}.json'
        self.assertEqual(world.run('ready', out=out), 0, world.stderr)
        return out

    def verify(self, ready, **override):
        out = self.dir / f'receipt-{len(list(self.dir.iterdir()))}.json'
        return self.world.run('verify', out=out, ready=ready, **override), out


class TestBinding(Steps):
    """Requirement 1: SHA, configuration, identity and the exact digests."""

    def test_the_bound_run_writes_the_digests_to_fetch(self):
        document = json.loads(self.ready().read_text())
        self.assertEqual((document['record'], document['sha'], document['release']),
                         ('verifier-conformance-ready', SHA, 'r900-a1'))
        self.assertEqual({item['artifact']: item['digest'] for item in document['members']}, self.world.digests)
        self.assertEqual(self.world.invocation.release, 'r900-a1')
        self.assertEqual(self.world.invocation.command.value, 'plan')
        self.assertFalse(self.world.invocation.writes)

    def refused_ready(self, **override):
        out = self.dir / 'refused.json'
        code = self.world.run('ready', out=out, **override)
        self.assertEqual((code, out.exists()), (2, False), self.world.stderr)

    def test_the_only_key_opened_is_the_canonical_record_of_the_release(self):
        guards = []

        def installer(*args, **kwargs):
            guards.append(FakeGuard())
            return guards[-1]
        self.assertEqual(self.world.run('ready', out=self.dir / 'k.json', guard_installer=installer), 0)
        ref = self.world.release.ref
        # the key the REAL adapter asks its transport for, read from a transport that records it
        asked = []

        class Transport:
            def get(self, key):
                asked.append(key)
                raise StorageError(404, 'NoSuchKey', 'absent')
        from distroless_factory.adapters.s3_releases import S3ReleaseRecords
        from distroless_factory.drivers.s3 import StorageError
        from distroless_factory.lifecycle.model import Environment
        S3ReleaseRecords(Transport(), Environment.DEV).release_record(ref)
        self.assertEqual(guards[0].keys, asked)

    def test_a_different_digest_is_refused(self):
        name = sorted(self.world.digests)[0]
        swapped = dict(self.world.digests, **{name: 'sha256:' + 'f' * 64})
        text = ' '.join(f'{key}={value}' for key, value in sorted(swapped.items()))
        self.refused_ready(digests=text)
        self.assertIn('digests of the Release', self.world.stderr)

    def test_a_missing_or_extra_member_is_refused(self):
        names = sorted(self.world.digests)
        self.refused_ready(digests=' '.join(f'{key}={self.world.digests[key]}' for key in names[:-1]))
        self.refused_ready(digests=' '.join(f'{key}={self.world.digests[key]}' for key in names) + ' extra=sha256:' + '1' * 64)

    def test_a_different_source_commit_units_or_release_is_refused(self):
        self.refused_ready(source_sha='b' * 40)
        self.refused_ready(units='go1-26')
        self.world.registered = None
        self.refused_ready()
        self.assertIn('no Release is registered', self.world.stderr)

    def test_a_different_configuration_is_refused(self):
        self.refused_ready(config_sha256='0' * 64)

    def test_a_different_identity_is_refused(self):
        self.world.refuse_identity = True
        self.refused_ready()
        self.assertIn('identity', self.world.stderr)

    def test_a_configuration_that_changed_after_it_was_read_is_refused(self):
        # the composition reads the file again: its digest must still be the one of the dispatch
        self.world.config_sha256_seen = '1' * 64
        self.refused_ready()
        self.assertIn('configuration', self.world.stderr)

    def test_the_guard_is_installed_first_with_the_nominal_lists_in_both_steps_that_compose(self):
        order, seen = [], []

        def installer(allowed, **kwargs):
            order.append('guard')
            seen.append((allowed, kwargs))
            return FakeGuard()
        compose = self.world.compose
        self.world.compose = lambda invocation: order.append('compose') or compose(invocation)
        ready = self.dir / 'g-ready.json'
        self.assertEqual(self.world.run('ready', out=ready, guard_installer=installer), 0)
        self.assertEqual(self.world.run('verify', out=self.dir / 'g-receipt.json', ready=ready, guard_installer=installer), 0)
        self.assertEqual(order, ['guard', 'compose', 'guard', 'compose'])
        for allowed, kwargs in seen:
            self.assertEqual(allowed, self.entry.COMPOSITION_READS)
            self.assertEqual((kwargs['account'], kwargs['bucket']), (ACCOUNT, BUCKET))
        # ready reads no image; verify opens the member repositories and only the digests of the dispatch
        self.assertEqual((set(seen[0][1]['repositories']), set(seen[0][1]['digests'])), (set(), set()))
        self.assertEqual(set(seen[1][1]['repositories']), {f'image-base-{name}' for name in self.world.digests})
        self.assertEqual(set(seen[1][1]['digests']), set(self.world.digests.values()))

    def test_a_malformed_input_is_refused_before_anything_is_composed(self):
        for override in ({'sha': 'HEAD'}, {'window': 'W'}, {'release': 'latest'}, {'op_id': 'op-plan-r1-a1'},
                         {'digests': 'go1-26=sha256:abc'}, {'units': 'go1-26 go1-26'}):
            with self.subTest(override=override):
                self.world.invocation = None
                self.refused_ready(**override)
                self.assertIsNone(self.world.invocation)

    def test_two_accepted_producers_are_refused(self):
        self.world = World(self, producer_count=2)
        self.refused_ready()

    def test_the_verify_step_refuses_what_the_ready_step_did_not_bind(self):
        ready = self.ready()
        for override in ({'sha': 'd' * 40}, {'window': 'dev-other-window'}, {'op_id': 'op-promote-r901-a1'}):
            with self.subTest(override=override):
                self.world.verified.clear()
                code, out = self.verify(ready, **override)
                self.assertEqual((code, out.exists(), self.world.verified), (2, False, []), self.world.stderr)
        name = sorted(self.world.digests)[0]
        swapped = ' '.join(f'{k}={"sha256:" + "e" * 64 if k == name else v}' for k, v in sorted(self.world.digests.items()))
        code, out = self.verify(ready, digests=swapped)
        self.assertEqual((code, out.exists(), self.world.verified), (2, False, []))

    def test_the_ready_report_is_create_once(self):
        ready = self.ready()
        self.assertEqual(self.world.run('ready', out=ready), 70)


class TestVerdict(Steps):
    """Requirement 4 of the receipt: TRUST and SCAN PASSED on every member digest."""

    def test_every_member_passed_is_conform_and_the_receipt_binds_the_inputs(self):
        code, out = self.verify(self.ready())
        document = json.loads(out.read_text())
        self.assertEqual((code, document['verdict'], document['record'], document['sha']),
                         (0, 'CONFORM', 'verifier-conformance-receipt', SHA))
        self.assertEqual(sorted(self.world.verified), sorted(self.world.digests))
        self.assertTrue(all(member['gates'] == {'SCAN': 'PASSED', 'TRUST': 'PASSED'} and member['evidence'] == 'OBSERVED'
                            for member in document['members']))
        self.assertEqual({item['digest'] for item in document['members']}, set(self.world.digests.values()))
        self.assertEqual(self.world.invocation.writes, False)

    def not_concluded(self, mutate):
        """TRUST and SCAN stay PASSED on every member: only the evidence changes."""
        mutate(self.world)
        code, out = self.verify(self.ready())
        document = json.loads(out.read_text())
        self.assertEqual({tuple(member['gates'].values()) for member in document['members']}, {('PASSED', 'PASSED')})
        self.assertEqual((code, document['verdict']), (3, 'NOT_CONCLUDED'), document['verdict'])
        self.assertEqual({member['evidence'] for member in document['members']}, {'NOT_OBSERVED'})

    def test_without_the_evidence_channel_the_receipt_is_never_conform(self):
        self.not_concluded(lambda world: setattr(world, 'channel', 'NOT_PROVIDED'))

    def test_without_the_evidence_of_the_call_the_receipt_is_never_conform(self):
        self.not_concluded(lambda world: setattr(world, 'evidence', lambda: None))

    def test_an_evidence_that_is_not_an_observation_is_never_conform(self):
        def tweak(path, value):
            def run(world):
                def evidence():
                    document = good_evidence()
                    target = document
                    for key in path[:-1]:
                        target = target[key]
                    target[path[-1]] = value
                    return document
                world.evidence = evidence
            return run
        for path, value in ((('cause',), 'INFRASTRUCTURE'), (('cosign', 'source'), 'NOT_DETERMINED'),
                            (('cosign', 'executed'), None), (('trivy', 'executed'), '0.0.1'),
                            (('trivy', 'source'), 'NOT_DETERMINED'), (('vulnerability_db', 'source'), 'NOT_DETERMINED'),
                            (('vulnerability_db', 'version'), None), (('vulnerability_db', 'updated_at'), None),
                            (('vulnerability_db', 'digest'), 'sha256:' + 'd' * 64), (('scan',), None)):
            with self.subTest(path=path):
                self.setUp()
                self.not_concluded(tweak(path, value))

    def test_the_evidence_of_one_member_does_not_cover_another(self):
        seen = []

        def evidence():
            seen.append(1)
            return good_evidence() if len(seen) > 1 else None   # only the first call lacks it
        self.world.evidence = evidence
        code, out = self.verify(self.ready())
        members = json.loads(out.read_text())['members']
        self.assertEqual((code, sorted(member['evidence'] for member in members)),
                         (3, ['NOT_OBSERVED'] + ['OBSERVED'] * (len(members) - 1)))

    def test_a_failed_gate_is_not_conform(self):
        name = sorted(self.world.digests)[0]
        self.world.gate_status[(name, Gate.SCAN)] = GateStatus.FAILED
        code, out = self.verify(self.ready())
        self.assertEqual((code, json.loads(out.read_text())['verdict']), (1, 'NOT_CONFORM'))

    def test_an_indeterminate_call_is_not_concluded_and_leaves_a_receipt(self):
        def indeterminate(*_):
            raise Indeterminate('the tool did not conclude')
        self.world.verify = indeterminate
        code, out = self.verify(self.ready())
        document = json.loads(out.read_text())
        self.assertEqual((code, document['verdict'], document['ended_by']), (3, 'NOT_CONCLUDED', 'Indeterminate'))

    def test_an_error_after_the_gates_were_recorded_is_still_not_concluded(self):
        def after():
            if len(self.world.verified) == len(self.world.digests):   # only on the last member
                raise Indeterminate('lost after the answer')
        self.world.after = after
        code, out = self.verify(self.ready())
        document = json.loads(out.read_text())
        self.assertEqual((code, document['verdict'], document['ended_by']), (3, 'NOT_CONCLUDED', 'Indeterminate'))

    def test_a_barrier_refusal_is_not_concluded(self):
        def barrier(*_):
            raise VerifierEvidenceError('C-3')
        self.world.verify = barrier
        code, out = self.verify(self.ready())
        self.assertEqual((code, json.loads(out.read_text())['ended_by']), (3, 'VerifierEvidenceError'))

    def test_a_member_with_no_gate_result_is_not_concluded_never_conform(self):
        original = self.world.composed

        def composed():
            found = original()
            found.ports.verifier.verify = lambda *_: ()
            return found
        self.world.composed = composed
        code, out = self.verify(self.ready())
        self.assertEqual((code, json.loads(out.read_text())['verdict']), (3, 'NOT_CONCLUDED'))

    def test_the_gates_of_another_digest_do_not_count(self):
        original = self.world.composed

        def composed():
            found = original()
            real = found.ports.verifier.verify

            def verify(environment, producer, image):
                found.verifier_log.calls[:] = []
                real(environment, producer, image)
                for call in found.verifier_log.calls:
                    call['image']['digest'] = 'sha256:' + '9' * 64
                return ()
            found.ports.verifier.verify = verify
            return found
        self.world.composed = composed
        code, out = self.verify(self.ready())
        self.assertEqual(code, 3)

    def test_the_plan_given_to_the_log_is_the_release_of_the_run(self):
        holder = {}
        original = self.world.composed

        def composed():
            found = original()
            holder['log'] = found.verifier_log
            return found
        self.world.composed = composed
        self.verify(self.ready())
        plan = holder['log'].plan
        self.assertEqual((str(plan.op_id), plan.release), (OP, self.world.release))

    def test_the_receipt_names_no_account_role_bucket_or_url(self):
        _code, out = self.verify(self.ready())
        text = out.read_text()
        for forbidden in (ACCOUNT, BUCKET, 'arn:aws', 'https://', 'factory-distroless-pipeline-role'):
            self.assertNotIn(forbidden, text)


class TestObservations(Steps):
    """Codex A on #35/7665810004: CONFORM needs E-1 to E-6 observed for the call and the member, by digest."""

    def not_concluded(self, mutate):
        mutate(self.world.recorder)
        code, out = self.verify(self.ready())
        document = json.loads(out.read_text())
        # TRUST and SCAN stay PASSED and the evidence stays observed: only an observation of E-1 to E-6 changes
        self.assertEqual({tuple(member['gates'].values()) for member in document['members']}, {('PASSED', 'PASSED')})
        self.assertEqual((code, document['verdict']), (3, 'NOT_CONCLUDED'))
        return document

    def test_a_conform_receipt_carries_the_six_observations_of_every_member(self):
        code, out = self.verify(self.ready())
        document = json.loads(out.read_text())
        self.assertEqual(code, 0)
        for member in document['members']:
            self.assertEqual({name: member['observations'][name] for name in ('E1', 'E2', 'E3', 'E4', 'E5', 'E6')},
                             dict.fromkeys(('E1', 'E2', 'E3', 'E4', 'E5', 'E6'), True))
            self.assertEqual(member['observations']['runs'], {'cosign': 1, 'trivy': 1})
        self.assertEqual((self.world.recorder.installed, self.world.recorder.uninstalled), (1, 1))
        self.assertEqual(sorted(self.world.recorder.began), sorted(self.world.digests.items()))

    def test_each_guarantee_without_its_observation_is_not_concluded(self):
        name = sorted(self.world.digests)[0]
        for proof in ('E1', 'E2', 'E3', 'E4', 'E5'):
            with self.subTest(proof=proof):
                self.setUp()
                document = self.not_concluded(lambda recorder: recorder.bad.update({(name, proof): False}))
                member = [item for item in document['members'] if item['artifact'] == name][0]
                self.assertEqual((member['evidence'], member['observations'][proof]), ('NOT_OBSERVED', False))

    def test_no_run_of_a_tool_is_no_observation(self):
        for runs in ({'cosign': 0, 'trivy': 1}, {'cosign': 1, 'trivy': 0}, {'cosign': 0, 'trivy': 0}):
            with self.subTest(runs=runs):
                self.setUp()
                self.not_concluded(lambda recorder: recorder.runs.update(runs))

    def test_without_a_recorder_nothing_is_observed(self):
        release = SimpleNamespace(images=(self.world.release.images[0],))
        image = release.images[0]
        call = {'image': {'artifact': image.artifact, 'digest': image.digest}, 'evidence': good_evidence(),
                'gates': [{'gate': 'TRUST', 'status': 'PASSED'}, {'gate': 'SCAN', 'status': 'PASSED'}]}
        verdict, members = self.entry.judge(release, {'channel': 'PROVIDED', 'calls': [call]})
        self.assertEqual((verdict, members[0]['evidence']), (3, 'NOT_OBSERVED'))

    def test_an_observation_of_another_digest_does_not_cover_the_member(self):
        recorder = FakeRecorder()
        recorder.observation = lambda artifact, digest: {**dict.fromkeys(('E1', 'E2', 'E3', 'E4', 'E5'), digest != DIGEST),
                                                         'runs': {'cosign': 1, 'trivy': 1}}
        release = SimpleNamespace(images=(self.world.release.images[0],))
        image = release.images[0]
        call = {'image': {'artifact': image.artifact, 'digest': image.digest}, 'evidence': good_evidence(),
                'gates': [{'gate': 'TRUST', 'status': 'PASSED'}, {'gate': 'SCAN', 'status': 'PASSED'}]}
        self.assertEqual(self.entry.judge(release, {'channel': 'PROVIDED', 'calls': [call]}, recorder)[0], 0)
        image_digest_seen = []
        recorder.observation = lambda artifact, digest: image_digest_seen.append((artifact, digest)) or {
            **dict.fromkeys(('E1', 'E2', 'E3', 'E4', 'E5'), True), 'runs': {'cosign': 1, 'trivy': 1}}
        self.entry.judge(release, {'channel': 'PROVIDED', 'calls': [call]}, recorder)
        self.assertEqual(image_digest_seen, [(image.artifact, image.digest)])


ISOLATED = '/tmp/verifier-synthetic'
ECHO = {'cosign': ('/bin/echo',), 'trivy': ('/bin/echo',)}


def final_seen():
    """What the spy sees of a run whose final environment is the nominal one (the isolated directory is synthetic)."""
    return {'final': {'PATH': '/usr/bin:/bin', 'HOME': ISOLATED, 'DOCKER_CONFIG': ISOLATED,
                      'AWS_EC2_METADATA_DISABLED': 'true'}, 'stdin': True, 'dir': ISOLATED}


class FakeConfinement:
    def __init__(self, proven=True):
        self._proven = proven

    def proven(self):
        return self._proven

    def wrap(self, argv, environment):
        return WrapperConfinement().wrap(argv, environment)


class WrapperConfinement:
    """A confinement over the real wrapper form (``wrapper env -i K=V ... tool``), with the hooks a counterproof needs.

    ``rebuild`` False omits the final reconstruction; ``extra`` adds an assignment to it; ``override`` replaces values.
    The wrapper here is /usr/bin/env alone, so the program runs without privileges.
    """

    def __init__(self, rebuild=True, extra=None, override=None, drop=(), after=(), before=()):
        self.rebuild, self.extra, self.override, self.drop = rebuild, dict(extra or {}), dict(override or {}), drop
        self.after, self.before = tuple(after), tuple(before)    # stages after the reconstruction / before it

    def proven(self):
        return True

    def wrap(self, argv, environment):
        if not self.rebuild:
            return ['/usr/bin/env', *argv]
        final = {**environment, **self.override, **self.extra}
        for name in self.drop:
            final.pop(name, None)
        return ['/usr/bin/env', *self.before, '/usr/bin/env', '-i', *(f'{key}={value}' for key, value in final.items()),
                *self.after, *argv]


class TestFinalEnvironmentBoundary(unittest.TestCase):
    """Codex A on #35/7677272017: E-2 and E-3 are about the environment the tool gets AFTER the wrapper rebuilds it.

    The recorder used to read the environment of the process that starts the wrapper (the one the transport builds first),
    which the wrapper replaces. A confinement that omits the rebuild, or rebuilds with another name or another directory,
    left E-2 and E-3 true and the member CONFORM.
    """

    def setUp(self):
        self.entry = load('verifier_conformance_entry')
        from distroless_factory.adapters.verifier import Tool, ToolCall
        from distroless_factory.drivers.verifier_tools import SubprocessVerifierTools
        self.Tool, self.ToolCall, self.Transport = Tool, ToolCall, SubprocessVerifierTools
        self.recorder = self.entry.ProofRecorder(commands=ECHO)
        self.recorder.install()
        self.addCleanup(self.recorder.uninstall)

    def observe(self, confinement):
        tools = self.Transport(((self.Tool.COSIGN, ('/bin/echo',)), (self.Tool.TRIVY, ('/bin/echo',))),
                               confinement=confinement)
        self.recorder.begin('go1-26', DIGEST)
        for tool in (self.Tool.COSIGN, self.Tool.TRIVY):
            tools.run(self.ToolCall(tool, ('hello',), 30))
        self.recorder.end()
        return self.recorder.observation('go1-26', DIGEST)

    def test_the_final_environment_of_the_nominal_wrapper_is_observed(self):
        found = self.observe(WrapperConfinement())
        self.assertTrue(found['E2'] and found['E3'], found)

    def test_a_confinement_that_omits_the_final_reconstruction_is_not_observed(self):
        found = self.observe(WrapperConfinement(rebuild=False))
        self.assertFalse(found['E2'], found)
        self.assertFalse(found['E3'], found)

    def test_a_name_added_by_the_final_stage_is_not_E3(self):
        for extra in ({'SYNTHETIC_INTERMEDIATE': '1'}, {'AWS_SESSION_TOKEN': 'x'}, {'TRIVY_PASSWORD': 'x'}):
            with self.subTest(extra=list(extra)):
                self.setUp()
                found = self.observe(WrapperConfinement(extra=extra))
                self.assertFalse(found['E3'], found)

    def test_a_name_missing_from_the_final_environment_is_not_E3(self):
        for name in ('PATH', 'HOME', 'DOCKER_CONFIG', 'AWS_EC2_METADATA_DISABLED'):
            with self.subTest(name=name):
                self.setUp()
                found = self.observe(WrapperConfinement(drop=(name,)))
                self.assertFalse(found['E3'], found)

    def test_a_directory_or_value_that_is_not_the_isolated_one_is_not_E2(self):
        for override in ({'HOME': '/tmp'}, {'DOCKER_CONFIG': '/tmp'}, {'AWS_EC2_METADATA_DISABLED': 'false'}):
            with self.subTest(override=list(override)):
                self.setUp()
                found = self.observe(WrapperConfinement(override=override))
                self.assertFalse(found['E2'], found)

    def test_the_four_cases_of_the_third_reviewer_and_the_two_readings_of_the_argv(self):
        # OP 3 on #35/7682409334: each one used to give CONFORM; the tool really receives what these stages leave
        cases = {
            'a stage after the reconstruction adds a name': WrapperConfinement(after=('/usr/bin/env', 'SYNTHETIC_AFTER=1')),
            'a stage after the reconstruction changes the directory': WrapperConfinement(
                after=('/usr/bin/env', 'HOME=/tmp', 'DOCKER_CONFIG=/tmp')),
            'a name that is not an identifier': WrapperConfinement(extra={'SYNTHETIC-NAME': '1'}),
            'a name that is not an identifier, then a common one': WrapperConfinement(
                extra={'SYNTHETIC-NAME': '1', 'SYNTHETIC_COMMON': '1'}),
            'a block after the tool': WrapperConfinement(after=('/usr/bin/env', '-i', 'OTHER=2')),
        }
        for name, confinement in cases.items():
            with self.subTest(case=name):
                self.setUp()
                found = self.observe(confinement)
                self.assertFalse(found['E2'] and found['E3'], found)

    def test_a_reconstruction_before_another_stage_is_not_the_environment_of_the_tool(self):
        self.setUp()
        confinement = WrapperConfinement(rebuild=False, before=('/usr/bin/env', '-i', 'PATH=/usr/bin', 'HOME=/x'))
        found = self.observe(confinement)
        self.assertFalse(found['E2'] and found['E3'], found)

    def test_the_values_of_the_final_environment_are_never_kept(self):
        self.observe(WrapperConfinement())
        text = repr(self.recorder.runs)
        self.assertNotIn('verifier-', text)
        self.assertNotIn('true', text.replace('True', ''))


LOCAL_TOOL = '''import json, sys
from pathlib import Path
fixtures, tool, cmd, *args = sys.argv[1:]


def load(name):
    return json.loads((Path(fixtures) / name).read_text())


if cmd == 'version':
    if tool == 'trivy':
        data = load('trivy-version-with-database.json')
        data['Version'] = '0.76.2'
    else:
        data = load('cosign-version.json')
        data['gitVersion'] = 'v3.1.3'
    print(json.dumps(data))
elif tool == 'trivy' and cmd == 'image':
    text = (Path(fixtures) / 'trivy-report.json').read_text()
    text = text.replace('@REFERENCE@', args[-1]).replace('@OS@', 'linux')
    text = text.replace('@ARCHITECTURE@', args[args.index('--platform') + 1].split('/')[1])
    data = json.loads(text)
    data['Results'][0]['Vulnerabilities'] = []
    print(json.dumps(data))
else:
    assert tool == 'cosign' and cmd in ('verify', 'verify-attestation')
'''


class TestIntegratedProjection(Steps):
    """Codex D on #35 (R3): the REAL projection, log, transport and recorder, with local stand-ins for the tools.

    ``VerifierCallLog``, ``verifier_report``, ``project``, ``ToolsArtifactVerifier``, ``SubprocessVerifierTools`` and the
    ``ProofRecorder`` are the real ones; only the tools (a local program that prints the pinned versions and a clean scan),
    the registry (the doubles of the verifier tests) and the confinement (the real wrapper form, unprivileged) are stand-ins.
    A receipt that cannot be CONFORM from a real run proves nothing, so the positive case goes to the Verdict.
    """

    def setUp(self):
        super().setUp()
        from distroless_factory.adapters.dev_verifier import build_dev_verifier
        from distroless_factory.adapters.trust_policy import AcceptedSigner
        from distroless_factory.adapters.verifier import Tool, ToolPins
        from distroless_factory.adapters.verifier_evidence import project
        from distroless_factory.adapters.verifier_report import VerifierCallLog
        from distroless_factory.drivers.verifier_tools import (
            COSIGN_PIN, NoNetworkNamespaceConfinement, SubprocessVerifierTools, TRIVY_PIN)
        from tests.unit.adapters.test_trust_policy import IDENTITY, TRUSTED_ROOT, _resolver
        from tests.unit.adapters.verifier_doubles import DATABASE_DIRECTORY, FIXTURES, Index, destination
        self.parts = dict(build=build_dev_verifier, signer=AcceptedSigner, Tool=Tool, Pins=ToolPins, project=project,
                          Log=VerifierCallLog, cosign=COSIGN_PIN, trivy=TRIVY_PIN, Real=NoNetworkNamespaceConfinement,
                          Transport=SubprocessVerifierTools, identity=IDENTITY, root=TRUSTED_ROOT, resolver=_resolver,
                          database=DATABASE_DIRECTORY, fixtures=FIXTURES, Index=Index, destination=destination)
        self.script = self.dir / 'local_tool.py'
        self.script.write_text(LOCAL_TOOL, encoding='utf-8')

    def prefix(self, tool):
        return (sys.executable, '-I', '-B', str(self.script), str(self.parts['fixtures']), tool.value)

    def run_real(self, confinement=None, evidence=None):
        """(exit of the entry, receipt, exit of the Verdict, text of the Verdict) over the real projection."""
        parts, world = self.parts, self.world
        Tool = parts['Tool']
        confinement = confinement or parts['Real'](('/usr/bin/env',), verified=True)
        commands = {tool.value: self.prefix(tool) for tool in (Tool.COSIGN, Tool.TRIVY)}
        world.recorder = self.entry.ProofRecorder(commands=commands)

        def compose(invocation):
            found = world.composed()
            tools = parts['Transport'](tuple((tool, self.prefix(tool)) for tool in (Tool.COSIGN, Tool.TRIVY)),
                                       confinement=confinement)
            built = parts['build'](
                destinations=(parts['destination'](),), index=parts['Index'](), tools=tools,
                pins=parts['Pins'](cosign=parts['cosign'], trivy=parts['trivy']), database_directory=parts['database'],
                accepted_signer=parts['signer'](parts['identity']), manifest_digests=parts['resolver'],
                local_layout=lambda environment, artifact, digest, platform: '/tmp/synthetic/' + artifact,
                trust_local_layout=lambda environment, artifact, digest: '/tmp/synthetic/' + artifact + '/' + digest[7:],
                trusted_root=parts['root'])
            project = parts['project']
            channel = (lambda: project(built.records())) if evidence is None else (lambda: evidence(project(built.records())))
            log = parts['Log'](built, environment=found.configuration.environment, op_id=invocation.op_id, evidence=channel)
            found.verifier_log = found.ports.verifier = log
            return found
        world.compose = compose
        base = self.dir / f'real-{len(list(self.dir.iterdir()))}'
        base.mkdir()
        self.assertEqual(world.run('ready', out=base / 'ready.json'), 0, world.stderr)
        code = world.run('verify', out=base / 'receipt.json', ready=base / 'ready.json')
        receipt = json.loads((base / 'receipt.json').read_text()) if (base / 'receipt.json').exists() else None
        (base / 'c3-verify.exit').write_text(str(code))
        argv = world.args('ready')
        env = {'DISPATCH_' + key[2:].upper().replace('-', '_'): value for key, value in zip(argv[1::2], argv[2::2])}
        env.update(GITHUB_RUN_ID='900', GITHUB_RUN_ATTEMPT='1')
        from tests.contracts import test_verifier_conformance_workflow as contract
        program = contract.embedded(contract.step_named(contract.load(contract.TEXT), 'Verdict')['run'])
        done = subprocess.run([sys.executable, '-I', '-', str(base)], input=program, cwd=str(base), text=True,
                              capture_output=True, env=env)
        return code, receipt, done.returncode, done.stdout + done.stderr

    def assertGatesPassedBaseValid(self, receipt):
        for member in receipt['members']:
            self.assertEqual(member['gates'], {'SCAN': 'PASSED', 'TRUST': 'PASSED'}, member)
        self.assertEqual(receipt['verifier']['channel'], 'PROVIDED')
        for call in receipt['verifier']['calls']:
            self.assertIsNone(call['evidence']['cause'])
            self.assertIsNone(call['evidence']['vulnerability_db']['digest'])
            self.assertEqual(call['evidence']['vulnerability_db']['source'], 'RUNNING_TOOL')

    def test_a_real_run_reaches_the_verdict_with_exit_0_and_keeps_the_digests_of_the_members(self):
        code, receipt, verdict, text = self.run_real()
        self.assertEqual((code, receipt['verdict'], verdict), (0, 'CONFORM', 0), text)
        self.assertEqual({member['artifact']: member['digest'] for member in receipt['members']}, self.world.digests)
        self.assertGatesPassedBaseValid(receipt)
        for member in receipt['members']:
            self.assertEqual(member['evidence'], 'OBSERVED')
            self.assertTrue(all(member['observations'][name] for name in ('E1', 'E2', 'E3', 'E4', 'E5', 'E6')))
            self.assertGreaterEqual(min(member['observations']['runs'].values()), 1)
        self.assertEqual({call['image']['digest'] for call in receipt['verifier']['calls']}, set(self.world.digests.values()))

    def test_the_database_digest_must_be_the_key_present_with_null(self):
        _code, receipt, _verdict, _text = self.run_real()
        release = self.world.release

        def judged(change):
            report = json.loads(json.dumps(receipt['verifier']))
            change(report)
            recorder = FakeRecorder()
            return self.entry.judge(release, report, recorder)
        self.assertEqual(judged(lambda report: None)[0], 0)

        def database(change):
            def apply(report):
                for call in report['calls']:
                    change(call['evidence']['vulnerability_db'])
            return apply
        negatives = {
            'the key absent': lambda report: database(lambda db: db.pop('digest'))(report),
            'a digest filled': lambda report: database(lambda db: db.update(digest='sha256:' + 'd' * 64))(report),
            'the version absent': lambda report: database(lambda db: db.update(version=None))(report),
            'the update instant absent': lambda report: database(lambda db: db.update(updated_at=None))(report),
            'the source not the running tool': lambda report: database(lambda db: db.update(source='NOT_DETERMINED'))(report),
            'a pin that differs': lambda report: [call['evidence']['cosign'].update(pinned='v0.0.1') for call in report['calls']],
            'a tool read not from the running tool': lambda report: [
                call['evidence']['trivy'].update(source='NOT_DETERMINED') for call in report['calls']],
            'the channel incomplete': lambda report: report.update(channel='NOT_PROVIDED'),
            'a call missing': lambda report: report['calls'].pop(),
            'a call with a cause': lambda report: report['calls'][0]['evidence'].update(cause='INFRASTRUCTURE'),
            'the scan counts absent': lambda report: report['calls'][0]['evidence'].update(scan=None),
            'the digest of an image swapped': lambda report: report['calls'][0]['image'].update(digest='sha256:' + '7' * 64),
            'a second call of one member': lambda report: report['calls'].append(json.loads(json.dumps(report['calls'][0]))),
        }
        for name, change in negatives.items():
            with self.subTest(case=name):
                verdict, members = judged(change)
                self.assertEqual(verdict, 3, (name, members))
                self.assertTrue(all(status == 'PASSED' for member in members for status in member['gates'].values()
                                    if status is not None), members)

    def test_a_filled_database_digest_in_a_real_projection_is_not_conform(self):
        import dataclasses

        def fill(evidences):
            return tuple(dataclasses.replace(item, vulnerability_db=dataclasses.replace(
                item.vulnerability_db, digest='sha256:' + 'd' * 64)) for item in evidences)
        code, receipt, verdict, text = self.run_real(evidence=fill)
        self.assertEqual((code, receipt['verdict'], verdict != 0), (3, 'NOT_CONCLUDED', True), text)
        self.assertGatesPassedBaseValid({**receipt, 'verifier': {**receipt['verifier'], 'calls': [
            {**call, 'evidence': {**call['evidence'], 'vulnerability_db': {**call['evidence']['vulnerability_db'],
                                                                              'digest': None}}}
            for call in receipt['verifier']['calls']]}})

    def test_a_divergence_of_the_final_environment_is_not_concluded_with_the_gates_and_the_database_valid(self):
        cases = {
            'no reconstruction': WrapperConfinement(rebuild=False),
            'a name added to the child': WrapperConfinement(extra={'LOCAL_TEST': '1'}),
            'a name that is not an identifier': WrapperConfinement(extra={'LOCAL-TEST': '1'}),
            'a name that is not an identifier, then a common one': WrapperConfinement(extra={'LOCAL-TEST': '1', 'LOCAL_X': '1'}),
            'a directory that is not the isolated one': WrapperConfinement(override={'HOME': '/tmp'}),
            'a stage after the reconstruction': WrapperConfinement(after=('/usr/bin/env', 'LOCAL_AFTER=1')),
            'the reconstruction before another stage': WrapperConfinement(
                rebuild=False, before=('/usr/bin/env', '-i', 'PATH=/usr/bin', 'HOME=/x')),
        }
        # a block after the tool is refused by the parser (see TestFinalEnvironmentParser): the stand-in tool here takes
        # its reference from the last argument, so an extra word would break the call instead of leaving the base valid
        for name, confinement in cases.items():
            with self.subTest(case=name):
                self.setUp()
                code, receipt, verdict, text = self.run_real(confinement=confinement)
                self.assertGatesPassedBaseValid(receipt)
                self.assertEqual((code, receipt['verdict']), (3, 'NOT_CONCLUDED'), text)
                self.assertNotEqual(verdict, 0, text)
                self.assertTrue(all(member['evidence'] == 'NOT_OBSERVED' for member in receipt['members']))
                self.assertNotIn('LOCAL', json.dumps(receipt))


class TestFinalEnvironmentParser(unittest.TestCase):
    """Codex D on #35 (R2): the argv must END in ``/usr/bin/env -i``, only assignments and the expected command."""

    TOOL = ['/opt/tool', 'verify', '--flag']

    def setUp(self):
        self.entry = load('verifier_conformance_entry')

    def parse(self, *middle, command=None):
        command = self.TOOL if command is None else command
        return self.entry.final_environment(['sudo', 'unshare', *middle, *command], command)

    def test_the_assignments_after_the_last_env_i_up_to_the_tool(self):
        self.assertEqual(self.parse('/usr/bin/env', '-i', 'A=1', 'B=/x y'), {'A': '1', 'B': '/x y'})
        self.assertEqual(self.parse('/usr/bin/env', '-i'), {})

    def test_every_word_with_an_equal_sign_is_an_assignment_by_the_rule_of_env(self):
        found = self.parse('/usr/bin/env', '-i', 'A=1', 'B-C=2', 'D=3', '=4')
        self.assertEqual(found, {'A': '1', 'B-C': '2', 'D': '3', '': '4'})

    def test_a_name_repeated_is_not_a_form_that_can_be_observed(self):
        self.assertIsNone(self.parse('/usr/bin/env', '-i', 'A=1', 'A=2'))

    def test_a_stage_between_the_reconstruction_and_the_tool_is_not_the_form(self):
        self.assertIsNone(self.parse('/usr/bin/env', '-i', 'A=1', '/usr/bin/env', 'SYNTHETIC_AFTER=1'))
        self.assertIsNone(self.parse('/usr/bin/env', '-i', 'A=1', 'sudo'))
        self.assertIsNone(self.parse('/usr/bin/env', '-i', 'A=1', '/usr/bin/setpriv', '--reuid=1', '--'))

    def test_a_reconstruction_before_another_stage_is_discarded_by_it(self):
        # the sudo (or any later stage) discards the environment built before it
        self.assertIsNone(self.entry.final_environment(
            ['/usr/bin/env', '-i', 'A=1', '/usr/bin/sudo', *self.TOOL], self.TOOL))

    def test_a_block_after_the_tool_is_not_the_form(self):
        argv = ['/usr/bin/env', '-i', 'A=1', *self.TOOL, '/usr/bin/env', '-i', 'OTHER=2']
        self.assertIsNone(self.entry.final_environment(argv, self.TOOL))
        argv = ['/usr/bin/env', '-i', 'A=1', *self.TOOL, 'X=1']
        self.assertIsNone(self.entry.final_environment(argv, self.TOOL))

    def test_another_executable_or_other_arguments_are_not_the_expected_command(self):
        argv = ['/usr/bin/env', '-i', 'A=1', '/opt/tool', 'verify', '--other']
        self.assertIsNone(self.entry.final_environment(argv, self.TOOL))
        argv = ['/usr/bin/env', '-i', 'A=1', '/opt/another', 'verify', '--flag']
        self.assertIsNone(self.entry.final_environment(argv, self.TOOL))

    def test_the_last_reconstruction_wins_never_the_first(self):
        argv = ['/usr/bin/env', '-i', 'INTERMEDIATE=1', '/usr/bin/env', '-i', 'FINAL=1', *self.TOOL]
        self.assertEqual(self.entry.final_environment(argv, self.TOOL), {'FINAL': '1'})
        # and a later block never replaces it: the form must END in the tool (was: OTHER=2 won)
        argv = ['/usr/bin/env', '-i', 'FINAL=1', *self.TOOL, '/usr/bin/env', '-i', 'OTHER=2', 'x']
        self.assertIsNone(self.entry.final_environment(argv, self.TOOL))

    def test_a_token_that_is_not_a_name_ends_the_assignments(self):
        # a word with no = ends the assignments and is then the command: if it is not the expected one, the form is refused
        # (was: B-C=2 ended the reading with D=3 left out; now B-C=2 is an assignment, as env reads it)
        self.assertIsNone(self.parse('/usr/bin/env', '-i', 'A=1', 'not-an-assignment', 'D=3'))
        self.assertEqual(self.parse('/usr/bin/env', '-i', 'A=1', 'B-C=2', 'D=3'), {'A': '1', 'B-C': '2', 'D': '3'})

    def test_no_reconstruction_has_no_final_environment(self):
        for argv in (self.TOOL, [], ['/usr/bin/env', *self.TOOL], ['env', '-i', 'A=1', *self.TOOL], ['-i', 'A=1', *self.TOOL]):
            with self.subTest(argv=argv):
                self.assertIsNone(self.entry.final_environment(argv, self.TOOL))
        self.assertIsNone(self.entry.final_environment(['/usr/bin/env', '-i', 'A=1'], []))


class TestProofRecorderEdges(unittest.TestCase):
    def setUp(self):
        self.entry = load('verifier_conformance_entry')
        from distroless_factory.adapters.verifier import Tool
        self.Tool = Tool

    def observed(self, **change):
        recorder = self.entry.ProofRecorder()
        recorder.begin('go1-26', DIGEST)
        seen = final_seen()
        seen.update({key: value for key, value in change.items() if key in ('stdin', 'dir')})
        if 'final' in change:
            seen['final'] = change['final']
        completion = SimpleNamespace(secret_never_written=True, isolated_untouched=True, registry_contact_confined=True,
                                     stdout=b'', stderr=b'')
        recorder.record(SimpleNamespace(tool=self.Tool.COSIGN, secrets=()), completion, seen)
        return recorder.observation('go1-26', DIGEST)

    def test_an_empty_path_is_not_E2_and_a_directory_without_the_prefix_is_not_E2(self):
        self.assertTrue(self.observed()['E2'])
        self.assertFalse(self.observed(final={**final_seen()['final'], 'PATH': ''})['E2'])
        elsewhere = '/tmp/not-an-isolated-directory'
        self.assertFalse(self.observed(dir=elsewhere, final={**final_seen()['final'], 'HOME': elsewhere,
                                                             'DOCKER_CONFIG': elsewhere})['E2'])


class TestProofRecorder(unittest.TestCase):
    """The recorder over the REAL tool transport, with a stand-in confinement and harmless programs."""

    def setUp(self):
        self.entry = load('verifier_conformance_entry')
        from distroless_factory.adapters.verifier import Tool, ToolCall
        from distroless_factory.drivers.verifier_tools import SubprocessVerifierTools
        self.Tool, self.ToolCall, self.Transport = Tool, ToolCall, SubprocessVerifierTools
        self.original = SubprocessVerifierTools.run
        self.recorder = self.entry.ProofRecorder(commands=ECHO)

    def tearDown(self):
        self.recorder.uninstall()
        self.assertIs(self.Transport.run, self.original)

    def transport(self, confinement=None, program='/bin/echo'):
        return self.Transport(((self.Tool.COSIGN, (program,)), (self.Tool.TRIVY, (program,))),
                              confinement=FakeConfinement() if confinement is None else confinement)

    def test_a_run_of_each_tool_shows_the_five_guarantees_bound_to_the_member(self):
        self.recorder.install()
        tools = self.transport()
        self.recorder.begin('go1-26', DIGEST)
        for tool in (self.Tool.COSIGN, self.Tool.TRIVY, self.Tool.TRIVY):
            tools.run(self.ToolCall(tool, ('hello',), 30))
        self.recorder.end()
        found = self.recorder.observation('go1-26', DIGEST)
        self.assertEqual(found, {'E1': True, 'E2': True, 'E3': True, 'E4': True, 'E5': True,
                                 'runs': {'cosign': 1, 'trivy': 2}})
        self.assertEqual(self.recorder.observation('go1-26', 'sha256:' + '1' * 64)['runs'], {'cosign': 0, 'trivy': 0})
        self.assertFalse(any(self.recorder.observation('go1-26', 'sha256:' + '1' * 64)[name] for name in self.entry.PROOFS))

    def test_a_run_outside_a_member_is_not_recorded(self):
        self.recorder.install()
        self.transport().run(self.ToolCall(self.Tool.COSIGN, ('hello',), 30))
        self.assertEqual(self.recorder.runs, {})

    def test_the_environment_of_the_child_is_observed_by_name_and_never_kept(self):
        self.recorder.install()
        self.recorder.begin('go1-26', DIGEST)
        self.transport().run(self.ToolCall(self.Tool.COSIGN, ('hello',), 30))
        self.assertTrue(self.recorder.runs[('go1-26', DIGEST)][0]['E3'])
        self.assertNotIn('PATH', repr(self.recorder.runs))

    def test_an_environment_with_another_name_is_not_E3(self):
        self.recorder.install()
        self.recorder.begin('go1-26', DIGEST)
        recorder = self.recorder
        completion = SimpleNamespace(secret_never_written=True, isolated_untouched=True, registry_contact_confined=True,
                                     stdout=b'', stderr=b'')
        call = SimpleNamespace(tool=self.Tool.COSIGN, secrets=())
        recorder.record(call, completion, {**final_seen(), 'final': {**final_seen()['final'], 'AWS_SESSION_TOKEN': 'x'}})
        self.assertFalse(recorder.observation('go1-26', DIGEST)['E3'])

    def test_each_proof_false_in_the_completion_is_false_in_the_observation(self):
        self.recorder.begin('go1-26', DIGEST)
        good = dict(secret_never_written=True, isolated_untouched=True, registry_contact_confined=True, stdout=b'', stderr=b'')
        seen = final_seen()
        call = SimpleNamespace(tool=self.Tool.TRIVY, secrets=())
        for proof, change, seen_change in (
                ('E1', {'secret_never_written': False}, {}), ('E2', {'isolated_untouched': False}, {}),
                ('E2', {}, {'stdin': False}), ('E2', {}, {'dir': '/tmp'}), ('E2', {}, {'dir': None}),
                ('E2', {}, {'final': None}), ('E4', {'stdout': b'AKIAABCDEFGHIJKLMNOP'}, {}),
                ('E4', {'stderr': b'X-Amz-Signature=abc'}, {}), ('E5', {'registry_contact_confined': False}, {}),
                ('E3', {}, {'final': None}), ('E3', {}, {'final': {'HOME': ISOLATED}})):
            with self.subTest(proof=proof, change=change, seen=seen_change):
                recorder = self.entry.ProofRecorder()
                recorder.begin('go1-26', DIGEST)
                recorder.record(call, SimpleNamespace(**{**good, **change}), {**seen, **seen_change})
                self.assertFalse(recorder.observation('go1-26', DIGEST)[proof])
        recorder = self.entry.ProofRecorder()
        recorder.begin('go1-26', DIGEST)
        recorder.record(SimpleNamespace(tool=self.Tool.TRIVY, secrets=('x',)), SimpleNamespace(**good), seen)
        self.assertFalse(recorder.observation('go1-26', DIGEST)['E1'])    # a run that held a secret

    def test_one_run_that_fails_a_proof_spoils_the_member(self):
        recorder = self.entry.ProofRecorder()
        recorder.begin('go1-26', DIGEST)
        good = dict(secret_never_written=True, isolated_untouched=True, registry_contact_confined=True, stdout=b'', stderr=b'')
        seen = final_seen()
        call = SimpleNamespace(tool=self.Tool.COSIGN, secrets=())
        recorder.record(call, SimpleNamespace(**good), seen)
        recorder.record(call, SimpleNamespace(**{**good, 'registry_contact_confined': False}), seen)
        self.assertFalse(recorder.observation('go1-26', DIGEST)['E5'])
        self.assertTrue(recorder.observation('go1-26', DIGEST)['E1'])

    def test_a_run_that_ends_in_an_error_leaves_no_record_and_the_transport_is_put_back(self):
        self.recorder.install()
        self.recorder.begin('go1-26', DIGEST)
        tools = self.transport(confinement=FakeConfinement(proven=False))
        with self.assertRaises(Exception):
            tools.run(self.ToolCall(self.Tool.COSIGN, ('hello',), 30))
        self.assertEqual(self.recorder.runs[('go1-26', DIGEST)], [])
        self.assertFalse(any(self.recorder.observation('go1-26', DIGEST)[name] for name in self.entry.PROOFS))
        import subprocess
        self.assertTrue(subprocess.run.__module__.startswith('subprocess'))


class TestRepeatedCalls(unittest.TestCase):
    """OP 2 on #35/7665746150: the last call of a member must not settle it."""

    def setUp(self):
        self.entry = load('verifier_conformance_entry')
        self.release = release(run=900, units=(GO,))
        self.image = self.release.images[0]

    def call(self, trust='PASSED', scan='PASSED', image=None):
        image = image or self.image
        return {'image': {'artifact': image.artifact, 'digest': image.digest}, 'evidence': good_evidence(),
                'gates': [{'gate': 'TRUST', 'status': trust}, {'gate': 'SCAN', 'status': scan}]}

    def judged(self, *calls, release=None):
        release = release or SimpleNamespace(images=(self.image,))
        return self.entry.judge(release, {'channel': 'PROVIDED', 'calls': list(calls)}, FakeRecorder())

    def test_a_later_pass_does_not_hide_an_earlier_failure_in_either_order(self):
        for calls in ((self.call('FAILED'), self.call()), (self.call(), self.call('FAILED')),
                      (self.call(scan='FAILED'), self.call()), (self.call(), self.call(scan='FAILED'))):
            verdict, members = self.judged(*calls)
            self.assertEqual(verdict, 1)
            self.assertIn('CONFLICT', members[0]['gates'].values())

    def test_two_passing_calls_for_one_member_are_not_concluded(self):
        verdict, members = self.judged(self.call(), self.call())
        self.assertEqual((verdict, members[0]['observations']['E6']), (3, False))

    def test_a_missing_gate_is_not_the_fail_safe_observation(self):
        call = self.call()
        call['gates'] = call['gates'][:1]
        verdict, members = self.judged(call)
        self.assertEqual((verdict, members[0]['observations']['E6']), (3, False))

    def test_one_passing_call_per_member_is_conform(self):
        self.assertEqual(self.judged(self.call())[0], 0)

    def test_a_second_call_of_another_member_does_not_count_for_this_one(self):
        other = self.release.images[1] if len(self.release.images) > 1 else None
        if other is not None:
            self.assertEqual(self.judged(self.call(), self.call(image=other))[0], 0)


class TestDefectIsClosed(Steps):
    def test_a_defect_prints_only_the_class_of_the_error(self):
        def compose(invocation):
            raise RuntimeError('bucket-of-the-account-xyz arn:aws:iam::123456789012:role/r')
        err = io.StringIO()
        out = self.dir / 'defect.json'
        argv = self.world.args('ready') + ['--out', str(out)]
        with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
            code = self.entry.main(argv, compose=compose, guard_installer=lambda *a, **k: FakeGuard())
        self.assertEqual((code, err.getvalue()), (70, 'defect: RuntimeError\n'))
        self.assertFalse(out.exists())


class TestPrefetch(Steps):
    def test_each_member_is_fetched_by_its_digest_into_its_own_layout_and_only_its_repository_is_open(self):
        calls, seen = [], {}
        self.world.prefetch_main = lambda argv: calls.append(argv) or 0

        def installer(allowed, **kwargs):
            seen.update(allowed=allowed, **kwargs)
            return FakeGuard()
        ready = self.ready()
        code = self.world.run('prefetch', ready=ready, guard_installer=installer)
        self.assertEqual(code, 0, self.world.stderr)
        self.assertEqual(sorted((call[2], call[3]) for call in calls),
                         sorted((f'image-base-{name}', digest) for name, digest in self.world.digests.items()))
        for call in calls:
            self.assertTrue(call[4].endswith(f'/{call[2].removeprefix("image-base-")}/{call[3]}'))
            self.assertEqual((call[0], call[1]), (ACCOUNT, 'us-east-1'))
        self.assertEqual(seen['allowed'], self.entry.PREFETCH_READS)
        self.assertEqual(seen['repositories'], {f'image-base-{name}' for name in self.world.digests})
        self.assertNotIn('bucket', seen)

    def test_the_line_of_the_prefetch_module_never_reaches_the_stdout_of_the_entry(self):
        # OP 3 on #35/7677474508 (P3-1): that stdout is tee'd into the step summary; only the closed line may go there.
        def noisy(argv):
            print(f'pre-fetched LEAK-MARKER@{argv[3]} into {argv[4]}')
            return 0
        ready = self.ready()
        out, err = io.StringIO(), io.StringIO()
        argv = self.world.args('prefetch') + ['--ready', str(ready), '--layouts', str(self.dir)]
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = self.entry.main(argv, compose=self.world.compose, guard_installer=lambda *a, **k: FakeGuard(),
                                   prefetch_main=noisy)
        self.assertEqual(code, 0)
        self.assertEqual(out.getvalue(), f'prefetch: {len(self.world.digests)} layout(s) by digest\n')
        self.assertNotIn('LEAK-MARKER', out.getvalue() + err.getvalue())

    def test_a_failed_fetch_ends_refused(self):
        self.world.prefetch_main = lambda argv: 1
        self.assertEqual(self.world.run('prefetch', ready=self.ready()), 2)

    def test_a_ready_report_of_other_digests_is_refused_before_any_fetch(self):
        calls = []
        self.world.prefetch_main = lambda argv: calls.append(argv) or 0
        ready = self.ready()
        name = sorted(self.world.digests)[0]
        other = ' '.join(f'{k}={"sha256:" + "8" * 64 if k == name else v}' for k, v in sorted(self.world.digests.items()))
        self.assertEqual(self.world.run('prefetch', ready=ready, digests=other), 2)
        self.assertEqual(calls, [])


class TestDocstring(unittest.TestCase):
    def test_the_docstring_does_not_list_the_observed_guarantees_as_not_covered(self):
        # OP 3 on #35/7677474508 (P3-2)
        doc = load('verifier_conformance_entry').__doc__
        covered, _, not_covered = doc.partition('Not covered:')
        self.assertIn('observed per member and per tool run', covered)
        self.assertNotIn('the proofs\nE-1 to E-6', not_covered)
        self.assertIn('a tool transport that is not ``SubprocessVerifierTools``', not_covered)


class TestRealConfiguration(unittest.TestCase):
    def test_the_prefix_and_the_account_of_the_guard_come_from_the_configuration(self):
        entry = load('verifier_conformance_entry')
        configuration, digest = entry.configuration_of(str(DEV_TOML))
        self.assertEqual((configuration.account, configuration.records.bucket), (ACCOUNT, BUCKET))
        repositories = entry.catalog_repositories(configuration.registry.repository_prefix)
        self.assertEqual(len(repositories), 24)
        self.assertIn('image-base-go1-26', repositories)
        self.assertEqual(digest, entry.hashlib.sha256(DEV_TOML.read_bytes()).hexdigest())


if __name__ == '__main__':
    unittest.main()
