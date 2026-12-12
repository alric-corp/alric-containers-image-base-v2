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

    def guard(self, allowed=None, repositories=('image-base-go1-26',), bucket=BUCKET):
        return self.entry.install_guard(self.entry.COMPOSITION_READS if allowed is None else allowed,
                                        account=ACCOUNT, repositories=repositories, bucket=bucket)

    def refused(self, call):
        with self.assertRaises(self.base.WriteRefused):
            call()
        self.assertEqual(self.sent, [])


class TestReads(GuardCase):
    def test_a_nominal_read_reaches_the_send_and_is_the_only_thing_that_does(self):
        self.guard()
        ecr, s3 = self.offline.client('ecr'), self.offline.client('s3')
        for call in (lambda: ecr.batch_get_image(registryId=ACCOUNT, repositoryName='image-base-go1-26',
                                                 imageIds=[{'imageDigest': 'sha256:' + '0' * 64}]),
                     lambda: ecr.describe_repositories(registryId=ACCOUNT, repositoryNames=['image-base-go1-26']),
                     lambda: s3.get_object(Bucket=BUCKET, Key='k')):
            with self.assertRaises(ConnectionError):
                call()
        self.assertEqual(len(self.sent), 3)

    def test_another_registry_repository_or_bucket_is_refused_before_it_is_sent(self):
        self.guard()
        ecr, s3 = self.offline.client('ecr'), self.offline.client('s3')
        digest = [{'imageDigest': 'sha256:' + '0' * 64}]
        self.refused(lambda: ecr.batch_get_image(registryId='999999999999', repositoryName='image-base-go1-26',
                                                 imageIds=digest))
        self.refused(lambda: ecr.batch_get_image(registryId=ACCOUNT, repositoryName='image-base-other', imageIds=digest))
        self.refused(lambda: ecr.describe_repositories(registryId=ACCOUNT,
                                                       repositoryNames=['image-base-go1-26', 'elsewhere']))
        self.refused(lambda: ecr.describe_images(repositoryName='image-base-go1-26'))   # no registry at all
        self.refused(lambda: s3.get_object(Bucket='another-bucket', Key='k'))
        self.assertEqual(sorted(self.base.installed().refused)[:1], [('ecr', 'BatchGetImage')])

    def test_the_prefetch_list_has_no_s3_and_no_describe(self):
        self.guard(self.entry.PREFETCH_READS, bucket=None)
        s3, ecr = self.offline.client('s3'), self.offline.client('ecr')
        self.refused(lambda: s3.get_object(Bucket=BUCKET, Key='k'))
        self.refused(lambda: ecr.describe_images(registryId=ACCOUNT, repositoryName='image-base-go1-26'))
        with self.assertRaises(ConnectionError):
            ecr.get_download_url_for_layer(registryId=ACCOUNT, repositoryName='image-base-go1-26',
                                           layerDigest='sha256:' + '1' * 64)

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
        self.assertEqual(self.entry.COMPOSITION_READS['s3'], self.base.READ_OPERATIONS['s3'])
        self.assertEqual(self.entry.COMPOSITION_READS['sts'], self.base.READ_OPERATIONS['sts'])
        self.assertEqual(self.entry.COMPOSITION_READS['ecr'], self.base.READ_OPERATIONS['ecr'] | {'BatchGetImage'})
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
            return {'channel': 'PROVIDED', 'calls': log.calls}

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
        guard_installer = override.pop('guard_installer', lambda *a, **k: SimpleNamespace(seen=[], refused=[]))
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
                                        prefetch_main=getattr(self, 'prefetch_main', None))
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
            return SimpleNamespace(seen=[], refused=[])
        compose = self.world.compose
        self.world.compose = lambda invocation: order.append('compose') or compose(invocation)
        ready = self.dir / 'g-ready.json'
        self.assertEqual(self.world.run('ready', out=ready, guard_installer=installer), 0)
        self.assertEqual(self.world.run('verify', out=self.dir / 'g-receipt.json', ready=ready, guard_installer=installer), 0)
        self.assertEqual(order, ['guard', 'compose', 'guard', 'compose'])
        for allowed, kwargs in seen:
            self.assertEqual(allowed, self.entry.COMPOSITION_READS)
            self.assertEqual((kwargs['account'], kwargs['bucket']), (ACCOUNT, BUCKET))
            self.assertEqual(len(kwargs['repositories']), 24)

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
        self.assertTrue(all(member['gates'] == {'SCAN': 'PASSED', 'TRUST': 'PASSED'} for member in document['members']))
        self.assertEqual({item['digest'] for item in document['members']}, set(self.world.digests.values()))
        self.assertEqual(self.world.invocation.writes, False)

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


class TestPrefetch(Steps):
    def test_each_member_is_fetched_by_its_digest_into_its_own_layout_and_only_its_repository_is_open(self):
        calls, seen = [], {}
        self.world.prefetch_main = lambda argv: calls.append(argv) or 0

        def installer(allowed, **kwargs):
            seen.update(allowed=allowed, **kwargs)
            return SimpleNamespace(seen=[], refused=[])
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
