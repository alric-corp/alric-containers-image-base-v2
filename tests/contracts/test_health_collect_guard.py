"""Offline contract of pipeline/scripts/health_collect_guard.py (OS-2a-1 of KI-34, #158).

Every AWS client here is a real botocore client, built the way the drivers build them, and every
send is answered by ``Simulator``, a stand-in of STS, S3 and ECR registered last on ``before-send``
of each client: botocore's serializer, signer and parser and the drivers' own hooks run for real,
and the network send of botocore raises. The simulator answers as the drivers expect the services
to answer; it is never evidence of the services. Its identities are the ones of the DEV
configuration fixture and synthetic credentials.

What is proved: an operation outside the list is refused before it is signed or sent, in a client
created after the installation and in the CLI run in-process; the order matters (a client created
before the installation is not guarded); and the list is measured: ``plan``, ``inspect`` and the
catalog readings of the collection use exactly the operations of the list, no more and no fewer.
Not covered: the role and its policy, the real services, a child process, another AWS library.
"""
import base64
import contextlib
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import tempfile
import unittest
import urllib.parse
from unittest import mock

import boto3
import botocore.awsrequest
import botocore.session
import urllib3

from distroless_factory.adapters.receipt_codec import encode_receipt
from distroless_factory.adapters.release_codec import encode_approval, encode_release
from distroless_factory.adapters.state_codec import encode_state
from distroless_factory.catalog.units import canonical_units
from distroless_factory.lifecycle.identity import OperationId, ProducerIdentity, ReleaseId, ReleaseRef, UnitId
from distroless_factory.lifecycle.model import (
    Approval, ArtifactState, Environment, Hold, HoldCause, TerminalReceipt, TerminalStatus,
)
from tests.unit.lifecycle.usecase_fakes import GO, PY, release

ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = ROOT / 'pipeline' / 'scripts'
DEV_TOML = (ROOT / 'tests' / 'fixtures' / 'config' / 'dev.toml').read_text(encoding='utf-8')
RECORDS_POLICY = (ROOT / 'infra' / 'dev' / 'tests' / 'expected' / 'records-bucket-policy.json').read_bytes()
ACCOUNT = '712107929769'
REGION = 'us-east-1'
ROLE = 'itau-github-repo-factory-distroless-v2'
PROFILE = ROLE
BUCKET = f'{ACCOUNT}-distroless-v2-records-dev'
SESSION = 'github-r900-a1-h1'
TOKEN = 'eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJyZXBvOmV4YW1wbGUifQ.c2lnbmF0dXJl'
V2 = ProducerIdentity('alric-corp/alric-containers-image-base-v2', 1424800881, 178685987)
OP = OperationId.parse('op-promote-r900-a1')
HELD_OP = OperationId.parse('op-promote-r200-a1')
DEV = Environment.DEV
ARTIFACTS = tuple(member for unit in canonical_units() for member in unit.members)
UNITS = tuple(UnitId.of(unit) for unit in canonical_units())
# The list of the request, before the measurement.
REQUESTED = {'s3': {'GetObject', 'ListObjectVersions', 'GetBucketVersioning', 'GetBucketPolicy'},
             'ecr': {'DescribeImages', 'BatchGetImage', 'DescribeRepositories'},
             'sts': {'GetCallerIdentity', 'AssumeRoleWithWebIdentity'}}


def load(name):
    """A fresh copy of one script module of pipeline/scripts, by its path."""
    spec = importlib.util.spec_from_file_location(name, SCRIPTS / f'{name}.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# --- the simulator ------------------------------------------------------------------------------------------

def _response(status, body=b'', headers=None):
    headers = dict(headers or {})
    raw = urllib3.response.HTTPResponse(body=io.BytesIO(body), headers=headers, status=status, preload_content=False)
    return botocore.awsrequest.AWSResponse(url='https://simulated/', status_code=status, headers=headers, raw=raw)


def _s3_error(status, code, headers=None):
    body = (f'<?xml version="1.0" encoding="UTF-8"?><Error><Code>{code}</Code><Message>{code} (simulated)'
            f'</Message><RequestId>SIMREQ</RequestId><HostId>SIMHOST</HostId></Error>').encode('utf-8')
    return _response(status, body, headers)


def _json(status, document):
    return _response(status, json.dumps(document).encode('utf-8'), {'Content-Type': 'application/x-amz-json-1.1'})


def _etag(body):
    return '"' + hashlib.md5(body, usedforsecurity=False).hexdigest() + '"'


@dataclass
class World:
    """The destination the simulator answers for: S3 objects by key (oldest version first), stable
    digests by artifact, and the repositories of the catalog."""

    objects: dict
    stable: dict
    repositories: tuple = tuple(f'image-base-{artifact}' for artifact in ARTIFACTS)


class Simulator:
    """STS, S3 and ECR behind ``before-send``; every request is recorded as (service, operation)."""

    def __init__(self, world):
        self.world = world
        self.requests = []
        self.page = 1000          # versions per ListObjectVersions page
        self.cut_listing = False  # a truncated page without its continuation

    def __call__(self, request, event_name='', **kwargs):
        service, operation = event_name.split('.')[1:3]
        self.requests.append((service, operation))
        url = urllib.parse.urlsplit(request.url)
        headers = {name.lower(): (value.decode() if isinstance(value, bytes) else value)
                   for name, value in request.headers.items()}
        body = request.body or b''
        if hasattr(body, 'read'):
            position = body.tell()
            data = body.read()
            body.seek(position)
            body = data
        if isinstance(body, str):
            body = body.encode('utf-8')
        if service == 'sts':
            return self._sts(operation)
        if service == 's3':
            return self._s3(operation, url, headers)
        if service == 'ecr':
            return self._ecr(operation, json.loads(body or b'{}'))
        raise AssertionError(f'unexpected service {service}')

    def _sts(self, operation):
        arn = f'arn:aws:sts::{ACCOUNT}:assumed-role/{ROLE}/{SESSION}'
        if operation == 'AssumeRoleWithWebIdentity':
            return _response(200, (
                f'<AssumeRoleWithWebIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">'
                f'<AssumeRoleWithWebIdentityResult><Credentials><AccessKeyId>ASIAEXAMPLE</AccessKeyId>'
                f'<SecretAccessKey>wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY</SecretAccessKey>'
                f'<SessionToken>SIMULATEDSESSIONTOKEN</SessionToken><Expiration>2099-01-01T00:00:00Z</Expiration>'
                f'</Credentials><AssumedRoleUser><Arn>{arn}</Arn><AssumedRoleId>AROAEXAMPLE:{SESSION}'
                f'</AssumedRoleId></AssumedRoleUser></AssumeRoleWithWebIdentityResult><ResponseMetadata>'
                f'<RequestId>r</RequestId></ResponseMetadata></AssumeRoleWithWebIdentityResponse>').encode('utf-8'))
        if operation == 'GetCallerIdentity':
            return _response(200, (
                f'<GetCallerIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">'
                f'<GetCallerIdentityResult><Arn>{arn}</Arn><UserId>AROAEXAMPLE:{SESSION}</UserId>'
                f'<Account>{ACCOUNT}</Account></GetCallerIdentityResult><ResponseMetadata><RequestId>r</RequestId>'
                f'</ResponseMetadata></GetCallerIdentityResponse>').encode('utf-8'))
        raise AssertionError(f'unexpected STS operation {operation}')

    def _s3(self, operation, url, headers):
        bucket, _, _ = (url.hostname or '').partition('.s3.')
        if bucket != BUCKET or headers.get('x-amz-expected-bucket-owner') != ACCOUNT:
            return _s3_error(403, 'AccessDenied')
        query = urllib.parse.parse_qs(url.query, keep_blank_values=True)
        key = urllib.parse.unquote(url.path[1:])
        if operation == 'GetBucketVersioning':
            return _response(200, b'<VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/">'
                                  b'<Status>Enabled</Status></VersioningConfiguration>')
        if operation == 'GetBucketPolicy':
            return _response(200, RECORDS_POLICY)
        if operation == 'GetObject':
            history = self.world.objects.get(key, [])
            version = query.get('versionId', [None])[0]
            chosen = history[-1] if version is None and history else next(
                (item for item in history if item[0] == version), None)
            if chosen is None:
                return _s3_error(404, 'NoSuchKey' if version is None else 'NoSuchVersion')
            version_id, data = chosen
            answer = {'Content-Length': str(len(data)), 'ETag': _etag(data), 'x-amz-version-id': version_id}
            if headers.get('x-amz-checksum-mode') == 'ENABLED':
                answer['x-amz-checksum-sha256'] = base64.b64encode(hashlib.sha256(data).digest()).decode('ascii')
            return _response(200, data, answer)
        if operation == 'ListObjectVersions':
            return self._list(query)
        if operation == 'PutObject':
            raise AssertionError('a write reached the S3 simulator')
        raise AssertionError(f'unexpected S3 operation {operation}')

    def _list(self, query):
        prefix = query.get('prefix', [''])[0]
        marker = (query.get('key-marker', [None])[0], query.get('version-id-marker', [None])[0])
        rows = [(key, version_id, data, index == len(history) - 1)
                for key, history in sorted(self.world.objects.items()) if key.startswith(prefix)
                for index, (version_id, data) in reversed(list(enumerate(history)))]
        start = 0
        if marker[0] is not None:
            start = next(index + 1 for index, row in enumerate(rows) if row[:2] == marker)
        page = rows[start:start + self.page]
        truncated = start + self.page < len(rows)
        parts = ['<?xml version="1.0" encoding="UTF-8"?>',
                 '<ListVersionsResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">',
                 f'<Name>{BUCKET}</Name><Prefix>{prefix}</Prefix>',
                 f'<IsTruncated>{"true" if truncated else "false"}</IsTruncated>']
        if truncated and not self.cut_listing:
            parts.append(f'<NextKeyMarker>{page[-1][0]}</NextKeyMarker>'
                         f'<NextVersionIdMarker>{page[-1][1]}</NextVersionIdMarker>')
        for key, version_id, data, latest in page:
            parts.append(f'<Version><Key>{key}</Key><VersionId>{version_id}</VersionId>'
                         f'<IsLatest>{"true" if latest else "false"}</IsLatest>'
                         f'<ETag>{_etag(data).replace(chr(34), "&quot;")}</ETag><Size>{len(data)}</Size>'
                         f'<StorageClass>STANDARD</StorageClass></Version>')
        parts.append('</ListVersionsResult>')
        return _response(200, ''.join(parts).encode('utf-8'))

    def _ecr(self, operation, request):
        if request.get('registryId') != ACCOUNT:
            return _json(400, {'__type': 'AccessDeniedException', 'message': 'simulated'})
        repository = request.get('repositoryName') or (request.get('repositoryNames') or [None])[0]
        if repository not in self.world.repositories:
            return _json(400, {'__type': 'RepositoryNotFoundException', 'message': 'simulated'})
        if operation == 'DescribeRepositories':
            return _json(200, {'repositories': [{
                'repositoryName': repository, 'registryId': ACCOUNT,
                'repositoryArn': f'arn:aws:ecr:{REGION}:{ACCOUNT}:repository/{repository}',
                'imageTagMutability': 'IMMUTABLE_WITH_EXCLUSION',
                'imageTagMutabilityExclusionFilters': [{'filterType': 'WILDCARD', 'filter': 'stable'}]}]})
        if operation == 'DescribeImages':
            digest = self.world.stable.get(repository[len('image-base-'):])
            if digest is None:
                return _json(400, {'__type': 'ImageNotFoundException', 'message': 'simulated'})
            return _json(200, {'imageDetails': [{'registryId': ACCOUNT, 'repositoryName': repository,
                                                 'imageDigest': digest, 'imageTags': ['stable'],
                                                 'imageStatus': 'ACTIVE'}]})
        if operation == 'PutImage':
            raise AssertionError('a write reached the ECR simulator')
        raise AssertionError(f'unexpected ECR operation {operation}')


# --- the worlds -----------------------------------------------------------------------------------------------

RELEASE = release(run=100, units=(GO,), producer=V2)
APPROVED_AT = datetime(2026, 10, 1, 12, tzinfo=timezone.utc)
PROVENANCE = {'source_run': '100', 'source_attempt': '1', 'build_evidence': 'run-100/build-1',
              'scan_evidence': 'trivy/scan-1', 'signature': 'cosign:pending'}


def _versions(*bodies):
    return [(f'v{index:04d}', body) for index, body in enumerate(bodies, start=1)]


def _release_objects():
    prefix = f'{V2.repository_id}-{V2.owner_id}'
    return {f'v2/DEV/releases/{prefix}/{RELEASE.ref.release_id}.json': _versions(encode_release(RELEASE, PROVENANCE)),
            f'v2/DEV/approvals/{prefix}/{RELEASE.ref.release_id}.json': _versions(
                encode_approval(Approval(RELEASE.ref, DEV, APPROVED_AT), 'factory-owner:101'))}


def first_promotion():
    """World A: one approved release of go1-26, nothing promoted yet; the plan is EXECUTABLE."""
    return World(_release_objects(), {})


def receipt(unit, run, status=TerminalStatus.PROMOTED):
    ref = ReleaseRef(V2, ReleaseId.parse(f'r{run}-a1'))
    return TerminalReceipt(unit, OperationId.parse(f'op-promote-r{run + 1000}-a1'), DEV, ref, status,
                           datetime(2026, 10, 2, 12, tzinfo=timezone.utc) + timedelta(hours=run % 100),
                           tuple((member, 'sha256:' + format(run, '064x')) for member in unit.unit.members))


def interrupted():
    """World B: a promotion of go1-26 left holds; python3-14 has three receipts and a stable tag."""
    objects = _release_objects()
    for member in GO.unit.members:
        state = ArtifactState(DEV, member, hold=Hold(HoldCause.WRITE_IN_PROGRESS, 'Stable write in progress.',
                                                     pending=RELEASE.ref, operation=HELD_OP))
        objects[f'v2/DEV/state/{member}.json'] = _versions(encode_state(state))
    for run in (150, 160, 170):
        item = receipt(PY, run)
        objects[f'v2/DEV/receipts/{PY}/{item.op_id}.json'] = _versions(encode_receipt(item))
    return World(objects, {'python3-14': 'sha256:' + format(170, '064x')})


# --- the offline base -----------------------------------------------------------------------------------------

def _no_network(*args, **kwargs):
    raise AssertionError('a test opened the network')


class Offline(unittest.TestCase):
    """A temporary home with the web identity profile of the job, a configuration of DEV, no network,
    and botocore's ``create_client`` put back as it was after each test."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='health-collect-'))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.original = botocore.session.Session.create_client
        self.addCleanup(setattr, botocore.session.Session, 'create_client', self.original)
        environ = mock.patch.dict(os.environ, clear=False)
        environ.start()
        self.addCleanup(environ.stop)
        for name in [key for key in os.environ if key.startswith('AWS_')]:
            del os.environ[name]
        token = self.tmp / 'oidc-token'
        token.write_text(TOKEN, encoding='ascii')
        self.aws_config = self.profile('h1', token)
        os.environ['AWS_CONFIG_FILE'] = str(self.aws_config)
        os.environ['AWS_SHARED_CREDENTIALS_FILE'] = str(self.tmp / 'no-credentials')
        os.environ['AWS_EC2_METADATA_DISABLED'] = 'true'
        send = mock.patch('botocore.httpsession.URLLib3Session.send', _no_network)
        send.start()
        self.addCleanup(send.stop)
        self.config = self.tmp / 'dev.toml'
        self.config.write_text(DEV_TOML.replace('"../../../policies"', json.dumps(str(ROOT / 'policies'))),
                               encoding='utf-8')

    def profile(self, label, token):
        path = self.tmp / f'aws-config-{label}'
        path.write_text('\n'.join((f'[profile {PROFILE}]', f'role_arn = arn:aws:iam::{ACCOUNT}:role/{ROLE}',
                                   f'web_identity_token_file = {token}', f'role_session_name = {SESSION}',
                                   f'region = {REGION}')) + '\n', encoding='utf-8')
        return path

    def simulate(self, world):
        """Answer every client created from now on with ``Simulator``, registered last on before-send."""
        simulator = Simulator(world)
        current = botocore.session.Session.create_client

        def create_client(session, *args, **kwargs):
            client = current(session, *args, **kwargs)
            client.meta.events.register_last('before-send', simulator)
            return client

        botocore.session.Session.create_client = create_client
        return simulator

    def guard(self):
        return load('health_collect_guard').install()

    def fresh(self):
        """botocore as it was before this test: no guard and no simulator installed yet."""
        botocore.session.Session.create_client = self.original


def client(service):
    session = boto3.session.Session(region_name=REGION, aws_access_key_id='AKIAIOSFODNN7EXAMPLE',
                                    aws_secret_access_key='wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY')
    return session.client(service)


class Probe:
    """Records whether a request of one client reached signing or sending."""

    def __init__(self, target):
        self.signed = self.sent = 0
        target.meta.events.register('before-sign', self.sign)
        target.meta.events.register('before-send', self.send)

    def sign(self, **_):
        self.signed += 1

    def send(self, **_):
        self.sent += 1
        return _s3_error(404, 'NoSuchKey')


WRITES = (
    ('s3', 'put_object', {'Bucket': BUCKET, 'Key': 'v2/DEV/state/go1-26.json', 'Body': b'{}'}, 'PutObject'),
    ('s3', 'delete_object', {'Bucket': BUCKET, 'Key': 'v2/DEV/state/go1-26.json'}, 'DeleteObject'),
    ('s3', 'delete_objects', {'Bucket': BUCKET, 'Delete': {'Objects': [{'Key': 'k'}]}}, 'DeleteObjects'),
    ('s3', 'put_bucket_policy', {'Bucket': BUCKET, 'Policy': '{}'}, 'PutBucketPolicy'),
    ('s3', 'put_bucket_versioning', {'Bucket': BUCKET, 'VersioningConfiguration': {'Status': 'Suspended'}},
     'PutBucketVersioning'),
    ('s3', 'delete_bucket_policy', {'Bucket': BUCKET}, 'DeleteBucketPolicy'),
    ('s3', 'create_bucket', {'Bucket': BUCKET}, 'CreateBucket'),
    ('s3', 'list_buckets', {}, 'ListBuckets'),
    ('ecr', 'put_image', {'repositoryName': 'image-base-go1-26', 'imageManifest': '{}', 'imageTag': 'stable'},
     'PutImage'),
    ('ecr', 'batch_delete_image', {'repositoryName': 'image-base-go1-26', 'imageIds': [{'imageTag': 'stable'}]},
     'BatchDeleteImage'),
    ('ecr', 'create_repository', {'repositoryName': 'image-base-new'}, 'CreateRepository'),
    ('ecr', 'delete_repository', {'repositoryName': 'image-base-go1-26'}, 'DeleteRepository'),
    ('ecr', 'get_authorization_token', {}, 'GetAuthorizationToken'),
    ('ecr', 'batch_get_image', {'repositoryName': 'image-base-go1-26', 'imageIds': [{'imageTag': 'stable'}]},
     'BatchGetImage'),
    ('sts', 'assume_role', {'RoleArn': f'arn:aws:iam::{ACCOUNT}:role/other', 'RoleSessionName': 'session'}, 'AssumeRole'),
    ('sqs', 'list_queues', {}, 'ListQueues'),
)


class WriteRefusalTests(Offline):
    def test_every_operation_outside_the_list_is_refused_before_it_is_signed_or_sent(self):
        guard_module = load('health_collect_guard')
        guard = guard_module.install()
        for service, method, params, operation in WRITES:
            target = client(service)   # created after the installation
            probe = Probe(target)
            with self.subTest(operation=operation):
                with self.assertRaises(guard_module.WriteRefused) as refused:
                    getattr(target, method)(**params)
                self.assertEqual((probe.signed, probe.sent), (0, 0))
                self.assertEqual(str(refused.exception), f'{service} {operation} is not a read of the health collection')
                self.assertEqual(guard.refused[-1], (service, operation))
        self.assertEqual(guard.seen, [])

    def test_a_read_of_the_list_passes_the_guard_and_reaches_the_transport(self):
        guard = self.guard()
        target = client('s3')
        probe = Probe(target)
        with self.assertRaises(botocore.exceptions.ClientError):   # the probe answers 404
            target.get_object(Bucket=BUCKET, Key='v2/DEV/state/go1-26.json')
        self.assertEqual((probe.signed, probe.sent), (1, 1))
        self.assertEqual(guard.seen, [('s3', 'GetObject')])

    def test_a_client_created_before_the_installation_is_not_guarded(self):
        # The declared limit, and the reason the guard is installed before the CLI is imported.
        early = client('s3')
        probe = Probe(early)
        self.guard()
        with self.assertRaises(botocore.exceptions.ClientError):
            early.put_object(Bucket=BUCKET, Key='v2/DEV/state/go1-26.json', Body=b'{}')
        self.assertEqual(probe.sent, 1)

    def test_the_installation_is_one_per_process_and_needs_the_method_it_replaces(self):
        module = load('health_collect_guard')
        first = module.install()
        self.assertIs(module.install(), first)
        self.assertIs(module.installed(), first)
        fresh = load('health_collect_guard')
        with mock.patch.object(botocore.session.Session, 'create_client', None):
            with self.assertRaises(RuntimeError):
                fresh.install()
        self.assertIsNone(fresh.installed())

    def test_an_unreadable_call_is_refused(self):
        module = load('health_collect_guard')
        guard = module.Guard(module.READ_OPERATIONS)
        for model in (None, object()):
            with self.subTest(model=model), self.assertRaises(module.WriteRefused):
                guard.check(model=model)
        self.assertEqual(len(guard.refused), 2)


class CliInProcessTests(Offline):
    def test_a_write_of_the_cli_in_process_is_refused_before_it_is_signed(self):
        """``promote`` run in-process under the guard: its first write, the hold of a state, never leaves."""
        from distroless_factory import cli, composition
        from distroless_factory.composition import BackendParts
        from distroless_factory.lifecycle.model import Gate, GateResult, GateStatus

        class Passing:
            def verify(self, environment, producer, image):
                return tuple(GateResult(gate, image.artifact, image.digest, GateStatus.PASSED) for gate in Gate)

        guard_module = load('health_collect_guard')
        guard = guard_module.install()
        simulator = self.simulate(first_promotion())

        def compose(invocation):
            return composition.compose(invocation, backends={'verifier': lambda session, configuration:
                                                             BackendParts(Passing())})

        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(['promote', '--config', str(self.config), '--env', 'DEV', '--op-id', str(OP),
                             '--window', 'dev-2026102401'], compose=compose)
        report = json.loads(out.getvalue())
        self.assertEqual((code, report['outcome']), (70, 'DEFECT'))
        self.assertIn(('s3', 'PutObject'), guard.refused)
        self.assertNotIn(('s3', 'PutObject'), simulator.requests)
        self.assertNotIn(('ecr', 'PutImage'), simulator.requests)
        self.assertTrue(all(operation in REQUESTED[service] for service, operation in simulator.requests))


class MeasuredListTests(Offline):
    def collection(self, world_of):
        """plan and inspect by the CLI in-process and the catalog readings, under the guard."""
        sources = load('health_collect_sources')
        guard = load('health_collect_guard').install()
        from distroless_factory import cli
        from distroless_factory.composition import Command, Invocation, compose
        runs = {}
        plan_world, inspect_world = world_of
        simulator = self.simulate(plan_world)
        plan = sources.cli_plan(cli.main, config=str(self.config), op_id=OP, window='dev-2026102401', step=1,
                                record=runs)()
        simulator.world = inspect_world
        inspect = sources.cli_inspect(cli.main, config=str(self.config), op_id=OP, window='dev-2026102401',
                                      record=runs)()
        ports = compose(Invocation(Command.PLAN, str(self.config), DEV, OP, window='dev-2026102401')).ports
        reads = sources.port_reads(ports, DEV, UNITS, lambda: RELEASE.ref)
        values = [reads.states(), reads.stable(), reads.histories(), reads.approval(), reads.policy()]
        return guard, simulator, plan, inspect, values, runs

    def test_plan_inspect_and_the_catalog_readings_use_exactly_the_measured_list(self):
        sources = load('health_collect_sources')
        guard, simulator, plan, inspect, values, runs = self.collection((first_promotion(), interrupted()))
        self.assertEqual(guard.refused, [])
        report = json.loads(plan.report.value)
        self.assertEqual((report['plan']['status'], report['gates']['passed'], plan.exit_code),
                         ('EXECUTABLE', True, 0))
        self.assertEqual(json.loads(inspect.value)['exit_code'], 3)   # the held operation is INCOMPLETE
        observed = {}
        for service, operation in guard.seen:
            observed.setdefault(service, set()).add(operation)
        allowed = {service: set(names) for service, names in sources.guard_module().READ_OPERATIONS.items()}
        self.assertEqual(observed, allowed)
        self.assertEqual(set(simulator.requests), {(service, name) for service, names in allowed.items()
                                                   for name in names})
        # The request listed BatchGetImage: no reading of the collection uses it (it is the read of a
        # manifest by digest of write_stable and of the verifier), so the measured list leaves it out.
        self.assertEqual(REQUESTED['ecr'] - allowed['ecr'], {'BatchGetImage'})
        self.assertEqual({service: REQUESTED[service] - {'BatchGetImage'} for service in REQUESTED}, allowed)


if __name__ == '__main__':
    unittest.main()
