"""Isolation and doubles for the offline tests of the KI-10 harness.

* :class:`OfflineCase` empties ``os.environ`` during a test, points the AWS files at a path that does not
  exist, forbids the credential chain and bans the network at two levels, botocore's ``Endpoint._send``
  and the socket connect calls; every attempt is recorded and fails the test.
  With ``http_boundary=True``, Endpoint._send stays native and each client uses
  a synthetic HTTP session.send; socket and credential-chain guards remain.
* :class:`FakeEcr` answers the ECR JSON API from ``before-send``, so each answer goes through botocore's
  serialisation, parsing, retry handler and the CO-08 driver's markers, as a real answer would (CL-13
  PB-05). Its defaults follow the readings CL-13 assumes; switches give the other readings and the faults.
  ``recorded_untagged=True`` answers DescribeImages for an untagged image in the shape the service gave in
  the KI-10 window (no ``imageTags`` key), from ``fixtures/describe-images-untagged-child.json``.
* :class:`FakeSts` answers ``GetCallerIdentity`` the same way.

The credentials are the AWS documentation's examples. The account is the DEV account of D-A2, which the
harness fixes; nothing here reaches AWS.
"""
from __future__ import annotations

import base64
import datetime
import hashlib
import io
import json
import os
import socket
import tempfile
import unittest
import uuid
from unittest import mock

import boto3
import botocore.awsrequest
import botocore.credentials
import botocore.endpoint
import botocore.exceptions
import botocore.session
import urllib3

from hosted.ecr_conformance import run_conformance as rc

ACCOUNT = rc.DEV_ACCOUNT
REGION = rc.DEV_REGION
ROLE_NAME = 'example-pipeline-role'
ROLE_ARN = f'arn:aws:iam::{ACCOUNT}:role/{ROLE_NAME}'
TODAY = datetime.date(2026, 11, 5)
SESSION = 'kiro-ki10-20261105'
WINDOW = 'ki10-test-window'
SHA = 'f' * 40
ACCESS_KEY = 'AKIAIOSFODNN7EXAMPLE'
SECRET_KEY = 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY'
CALLER_ARN = f'arn:aws:sts::{ACCOUNT}:assumed-role/{ROLE_NAME}/{SESSION}'
REPOSITORY = rc.CONFORMANCE_REPOSITORY
ABSENT = rc.ABSENT_REPOSITORY
TARGET_PREFIX = 'AmazonEC2ContainerRegistry_V20150921.'
UNTAGGED_CHILD = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'fixtures',
                              'describe-images-untagged-child.json')


def recorded_untagged_detail(repository: str, digest: str) -> dict:
    """The recorded DescribeImages entry of an untagged child, filled with the fake's account and ``repository``."""
    with open(UNTAGGED_CHILD, encoding='ascii') as handle:
        detail = json.load(handle)['imageDetail']
    markers = {'<ACCOUNT>': ACCOUNT, '<REPOSITORY>': repository, '<DIGEST>': digest}
    return {key: markers.get(value, value) if isinstance(value, str) else value for key, value in detail.items()}


def argv(**changes) -> list:
    values = {'--account': ACCOUNT, '--region': REGION, '--role-arn': ROLE_ARN, '--session-name': SESSION,
              '--repository': REPOSITORY, '--absent-repository': ABSENT, '--window': WINDOW, '--sha': SHA,
              '--profile': 'factory-v2-dev-operator'}
    values.update(changes)
    result = []
    for key, value in values.items():
        if value is not None:
            result += [key, value]
    return result


def config(**changes) -> rc.RunConfig:
    values = dict(account=ACCOUNT, region=REGION, role_arn=ROLE_ARN, session_name=SESSION, repository=REPOSITORY,
                  absent_repository=ABSENT, window=WINDOW, sha=SHA, profile='factory-v2-dev-operator', out=None)
    values.update(changes)
    return rc.RunConfig(**values)


class FakeGit:
    def __init__(self, head=SHA, clean=True):
        self._head, self._clean = head, clean

    def head(self):
        return self._head

    def clean(self):
        return self._clean


class Clock:
    """A UTC clock and a monotonic clock that move only when asked; ``sleep`` advances both."""

    def __init__(self, start=datetime.datetime(2026, 11, 5, 12, 0, tzinfo=datetime.timezone.utc)):
        self.moment, self.ticks, self.sleeps = start, 0.0, []

    def now(self):
        self.moment += datetime.timedelta(milliseconds=1)
        self.ticks += 0.001
        return self.moment

    def monotonic(self):
        return self.ticks

    def sleep(self, seconds):
        self.sleeps.append(seconds)
        self.moment += datetime.timedelta(seconds=seconds)
        self.ticks += seconds


class NetworkAttempt(AssertionError):
    pass


class OfflineCase(unittest.TestCase):
    """No environment, no credential chain, no network."""

    http_boundary = False  # True keeps Endpoint._send; clients must replace HTTP session.send.

    def setUp(self):
        self.network_attempts = []
        self.missing = os.path.join(tempfile.gettempdir(), f'ki10-missing-{uuid.uuid4().hex}')
        attempts = self.network_attempts

        def banned(*args, **kwargs):
            attempts.append(args[:1])
            raise NetworkAttempt('a test tried to reach the network')

        def no_chain(*args, **kwargs):
            raise AssertionError('the credential chain was consulted')

        patchers = [mock.patch.dict(os.environ, {}, clear=True),
                        mock.patch.object(socket.socket, 'connect', banned),
                        mock.patch.object(socket.socket, 'connect_ex', banned),
                        mock.patch.object(socket, 'create_connection', banned),
                        mock.patch.object(botocore.credentials, 'create_credential_resolver', no_chain)]
        if not self.http_boundary:
            patchers.append(mock.patch.object(botocore.endpoint.Endpoint, '_send', banned))
        for patcher in patchers:
            patcher.start()
            self.addCleanup(patcher.stop)
        self.addCleanup(lambda: self.assertEqual(self.network_attempts, [], 'a test tried to reach the network'))

    def core(self) -> botocore.session.Session:
        core = botocore.session.Session()
        core.set_config_variable('config_file', os.path.join(self.missing, 'config'))
        core.set_config_variable('credentials_file', os.path.join(self.missing, 'credentials'))
        return core

    def session(self, *responders) -> boto3.session.Session:
        """A session of synthetic credentials whose clients are answered by ``responders`` (before-send)."""
        core = self.core()
        if not self.http_boundary:
            for responder in responders:
                core.register(f'before-send.{responder.service}', responder)
        session = boto3.session.Session(botocore_session=core, aws_access_key_id=ACCESS_KEY,
                                        aws_secret_access_key=SECRET_KEY, region_name=REGION)
        if self.http_boundary:
            by_service = {responder.service: responder for responder in responders}
            create_client = session.client
            def client(service, *args, **kwargs):
                result = create_client(service, *args, **kwargs)
                result._endpoint.http_session.send = by_service[service]
                return result
            session.client = client
        return session

    def out_dir(self) -> str:
        base = tempfile.mkdtemp(prefix='ki10-report-')
        self.addCleanup(lambda: __import__('shutil').rmtree(base, ignore_errors=True))
        return os.path.join(base, 'report')

    def run_main(self, ecr=None, sts=None, *, changes=None, environ=None, git=None, clock=None):
        """``main`` over the doubles; returns (exit code, report or None, output)."""
        ecr = ecr if ecr is not None else FakeEcr()
        sts = sts if sts is not None else FakeSts()
        clock = clock or Clock()
        out = self.out_dir()
        stdout = io.StringIO()
        session = self.session(ecr, sts)
        code = rc.main(argv(**{'--out': out, **(changes or {})}), environ=environ or {}, stdout=stdout,
                       now=clock.now, monotonic=clock.monotonic, sleep=clock.sleep, git=git or FakeGit(),
                       session_factory=lambda cfg: session)
        texts = {'stdout': stdout.getvalue()}
        for name in ('report.json', 'report.md', 'report-refused.json'):
            path = os.path.join(out, name)
            if os.path.exists(path):
                with open(path, encoding='utf-8') as handle:
                    texts[name] = handle.read()
        self.last_texts = texts
        report = json.loads(texts['report.json']) if 'report.json' in texts else None
        return code, report, stdout.getvalue()


def aws_response(status: int, body: bytes, content_type='application/x-amz-json-1.1', extra_headers=None):
    headers = {'content-type': content_type, **(extra_headers or {})}
    raw = urllib3.response.HTTPResponse(body=io.BytesIO(body), headers=headers,
                                        status=status, preload_content=False)
    return botocore.awsrequest.AWSResponse(url='https://example.invalid/', status_code=status,
                                           headers=headers, raw=raw)


class Lost(Exception):
    """Marks a fault that drops the answer after the effect."""


class FakeEcr:
    """A stateful ECR of one account and region, answering the JSON API from ``before-send``."""

    service = 'ecr'

    def __init__(self, *, repositories=(REPOSITORY,), mutability='IMMUTABLE_WITH_EXCLUSION',
                 exclusions=(('WILDCARD', 'stable'),), identical_push='ImageAlreadyExistsException',
                 index_types_accepted=True, image_status=True, stale_reads=0, extra_message='',
                 untagged_exists='ImageAlreadyExistsException', recorded_untagged=False,
                 te2_wire=None):
        self.repositories = {name: {'mutability': mutability, 'exclusions': exclusions} for name in repositories}
        self.images = {}       # (repository, digest) -> {'manifest', 'type', 'tags'}
        self.layers = set()    # (repository, digest)
        self.layer_availability = 'AVAILABLE'  # what BatchCheckLayerAvailability says of a stored layer
        self.layer_status = 200                # the HTTP status of its answer
        self.uploads = {}
        self.calls = []        # (operation, params)
        self.identical_push = identical_push
        self.untagged_exists = untagged_exists  # None models 200 without pretending the image was newly created
        self.index_types_accepted = index_types_accepted
        self.image_status = image_status
        self.stale_reads = stale_reads          # reads of stable that still give the old digest after a move
        self._stale = []
        self.extra_message = extra_message
        # (body __type, x-amzn-query-error code: the SDK takes it as the typed code) of the DescribeRepositories not-found answer; None = agreeing
        self.te2_wire = te2_wire
        self.faults = []       # (operation, predicate(params), kind): 'lost-after', 'lost-before', (status, code)
        self.recorded_untagged = recorded_untagged  # an untagged image reads back without imageTags, as recorded

    # --- plumbing ------------------------------------------------------------------------------------------

    def __call__(self, request, **kwargs):
        target = request.headers.get('X-Amz-Target')
        target = target.decode() if isinstance(target, bytes) else target
        operation = target[len(TARGET_PREFIX):]
        body = request.body.decode() if isinstance(request.body, bytes) else (request.body or '{}')
        params = json.loads(body or '{}')
        self.calls.append((operation, params))
        for fault_operation, predicate, kind in list(self.faults):
            if fault_operation == operation and predicate(params):
                if kind == 'lost-before':
                    raise botocore.exceptions.ReadTimeoutError(endpoint_url='https://example.invalid/')
                if isinstance(kind, tuple):
                    return self.error(*kind)
                if kind == 'lost-after':
                    getattr(self, operation)(params)
                    raise botocore.exceptions.ReadTimeoutError(endpoint_url='https://example.invalid/')
        status, answer = getattr(self, operation)(params)
        if operation == 'DescribeRepositories' and self.te2_wire and status == 400:
            body_code, header_code = self.te2_wire
            headers = {'x-amzn-query-error': f'{header_code};Sender'} if header_code else None
            return aws_response(status, json.dumps({'__type': body_code, 'message': 'synthetic'}).encode(),
                                extra_headers=headers)
        return aws_response(status, json.dumps(answer).encode())

    def error(self, status, code, message='synthetic'):
        message = f'{message}{self.extra_message}'
        return aws_response(status, json.dumps({'__type': code, 'message': message}).encode())

    def _err(self, status, code, message='synthetic'):
        return status, {'__type': code, 'message': f'{message}{self.extra_message}'}

    def _repository(self, params, key='repositoryName'):
        name = params.get(key)
        return name if name in self.repositories else None

    def arn(self, name):
        return f'arn:aws:ecr:{REGION}:{ACCOUNT}:repository/{name}'

    def _find(self, repository, image_id):
        if 'imageDigest' in image_id:
            key = (repository, image_id['imageDigest'])
            return image_id['imageDigest'] if key in self.images else None
        for (repo, digest), image in self.images.items():
            if repo == repository and image_id.get('imageTag') in image['tags']:
                return digest
        return None

    def _detail(self, repository, digest):
        image = self.images[(repository, digest)]
        if self.recorded_untagged and not image['tags']:
            return recorded_untagged_detail(repository, digest)
        detail = {'registryId': ACCOUNT, 'repositoryName': repository, 'imageDigest': digest,
                  'imageTags': sorted(image['tags']), 'imageSizeInBytes': len(image['manifest']),
                  'imageManifestMediaType': image['type']}
        if self.image_status:
            detail['imageStatus'] = 'ACTIVE'
        return detail

    # --- operations ----------------------------------------------------------------------------------------

    def DescribeRepositories(self, params):
        names = params.get('repositoryNames') or []
        found = []
        for name in names:
            if name not in self.repositories:
                return self._err(400, 'RepositoryNotFoundException', f'The repository {name} does not exist')
            spec = self.repositories[name]
            found.append({'registryId': ACCOUNT, 'repositoryName': name, 'repositoryArn': self.arn(name),
                          'repositoryUri': f'{ACCOUNT}.dkr.ecr.{REGION}.amazonaws.com/{name}',
                          'imageTagMutability': spec['mutability'],
                          'imageTagMutabilityExclusionFilters': [{'filterType': kind, 'filter': value}
                                                                 for kind, value in spec['exclusions']]})
        return 200, {'repositories': found}

    def DescribeImages(self, params):
        repository = self._repository(params)
        if repository is None:
            return self._err(400, 'RepositoryNotFoundException', 'The repository does not exist')
        if params.get('imageIds') and ('maxResults' in params or 'nextToken' in params):
            return self._err(400, 'InvalidParameterException', 'maxResults and nextToken cannot be used with imageIds')
        digests = []
        for image_id in params.get('imageIds') or []:
            if image_id.get('imageTag') == 'stable' and self._stale:
                old = self._stale.pop(0)  # the state before the move: the old image, still tagged stable
                return 200, {'imageDetails': [old]}
            digest = self._find(repository, image_id)
            if digest is None:
                return self._err(400, 'ImageNotFoundException', 'The image requested does not exist')
            if digest not in digests:
                digests.append(digest)
        details = [self._detail(repository, digest) for digest in digests if (repository, digest) in self.images]
        return 200, {'imageDetails': details}

    def BatchGetImage(self, params):
        repository = self._repository(params)
        if repository is None:
            return self._err(400, 'RepositoryNotFoundException', 'The repository does not exist')
        accepted = params.get('acceptedMediaTypes')
        if accepted is not None and not self.index_types_accepted and \
                any(kind in accepted for kind in rc.INDEX_MEDIA_TYPES):
            return self._err(400, 'InvalidParameterException', 'Invalid parameter at acceptedMediaTypes')
        images, failures = [], []
        for image_id in params.get('imageIds') or []:
            digest = self._find(repository, image_id)
            if digest is None:
                failures.append({'imageId': image_id, 'failureCode': 'ImageNotFound',
                                 'failureReason': 'Requested image not found'})
                continue
            image = self.images[(repository, digest)]
            if accepted is not None and image['type'] not in accepted:
                failures.append({'imageId': image_id, 'failureCode': 'UnsupportedImageType',
                                 'failureReason': 'The image media type is not accepted'})
                continue
            images.append({'registryId': ACCOUNT, 'repositoryName': repository,
                           'imageId': {'imageDigest': digest}, 'imageManifest': image['manifest'],
                           'imageManifestMediaType': image['type']})
        return 200, {'images': images, 'failures': failures}

    def PutImage(self, params):
        repository = self._repository(params)
        if repository is None:
            return self._err(400, 'RepositoryNotFoundException', 'The repository does not exist')
        manifest = params['imageManifest']
        digest = 'sha256:' + hashlib.sha256(manifest.encode('utf-8')).hexdigest()
        if 'imageDigest' in params and params['imageDigest'] != digest:
            return self._err(400, 'ImageDigestDoesNotMatchException', 'The digest does not match')
        document = json.loads(manifest)
        if 'manifests' in document:
            if any((repository, entry['digest']) not in self.images for entry in document['manifests']):
                return self._err(400, 'ReferencedImagesNotFoundException', 'A referenced image is missing')
        else:
            blobs = [document['config']['digest']] + [layer['digest'] for layer in document['layers']]
            if any((repository, blob) not in self.layers for blob in blobs):
                return self._err(400, 'LayersNotFoundException', 'A layer is missing')
        tag = params.get('imageTag')
        spec = self.repositories[repository]
        mutable_tag = spec['mutability'] == 'MUTABLE' or any(value == tag for _, value in spec['exclusions'])
        existing = self.images.get((repository, digest))
        if tag is not None:
            holder = next((key for key, image in self.images.items() if key[0] == repository and tag in image['tags']),
                          None)
            if holder is not None and holder[1] == digest:
                code = self.identical_push if not mutable_tag else 'ImageAlreadyExistsException'
                if code is not None:
                    return self._err(400, code, 'Image with digest and tag already exists')
            if holder is not None and holder[1] != digest and not mutable_tag:
                return self._err(400, 'ImageTagAlreadyExistsException', 'The image tag already exists')
            if holder is not None:
                self.images[holder]['tags'].discard(tag)
                if tag == 'stable' and self.stale_reads:
                    old = self._detail(repository, holder[1])
                    old['imageTags'] = sorted(old.get('imageTags', []) + ['stable'])
                    self._stale = [old] * self.stale_reads
        elif existing is not None and self.untagged_exists is not None:
            return self._err(400, self.untagged_exists, 'Image with digest already exists')
        image = self.images.setdefault((repository, digest), {'manifest': manifest, 'type':
                                                              params.get('imageManifestMediaType'), 'tags': set()})
        if tag is not None:
            image['tags'].add(tag)
        image_id = {'imageDigest': digest}
        if tag is not None:
            image_id['imageTag'] = tag
        return 200, {'image': {'registryId': ACCOUNT, 'repositoryName': repository, 'imageId': image_id,
                               'imageManifest': manifest, 'imageManifestMediaType': image['type']}}

    def InitiateLayerUpload(self, params):
        repository = self._repository(params)
        if repository is None:
            return self._err(400, 'RepositoryNotFoundException', 'The repository does not exist')
        upload = str(uuid.UUID(int=len(self.uploads) + 1))
        self.uploads[upload] = {'repository': repository, 'data': b''}
        return 200, {'uploadId': upload, 'partSize': 10485760}

    def UploadLayerPart(self, params):
        upload = self.uploads.get(params.get('uploadId'))
        if upload is None:
            return self._err(400, 'UploadNotFoundException', 'The upload does not exist')
        upload['data'] += base64.b64decode(params['layerPartBlob'])
        return 200, {'registryId': ACCOUNT, 'repositoryName': upload['repository'], 'uploadId': params['uploadId'],
                     'lastByteReceived': params['partLastByte']}

    def CompleteLayerUpload(self, params):
        upload = self.uploads.pop(params.get('uploadId'), None)
        if upload is None:
            return self._err(400, 'UploadNotFoundException', 'The upload does not exist')
        digest = 'sha256:' + hashlib.sha256(upload['data']).hexdigest()
        if params.get('layerDigests') != [digest]:
            return self._err(400, 'InvalidLayerException', 'The layer digest does not match')
        if (upload['repository'], digest) in self.layers:
            return self._err(400, 'LayerAlreadyExistsException', 'The layer already exists')
        self.layers.add((upload['repository'], digest))
        return 200, {'registryId': ACCOUNT, 'repositoryName': upload['repository'], 'uploadId': params['uploadId'],
                     'layerDigest': digest}

    def BatchCheckLayerAvailability(self, params):
        repository = self._repository(params)
        if repository is None:
            return self._err(400, 'RepositoryNotFoundException', 'The repository does not exist')
        layers, failures = [], []
        for digest in params.get('layerDigests') or []:
            if (repository, digest) in self.layers:
                layers.append({'layerDigest': digest, 'layerAvailability': self.layer_availability})
            else:
                layers.append({'layerDigest': digest, 'layerAvailability': 'UNAVAILABLE'})
        return self.layer_status, {'layers': layers, 'failures': failures}

    def BatchDeleteImage(self, params):
        repository = self._repository(params)
        if repository is None:
            return self._err(400, 'RepositoryNotFoundException', 'The repository does not exist')
        deleted, failures = [], []
        for image_id in params.get('imageIds') or []:
            digest = self._find(repository, image_id)
            if digest is None:
                failures.append({'imageId': image_id, 'failureCode': 'ImageNotFound',
                                 'failureReason': 'Requested image not found'})
                continue
            referenced = any('"' + digest + '"' in image['manifest'] and key[1] != digest
                             for key, image in self.images.items() if key[0] == repository)
            if referenced:
                failures.append({'imageId': image_id, 'failureCode': 'ImageReferencedByManifestList',
                                 'failureReason': 'Requested image referenced by a manifest list'})
                continue
            image = self.images.pop((repository, digest))
            deleted += [{'imageDigest': digest, 'imageTag': tag} for tag in sorted(image['tags'])] or \
                [{'imageDigest': digest}]
        return 200, {'imageIds': deleted, 'failures': failures}

    # --- views for the tests -------------------------------------------------------------------------------

    def operations(self) -> list:
        return [operation for operation, _ in self.calls]

    def has(self, digest, repository=REPOSITORY) -> bool:
        return (repository, digest) in self.images


class FakeSts:
    """GetCallerIdentity from ``before-send``, with the configured account and ARN."""

    service = 'sts'

    def __init__(self, *, account=ACCOUNT, arn=CALLER_ARN, status=200):
        self.account, self.arn, self.status = account, arn, status
        self.calls = []

    def __call__(self, request, **kwargs):
        self.calls.append(request.url)
        if self.status != 200:
            body = (f'<ErrorResponse><Error><Type>Sender</Type><Code>AccessDenied</Code><Message>denied'
                    f'</Message></Error><RequestId>r</RequestId></ErrorResponse>').encode()
            return aws_response(self.status, body, 'text/xml')
        body = (f'<GetCallerIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">'
                f'<GetCallerIdentityResult><Arn>{self.arn}</Arn><UserId>AROAEXAMPLE:{SESSION}</UserId>'
                f'<Account>{self.account}</Account></GetCallerIdentityResult>'
                f'<ResponseMetadata><RequestId>r</RequestId></ResponseMetadata></GetCallerIdentityResponse>').encode()
        return aws_response(200, body, 'text/xml')
