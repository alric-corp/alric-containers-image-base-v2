"""T-01 to T-09 of CL-13 §10.6: the boto3 ECR driver, offline, with the aws extra installed.

Isolation (§10.7), in every test: every inherited ``AWS_*`` and ``BOTO_*`` variable is
removed; ``AWS_CONFIG_FILE``, ``AWS_SHARED_CREDENTIALS_FILE`` and ``BOTO_CONFIG`` name paths
that do not exist; ``AWS_EC2_METADATA_DISABLED=true``; sessions carry the example keys of
the AWS documentation, so the credential chain is never consulted (its resolver is also
replaced by one that fails); ``botocore.endpoint.Endpoint._send`` is replaced by a function
that fails, so a request no test handler answers never reaches a socket. No profile is used.

Two response techniques (§10.6): ``Stubber`` answers on ``before-call`` (requests, valid
answers, absent fields, errors); a ``before-send`` handler answers or raises inside the
attempt loop (send counts, malformed bodies, transport failures). Failures earlier than the
send come from a test handler on ``before-sign``. A green run proves the driver against
botocore 1.43.114 offline; it proves nothing about the hosted service (KI-10).
"""
import hashlib
import io
import json
import os
from types import SimpleNamespace
import unittest
from unittest import mock

import boto3
import botocore.awsrequest
import botocore.config
import botocore.endpoint
import botocore.exceptions
from botocore.stub import Stubber
import urllib3
import urllib3.exceptions

from distroless_factory.adapters.ecr_registry import (
    ACCEPTED_MEDIA_TYPES, DescribedImage, DescribedRepository, EcrImageRegistry, FetchedManifest, FetchFailure,
    ImageDescription, ManifestFetch, PutImageEcho, RegistryDestination, RepositoryCheck, RepositoryDescription,
    image_base_repositories,
)
from distroless_factory.adapters.s3_receipts import ResponseLost, StorageError
from distroless_factory.drivers import ecr, s3
from distroless_factory.lifecycle.model import Environment, StableObservation
from distroless_factory.lifecycle.ports import Indeterminate
from tests.unit.adapters.ecr_model_transport import candidate

# The example keys and accounts of the AWS documentation; never a real credential or account.
ACCESS_KEY = 'AKIAIOSFODNN7EXAMPLE'
SECRET_KEY = 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY'
ACCOUNT = '111122223333'
REGION = 'us-east-1'
OTHER_REGION = 'sa-east-1'
REPO = 'image-base-go1-26'
ENDPOINT = 'https://api.ecr.us-east-1.amazonaws.com'
OCI_INDEX = 'application/vnd.oci.image.index.v1+json'
DIGEST = 'sha256:' + 'a' * 64
OTHER_DIGEST = 'sha256:' + 'b' * 64
MISSING = os.path.join(os.sep, 'nonexistent-cl13-offline')
JSON_HEADERS = {'Content-Type': 'application/x-amz-json-1.1'}
# Pretty-printed, with a trailing newline and a non-ASCII character: any transformation shows.
MANIFEST = json.dumps({'schemaVersion': 2, 'mediaType': OCI_INDEX, 'manifests': [],
                       'annotations': {'note': 'promoção'}}, indent=2, ensure_ascii=False) + '\n'

# (transport method, its arguments, the boto3 method, the ECR operation)
OPERATIONS = (
    ('describe_tag', (ACCOUNT, REPO, 'stable'), 'describe_images', 'DescribeImages'),
    ('get_manifest', (ACCOUNT, REPO, DIGEST, ACCEPTED_MEDIA_TYPES), 'batch_get_image', 'BatchGetImage'),
    ('put_image', (ACCOUNT, REPO, MANIFEST, OCI_INDEX, 'stable', DIGEST), 'put_image', 'PutImage'),
    ('describe_repository', (ACCOUNT, REPO), 'describe_repositories', 'DescribeRepositories'),
)


class NetworkAttempt(AssertionError):
    """A test reached the network layer below botocore."""


def _no_network(*args, **kwargs):
    raise NetworkAttempt('a test reached botocore.endpoint.Endpoint._send')


def _no_resolver(*args, **kwargs):
    raise AssertionError('a test consulted the credential chain')


def canned(status, body=b'', headers=None):
    """An AWSResponse over an in-memory urllib3 response; the parser runs for real."""
    raw = urllib3.response.HTTPResponse(body=io.BytesIO(body), headers=dict(headers or {}), status=status,
                                        preload_content=False)
    return botocore.awsrequest.AWSResponse(ENDPOINT + '/', status, dict(headers or {}), raw)


def error_body(code, message='synthetic test message'):
    return json.dumps({'__type': code, 'message': message}).encode()


class Responder:
    """A before-send handler registered after the driver's marker: answers or raises, and counts sends."""

    def __init__(self, client, *script):
        self.sent = 0
        self.requests = []
        self._script = list(script)
        client.meta.events.register('before-send.ecr', self)

    def __call__(self, request, **kwargs):
        self.sent += 1
        self.requests.append(request)
        item = self._script.pop(0) if self._script else canned(200, b'{}', JSON_HEADERS)
        if isinstance(item, BaseException):
            raise item
        return item


def before_sign_raises(client, error):
    def handler(**kwargs):
        raise error
    client.meta.events.register('before-sign.ecr', handler)


class EcrOfflineCase(unittest.TestCase):
    """The isolation of CL-13 §10.7, applied before any session or client exists."""

    def setUp(self):
        environment = mock.patch.dict(os.environ, clear=False)
        environment.start()
        self.addCleanup(environment.stop)
        for name in [key for key in os.environ if key.startswith(('AWS_', 'BOTO_'))]:
            del os.environ[name]
        self.assertFalse(os.path.exists(MISSING))
        os.environ['AWS_CONFIG_FILE'] = os.path.join(MISSING, 'config')
        os.environ['AWS_SHARED_CREDENTIALS_FILE'] = os.path.join(MISSING, 'credentials')
        os.environ['BOTO_CONFIG'] = os.path.join(MISSING, 'boto')
        os.environ['AWS_EC2_METADATA_DISABLED'] = 'true'
        for patcher in (mock.patch.object(botocore.endpoint.Endpoint, '_send', _no_network),
                        mock.patch('botocore.credentials.create_credential_resolver', _no_resolver)):
            patcher.start()
            self.addCleanup(patcher.stop)

    def session(self):
        return boto3.session.Session(aws_access_key_id=ACCESS_KEY, aws_secret_access_key=SECRET_KEY,
                                     region_name=REGION)

    def client(self, region=REGION):
        return ecr.new_ecr_client(self.session(), region)

    def transport(self, client=None, region=REGION):
        return ecr.Boto3EcrTransport(client if client is not None else self.client(region), region=region)


class IsolationTests(EcrOfflineCase):
    def test_10_7_environment_credentials_and_network_are_isolated(self):
        self.assertEqual(sorted(key for key in os.environ if key.startswith(('AWS_', 'BOTO_'))),
                         ['AWS_CONFIG_FILE', 'AWS_EC2_METADATA_DISABLED', 'AWS_SHARED_CREDENTIALS_FILE', 'BOTO_CONFIG'])
        for name in ('AWS_CONFIG_FILE', 'AWS_SHARED_CREDENTIALS_FILE', 'BOTO_CONFIG'):
            self.assertFalse(os.path.exists(os.environ[name]))
        self.assertEqual(self.session().get_credentials().method, 'explicit')
        transport = self.transport()
        with self.assertRaises(NetworkAttempt):  # an unanswered request stops at the ban, untranslated
            transport.describe_tag(ACCOUNT, REPO, 'stable')


# --------------------------------------------------------------------------------------
# T-01 construction; T-09 factories
# --------------------------------------------------------------------------------------

class ConstructionTests(EcrOfflineCase):
    def raw_client(self, region=REGION, **options):
        return self.session().client('ecr', region_name=region, **options)

    def test_t01_construction_refuses_every_client_the_contract_forbids(self):
        retries = dict(ecr.RETRIES)
        cases = {
            'another service': lambda: self.session().client('sts', region_name=REGION,
                                                             config=ecr.client_config(REGION)),
            'another region': lambda: self.client(OTHER_REGION),
            'no Config (legacy mode)': lambda: self.raw_client(),
            'mode only': lambda: self.raw_client(config=botocore.config.Config(retries={'mode': 'standard'})),
            'two attempts': lambda: self.raw_client(config=botocore.config.Config(
                retries={'total_max_attempts': 2, 'mode': 'standard'})),
            'adaptive mode': lambda: self.raw_client(config=botocore.config.Config(
                retries={'total_max_attempts': 1, 'mode': 'adaptive'})),
            'legacy mode': lambda: self.raw_client(config=botocore.config.Config(
                retries={'total_max_attempts': 1, 'mode': 'legacy'})),
            'explicit endpoint': lambda: self.raw_client(endpoint_url='https://elsewhere.example',
                                                         config=ecr.client_config(REGION)),
            'endpoint with a trailing slash': lambda: self.raw_client(endpoint_url=ENDPOINT + '/',
                                                                      config=ecr.client_config(REGION)),
            'FIPS endpoint': lambda: self.raw_client(config=botocore.config.Config(
                retries=retries, use_fips_endpoint=True)),
            'dual-stack endpoint': lambda: self.raw_client(config=botocore.config.Config(
                retries=retries, use_dualstack_endpoint=True)),
        }
        for label, build in cases.items():
            with self.subTest(client=label):
                client = build()
                with mock.patch.object(client.meta.events, 'register_first') as register:
                    with self.assertRaises(ValueError):
                        ecr.Boto3EcrTransport(client, region=REGION)
                register.assert_not_called()  # a rejected construction leaves no marker on the client

    def test_t01_effective_retries_and_endpoint_include_the_environment(self):
        with self.subTest(case='mode only with AWS_MAX_ATTEMPTS=9'):
            os.environ['AWS_MAX_ATTEMPTS'] = '9'
            client = self.raw_client(config=botocore.config.Config(retries={'mode': 'standard'}))
            self.assertEqual(client.meta.config.retries, {'mode': 'standard', 'total_max_attempts': 9})
            with self.assertRaises(ValueError):
                ecr.Boto3EcrTransport(client, region=REGION)
            del os.environ['AWS_MAX_ATTEMPTS']
        with self.subTest(case='AWS_ENDPOINT_URL_ECR without ignore_configured_endpoint_urls'):
            os.environ['AWS_ENDPOINT_URL_ECR'] = 'https://elsewhere.example'
            client = self.raw_client(config=botocore.config.Config(retries=dict(ecr.RETRIES)))
            self.assertEqual(client.meta.endpoint_url, 'https://elsewhere.example')
            self.assertEqual(client.meta.region_name, REGION)  # the region alone would not show it (PB-06)
            with self.assertRaises(ValueError) as caught:
                ecr.Boto3EcrTransport(client, region=REGION)
            self.assertIn(f'endpoint_url must be {ENDPOINT}', str(caught.exception))

    def test_t01_accepts_the_3_4_client_whatever_the_environment_overrides(self):
        os.environ.update(AWS_ENDPOINT_URL_ECR='https://elsewhere.example', AWS_ENDPOINT_URL='https://other.example',
                          AWS_MAX_ATTEMPTS='9', AWS_RETRY_MODE='legacy')
        client = self.client()
        transport = ecr.Boto3EcrTransport(client, region=REGION)
        self.assertEqual((transport.region, client.meta.endpoint_url, client.meta.config.retries),
                         (REGION, ENDPOINT, {'total_max_attempts': 1, 'mode': 'standard'}))

    def test_t01_region_must_match_the_single_pattern(self):
        client = self.client()
        for region in ('US-EAST-1', 'us-east-1\n', 'useast1', 'us-east-10', 'u-east-1', '', None, 5):
            with self.subTest(region=region):
                with self.assertRaises(ValueError):
                    ecr.Boto3EcrTransport(client, region=region)

    def test_t01_construction_names_every_violated_rule_at_once(self):
        with self.assertRaises(ValueError) as caught:
            ecr.Boto3EcrTransport(self.raw_client(OTHER_REGION), region=REGION)
        text = str(caught.exception)
        for fragment in ('client region', 'effective retries', 'endpoint_url must be'):
            self.assertIn(fragment, text)

    def test_t09_client_config_is_exactly_the_contracted_one(self):
        config = ecr.client_config(REGION)
        self.assertEqual(config.retries, {'total_max_attempts': 1, 'mode': 'standard'})
        self.assertEqual((config.connect_timeout, config.read_timeout), (10, 30))
        self.assertIs(config.ignore_configured_endpoint_urls, True)
        self.assertIs(config.use_fips_endpoint, False)
        self.assertIs(config.use_dualstack_endpoint, False)
        self.assertIsNone(config.region_name)  # the region reaches the client only by region_name
        self.assertIsNot(ecr.client_config(REGION).retries, config.retries)
        for region in ('US-EAST-1', 'us-east-1\n', 'us-east-10', None, 5):
            with self.subTest(region=region):
                with self.assertRaises(ValueError):
                    ecr.client_config(region)

    def test_t09_new_ecr_client_uses_only_the_injected_session_and_sends_nothing(self):
        session = self.session()
        with mock.patch.object(session, 'client', wraps=session.client) as spy, \
                mock.patch('boto3._get_default_session', side_effect=AssertionError('default session used')), \
                mock.patch.object(botocore.endpoint.Endpoint, 'make_request',
                                  side_effect=AssertionError('an operation was sent')):
            client = ecr.new_ecr_client(session, REGION)
        spy.assert_called_once()
        (service,), options = spy.call_args
        self.assertEqual((service, options['region_name']), ('ecr', REGION))
        self.assertEqual(options['config'].retries, ecr.RETRIES)
        self.assertEqual(set(options), {'region_name', 'config'})
        self.assertEqual(client.meta.endpoint_url, ENDPOINT)
        with self.assertRaises(TypeError):
            ecr.new_ecr_client(object(), REGION)
        with mock.patch.object(session, 'client') as never:
            with self.assertRaises(ValueError):
                ecr.new_ecr_client(session, 'not-a-region')
        never.assert_not_called()


# --------------------------------------------------------------------------------------
# T-02 requests and conversion; T-03 ClientError; T-08 the manifest text
# --------------------------------------------------------------------------------------

class StubbedTests(EcrOfflineCase):
    def setUp(self):
        super().setUp()
        self.client_ = self.client()
        self.driver = self.transport(self.client_)
        self.stub = Stubber(self.client_)
        self.stub.activate()
        self.addCleanup(self.stub.deactivate)

    def test_t02_describe_tag_exact_request_and_field_by_field_copy(self):
        detail = {'registryId': ACCOUNT, 'repositoryName': REPO, 'imageDigest': DIGEST,
                  'imageTags': ['r100', 'stable'], 'imageStatus': 'ACTIVE', 'imageManifestMediaType': OCI_INDEX}
        expected = {'registryId': ACCOUNT, 'repositoryName': REPO, 'imageIds': [{'imageTag': 'stable'}]}
        self.stub.add_response('describe_images', {'imageDetails': [detail, {}], 'nextToken': 'n'}, expected)
        self.stub.add_response('describe_images', {}, expected)
        self.assertEqual(self.driver.describe_tag(ACCOUNT, REPO, 'stable'), ImageDescription(
            (DescribedImage(ACCOUNT, REPO, DIGEST, ('r100', 'stable'), 'ACTIVE'),
             DescribedImage(None, None, None, None, None)), 'n'))
        self.assertEqual(self.driver.describe_tag(ACCOUNT, REPO, 'stable'), ImageDescription(None, None))
        self.stub.assert_no_pending_responses()

    def test_t02_get_manifest_exact_request_and_field_by_field_copy(self):
        expected = {'registryId': ACCOUNT, 'repositoryName': REPO, 'imageIds': [{'imageDigest': DIGEST}],
                    'acceptedMediaTypes': list(ACCEPTED_MEDIA_TYPES)}
        self.stub.add_response('batch_get_image', {
            'images': [{'registryId': ACCOUNT, 'repositoryName': REPO, 'imageId': {'imageDigest': DIGEST},
                        'imageManifestMediaType': OCI_INDEX, 'imageManifest': MANIFEST}, {}],
            'failures': [{'imageId': {'imageDigest': OTHER_DIGEST, 'imageTag': 't'}, 'failureCode': 'ImageNotFound',
                          'failureReason': 'reason'}]}, expected)
        self.stub.add_response('batch_get_image', {}, expected)
        self.assertEqual(self.driver.get_manifest(ACCOUNT, REPO, DIGEST, ACCEPTED_MEDIA_TYPES), ManifestFetch(
            (FetchedManifest(ACCOUNT, REPO, DIGEST, OCI_INDEX, MANIFEST), FetchedManifest(None, None, None, None, None)),
            (FetchFailure(OTHER_DIGEST, 't', 'ImageNotFound', 'reason'),)))
        self.assertEqual(self.driver.get_manifest(ACCOUNT, REPO, DIGEST, ACCEPTED_MEDIA_TYPES), ManifestFetch(None, None))

    def test_t02_t08_put_image_sends_the_text_unchanged_and_copies_the_echo(self):
        expected = {'registryId': ACCOUNT, 'repositoryName': REPO, 'imageManifest': MANIFEST,
                    'imageManifestMediaType': OCI_INDEX, 'imageTag': 'stable', 'imageDigest': DIGEST}
        self.stub.add_response('put_image', {'image': {
            'registryId': ACCOUNT, 'repositoryName': REPO, 'imageId': {'imageDigest': DIGEST, 'imageTag': 'stable'},
            'imageManifest': MANIFEST, 'imageManifestMediaType': OCI_INDEX}}, expected)
        self.stub.add_response('put_image', {}, expected)
        self.stub.add_response('put_image', {'image': {}}, expected)
        self.assertEqual(self.driver.put_image(ACCOUNT, REPO, MANIFEST, OCI_INDEX, 'stable', DIGEST),
                         PutImageEcho(ACCOUNT, REPO, DIGEST, 'stable'))
        self.assertEqual(self.driver.put_image(ACCOUNT, REPO, MANIFEST, OCI_INDEX, 'stable', DIGEST),
                         PutImageEcho(None, None, None, None))
        self.assertEqual(self.driver.put_image(ACCOUNT, REPO, MANIFEST, OCI_INDEX, 'stable', DIGEST),
                         PutImageEcho(None, None, None, None))

    def test_t02_describe_repository_exact_request_and_exclusion_pairs(self):
        expected = {'registryId': ACCOUNT, 'repositoryNames': [REPO]}
        arn = f'arn:aws:ecr:{REGION}:{ACCOUNT}:repository/{REPO}'
        self.stub.add_response('describe_repositories', {'repositories': [{
            'registryId': ACCOUNT, 'repositoryName': REPO, 'repositoryArn': arn,
            'repositoryUri': f'{ACCOUNT}.dkr.ecr.{REGION}.amazonaws.com/{REPO}',
            'imageTagMutability': 'IMMUTABLE_WITH_EXCLUSION',
            'imageTagMutabilityExclusionFilters': [{'filterType': 'WILDCARD', 'filter': 'stable'}]}],
            'nextToken': 'n'}, expected)
        self.stub.add_response('describe_repositories', {}, expected)
        self.assertEqual(self.driver.describe_repository(ACCOUNT, REPO), RepositoryDescription(
            (DescribedRepository(ACCOUNT, REPO, arn, 'IMMUTABLE_WITH_EXCLUSION', (('WILDCARD', 'stable'),)),), 'n'))
        self.assertEqual(self.driver.describe_repository(ACCOUNT, REPO), RepositoryDescription(None, None))

    def test_t03_client_errors_become_storage_errors_with_the_cause(self):
        rows = [('describe_tag', 'describe_images', 'ImageNotFoundException', 400),
                ('describe_tag', 'describe_images', 'RepositoryNotFoundException', 400),
                ('describe_tag', 'describe_images', 'ThrottlingException', 400),
                ('describe_tag', 'describe_images', 'AccessDeniedException', 403),
                ('describe_tag', 'describe_images', 'ExpiredTokenException', 403),
                ('describe_tag', 'describe_images', 'ServerException', 500),
                ('get_manifest', 'batch_get_image', 'LimitExceededException', 400),
                ('get_manifest', 'batch_get_image', 'InvalidParameterException', 400),
                ('put_image', 'put_image', 'ImageAlreadyExistsException', 400),
                ('put_image', 'put_image', 'ImageTagAlreadyExistsException', 400),
                ('put_image', 'put_image', 'ImageDigestDoesNotMatchException', 400),
                ('put_image', 'put_image', 'LayersNotFoundException', 400),
                ('put_image', 'put_image', 'ReferencedImagesNotFoundException', 400),
                ('put_image', 'put_image', 'KmsException', 400),
                ('put_image', 'put_image', 'LimitExceededException', 400),
                ('describe_repository', 'describe_repositories', 'RepositoryNotFoundException', 400)]
        arguments = {name: args for name, args, _, _ in OPERATIONS}
        for method, client_method, code, status in rows:
            with self.subTest(method=method, code=code):
                fields = {'kmsError': 'KMS key disabled'} if code == 'KmsException' else None
                self.stub.add_client_error(client_method, service_error_code=code, service_message='diagnostic',
                                           http_status_code=status, modeled_fields=fields)
                with self.assertRaises(StorageError) as caught:
                    getattr(self.driver, method)(*arguments[method])
                error = caught.exception
                self.assertEqual((error.status, error.code, error.message), (status, code, 'diagnostic'))
                self.assertIsInstance(error.__cause__, botocore.exceptions.ClientError)


# --------------------------------------------------------------------------------------
# T-04 one send; T-05 malformed bodies; T-06 propagation; T-09 urllib3
# --------------------------------------------------------------------------------------

class WireTests(EcrOfflineCase):
    def call(self, transport, method):
        arguments = {name: args for name, args, _, _ in OPERATIONS}[method]
        return getattr(transport, method)(*arguments)

    def test_t04_one_send_per_call_in_every_failure_even_with_legacy_and_nine_attempts(self):
        os.environ.update(AWS_MAX_ATTEMPTS='9', AWS_RETRY_MODE='legacy')
        failures = (
            ('ThrottlingException 400', canned(400, error_body('ThrottlingException'), JSON_HEADERS), StorageError),
            ('ServerException 500', canned(500, error_body('ServerException'), JSON_HEADERS), StorageError),
            ('ServiceUnavailable 503', canned(503, error_body('ServiceUnavailable'), JSON_HEADERS), StorageError),
            ('502 with an HTML body', canned(502, b'<html>Bad Gateway</html>', {'Content-Type': 'text/html'}),
             StorageError),
            ('ReadTimeoutError', botocore.exceptions.ReadTimeoutError(endpoint_url=ENDPOINT), ResponseLost),
            ('ConnectTimeoutError', botocore.exceptions.ConnectTimeoutError(endpoint_url=ENDPOINT), ResponseLost),
            ('EndpointConnectionError', botocore.exceptions.EndpointConnectionError(endpoint_url=ENDPOINT),
             ResponseLost),
            ('ConnectionClosedError', botocore.exceptions.ConnectionClosedError(endpoint_url=ENDPOINT), ResponseLost),
        )
        for method, _, _, operation in OPERATIONS:
            for label, outcome, expected in failures:
                with self.subTest(method=method, failure=label):
                    client = self.client()
                    self.assertEqual(client.meta.config.retries, ecr.RETRIES)
                    transport = self.transport(client)
                    responder = Responder(client, outcome)
                    with self.assertRaises(expected) as caught:
                        self.call(transport, method)
                    self.assertEqual(responder.sent, 1)
                    error = caught.exception
                    if expected is StorageError:
                        self.assertEqual(error.status, outcome.status_code)
                        self.assertIsInstance(error.__cause__, botocore.exceptions.ClientError)
                        if label.startswith('502'):
                            self.assertEqual(error.code, '502')  # a numeric code from a non-JSON body (BC-03)
                    else:
                        self.assertIs(error.__cause__, outcome)
                        self.assertTrue(str(error).startswith(f'{operation}: {type(outcome).__name__}'))

    # botocore 1.43.114 raises these native types on these 200 bodies (offline probe
    # sonda_parser_por_operacao, PB-03): structure as text, number where a list goes, invalid date.
    MALFORMED = {
        'describe_tag': ((b'{"imageDetails": ["abc"]}', AttributeError), (b'{"imageDetails": 5}', TypeError),
                         (b'{"imageDetails": [{"imagePushedAt": "not a date"}]}', ValueError)),
        'get_manifest': ((b'{"images": ["abc"]}', AttributeError), (b'{"images": 5}', TypeError),
                         (b'{"failures": ["abc"]}', AttributeError), (b'{"failures": 5}', TypeError),
                         (b'{"images": [{"imageId": "abc"}]}', AttributeError)),
        'put_image': ((b'{"image": "abc"}', AttributeError), (b'{"image": 5}', AttributeError),
                      (b'{"image": {"imageId": "abc"}}', AttributeError)),
        'describe_repository': ((b'{"repositories": ["abc"]}', AttributeError), (b'{"repositories": 5}', TypeError),
                                (b'{"repositories": [{"createdAt": "not a date"}]}', ValueError),
                                (b'{"repositories": [{"imageTagMutabilityExclusionFilters": ["x"]}]}',
                                 AttributeError)),
    }

    def test_t05_unparseable_success_body_after_the_parse_marker_is_response_lost(self):
        for method, _, _, operation in OPERATIONS:
            for body, cause in self.MALFORMED[method]:
                with self.subTest(method=method, body=body):
                    client = self.client()
                    transport = self.transport(client)
                    responder = Responder(client, canned(200, body, JSON_HEADERS))
                    with self.assertRaises(ResponseLost) as caught:
                        self.call(transport, method)
                    self.assertEqual(str(caught.exception), f'{operation}: the answer could not be parsed')
                    self.assertIs(type(caught.exception.__cause__), cause)
                    self.assertEqual(responder.sent, 1)

    def test_t05_the_three_parser_failures_of_pb_03_on_describe_images(self):
        for body, cause in ((b'{"imageDetails": ["abc"]}', AttributeError), (b'{"imageDetails": 5}', TypeError),
                            (b'{"imageDetails": [{"imagePushedAt": "not a date"}]}', ValueError)):
            with self.subTest(cause=cause.__name__):
                client = self.client()
                transport = self.transport(client)
                responder = Responder(client, canned(200, body, JSON_HEADERS))
                with self.assertRaises(ResponseLost) as caught:
                    transport.describe_tag(ACCOUNT, REPO, 'stable')
                self.assertIsInstance(caught.exception.__cause__, cause)
                self.assertEqual(responder.sent, 1)

    def test_t05_the_same_exceptions_before_the_markers_propagate_as_defects(self):
        for error in (TypeError('before send'), AttributeError('before send'), ValueError('before send')):
            with self.subTest(where='before-sign', error=type(error).__name__):
                client = self.client()
                transport = self.transport(client)
                responder = Responder(client)
                before_sign_raises(client, error)
                with self.assertRaises(type(error)) as caught:
                    transport.describe_tag(ACCOUNT, REPO, 'stable')
                self.assertIs(caught.exception, error)
                self.assertEqual(responder.sent, 0)
            with self.subTest(where='after send, before parse', error=type(error).__name__):
                client = self.client()
                transport = self.transport(client)
                Responder(client, error)  # raised in the attempt loop: sent, never parsed
                with self.assertRaises(type(error)) as caught:
                    transport.put_image(ACCOUNT, REPO, MANIFEST, OCI_INDEX, 'stable', DIGEST)
                self.assertIs(caught.exception, error)

    def test_t05_markers_belong_to_one_call(self):
        client = self.client()
        transport = self.transport(client)
        Responder(client, canned(200, b'{"imageDetails": 5}', JSON_HEADERS),
                  botocore.exceptions.ReadTimeoutError(endpoint_url=ENDPOINT))
        with self.assertRaises(ResponseLost):  # parse marker set by this call
            transport.describe_tag(ACCOUNT, REPO, 'stable')
        with self.assertRaises(ResponseLost):  # send marker set by this call
            transport.describe_tag(ACCOUNT, REPO, 'stable')
        error = TypeError('after two marked calls')
        before_sign_raises(client, error)
        for _ in range(2):  # neither marker survives into the next calls
            with self.assertRaises(TypeError):
                transport.describe_tag(ACCOUNT, REPO, 'stable')
        timeout = botocore.exceptions.ConnectTimeoutError(endpoint_url=ENDPOINT)
        other = self.client()
        other_transport = self.transport(other)
        before_sign_raises(other, timeout)
        with self.assertRaises(botocore.exceptions.ConnectTimeoutError):  # never sent: not ResponseLost
            other_transport.describe_tag(ACCOUNT, REPO, 'stable')

    def test_t06_credential_and_parameter_validation_errors_propagate_without_a_send(self):
        client = self.client()
        transport = self.transport(client)
        responder = Responder(client)
        with self.assertRaises(botocore.exceptions.ParamValidationError):
            transport.put_image(ACCOUNT, REPO, MANIFEST.encode(), OCI_INDEX, 'stable', DIGEST)
        for error in (botocore.exceptions.NoCredentialsError(), botocore.exceptions.PartialCredentialsError(
                provider='test', cred_var='secret'), botocore.exceptions.NoRegionError()):
            with self.subTest(error=type(error).__name__):
                client = self.client()
                transport = self.transport(client)
                responder = Responder(client)
                before_sign_raises(client, error)
                with self.assertRaises(type(error)) as caught:
                    transport.describe_tag(ACCOUNT, REPO, 'stable')
                self.assertIs(caught.exception, error)
                self.assertEqual(responder.sent, 0)

    def test_t08_the_wire_body_carries_the_same_text(self):
        client = self.client()
        transport = self.transport(client)
        responder = Responder(client)
        transport.put_image(ACCOUNT, REPO, MANIFEST, OCI_INDEX, 'stable', DIGEST)
        body = responder.requests[0].body
        body = body if isinstance(body, bytes) else body.encode()
        self.assertTrue(body.isascii())  # botocore escapes non-ASCII (ensure_ascii), PI-02
        sent = json.loads(body)
        self.assertEqual(sent['imageManifest'], MANIFEST)
        self.assertEqual({key: sent[key] for key in sent if key != 'imageManifest'}, {
            'registryId': ACCOUNT, 'repositoryName': REPO, 'imageManifestMediaType': OCI_INDEX,
            'imageTag': 'stable', 'imageDigest': DIGEST})

    def test_t09_urllib3_errors_after_the_send_are_response_lost_and_before_it_propagate(self):
        after = urllib3.exceptions.ProtocolError('connection reset after the send')
        client = self.client()
        transport = self.transport(client)
        Responder(client, after)
        with self.assertRaises(ResponseLost) as caught:
            transport.put_image(ACCOUNT, REPO, MANIFEST, OCI_INDEX, 'stable', DIGEST)
        self.assertIs(caught.exception.__cause__, after)
        before = urllib3.exceptions.ProtocolError('before the send')
        client = self.client()
        transport = self.transport(client)
        responder = Responder(client)
        before_sign_raises(client, before)
        with self.assertRaises(urllib3.exceptions.ProtocolError) as caught:
            transport.put_image(ACCOUNT, REPO, MANIFEST, OCI_INDEX, 'stable', DIGEST)
        self.assertIs(caught.exception, before)
        self.assertEqual(responder.sent, 0)

    def test_requests_carry_no_paging_or_filter_parameter(self):
        forbidden = {'maxResults', 'nextToken', 'filter'}
        for method, _, _, operation in OPERATIONS:
            with self.subTest(method=method):
                client = self.client()
                transport = self.transport(client)
                responder = Responder(client)
                self.call(transport, method)
                sent = json.loads(responder.requests[0].body)
                self.assertFalse(forbidden & set(sent))
                self.assertEqual(sent['registryId'], ACCOUNT)
                target = responder.requests[0].headers['X-Amz-Target']
                target = target.decode() if isinstance(target, bytes) else target
                self.assertTrue(target.endswith('.' + operation), target)


# --------------------------------------------------------------------------------------
# F1 of the REVIEW_RESULT of 6527aa5: a success body that is not a JSON object
# --------------------------------------------------------------------------------------
# The owner's reading (a) of CL-13 §6.5 and §7.4 A (2026-11-03): such a body is an answer
# that cannot be interpreted, in the four operations, the empty body included. botocore
# 1.43.114 reads the first five kinds below as {} (probe sonda_corpo_nao_objeto); the
# others it already refused with a native exception. (label, body, reason in the message)
MEMBER = {'describe_tag': 'imageDetails', 'get_manifest': 'images', 'put_image': 'image',
          'describe_repository': 'repositories'}
NOT_OBJECTS = (
    ('HTML', b'<html>upstream failure</html>', 'does not start with {'),
    ('empty', b'', 'empty'),
    ('only whitespace', b' \r\n\t', 'only whitespace'),
    ('object followed by other data', b'{} upstream', 'invalid JSON'),
    ('two objects', b'{}{}', 'invalid JSON'),
    ('object cut inside a string', b'{"upstream": "fail', 'invalid JSON'),
    ('UTF-8 BOM before an object', b'\xef\xbb\xbf{}', 'does not start with {'),
    ('not UTF-8', b'\xff\xfe{}', 'not UTF-8 text'),
    ('JSON array', b'["upstream"]', 'does not start with {'),
    ('empty JSON array', b'[]', 'does not start with {'),
    ('JSON string', b'"upstream failure"', 'does not start with {'),
    ('JSON number', b'12', 'does not start with {'),
    ('negative JSON number', b'-1.5e3', 'does not start with {'),
    ('JSON null', b'null', 'does not start with {'),
    ('JSON true', b'true', 'does not start with {'),
    ('JSON false', b'false', 'does not start with {'),
    ('array nested beyond the decoder limit', b'[' * 100_000, 'does not start with {'),
)


def not_objects(method):
    """NOT_OBJECTS plus the truncated JSON of the operation's own member, as in the F1 reproduction."""
    return NOT_OBJECTS + (('truncated JSON', ('{"%s":' % MEMBER[method]).encode(), 'invalid JSON'),)


# A valid JSON object without echo: §6.5 keeps tolerating it, and every operation copies
# the absent members as None (CL-13 §3.4 "Conversão da resposta").
WITHOUT_ECHO = {
    'describe_tag': ImageDescription(entries=None, next_token=None),
    'get_manifest': ManifestFetch(images=None, failures=None),
    'put_image': PutImageEcho(None, None, None, None),
    'describe_repository': RepositoryDescription(repositories=None, next_token=None),
}
OBJECTS_WITHOUT_ECHO = (b'{}', b' \n{}\t', b'{"message": "upstream failure"}', b'{"unknownMember": [1, 2]}')
# A JSON object with the echo of each operation (control) and the typed result it gives.
WITH_ECHO = {
    'describe_tag': ({'imageDetails': [{'registryId': ACCOUNT, 'repositoryName': REPO, 'imageDigest': DIGEST,
                                        'imageTags': ['stable']}]},
                     ImageDescription(entries=(DescribedImage(registry_id=ACCOUNT, repository=REPO, digest=DIGEST,
                                                              tags=('stable',), status=None),), next_token=None)),
    'get_manifest': ({'images': [{'registryId': ACCOUNT, 'repositoryName': REPO, 'imageId': {'imageDigest': DIGEST},
                                  'imageManifestMediaType': OCI_INDEX, 'imageManifest': MANIFEST}], 'failures': []},
                     ManifestFetch(images=(FetchedManifest(registry_id=ACCOUNT, repository=REPO, digest=DIGEST,
                                                           media_type=OCI_INDEX, manifest=MANIFEST),), failures=())),
    'put_image': ({'image': {'registryId': ACCOUNT, 'repositoryName': REPO,
                             'imageId': {'imageDigest': DIGEST, 'imageTag': 'stable'}}},
                  PutImageEcho(registry_id=ACCOUNT, repository=REPO, digest=DIGEST, tag='stable')),
    'describe_repository': ({'repositories': [{'registryId': ACCOUNT, 'repositoryName': REPO}]},
                            RepositoryDescription(repositories=(DescribedRepository(
                                registry_id=ACCOUNT, name=REPO, arn=None, tag_mutability=None,
                                exclusion_filters=None),), next_token=None)),
}


def refused(operation, body, reason, status=200):
    """The ResponseLost message of a refused success body: the reason and the size, never the content."""
    return (f'{operation}: the answer could not be parsed: the HTTP {status} body is not a JSON object '
            f'({reason}, {len(body)} bytes)')


class NonObjectBodyTests(EcrOfflineCase):
    def call(self, transport, method):
        arguments = {name: args for name, args, _, _ in OPERATIONS}[method]
        return getattr(transport, method)(*arguments)

    def answer(self, method, *responses):
        client = self.client()
        transport = self.transport(client)
        responder = Responder(client, *responses)
        return transport, responder

    def assert_no_content(self, message, body):
        shown = body.decode('utf-8', 'replace').strip()
        if shown:
            self.assertNotIn(shown, message)
        self.assertNotIn('upstream', message)

    def test_f1_a_success_body_that_is_not_a_json_object_is_response_lost_in_every_operation(self):
        for method, _, _, operation in OPERATIONS:
            for label, body, reason in not_objects(method):
                with self.subTest(method=method, body=label):
                    transport, responder = self.answer(method, canned(200, body, JSON_HEADERS))
                    with self.assertRaises(ResponseLost) as caught:
                        self.call(transport, method)
                    message = str(caught.exception)
                    self.assertEqual(message, refused(operation, body, reason))
                    self.assert_no_content(message, body)
                    self.assertIsNotNone(caught.exception.__cause__)
                    self.assertNotIsInstance(caught.exception.__cause__, (AttributeError, TypeError, ValueError))
                    self.assertEqual(responder.sent, 1)

    def test_f1_json_objects_keep_their_path_without_echo_with_echo_and_malformed(self):
        for method, _, _, operation in OPERATIONS:
            for body in OBJECTS_WITHOUT_ECHO:
                with self.subTest(method=method, body=body, case='valid JSON object without echo (§6.5)'):
                    transport, responder = self.answer(method, canned(200, body, JSON_HEADERS))
                    self.assertEqual(self.call(transport, method), WITHOUT_ECHO[method])
                    self.assertEqual(responder.sent, 1)
            answer, expected = WITH_ECHO[method]
            with self.subTest(method=method, case='JSON object with echo (control)'):
                transport, responder = self.answer(method, canned(200, json.dumps(answer).encode(), JSON_HEADERS))
                self.assertEqual(self.call(transport, method), expected)
                self.assertEqual(responder.sent, 1)
            with self.subTest(method=method, case='object with a malformed member: rule 3 as before'):
                body = ('{"%s": 12}' % MEMBER[method]).encode()
                transport, responder = self.answer(method, canned(200, body, JSON_HEADERS))
                with self.assertRaises(ResponseLost) as caught:
                    self.call(transport, method)
                self.assertEqual(str(caught.exception), f'{operation}: the answer could not be parsed')
                self.assertIsInstance(caught.exception.__cause__, (AttributeError, TypeError))
                self.assertEqual(responder.sent, 1)

    def test_f1_every_success_status_is_checked_and_error_answers_are_not(self):
        for method, _, _, operation in OPERATIONS:
            for status in (201, 204):
                with self.subTest(method=method, status=status):
                    transport, responder = self.answer(method, canned(status, b'', JSON_HEADERS))
                    with self.assertRaises(ResponseLost) as caught:
                        self.call(transport, method)
                    self.assertEqual(str(caught.exception), refused(operation, b'', 'empty', status))
            for status, body in ((400, b''), (400, b'<html>upstream failure</html>'), (403, b''),
                                 (500, b'<html>upstream failure</html>'), (503, b'')):
                with self.subTest(method=method, status=status, body=body):
                    transport, responder = self.answer(method, canned(status, body, {'Content-Type': 'text/html'}))
                    with self.assertRaises(StorageError) as caught:  # rule 1, as before the correction
                        self.call(transport, method)
                    self.assertEqual(caught.exception.status, status)
                    self.assertIsInstance(caught.exception.__cause__, botocore.exceptions.ClientError)
                    self.assertEqual(responder.sent, 1)

    def test_f1_the_check_needs_the_bytes_and_the_int_status_of_the_parse_event(self):
        # botocore 1.43.114 gives both for these four non-streaming operations (probe); a
        # change there is a defect of the driver's assumption, never a silent acceptance.
        for label, change in (('body is a stream', lambda response: response.update(body=io.BytesIO(b'{}'))),
                              ('status is text', lambda response: response.update(status_code='200')),
                              ('no body', lambda response: response.pop('body'))):
            with self.subTest(case=label):
                client = self.client()
                transport = self.transport(client)
                responder = Responder(client, canned(200, b'{}', JSON_HEADERS))
                # A more specific event name runs before the driver's 'before-parse.ecr' handler.
                client.meta.events.register('before-parse.ecr.DescribeImages',
                                            lambda response_dict, **kwargs: change(response_dict))
                with self.assertRaises(s3.TransportDefect) as caught:
                    transport.describe_tag(ACCOUNT, REPO, 'stable')
                self.assertIn('DescribeImages: the before-parse event carries no int status and bytes body',
                              str(caught.exception))
                self.assertEqual(responder.sent, 1)

    def test_f1_a_refused_body_marks_only_its_own_call(self):
        client = self.client()
        transport = self.transport(client)
        Responder(client, canned(200, b'<html>upstream failure</html>', JSON_HEADERS), canned(200, b'{}', JSON_HEADERS))
        with self.assertRaises(ResponseLost):
            transport.put_image(ACCOUNT, REPO, MANIFEST, OCI_INDEX, 'stable', DIGEST)
        self.assertEqual(transport.put_image(ACCOUNT, REPO, MANIFEST, OCI_INDEX, 'stable', DIGEST),
                         WITHOUT_ECHO['put_image'])
        other = self.client()  # the check belongs to the transport's own client and calls only
        Responder(other, canned(200, b'<html>upstream failure</html>', JSON_HEADERS))
        self.assertEqual(other.describe_images(registryId=ACCOUNT, repositoryName=REPO,
                                               imageIds=[{'imageTag': 'stable'}])['ResponseMetadata']['HTTPStatusCode'],
                         200)


# --------------------------------------------------------------------------------------
# F1-R01 of the REVIEW_RESULT of bd68a0a: NaN, Infinity and -Infinity are not JSON
# --------------------------------------------------------------------------------------
# Python's json decodes these three tokens, and so does botocore 1.43.114 (probe sonda_tokens);
# RFC 8259 §6 has no such values. The owner's decision of 2026-11-04 refuses them in any
# position, in the four operations, and keeps every valid look-alike as it is today.
CONSTANTS = ('NaN', 'Infinity', '-Infinity')
CONSTANT_REASON = 'NaN, Infinity or -Infinity token'
PLACE = '"__PLACE__"'
POSITIONS = (('a member of the object', False), ('nested in a list inside the echo entry', True))
# Valid JSON that looks like the tokens, or that Python decodes to an infinite float.
LOOKALIKES = (('"NaN" as text', '"NaN"'), ('"Infinity" and "-Infinity" as text', '["Infinity", "-Infinity"]'),
              ('NaN as a member name', '{"NaN": 1}'), ('1e400', '1e400'), ('-1e400', '-1e400'),
              ('1E400', '1E400'), ('a valid unknown member', '{"a": [null, true, false, 0, 1.5]}'))
# Spellings Python's json never decoded: refused as invalid JSON since bd68a0a, unchanged.
OTHER_SPELLINGS = ('nan', '-NaN', '+Infinity', 'Inf', 'infinity')


def with_value(answer, value, *, nested):
    """``answer`` as JSON bytes with one more member holding the JSON text ``value``: at the top
    level of the object, or nested in a list inside the first entry of the answer's first member."""
    answer = json.loads(json.dumps(answer))
    if nested:
        entry = next(iter(answer.values()))
        entry = entry[0] if isinstance(entry, list) else entry
        entry['unused'] = [0, {'deep': '__PLACE__'}]
    else:
        answer['unused'] = '__PLACE__'
    return json.dumps(answer).replace(PLACE, value).encode()


def constant_bodies(method):
    """Every token in every position for the operation's echo, as (label, body)."""
    rows = []
    for token in CONSTANTS:
        for position, nested in POSITIONS:
            rows.append((f'{token} in {position}', with_value(WITH_ECHO[method][0], token, nested=nested)))
        rows.append((f'{token} alone in an object', ('{"unused":%s}' % token).encode()))
        rows.append((f'{token} with spaces in a list', ('{ "unused" : [ 1 , %s ] }' % token).encode()))
    rows.append(('the three tokens together', b'{"a":NaN,"b":Infinity,"c":-Infinity}'))
    return rows


class NonJsonConstantTests(EcrOfflineCase):
    call = NonObjectBodyTests.call
    answer = NonObjectBodyTests.answer

    def test_f1_r01_nan_infinity_and_minus_infinity_are_response_lost_in_every_operation(self):
        for method, _, _, operation in OPERATIONS:
            for label, body in constant_bodies(method):
                with self.subTest(method=method, body=label):
                    transport, responder = self.answer(method, canned(200, body, JSON_HEADERS))
                    with self.assertRaises(ResponseLost) as caught:
                        self.call(transport, method)
                    message = str(caught.exception)
                    self.assertEqual(message, refused(operation, body, CONSTANT_REASON))
                    for content in ('unused', 'deep', DIGEST, REPO):  # the reason is fixed text
                        self.assertNotIn(content, message)
                    self.assertIsNotNone(caught.exception.__cause__)
                    self.assertNotIsInstance(caught.exception.__cause__, (AttributeError, TypeError, ValueError))
                    self.assertEqual(responder.sent, 1)

    def test_f1_r01_valid_lookalikes_keep_the_result_they_have_today(self):
        for method, _, _, _ in OPERATIONS:
            answer, expected = WITH_ECHO[method]
            for label, value in LOOKALIKES:
                for position, nested in POSITIONS:
                    with self.subTest(method=method, value=label, position=position):
                        body = with_value(answer, value, nested=nested)
                        transport, responder = self.answer(method, canned(200, body, JSON_HEADERS))
                        self.assertEqual(self.call(transport, method), expected)
                        self.assertEqual(responder.sent, 1)
                with self.subTest(method=method, value=label, position='alone, without echo (§6.5)'):
                    body = ('{"unused":%s}' % value).encode()
                    transport, responder = self.answer(method, canned(200, body, JSON_HEADERS))
                    self.assertEqual(self.call(transport, method), WITHOUT_ECHO[method])

    def test_f1_r01_other_spellings_stay_invalid_json(self):
        for method, _, _, operation in OPERATIONS:
            for spelling in OTHER_SPELLINGS:
                with self.subTest(method=method, spelling=spelling):
                    body = ('{"unused":%s}' % spelling).encode()
                    transport, responder = self.answer(method, canned(200, body, JSON_HEADERS))
                    with self.assertRaises(ResponseLost) as caught:
                        self.call(transport, method)
                    self.assertEqual(str(caught.exception), refused(operation, body, 'invalid JSON'))
                    self.assertEqual(responder.sent, 1)

    def test_f1_r01_the_declared_limits_keep_what_botocore_does(self):
        # Outside the owner's scope (2026-11-04), kept as they are: RFC 8259 §4 leaves repeated
        # names open and Python's json keeps the last value; §8.2 calls a lone surrogate
        # unpredictable and Python's json accepts it. These assertions pin today's behaviour.
        for method, _, _, _ in OPERATIONS:
            answer, expected = WITH_ECHO[method]
            member = MEMBER[method]
            first = json.dumps(answer[member]).replace(DIGEST, OTHER_DIGEST)
            with self.subTest(method=method, limit='repeated names: the last value counts'):
                body = ('{"%s": %s, ' % (member, first) + json.dumps(answer)[1:]).encode()
                transport, responder = self.answer(method, canned(200, body, JSON_HEADERS))
                self.assertEqual(self.call(transport, method), expected)
            with self.subTest(method=method, limit='a lone surrogate escape'):
                body = with_value(answer, '"\\ud800"', nested=False)
                transport, responder = self.answer(method, canned(200, body, JSON_HEADERS))
                self.assertEqual(self.call(transport, method), expected)


# --------------------------------------------------------------------------------------
# T-07 illegible ClientError on a minimal client object
# --------------------------------------------------------------------------------------

class MinimalClient:
    """Just enough client for the driver: declared configuration, an event system, raising methods."""

    def __init__(self, error):
        self.meta = SimpleNamespace(
            service_model=SimpleNamespace(service_name='ecr'), region_name=REGION,
            config=SimpleNamespace(retries=dict(ecr.RETRIES)), endpoint_url=ENDPOINT,
            events=SimpleNamespace(register_first=lambda *args, **kwargs: None))
        self.error = error

    def _raise(self, **params):
        raise self.error

    describe_images = batch_get_image = put_image = describe_repositories = _raise


def client_error(operation='DescribeImages', *, status=400, code='X', message='m', metadata=True, error=True):
    response = {}
    if metadata is True:
        response['ResponseMetadata'] = {'HTTPStatusCode': status}
    elif metadata is not None:
        response['ResponseMetadata'] = metadata
    if error is True:
        response['Error'] = {'Code': code, **({} if message is None else {'Message': message})}
    elif error is not None:
        response['Error'] = error
    return botocore.exceptions.ClientError(response, operation)


class IllegibleClientErrorTests(unittest.TestCase):
    def outcome(self, error, method='describe_tag'):
        transport = ecr.Boto3EcrTransport(MinimalClient(error), region=REGION)
        arguments = {name: args for name, args, _, _ in OPERATIONS}[method]
        return getattr(transport, method)(*arguments)

    def test_t07_legible_values_are_transported_as_they_are(self):
        for label, error, expected in (
                ('message absent', client_error(message=None), (400, 'X', '')),
                ('status 0 and empty code', client_error(status=0, code=''), (0, '', 'm')),
                ('a status without a row', client_error(status=302, code=''), (302, '', 'm'))):
            with self.subTest(case=label):
                with self.assertRaises(StorageError) as caught:
                    self.outcome(error)
                self.assertEqual((caught.exception.status, caught.exception.code, caught.exception.message), expected)
                self.assertIs(caught.exception.__cause__, error)

    def test_t07_illegible_structures_are_the_shared_transport_defect(self):
        self.assertIs(ecr.TransportDefect, s3.TransportDefect)
        def mutated(key, value):
            # botocore's constructor reads both dictionaries, so the illegible value is set afterwards.
            error = client_error()
            if key is None:
                error.response = value
            else:
                error.response[key] = value
            return error
        cases = {
            'status is bool': client_error(status=True), 'status is text': client_error(status='400'),
            'status absent': client_error(metadata={}), 'metadata not a dict': mutated('ResponseMetadata', 'x'),
            'metadata absent': client_error(metadata=None), 'error absent': client_error(error=None),
            'error not a dict': mutated('Error', 'x'), 'code not text': client_error(code=5),
            'code None': client_error(code=None),
            'message None': botocore.exceptions.ClientError(
                {'ResponseMetadata': {'HTTPStatusCode': 400}, 'Error': {'Code': 'X', 'Message': None}}, 'DescribeImages'),
            'message not text': botocore.exceptions.ClientError(
                {'ResponseMetadata': {'HTTPStatusCode': 400}, 'Error': {'Code': 'X', 'Message': 5}}, 'DescribeImages'),
            'response not a dict': mutated(None, 'not a dict'),
        }
        for label, error in cases.items():
            with self.subTest(case=label):
                with self.assertRaises(s3.TransportDefect) as caught:
                    self.outcome(error)
                self.assertIs(caught.exception.__cause__, error)

    def test_t07_a_client_error_of_another_operation_propagates_untranslated(self):
        for method, _, _, operation in OPERATIONS:
            other = 'PutImage' if operation != 'PutImage' else 'DescribeImages'
            error = client_error(other)
            with self.subTest(method=method):
                with self.assertRaises(botocore.exceptions.ClientError) as caught:
                    self.outcome(error, method)
                self.assertIs(caught.exception, error)

    def test_reentrant_call_is_a_defect(self):
        transport = None

        class Reentrant(MinimalClient):
            def describe_images(self, **params):
                return transport.describe_tag(ACCOUNT, REPO, 'stable')
        transport = ecr.Boto3EcrTransport(Reentrant(None), region=REGION)
        with self.assertRaises(s3.TransportDefect):
            transport.describe_tag(ACCOUNT, REPO, 'stable')


# --------------------------------------------------------------------------------------
# The adapter over the real driver (Stubber): the two layers agree
# --------------------------------------------------------------------------------------

class AdapterOverDriverTests(EcrOfflineCase):
    def test_read_write_and_check_through_the_driver(self):
        client = self.client()
        registry = EcrImageRegistry((RegistryDestination(
            Environment.DEV, ACCOUNT, REGION, image_base_repositories(('go1-26',)), self.transport(client)),))
        digest = 'sha256:' + hashlib.sha256(MANIFEST.encode()).hexdigest()
        arn = f'arn:aws:ecr:{REGION}:{ACCOUNT}:repository/{REPO}'
        with Stubber(client) as stub:
            stub.add_client_error('describe_images', service_error_code='ImageNotFoundException',
                                  http_status_code=400)
            stub.add_response('batch_get_image', {'images': [{
                'registryId': ACCOUNT, 'repositoryName': REPO, 'imageId': {'imageDigest': digest},
                'imageManifestMediaType': OCI_INDEX, 'imageManifest': MANIFEST}], 'failures': []},
                {'registryId': ACCOUNT, 'repositoryName': REPO, 'imageIds': [{'imageDigest': digest}],
                 'acceptedMediaTypes': list(ACCEPTED_MEDIA_TYPES)})
            stub.add_response('put_image', {}, {
                'registryId': ACCOUNT, 'repositoryName': REPO, 'imageManifest': MANIFEST,
                'imageManifestMediaType': OCI_INDEX, 'imageTag': 'stable', 'imageDigest': digest})
            stub.add_response('describe_images', {'imageDetails': [{
                'registryId': ACCOUNT, 'repositoryName': REPO, 'imageDigest': digest, 'imageTags': ['stable']}]},
                {'registryId': ACCOUNT, 'repositoryName': REPO, 'imageIds': [{'imageTag': 'stable'}]})
            stub.add_response('describe_repositories', {'repositories': [{
                'registryId': ACCOUNT, 'repositoryName': REPO, 'repositoryArn': arn,
                'imageTagMutability': 'IMMUTABLE_WITH_EXCLUSION',
                'imageTagMutabilityExclusionFilters': [{'filterType': 'WILDCARD', 'filter': 'stable'}]}]},
                {'registryId': ACCOUNT, 'repositoryNames': [REPO]})
            stub.add_response('describe_images', {},
                              {'registryId': ACCOUNT, 'repositoryName': REPO, 'imageIds': [{'imageTag': 'stable'}]})
            dev = Environment.DEV
            self.assertEqual(registry.read_stable(dev, 'go1-26'), StableObservation(dev, 'go1-26', None))
            self.assertIsNone(registry.write_stable(dev, candidate('go1-26', digest)))
            self.assertEqual(registry.read_stable(dev, 'go1-26').digest, digest)
            self.assertEqual(registry.check_destination(dev, ('go1-26',)), RepositoryCheck(dev, True, ()))
            with self.assertRaises(Indeterminate):  # an empty 200 answer is not absence (V3)
                registry.read_stable(dev, 'go1-26')
            stub.assert_no_pending_responses()


class AdapterOverDriverBodyTests(EcrOfflineCase):
    """F1 through the adapter: the port sees the same class as before the correction in the
    three reads, Indeterminate with put_sent=True in PutImage, and passed None in the check."""

    DIGEST_OF_MANIFEST = 'sha256:' + hashlib.sha256(MANIFEST.encode()).hexdigest()

    def registry(self, *responses):
        client = self.client()
        responder = Responder(client, *responses)
        registry = EcrImageRegistry((RegistryDestination(
            Environment.DEV, ACCOUNT, REGION, image_base_repositories(('go1-26',)), self.transport(client)),))
        return registry, responder

    def fetched(self):
        return canned(200, json.dumps({'images': [{
            'registryId': ACCOUNT, 'repositoryName': REPO, 'imageId': {'imageDigest': self.DIGEST_OF_MANIFEST},
            'imageManifestMediaType': OCI_INDEX, 'imageManifest': MANIFEST}], 'failures': []}).encode(), JSON_HEADERS)

    def echo(self):
        return canned(200, json.dumps({'image': {'registryId': ACCOUNT, 'repositoryName': REPO, 'imageId': {
            'imageDigest': self.DIGEST_OF_MANIFEST, 'imageTag': 'stable'}}}).encode(), JSON_HEADERS)

    def assert_refused(self, error, operation, body, reason, *, put_sent=None):
        message = str(error)
        self.assertIn(f'response lost: {refused(operation, body, reason)}', message)
        self.assertNotIn('upstream', message)
        if put_sent is True:
            self.assertTrue(message.endswith('; put_sent=True; the write may have occurred'), message)
        elif put_sent is False:
            self.assertTrue(message.endswith('; put_sent=False'), message)
        self.assertIsInstance(error.__cause__, ResponseLost)

    def test_f1_read_stable_is_indeterminate_as_before(self):
        for label, body, reason in not_objects('describe_tag'):
            with self.subTest(body=label):
                registry, responder = self.registry(canned(200, body, JSON_HEADERS))
                with self.assertRaises(Indeterminate) as caught:
                    registry.read_stable(Environment.DEV, 'go1-26')
                self.assert_refused(caught.exception, 'DescribeImages', body, reason)
                self.assertEqual(responder.sent, 1)
        registry, responder = self.registry(canned(200, b'{}', JSON_HEADERS))
        with self.assertRaises(Indeterminate) as caught:  # the class the same body had before: V3
            registry.read_stable(Environment.DEV, 'go1-26')
        self.assertIn('V3', str(caught.exception))

    def test_f1_write_stable_batch_get_image_is_indeterminate_without_put_image(self):
        image = candidate('go1-26', self.DIGEST_OF_MANIFEST)
        for label, body, reason in not_objects('get_manifest'):
            with self.subTest(body=label):
                registry, responder = self.registry(canned(200, body, JSON_HEADERS))
                with self.assertRaises(Indeterminate) as caught:
                    registry.write_stable(Environment.DEV, image)
                self.assert_refused(caught.exception, 'BatchGetImage', body, reason, put_sent=False)
                self.assertEqual(responder.sent, 1)  # §8: no PutImage
        registry, responder = self.registry(canned(200, b'{}', JSON_HEADERS))
        with self.assertRaises(Indeterminate) as caught:  # the class the same body had before: W1
            registry.write_stable(Environment.DEV, image)
        self.assertIn('W1', str(caught.exception))
        self.assertEqual(responder.sent, 1)

    def test_f1_write_stable_put_image_is_indeterminate_and_the_write_may_have_occurred(self):
        image = candidate('go1-26', self.DIGEST_OF_MANIFEST)
        for label, body, reason in not_objects('put_image'):
            with self.subTest(body=label):
                registry, responder = self.registry(self.fetched(), canned(200, body, JSON_HEADERS))
                with self.assertRaises(Indeterminate) as caught:
                    registry.write_stable(Environment.DEV, image)
                self.assert_refused(caught.exception, 'PutImage', body, reason, put_sent=True)
                self.assertEqual(responder.sent, 2)
        for label, answer in (('valid JSON object without echo (§6.5)', canned(200, b'{}', JSON_HEADERS)),
                              ('JSON object with the echo (control)', self.echo())):
            with self.subTest(body=label):
                registry, responder = self.registry(self.fetched(), answer)
                self.assertIsNone(registry.write_stable(Environment.DEV, image))  # only a read-back confirms
                self.assertEqual(responder.sent, 2)

    def test_f1_check_destination_does_not_conclude_as_before(self):
        for label, body, reason in not_objects('describe_repository'):
            with self.subTest(body=label):
                registry, responder = self.registry(canned(200, body, JSON_HEADERS))
                check = registry.check_destination(Environment.DEV, ('go1-26',))
                self.assertIsNone(check.passed)
                self.assertEqual(len(check.findings), 1)
                self.assertIn(refused('DescribeRepositories', body, reason), check.findings[0])
                self.assertNotIn('upstream', check.findings[0])
                self.assertEqual(responder.sent, 1)
        registry, responder = self.registry(canned(200, b'{}', JSON_HEADERS))
        check = registry.check_destination(Environment.DEV, ('go1-26',))  # the class it had before: D2
        self.assertIsNone(check.passed)
        self.assertIn('D2', check.findings[0])

    def conformant(self):
        """The answer of each operation that the adapter accepts in full, as in the F1-R01 reproduction."""
        digest = self.DIGEST_OF_MANIFEST
        return {
            'DescribeImages': {'imageDetails': [{'registryId': ACCOUNT, 'repositoryName': REPO, 'imageDigest': digest,
                                                 'imageTags': ['stable'], 'imageStatus': 'ACTIVE'}]},
            'BatchGetImage': {'images': [{'registryId': ACCOUNT, 'repositoryName': REPO,
                                          'imageId': {'imageDigest': digest}, 'imageManifestMediaType': OCI_INDEX,
                                          'imageManifest': MANIFEST}], 'failures': []},
            'PutImage': {'image': {'registryId': ACCOUNT, 'repositoryName': REPO,
                                   'imageId': {'imageDigest': digest, 'imageTag': 'stable'}}},
            'DescribeRepositories': {'repositories': [{
                'registryId': ACCOUNT, 'repositoryName': REPO,
                'repositoryArn': f'arn:aws:ecr:{REGION}:{ACCOUNT}:repository/{REPO}',
                'imageTagMutability': 'IMMUTABLE_WITH_EXCLUSION',
                'imageTagMutabilityExclusionFilters': [{'filterType': 'WILDCARD', 'filter': 'stable'}]}]},
        }

    def test_f1_r01_a_token_reaches_the_port_as_an_answer_that_cannot_be_interpreted(self):
        dev, image = Environment.DEV, candidate('go1-26', self.DIGEST_OF_MANIFEST)
        answers = self.conformant()
        for token in CONSTANTS:
            cases = [(position, {operation: with_value(answer, token, nested=nested)
                                 for operation, answer in answers.items()}) for position, nested in POSITIONS]
            cases.append(('alone in an object', dict.fromkeys(answers, ('{"unused":%s}' % token).encode())))
            for position, body in cases:
                with self.subTest(token=token, position=position, operation='DescribeImages'):
                    registry, responder = self.registry(canned(200, body['DescribeImages'], JSON_HEADERS))
                    with self.assertRaises(Indeterminate) as caught:
                        registry.read_stable(dev, 'go1-26')
                    self.assert_refused(caught.exception, 'DescribeImages', body['DescribeImages'], CONSTANT_REASON)
                    self.assertEqual(responder.sent, 1)
                with self.subTest(token=token, position=position, operation='BatchGetImage'):
                    registry, responder = self.registry(canned(200, body['BatchGetImage'], JSON_HEADERS))
                    with self.assertRaises(Indeterminate) as caught:
                        registry.write_stable(dev, image)
                    self.assert_refused(caught.exception, 'BatchGetImage', body['BatchGetImage'], CONSTANT_REASON,
                                        put_sent=False)
                    self.assertEqual(responder.sent, 1)  # §8: no PutImage
                with self.subTest(token=token, position=position, operation='PutImage'):
                    registry, responder = self.registry(self.fetched(), canned(200, body['PutImage'], JSON_HEADERS))
                    with self.assertRaises(Indeterminate) as caught:
                        registry.write_stable(dev, image)
                    self.assert_refused(caught.exception, 'PutImage', body['PutImage'], CONSTANT_REASON, put_sent=True)
                    self.assertEqual(responder.sent, 2)
                with self.subTest(token=token, position=position, operation='DescribeRepositories'):
                    registry, responder = self.registry(canned(200, body['DescribeRepositories'], JSON_HEADERS))
                    check = registry.check_destination(dev, ('go1-26',))
                    self.assertIsNone(check.passed)
                    self.assertEqual(len(check.findings), 1)
                    self.assertIn(refused('DescribeRepositories', body['DescribeRepositories'], CONSTANT_REASON),
                                  check.findings[0])
                    self.assertEqual(responder.sent, 1)

    def test_f1_r01_valid_lookalikes_reach_the_port_as_today(self):
        dev, image = Environment.DEV, candidate('go1-26', self.DIGEST_OF_MANIFEST)
        answers = self.conformant()
        for label, value in LOOKALIKES:
            for position, nested in POSITIONS:
                body = {operation: with_value(answer, value, nested=nested) for operation, answer in answers.items()}
                with self.subTest(value=label, position=position):
                    registry, responder = self.registry(canned(200, body['DescribeImages'], JSON_HEADERS))
                    self.assertEqual(registry.read_stable(dev, 'go1-26'),
                                     StableObservation(dev, 'go1-26', self.DIGEST_OF_MANIFEST))
                    registry, responder = self.registry(canned(200, body['BatchGetImage'], JSON_HEADERS), self.echo())
                    self.assertIsNone(registry.write_stable(dev, image))
                    self.assertEqual(responder.sent, 2)
                    registry, responder = self.registry(self.fetched(), canned(200, body['PutImage'], JSON_HEADERS))
                    self.assertIsNone(registry.write_stable(dev, image))
                    self.assertEqual(responder.sent, 2)
                    registry, responder = self.registry(canned(200, body['DescribeRepositories'], JSON_HEADERS))
                    self.assertEqual(registry.check_destination(dev, ('go1-26',)), RepositoryCheck(dev, True, ()))


if __name__ == '__main__':
    unittest.main()
