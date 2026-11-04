"""CL-09 §4.4 and §5.1: the pinned session and the identity preflight, offline.

Hermetic: every AWS variable is cleared, the configuration file is the test's own (example
keys of the AWS documentation, a fictitious web identity token), the credentials file is
``os.devnull`` and the real send is replaced by one that fails the test. Answers are
programmed on ``before-send`` registered on the botocore session, so they also reach the
internal STS client of the credential provider, which the ``Stubber`` cannot (CL-09 §11).
The envelope of a GetCallerIdentity answer is checked as the owner read it on 2026-11-04;
the bodies here are the reviewer's reproductions and their borders. This proves the SDK's
behaviour on the pinned version, not the real STS, IAM, trust or which bodies STS sends.
"""
import io
import os
import tempfile
import unittest
from unittest import mock

import botocore.awsrequest
import botocore.config
import botocore.credentials
import botocore.exceptions
import botocore.parsers
import botocore.session
import botocore.stub
import urllib3

from distroless_factory.adapters.s3_receipts import ResponseLost, StorageError
from distroless_factory.drivers import s3, s3_configuration, sts
from distroless_factory.drivers.s3 import TransportDefect

REGION = 'us-east-1'
ENDPOINT = 'https://sts.us-east-1.amazonaws.com'
ACCESS_KEY = 'AKIAIOSFODNN7EXAMPLE'
SECRET_KEY = 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY'
ROLE = 'arn:aws:iam::712107929769:role/itau-github-repo-factory-distroless-v2'
ARN = 'arn:aws:sts::712107929769:assumed-role/itau-github-repo-factory-distroless-v2/github-r200-a1'
_NS = 'https://sts.amazonaws.com/doc/2011-06-15/'
IDENTITY = (f'<GetCallerIdentityResponse xmlns="{_NS}"><GetCallerIdentityResult><Arn>{ARN}</Arn>'
            f'<UserId>AROAEXAMPLE:github-r200-a1</UserId><Account>712107929769</Account></GetCallerIdentityResult>'
            f'<ResponseMetadata><RequestId>r</RequestId></ResponseMetadata></GetCallerIdentityResponse>').encode()
CREDENTIALS = ('<Credentials><AccessKeyId>ASIAEXAMPLE</AccessKeyId><SecretAccessKey>session-secret</SecretAccessKey>'
               '<SessionToken>session-token</SessionToken><Expiration>2099-01-01T00:00:00Z</Expiration></Credentials>'
               f'<AssumedRoleUser><AssumedRoleId>AROAEXAMPLE:github-r200-a1</AssumedRoleId><Arn>{ARN}</Arn>'
               '</AssumedRoleUser>')
ASSUME = f'<AssumeRoleResponse xmlns="{_NS}"><AssumeRoleResult>{CREDENTIALS}</AssumeRoleResult></AssumeRoleResponse>'
WEB = (f'<AssumeRoleWithWebIdentityResponse xmlns="{_NS}"><AssumeRoleWithWebIdentityResult>{CREDENTIALS}'
       f'</AssumeRoleWithWebIdentityResult></AssumeRoleWithWebIdentityResponse>')


def error_body(code, message='synthetic'):
    return (f'<ErrorResponse xmlns="{_NS}"><Error><Type>Sender</Type><Code>{code}</Code>'
            f'<Message>{message}</Message></Error><RequestId>r</RequestId></ErrorResponse>').encode()


def canned(status, body):
    raw = urllib3.response.HTTPResponse(body=io.BytesIO(body), headers={}, status=status, preload_content=False)
    return botocore.awsrequest.AWSResponse(url='https://example/', status_code=status, headers={}, raw=raw)


RESULT = (f'<GetCallerIdentityResult><Arn>{ARN}</Arn><UserId>AROAEXAMPLE:github-r200-a1</UserId>'
          f'<Account>712107929769</Account></GetCallerIdentityResult>')
OTHER_NAMESPACE_RESULT = (f'<x:GetCallerIdentityResult xmlns:x="urn:wrong"><Arn>{ARN}</Arn>'
                          f'<UserId>AROAEXAMPLE:github-r200-a1</UserId><Account>712107929769</Account>'
                          f'</x:GetCallerIdentityResult>')
# The same result with an identity of another account, which the preflight judges a MISMATCH.
DIVERGENT_RESULT = RESULT.replace('712107929769', '999988887777')


def foreign(result, namespace='urn:unexpected'):
    """``result`` with its element, and so its members, in ``namespace`` ('' is no namespace)."""
    return result.replace('<GetCallerIdentityResult>', f'<GetCallerIdentityResult xmlns="{namespace}">', 1)


def wrapped(results):
    return f'<GetCallerIdentityResponse xmlns="{_NS}">{results}</GetCallerIdentityResponse>'.encode()


# 200 bodies of GetCallerIdentity that do not interpret (owner readings of 2026-11-04: the
# result is absent, or the root is not GetCallerIdentityResponse without a namespace or in the
# STS one), with the reason the driver gives. The first two are the reviewer's (question 8).
UNINTERPRETABLE_IDENTITIES = {
    'another root without a result': (b'<Foo/>', 'root of the body is not'),
    'the root without a result': (b'<GetCallerIdentityResponse/>', '0 GetCallerIdentityResult'),
    'the root in the STS namespace without a result':
        (f'<GetCallerIdentityResponse xmlns="{_NS}"><ResponseMetadata><RequestId>r</RequestId>'
         f'</ResponseMetadata></GetCallerIdentityResponse>'.encode(), '0 GetCallerIdentityResult'),
    'an ErrorResponse with status 200': (error_body('Throttling'), 'root of the body is not'),
    'an HTML page with status 200': (b'<html><body>gateway</body></html>', 'root of the body is not'),
    'another root with a result inside': (f'<Foo xmlns="{_NS}">{RESULT}</Foo>'.encode(), 'root of the body is not'),
    'another root without a namespace and a result inside': (f'<Foo>{RESULT}</Foo>'.encode(),
                                                             'root of the body is not'),
    'the same name in another namespace with a result':
        (f'<GetCallerIdentityResponse xmlns="urn:wrong">{RESULT}</GetCallerIdentityResponse>'.encode(),
         'root of the body is not'),
    'the result in another namespace than its root':
        (f'<GetCallerIdentityResponse xmlns="{_NS}">{OTHER_NAMESPACE_RESULT}</GetCallerIdentityResponse>'.encode(),
         '0 GetCallerIdentityResult'),
    'two results': (f'<GetCallerIdentityResponse xmlns="{_NS}">{RESULT}{RESULT}</GetCallerIdentityResponse>'.encode(),
                    '2 GetCallerIdentityResult'),
    # CO07-D-F03 (owner decision of 2026-11-04): more than one GetCallerIdentityResult by local
    # name, in any namespace and in any order, is ambiguous, since botocore parses the first. The
    # first two are the reviewer's (probe_sts_binding); the next two, its mixed namespaces.
    'another namespace with the configured identity before the STS result':
        (wrapped(foreign(RESULT) + DIVERGENT_RESULT), '1 GetCallerIdentityResult elements outside'),
    'the STS result before another namespace with the configured identity':
        (wrapped(DIVERGENT_RESULT + foreign(RESULT)), '1 GetCallerIdentityResult elements outside'),
    'the STS result with the configured identity before another namespace':
        (wrapped(RESULT + foreign(DIVERGENT_RESULT)), '1 GetCallerIdentityResult elements outside'),
    'another namespace before the STS result with the configured identity':
        (wrapped(foreign(DIVERGENT_RESULT) + RESULT), '1 GetCallerIdentityResult elements outside'),
    'a prefixed result in another namespace after the STS result':
        (wrapped(DIVERGENT_RESULT + OTHER_NAMESPACE_RESULT), '1 GetCallerIdentityResult elements outside'),
    'a result without a namespace beside the STS result':
        (wrapped(foreign(RESULT, '') + DIVERGENT_RESULT), '1 GetCallerIdentityResult elements outside'),
    'an STS result beside the result of a root without a namespace':
        (f'<GetCallerIdentityResponse>{DIVERGENT_RESULT}{foreign(RESULT, _NS)}</GetCallerIdentityResponse>'.encode(),
         '1 GetCallerIdentityResult elements outside'),
    'two other namespaces beside the STS result':
        (wrapped(foreign(RESULT) + DIVERGENT_RESULT + foreign(RESULT, 'urn:another')),
         '2 GetCallerIdentityResult elements outside'),
    # botocore's pattern does not drop a namespace with a line break, so it would parse the STS
    # result here; the rule counts the child all the same, by the text after the last brace.
    'a namespace with a line break beside the STS result':
        (wrapped(foreign(RESULT, 'urn:a&#10;b') + DIVERGENT_RESULT), '1 GetCallerIdentityResult elements outside'),
    'two results in the same other namespace':
        (wrapped(foreign(RESULT) + foreign(DIVERGENT_RESULT)), '0 GetCallerIdentityResult'),
}
# 200 bodies with the documented envelope: the members reach judge_identity unvalidated (§5.2).
INTERPRETABLE_IDENTITIES = {
    'the STS namespace, as in the examples': IDENTITY,
    'no namespace': f'<GetCallerIdentityResponse>{RESULT}</GetCallerIdentityResponse>'.encode(),
    'the STS namespace by a prefix':
        (f'<sts:GetCallerIdentityResponse xmlns:sts="{_NS}"><sts:GetCallerIdentityResult><sts:Arn>{ARN}</sts:Arn>'
         f'<sts:UserId>AROAEXAMPLE:github-r200-a1</sts:UserId><sts:Account>712107929769</sts:Account>'
         f'</sts:GetCallerIdentityResult></sts:GetCallerIdentityResponse>').encode(),
}


# Hostile settings that would redirect, retry or reshape STS without the pinning of §4.4.
HOSTILE_ENVIRONMENT = {
    'AWS_ENDPOINT_URL_STS': 'https://sts.attacker.example', 'AWS_ENDPOINT_URL': 'https://attacker.example',
    'AWS_STS_REGIONAL_ENDPOINTS': 'legacy', 'AWS_MAX_ATTEMPTS': '9', 'AWS_RETRY_MODE': 'adaptive',
    'AWS_USE_FIPS_ENDPOINT': 'true', 'AWS_USE_DUALSTACK_ENDPOINT': 'true', 'AWS_REGION': 'eu-west-1',
    'AWS_DEFAULT_REGION': 'eu-west-1', 'AWS_ACCESS_KEY_ID': 'AKIAENVIRONMENTKEY00', 'AWS_SECRET_ACCESS_KEY': 'env',
}
HOSTILE_PROFILE = ('region = eu-west-1\nsts_regional_endpoints = legacy\nmax_attempts = 7\nretry_mode = adaptive\n'
                   'endpoint_url = https://attacker.example\nuse_fips_endpoint = true\nuse_dualstack_endpoint = true\n')


def _no_network(*args, **kwargs):
    raise AssertionError('a test opened the network')


class Responder:
    """A before-send handler on the botocore session: answers in order and records each send."""

    def __init__(self, *answers):
        self.answers = list(answers)
        self.sends = []

    def __call__(self, request, **kwargs):
        headers = dict(request.headers)
        authorization = headers.get('Authorization', b'')
        self.sends.append((kwargs['event_name'].rpartition('.')[2], request.url,
                           authorization.decode() if isinstance(authorization, bytes) else authorization))
        answer = self.answers.pop(0)
        if isinstance(answer, BaseException):
            raise answer
        status, body = answer if isinstance(answer, tuple) else (200, answer)
        return canned(status, body.encode() if isinstance(body, str) else body)


class HermeticTestCase(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        token = os.path.join(self.directory.name, 'oidc-token')
        with open(token, 'w', encoding='utf-8') as handle:
            handle.write('fictitious-web-identity-token')
        self.config = os.path.join(self.directory.name, 'config')
        with open(self.config, 'w', encoding='utf-8') as handle:
            handle.write(f'[profile static]\naws_access_key_id = {ACCESS_KEY}\naws_secret_access_key = {SECRET_KEY}\n'
                         f'[profile static-hostile]\naws_access_key_id = {ACCESS_KEY}\n'
                         f'aws_secret_access_key = {SECRET_KEY}\n{HOSTILE_PROFILE}'
                         f'[profile assume]\nrole_arn = {ROLE}\nsource_profile = static\n{HOSTILE_PROFILE}'
                         f'[profile web]\nrole_arn = {ROLE}\nweb_identity_token_file = {token}\n'
                         f'role_session_name = github-r200-a1\n{HOSTILE_PROFILE}'
                         f'[profile empty]\nregion = us-east-1\n')
        patcher = mock.patch.dict(os.environ, {'AWS_CONFIG_FILE': self.config,
                                               'AWS_SHARED_CREDENTIALS_FILE': os.devnull}, clear=True)
        patcher.start()
        self.addCleanup(patcher.stop)
        network = mock.patch('botocore.httpsession.URLLib3Session.send', _no_network)
        network.start()
        self.addCleanup(network.stop)

    def hostile(self):
        os.environ.update(HOSTILE_ENVIRONMENT)

    def session(self, profile='static', responder=None):
        session = sts.open_session(profile, REGION)
        if responder is not None:
            session._session.register('before-send.sts', responder)
        return session

    def recording_clients(self):
        created = []
        original = botocore.session.Session.create_client

        def recording(this, *args, **kwargs):
            client = original(this, *args, **kwargs)
            created.append(client)
            return client
        patcher = mock.patch.object(botocore.session.Session, 'create_client', recording)
        patcher.start()
        self.addCleanup(patcher.stop)
        return created

    def assert_pinned(self, client):
        config = client.meta.config
        self.assertEqual(client.meta.endpoint_url, ENDPOINT)
        self.assertEqual(client.meta.region_name, REGION)
        self.assertEqual(config.retries, {'mode': 'standard', 'total_max_attempts': 1})
        self.assertEqual((config.connect_timeout, config.read_timeout), (10, 30))


class SessionPinningTests(HermeticTestCase):
    def test_the_session_variables_and_default_config_of_section_4_4(self):
        core = self.session()._session
        for name, value in sts.session_variables(REGION).items():
            with self.subTest(variable=name):
                self.assertEqual(core.get_config_variable(name), value)
        default = core.get_default_client_config()
        self.assertEqual((default.region_name, default.connect_timeout, default.read_timeout, default.retries),
                         (REGION, 10, 30, {'mode': 'standard', 'total_max_attempts': 1}))
        self.assertEqual((default.ignore_configured_endpoint_urls, default.use_fips_endpoint,
                          default.use_dualstack_endpoint), (True, False, False))

    def test_the_variables_win_over_a_hostile_environment_and_profile(self):
        self.hostile()
        core = self.session('static-hostile')._session
        self.assertEqual(core.get_config_variable('region'), REGION)
        self.assertEqual(core.get_config_variable('sts_regional_endpoints'), 'regional')
        self.assertEqual(core.get_config_variable('max_attempts'), 1)

    def test_credentials_are_not_resolved_by_the_construction(self):
        responder = Responder()
        self.session('assume', responder)
        self.assertEqual(responder.sends, [])

    def test_a_missing_profile_is_profile_not_configured(self):
        with self.assertRaises(sts.ProfileNotConfigured) as caught:
            sts.open_session('not-there', REGION)
        self.assertIsInstance(caught.exception.__cause__, botocore.exceptions.ProfileNotFound)

    def test_default_and_malformed_arguments_are_refused(self):
        for profile, region in (('default', REGION), ('DEFAULT', REGION), ('', REGION), (None, REGION),
                                ('static', 'us-east'), ('static', None)):
            with self.subTest(profile=profile, region=region), self.assertRaises(ValueError):
                sts.open_session(profile, region)

    def test_only_the_profiles_providers_remain_in_the_chain(self):
        core = self.session()._session
        methods = [provider.METHOD for provider in core.get_component('credential_provider').providers]
        for name in ('container-role', 'iam-role', 'ec2-credentials-file', 'boto-config', 'env'):
            self.assertNotIn(name, methods)
        for name in ('assume-role', 'assume-role-with-web-identity', 'shared-credentials-file', 'config-file'):
            self.assertIn(name, methods)
        # Counterproof: botocore's own chain for the same session still has them.
        default = [provider.METHOD for provider in botocore.credentials.create_credential_resolver(core).providers]
        self.assertIn('iam-role', default)
        self.assertIn('container-role', default)

    def test_a_profile_without_credentials_never_asks_the_instance_or_the_container(self):
        os.environ['AWS_CONTAINER_CREDENTIALS_FULL_URI'] = 'http://169.254.170.2/creds'
        responder = Responder()
        with self.assertRaises(botocore.exceptions.NoCredentialsError):
            sts.caller_identity(self.session('empty', responder), REGION)
        self.assertEqual(responder.sends, [])


class PreflightClientTests(HermeticTestCase):
    def test_one_get_caller_identity_on_the_regional_endpoint(self):
        self.hostile()
        created = self.recording_clients()
        responder = Responder(IDENTITY)
        answer = sts.caller_identity(self.session('static-hostile', responder), REGION)
        self.assertEqual((answer['Account'], answer['Arn'], answer['UserId']),
                         ('712107929769', ARN, 'AROAEXAMPLE:github-r200-a1'))
        self.assertEqual([(operation, url) for operation, url, _ in responder.sends],
                         [('GetCallerIdentity', ENDPOINT + '/')])
        self.assertIn(f'Credential={ACCESS_KEY}/', responder.sends[0][2])   # the profile, never the environment
        self.assertEqual(len(created), 1)
        self.assert_pinned(created[0])

    def test_the_answer_is_returned_unvalidated(self):
        body = IDENTITY.replace(b'<Account>712107929769</Account>', b'')
        answer = sts.caller_identity(self.session(responder=Responder(body)), REGION)
        self.assertNotIn('Account', answer)

    def test_another_resolved_endpoint_is_refused_without_a_send(self):
        responder = Responder(IDENTITY)
        session = self.session(responder=responder)
        real = session.client
        session.client = lambda *args, **kwargs: real(*args, endpoint_url='https://sts.amazonaws.com', **kwargs)
        with self.assertRaisesRegex(TransportDefect, 'STS client rejected: endpoint'):
            sts.caller_identity(session, REGION)
        self.assertEqual(responder.sends, [])

    def test_a_client_with_other_retries_or_timeouts_is_refused_without_a_send(self):
        # The before-send hook sees only the URL; the client check is what refuses these.
        for config, problem in ((botocore.config.Config(retries={'mode': 'standard', 'total_max_attempts': 3}),
                                 'retries'),
                                (botocore.config.Config(connect_timeout=60, read_timeout=60), 'timeouts')):
            with self.subTest(problem=problem):
                responder = Responder(IDENTITY)
                session = self.session(responder=responder)
                real = session.client
                session.client = lambda *args, _config=config, **kwargs: real(
                    *args, **dict(kwargs, config=kwargs['config'].merge(_config)))
                with self.assertRaisesRegex(TransportDefect, f'STS client rejected: .*{problem}'):
                    sts.caller_identity(session, REGION)
                self.assertEqual(responder.sends, [])

    def test_a_send_to_another_url_or_a_second_send_is_refused(self):
        responder = Responder(IDENTITY)
        session = self.session(responder=responder)

        def elsewhere(request, **kwargs):
            request.url = 'https://sts.amazonaws.com/'
        session._session.register('before-sign.sts', elsewhere)
        with self.assertRaises(TransportDefect):
            sts.caller_identity(session, REGION)
        self.assertEqual(responder.sends, [])
        hooks = sts._OneSend(ENDPOINT + '/')
        request = mock.Mock(url=ENDPOINT + '/')
        hooks.before_send(request, event_name='before-send.sts.GetCallerIdentity')
        with self.assertRaises(TransportDefect):
            hooks.before_send(request, event_name='before-send.sts.GetCallerIdentity')
        with self.assertRaises(TransportDefect):
            sts._OneSend(ENDPOINT + '/').before_send(request, event_name='before-send.sts.AssumeRole')

    def test_a_retry_is_vetoed(self):
        responder = Responder((500, error_body('InternalFailure')), IDENTITY)
        session = self.session(responder=responder)
        session._session.register('needs-retry.sts', lambda **kwargs: 0)
        with self.assertRaises(StorageError) as caught:
            sts.caller_identity(session, REGION)
        self.assertEqual(caught.exception.status, 500)
        self.assertEqual(len(responder.sends), 1)

    def test_the_request_has_no_parameter(self):
        session = self.session()
        real = session.client
        stubs = []

        def stubbed(*args, **kwargs):
            client = real(*args, **kwargs)
            stub = botocore.stub.Stubber(client)
            stub.add_response('get_caller_identity', {'Account': '712107929769', 'Arn': ARN, 'UserId': 'AROA:x'}, {})
            stub.activate()
            stubs.append(stub)
            return client
        session.client = stubbed
        self.assertEqual(sts.caller_identity(session, REGION)['Arn'], ARN)
        stubs[0].assert_no_pending_responses()

    def test_client_error_of_get_caller_identity_becomes_storage_error(self):
        for status, code in ((403, 'ExpiredToken'), (403, 'InvalidClientTokenId'), (400, 'Throttling'),
                             (500, 'InternalFailure')):
            with self.subTest(code=code):
                responder = Responder((status, error_body(code, 'no')))
                with self.assertRaises(StorageError) as caught:
                    sts.caller_identity(self.session(responder=responder), REGION)
                self.assertEqual((caught.exception.status, caught.exception.code, caught.exception.message),
                                 (status, code, 'no'))
                self.assertEqual(len(responder.sends), 1)

    def test_failures_after_the_send_become_response_lost_and_before_it_propagate(self):
        after = (botocore.exceptions.ReadTimeoutError(endpoint_url=ENDPOINT),
                 botocore.exceptions.ConnectionClosedError(endpoint_url=ENDPOINT),
                 urllib3.exceptions.ProtocolError('reset'))
        for error in after:
            with self.subTest(after=type(error).__name__):
                with self.assertRaises(ResponseLost) as caught:
                    sts.caller_identity(self.session(responder=Responder(error)), REGION)
                self.assertIs(caught.exception.__cause__, error)
        for error in (botocore.exceptions.EndpointConnectionError(endpoint_url=ENDPOINT),
                      botocore.exceptions.ConnectTimeoutError(endpoint_url=ENDPOINT)):
            with self.subTest(before=type(error).__name__):
                session = self.session(responder=Responder(IDENTITY))
                session._session.register('before-sign.sts', mock.Mock(side_effect=error))
                with self.assertRaises(type(error)):
                    sts.caller_identity(session, REGION)

    def test_a_malformed_body_becomes_response_lost_after_the_parse_marker(self):
        with self.assertRaises(ResponseLost):
            sts.caller_identity(self.session(responder=Responder(b'<GetCallerIdentityResponse><Get')), REGION)
        for error in (AttributeError('x'), TypeError('x'), ValueError('x')):
            with self.subTest(after_marker=type(error).__name__):
                session = self.session(responder=Responder(IDENTITY))
                session._session.register('before-parse.sts', mock.Mock(side_effect=error))
                with self.assertRaises(ResponseLost) as caught:
                    sts.caller_identity(session, REGION)
                self.assertIs(caught.exception.__cause__, error)
            with self.subTest(before_marker=type(error).__name__):
                session = self.session(responder=Responder(IDENTITY))
                session._session.register('before-sign.sts', mock.Mock(side_effect=error))
                with self.assertRaises(type(error)):
                    sts.caller_identity(session, REGION)

    def test_other_exceptions_propagate(self):
        for error in (botocore.exceptions.NoCredentialsError(), KeyError('x'), RuntimeError('x')):
            with self.subTest(error=type(error).__name__):
                session = self.session(responder=Responder(IDENTITY))
                session._session.register('before-sign.sts', mock.Mock(side_effect=error))
                with self.assertRaises(type(error)) as caught:
                    sts.caller_identity(session, REGION)
                self.assertIs(caught.exception, error)

    def test_only_a_boto3_session_and_a_valid_region(self):
        with self.assertRaises(TypeError):
            sts.caller_identity(object(), REGION)
        with self.assertRaises(ValueError):
            sts.caller_identity(self.session(), 'mars')


class CredentialProviderTests(HermeticTestCase):
    """The internal STS client of the provider follows the pinned session (V-17, V-20)."""

    def run_profile(self, profile, *answers):
        self.hostile()
        created = self.recording_clients()
        responder = Responder(*answers)
        try:
            return sts.caller_identity(self.session(profile, responder), REGION), responder, created
        except Exception as error:   # noqa: BLE001 -- the test inspects what propagated
            return error, responder, created

    def test_assume_role_profile_sends_assume_role_then_get_caller_identity(self):
        answer, responder, created = self.run_profile('assume', ASSUME, IDENTITY)
        self.assertEqual(answer['Arn'], ARN)
        self.assertEqual([(operation, url) for operation, url, _ in responder.sends],
                         [('AssumeRole', ENDPOINT + '/'), ('GetCallerIdentity', ENDPOINT + '/')])
        self.assertIn(f'Credential={ACCESS_KEY}/', responder.sends[0][2])
        self.assertIn('Credential=ASIAEXAMPLE/', responder.sends[1][2])
        self.assertEqual(len(created), 2)
        for client in created:
            self.assert_pinned(client)

    def test_assume_role_throttling_propagates_without_a_second_attempt(self):
        error, responder, _ = self.run_profile('assume', (400, error_body('Throttling')), ASSUME, IDENTITY)
        self.assertIsInstance(error, botocore.exceptions.ClientError)
        self.assertEqual((error.operation_name, error.response['Error']['Code']), ('AssumeRole', 'Throttling'))
        self.assertEqual([operation for operation, _, _ in responder.sends], ['AssumeRole'])

    def test_web_identity_profile_sends_the_provider_call_then_get_caller_identity(self):
        answer, responder, created = self.run_profile('web', WEB, IDENTITY)
        self.assertEqual(answer['Arn'], ARN)
        self.assertEqual([(operation, url) for operation, url, _ in responder.sends],
                         [('AssumeRoleWithWebIdentity', ENDPOINT + '/'), ('GetCallerIdentity', ENDPOINT + '/')])
        self.assertEqual(responder.sends[0][2], '')                    # the provider call is unsigned
        self.assertIn('Credential=ASIAEXAMPLE/', responder.sends[1][2])
        for client in created:
            self.assert_pinned(client)

    def test_web_identity_provider_errors_propagate_as_their_own_operation(self):
        for code in ('Throttling', 'AccessDenied', 'InvalidIdentityToken'):
            with self.subTest(code=code):
                error, responder, _ = self.run_profile('web', (400, error_body(code)), WEB, IDENTITY)
                self.assertIsInstance(error, botocore.exceptions.ClientError)
                self.assertEqual(error.operation_name, 'AssumeRoleWithWebIdentity')
                self.assertNotIsInstance(error, StorageError)
                self.assertEqual([operation for operation, _, _ in responder.sends], ['AssumeRoleWithWebIdentity'])


def chain(error):
    """``error`` and every exception it was raised from or during."""
    found = []
    while error is not None and error not in found:
        found.append(error)
        error = error.__cause__ or error.__context__
    return found


class EnvelopeTests(HermeticTestCase):
    """Owner readings of 2026-11-04 (CO07-D-F01, question 8, and the extension to the root): a 200
    of GetCallerIdentity interprets only as GetCallerIdentityResponse, without a namespace or in
    the STS one, with exactly one GetCallerIdentityResult in the namespace of the root and, by the
    owner decision on CO07-D-F03, no other child of that local name in any namespace."""

    def test_a_200_without_the_documented_envelope_does_not_interpret(self):
        for case, (body, reason) in UNINTERPRETABLE_IDENTITIES.items():
            with self.subTest(case=case):
                responder = Responder(body)
                with self.assertRaises(ResponseLost) as caught:
                    sts.caller_identity(self.session(responder=responder), REGION)
                message = str(caught.exception)
                self.assertIn('caller_identity: GetCallerIdentity: an answer that does not interpret', message)
                self.assertIn(reason, message)
                self.assertNotIn(ARN, message)                         # the body is never echoed
                self.assertIsInstance(caught.exception.__cause__, sts._Uninterpretable)
                self.assertFalse(any(isinstance(item, KeyError) for item in chain(caught.exception)))
                self.assertEqual(len(responder.sends), 1)

    def test_the_documented_envelope_interprets_and_returns_the_members_unvalidated(self):
        for case, body in INTERPRETABLE_IDENTITIES.items():
            with self.subTest(case=case):
                answer = sts.caller_identity(self.session(responder=Responder(body)), REGION)
                self.assertEqual((answer['Account'], answer['Arn'], answer['UserId']),
                                 ('712107929769', ARN, 'AROAEXAMPLE:github-r200-a1'))

    def test_the_identity_returned_is_the_one_of_the_accepted_result(self):
        # Another identity where botocore 1.43.114 does not look for the result (a child of another
        # local name, a result below a child of the root) leaves the answer to the accepted result:
        # a botocore that took the result from elsewhere would fail here, not slip a MISMATCH by.
        divergent_members = DIVERGENT_RESULT.removeprefix('<GetCallerIdentityResult>').removesuffix(
            '</GetCallerIdentityResult>')
        bodies = {
            'a child of another local name, in another namespace, after it':
                wrapped(RESULT + f'<x:Other xmlns:x="urn:unexpected">{divergent_members}</x:Other>'),
            'a child of another local name before it': wrapped(f'<Other>{divergent_members}</Other>' + RESULT),
            'a result below another child, before it': wrapped(f'<Wrapper>{DIVERGENT_RESULT}</Wrapper>' + RESULT),
            'a result below another child, after it': wrapped(RESULT + f'<Wrapper>{DIVERGENT_RESULT}</Wrapper>'),
        }
        for case, body in bodies.items():
            with self.subTest(case=case):
                self.assertIsNone(sts.envelope_problem({'status_code': 200, 'body': body}))
                answer = sts.caller_identity(self.session(responder=Responder(body)), REGION)
                self.assertEqual((answer['Account'], answer['Arn']), ('712107929769', ARN))

    def test_a_result_without_its_members_still_reaches_the_judge(self):
        # Not this driver's to refuse: the three members are judged by judge_identity (§5.2).
        body = f'<GetCallerIdentityResponse xmlns="{_NS}"><GetCallerIdentityResult/></GetCallerIdentityResponse>'
        answer = sts.caller_identity(self.session(responder=Responder(body)), REGION)
        self.assertFalse({'Account', 'Arn', 'UserId'} & set(answer))

    def test_an_empty_or_non_xml_200_stays_with_botocore_and_an_error_status_with_its_table(self):
        for body in (b'', b'not xml', b'<GetCallerIdentityResponse><Get'):
            with self.subTest(body=body):
                with self.assertRaises(ResponseLost) as caught:
                    sts.caller_identity(self.session(responder=Responder(body)), REGION)
                self.assertIsInstance(caught.exception.__cause__, botocore.parsers.ResponseParserError)
        with self.assertRaises(StorageError) as caught:
            sts.caller_identity(self.session(responder=Responder((403, error_body('AccessDenied')))), REGION)
        self.assertEqual((caught.exception.status, caught.exception.code), (403, 'AccessDenied'))

    def test_the_envelope_rule_of_the_hook(self):
        self.assertEqual(sts.IDENTITY_ROOTS,
                         frozenset({'GetCallerIdentityResponse', f'{{{_NS}}}GetCallerIdentityResponse'}))
        self.assertIsNone(sts.envelope_problem({'status_code': 200, 'body': IDENTITY}))
        self.assertIsNone(sts.envelope_problem({'status_code': 301, 'body': b'<Foo/>'}))   # botocore's error branch
        self.assertIsNotNone(sts.envelope_problem({'status_code': 300, 'body': b'<Foo/>'}))
        self.assertIsNone(sts.envelope_problem({'status_code': 200, 'body': b''}))         # botocore refuses it
        self.assertIsNotNone(sts.envelope_problem({'status_code': '200', 'body': IDENTITY}))
        self.assertIsNotNone(sts.envelope_problem(None))


class TranslationTests(unittest.TestCase):
    def test_the_response_lost_set_is_the_cl11_set(self):
        self.assertEqual(sts.RESPONSE_LOST, s3._RESPONSE_LOST)

    def test_the_translation_matches_the_bucket_driver(self):
        responses = (
            {'ResponseMetadata': {'HTTPStatusCode': 403}, 'Error': {'Code': 'ExpiredToken', 'Message': 'm'}},
            {'ResponseMetadata': {'HTTPStatusCode': 400}, 'Error': {'Code': ''}},
            {'Error': {'Code': 'X'}}, {'ResponseMetadata': {'HTTPStatusCode': 403}},
            {'ResponseMetadata': {'HTTPStatusCode': False}, 'Error': {'Code': 'X'}},
            {'ResponseMetadata': {'HTTPStatusCode': 403}, 'Error': {'Code': 3}},
            {'ResponseMetadata': {'HTTPStatusCode': 403}, 'Error': {'Code': 'X', 'Message': None}},
        )
        for response in responses:
            with self.subTest(response=response):
                ours = sts.storage_error('GetCallerIdentity', botocore.exceptions.ClientError(response, 'GetCallerIdentity'))
                theirs = s3_configuration.storage_error('GetBucketPolicy',
                                                        botocore.exceptions.ClientError(response, 'GetBucketPolicy'))
                self.assertIs(type(ours), type(theirs))
                if isinstance(ours, StorageError):
                    self.assertEqual((ours.status, ours.code, ours.message),
                                     (theirs.status, theirs.code, theirs.message))
        other = botocore.exceptions.ClientError(responses[0], 'AssumeRoleWithWebIdentity')
        self.assertIs(sts.storage_error('GetCallerIdentity', other), other)


if __name__ == '__main__':
    unittest.main()
