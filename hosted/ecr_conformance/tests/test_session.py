"""Step 2: the session of CL-09 §4.4 in the harness, and the job's web identity profile, offline.

The internal ``AssumeRoleWithWebIdentity`` of the credential provider is answered from ``before-send`` on
the botocore session, so its URL, its attempts and its Config are the real ones; no request leaves.
"""
import io
import os
import pathlib
import socket
import tempfile
import unittest
from unittest import mock

import botocore.config
import botocore.endpoint
import botocore.exceptions
import botocore.session

from hosted.ecr_conformance import run_conformance as rc
from hosted.ecr_conformance.tests import support

TOKEN = 'eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJyZXBvIn0.c2lnbmF0dXJl'
HOSTILE = {'AWS_MAX_ATTEMPTS': '9', 'AWS_RETRY_MODE': 'adaptive', 'AWS_STS_REGIONAL_ENDPOINTS': 'legacy',
           'AWS_REGION': 'eu-west-1', 'AWS_DEFAULT_REGION': 'eu-west-1', 'AWS_ACCESS_KEY_ID': 'AKIAENVIRONMENT00000',
           'AWS_SECRET_ACCESS_KEY': 'environment', 'AWS_ROLE_ARN': 'arn:aws:iam::111122223333:role/other',
           'AWS_WEB_IDENTITY_TOKEN_FILE': '/nonexistent/token'}
ASSUMED = (f'<AssumeRoleWithWebIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">'
           f'<AssumeRoleWithWebIdentityResult><Credentials><AccessKeyId>ASIAEXAMPLE</AccessKeyId>'
           f'<SecretAccessKey>session-secret</SecretAccessKey><SessionToken>session-token</SessionToken>'
           f'<Expiration>2099-01-01T00:00:00Z</Expiration></Credentials><AssumedRoleUser>'
           f'<AssumedRoleId>AROAEXAMPLE:{support.SESSION}</AssumedRoleId><Arn>{support.CALLER_ARN}</Arn>'
           f'</AssumedRoleUser></AssumeRoleWithWebIdentityResult></AssumeRoleWithWebIdentityResponse>').encode()


class Answers:
    service = 'sts'

    def __init__(self, *answers):
        self.answers, self.sends = list(answers), []

    def __call__(self, request, **kwargs):
        body = request.body.decode() if isinstance(request.body, bytes) else str(request.body)
        self.sends.append((request.url, body.split('&', 1)[0], 'Authorization' in request.headers))
        status, data = self.answers.pop(0)
        return support.aws_response(status, data, 'text/xml')


class SessionCase(unittest.TestCase):
    """No network; the environment is HOSTILE; the AWS files are the test's own."""

    def setUp(self):
        attempts = self.attempts = []

        def banned(*args, **kwargs):
            attempts.append(args[:1])
            raise AssertionError('network')
        self.directory = tempfile.mkdtemp(prefix='ki10-session-')
        self.addCleanup(lambda: __import__('shutil').rmtree(self.directory, ignore_errors=True))
        self.token = pathlib.Path(self.directory, 'oidc-token')
        self.token.write_text(TOKEN)
        environment = dict(HOSTILE, AWS_CONFIG_FILE=os.path.join(self.directory, 'config'),
                           AWS_SHARED_CREDENTIALS_FILE=os.path.join(self.directory, 'no-credentials'),
                           AWS_EC2_METADATA_DISABLED='true', BOTO_CONFIG=os.path.join(self.directory, 'no-boto'))
        for patcher in (mock.patch.dict(os.environ, environment, clear=True),
                        mock.patch.object(botocore.endpoint.Endpoint, '_send', banned),
                        mock.patch.object(socket.socket, 'connect', banned),
                        mock.patch.object(socket, 'create_connection', banned)):
            patcher.start()
            self.addCleanup(patcher.stop)
        self.addCleanup(lambda: self.assertEqual(self.attempts, []))

    def profile(self, **changes):
        values = {'role_arn': support.ROLE_ARN, 'web_identity_token_file': str(self.token),
                  'role_session_name': support.SESSION, 'region': support.REGION}
        values.update(changes)
        lines = ['[profile factory-v2-dev-operator]'] + [f'{key} = {value}' for key, value in values.items()
                                                         if value is not None]
        pathlib.Path(self.directory, 'config').write_text('\n'.join(lines) + '\n')

    def open(self, answers):
        core = botocore.session.Session()
        core.register('before-send.sts', answers)
        return rc.open_session(support.config(), core), core


class RecipeTests(SessionCase):
    def test_the_session_is_pinned_before_any_client(self):
        self.profile()
        session, core = self.open(Answers())
        pinned = {'region': 'us-east-1', 'sts_regional_endpoints': 'regional', 'retry_mode': 'standard',
                  'max_attempts': 1, 'ignore_configured_endpoint_urls': True, 'use_fips_endpoint': False,
                  'use_dualstack_endpoint': False}
        self.assertEqual(rc.session_variables(support.REGION), pinned)
        for name, value in pinned.items():
            self.assertEqual(core.get_config_variable(name), value, name)
        default = core.get_default_client_config()
        self.assertEqual((default.connect_timeout, default.read_timeout, default.retries, default.region_name),
                         (10, 30, {'total_max_attempts': 1, 'mode': 'standard'}, 'us-east-1'))
        self.assertEqual(default.ignore_configured_endpoint_urls, True)
        self.assertEqual((default.use_fips_endpoint, default.use_dualstack_endpoint), (False, False))
        resolver = core.get_component('credential_provider')
        names = [provider.METHOD for provider in resolver.providers]
        for name in rc.NOT_THE_PROFILE:
            self.assertNotIn(name, names)

    def test_the_internal_web_identity_call_is_regional_and_sent_once(self):
        self.profile()
        answers = Answers((500, b'<ErrorResponse><Error><Code>InternalFailure</Code><Message>x</Message></Error>'
                                b'</ErrorResponse>'))
        session, _ = self.open(answers)
        sts = session.client('sts', region_name=support.REGION, config=rc.client_config(support.REGION))
        with self.assertRaises((botocore.exceptions.ClientError, botocore.exceptions.BotoCoreError)):
            sts.get_caller_identity()
        self.assertEqual(answers.sends, [('https://sts.us-east-1.amazonaws.com/',
                                          'Action=AssumeRoleWithWebIdentity', False)])

    def test_the_profile_provides_the_identity_and_the_environment_is_ignored(self):
        self.profile()
        identity = (f'<GetCallerIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">'
                    f'<GetCallerIdentityResult><Arn>{support.CALLER_ARN}</Arn><UserId>u</UserId>'
                    f'<Account>{support.ACCOUNT}</Account></GetCallerIdentityResult></GetCallerIdentityResponse>')
        answers = Answers((200, ASSUMED), (200, identity.encode()))
        session, _ = self.open(answers)
        sts = session.client('sts', region_name=support.REGION, config=rc.client_config(support.REGION))
        self.assertEqual(rc.client_problems(sts, 'sts', support.REGION), [])
        self.assertEqual(sts.get_caller_identity()['Arn'], support.CALLER_ARN)
        self.assertEqual([send[:2] for send in answers.sends],
                         [('https://sts.us-east-1.amazonaws.com/', 'Action=AssumeRoleWithWebIdentity'),
                          ('https://sts.us-east-1.amazonaws.com/', 'Action=GetCallerIdentity')])
        self.assertEqual([send[2] for send in answers.sends], [False, True])
        self.assertEqual(session.get_credentials().access_key, 'ASIAEXAMPLE')


class ProfileTests(SessionCase):
    def refused(self, **changes):
        self.profile(**changes)
        with self.assertRaises(rc.ProfileRefused) as caught:
            self.open(Answers())
        return str(caught.exception)

    def test_a_local_principal_or_another_source_is_refused(self):
        for key, value in (('source_profile', 'base'), ('credential_source', 'Environment'),
                           ('aws_access_key_id', 'AKIAEXAMPLE'), ('credential_process', '/bin/true'),
                           ('sso_session', 'x'), ('duration_seconds', '3600')):
            with self.subTest(key=key):
                message = self.refused(**{key: value})
                self.assertIn(key, message)
                self.assertNotIn(value, message)

    def test_each_key_must_be_present_and_configured(self):
        for key in ('role_arn', 'web_identity_token_file', 'role_session_name', 'region'):
            with self.subTest(missing=key):
                self.refused(**{key: None})
        for key, value in (('role_arn', 'arn:aws:iam::111122223333:role/other'),
                           ('role_session_name', 'kiro-ki10-20261104'), ('region', 'us-east-2')):
            with self.subTest(key=key):
                message = self.refused(**{key: value})
                self.assertNotIn(value, message)

    def test_a_missing_profile_is_refused(self):
        pathlib.Path(self.directory, 'config').write_text('[profile other]\nregion = us-east-1\n')
        with self.assertRaises(rc.ProfileRefused):
            self.open(Answers())

    def test_a_refused_profile_is_a_usage_exit_without_any_send(self):
        self.profile(source_profile='base')
        out = tempfile.mkdtemp(prefix='ki10-out-')
        self.addCleanup(os.rmdir, out)
        stdout = io.StringIO()
        code = rc.main(support.argv(**{'--out': os.path.join(out, 'report')}), environ={}, stdout=stdout,
                       now=support.Clock().now, git=support.FakeGit())
        self.assertEqual(code, rc.EXIT_USAGE, stdout.getvalue())
        self.assertIn('source_profile', stdout.getvalue())
        self.assertFalse(os.path.exists(os.path.join(out, 'report')))


class ClientCheckTests(SessionCase):
    def test_signing_region_is_checked_even_with_the_expected_explicit_endpoint(self):
        self.profile()
        session, _ = self.open(Answers())
        for service in ('sts', 'ecr'):
            with self.subTest(service=service):
                expected = rc.sts_endpoint(support.REGION) if service == 'sts' else rc.ecr_endpoint(support.REGION)
                client = session.client(service, region_name='us-west-2', endpoint_url=expected,
                                        config=rc.client_config('us-west-2'))
                self.assertEqual(rc.client_problems(client, service, support.REGION),
                                 ['client region differs from --region'])
                control = session.client(service, region_name=support.REGION,
                                         config=rc.client_config(support.REGION))
                self.assertEqual(rc.client_problems(control, service, support.REGION), [])

    def test_a_client_off_the_pins_is_named(self):
        self.profile()
        session, _ = self.open(Answers())
        cases = {
            'endpoint': dict(endpoint_url='https://sts.attacker.example'),
            'region': dict(region_name='us-east-2'),
        }
        for case, kwargs in cases.items():
            with self.subTest(case=case):
                client = session.client('sts', config=rc.client_config(support.REGION), **kwargs)
                self.assertTrue(rc.client_problems(client, 'sts', support.REGION))
        retried = session.client('sts', region_name=support.REGION, config=botocore.config.Config(
            retries={'total_max_attempts': 3, 'mode': 'standard'}, connect_timeout=10, read_timeout=30))
        self.assertIn('client retries are not one attempt in standard mode',
                      rc.client_problems(retried, 'sts', support.REGION))
        slow = session.client('sts', region_name=support.REGION, config=botocore.config.Config(
            retries=dict(rc.RETRIES), connect_timeout=60, read_timeout=60))
        self.assertIn('client timeouts are not 10 s and 30 s', rc.client_problems(slow, 'sts', support.REGION))


if __name__ == '__main__':
    unittest.main()
