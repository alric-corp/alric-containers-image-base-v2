"""The CL-09 §4.4 session, the refused variables, the endpoints and the two layers of the guard."""

import os
import types
import unittest
from unittest import mock

import botocore.awsrequest
import botocore.exceptions

from tools.aws_dev_inventory import session as s
from tools.aws_dev_inventory.phases import ALLOWED
from tools.aws_dev_inventory.tests.world import CREDENTIALS, Sandbox, World

STS_XML = (b'<GetCallerIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><GetCallerIdentityResult>'
           b'<Arn>arn:aws:iam::712107929769:user/o</Arn><UserId>AIDAX</UserId><Account>712107929769</Account>'
           b'</GetCallerIdentityResult><ResponseMetadata><RequestId>r</RequestId></ResponseMetadata>'
           b'</GetCallerIdentityResponse>')


class _Raw:
    def __init__(self, body):
        self.body = body

    def stream(self, **_):
        yield self.body


class EnvironmentTests(unittest.TestCase):

    def test_the_three_kinds_of_variable_are_refused_by_name(self):
        environ = {'AWS_ENDPOINT_URL': 'x', 'AWS_ENDPOINT_URL_STS': 'x', 'AWS_ENDPOINT_URL_S3': 'x',
                   'AWS_USE_FIPS_ENDPOINT': 'false', 'AWS_USE_DUALSTACK_ENDPOINT': 'false',
                   'AWS_PROFILE': 'p', 'AWS_REGION': 'us-east-1', 'HOME': '/h'}
        self.assertEqual(s.refused_environment(environ),
                         ['AWS_ENDPOINT_URL', 'AWS_ENDPOINT_URL_S3', 'AWS_ENDPOINT_URL_STS',
                          'AWS_USE_DUALSTACK_ENDPOINT', 'AWS_USE_FIPS_ENDPOINT'])
        self.assertEqual(s.refused_environment({'AWS_PROFILE': 'p'}), [])


class SessionTests(unittest.TestCase):

    def setUp(self):
        self.sandbox = Sandbox(self)

    def test_the_recipe_is_set_on_the_botocore_session(self):
        core = s.botocore_session(self.sandbox.files())
        for name, value in s.SESSION_VARIABLES.items():
            self.assertEqual(core.get_config_variable(name), value)
        config = core.get_default_client_config()
        self.assertEqual(config.retries, {'mode': 'standard', 'total_max_attempts': 1})
        self.assertEqual((config.connect_timeout, config.read_timeout), (10, 30))

    def test_every_client_resolves_its_regional_endpoint_even_with_a_configured_endpoint(self):
        with mock.patch.dict(os.environ, {'AWS_ENDPOINT_URL_STS': 'https://elsewhere.example',
                                          'AWS_ENDPOINT_URL': 'https://elsewhere.example',
                                          'AWS_STS_REGIONAL_ENDPOINTS': 'legacy', 'AWS_MAX_ATTEMPTS': '9'}):
            guard = s.Guard(set())
            clients = s.Clients(s.open_session(guard, credentials=CREDENTIALS, files=self.sandbox.files()), guard)
            for key, (_, region, endpoint, _) in s.CLIENTS.items():
                client = clients.get(key)
                self.assertEqual(client.meta.endpoint_url, endpoint, key)
                self.assertEqual(client.meta.region_name, 'aws-global' if key == 'iam' else region, key)
                self.assertEqual(client.meta.config.retries['total_max_attempts'], 1, key)

    def test_a_named_profile_comes_only_from_the_given_files(self):
        config, _ = self.sandbox.files()
        config.write_text('[profile owner]\naws_access_key_id = AKIDFROMFILE\naws_secret_access_key = x\n')
        session = s.open_session(s.Guard(set()), profile='owner', files=self.sandbox.files())
        self.assertEqual(session.get_credentials().access_key, 'AKIDFROMFILE')
        with self.assertRaises(botocore.exceptions.ProfileNotFound):
            s.open_session(s.Guard(set()), profile='missing', files=self.sandbox.files())
        with self.assertRaises(ValueError):
            s.open_session(s.Guard(set()), files=self.sandbox.files())

    def test_a_client_with_another_endpoint_is_refused_before_any_call(self):
        guard = s.Guard(set())
        clients = s.Clients(s.open_session(guard, credentials=CREDENTIALS, files=self.sandbox.files()), guard)
        with mock.patch.dict(s.CLIENTS, {'sts': ('sts', 'us-east-1', 'https://sts.amazonaws.com', lambda h: True)}):
            with self.assertRaises(s.EnvironmentRefused):
                clients.get('sts')


class GuardTests(unittest.TestCase):

    def setUp(self):
        self.sandbox = Sandbox(self)

    def test_an_operation_outside_the_closed_list_is_refused_with_zero_sends(self):
        world = World()
        clients, guard = self.sandbox.clients(ALLOWED['role'], world)
        with self.assertRaises(s.GuardRefusal):
            clients.get('s3').put_object(Bucket='b', Key='k', Body=b'x')
        with self.assertRaises(s.GuardRefusal):
            clients.get('iam').delete_role(RoleName='x')
        self.assertEqual(world.calls, [])
        self.assertEqual(guard.sends, [])
        self.assertEqual(clients.get('sts').get_caller_identity()['Account'], world.account)
        self.assertEqual(len(world.calls), 1)

    def test_the_closed_lists_are_reads_only(self):
        for phase, allowed in ALLOWED.items():
            for _, operation in allowed:
                self.assertTrue(operation.startswith(('Get', 'List', 'Describe', 'Head')), (phase, operation))

    def test_before_send_counts_each_send_and_refuses_another_host(self):
        guard = s.Guard({('sts', 'GetCallerIdentity')})
        clients = s.Clients(s.open_session(guard, credentials=CREDENTIALS, files=self.sandbox.files()), guard)
        client = clients.get('sts')
        hosts = []

        def network(request, **_):
            hosts.append(request.url)
            return botocore.awsrequest.AWSResponse(request.url, 200, {}, _Raw(STS_XML))
        client.meta.events.register('before-send.sts', network)
        self.assertEqual(client.get_caller_identity()['Account'], '712107929769')
        self.assertEqual(guard.sends, [('sts', 'GetCallerIdentity')])
        self.assertEqual(len(hosts), 1)
        handler = guard.before_send_for('sts', s.CLIENTS['sts'][3])
        with self.assertRaises(s.GuardRefusal):
            handler(event_name='before-send.sts.GetCallerIdentity',
                    request=types.SimpleNamespace(url='https://sts.amazonaws.com/'))
        with self.assertRaises(s.GuardRefusal):
            handler(event_name='before-send.sts.AssumeRole', request=types.SimpleNamespace(url='https://sts.us-east-1.amazonaws.com/'))
        self.assertEqual(len(guard.sends), 1)

    def test_s3_host_rules_accept_only_the_region_and_one_bucket_label(self):
        rule = s.CLIENTS['s3'][3]
        self.assertTrue(rule('s3.us-east-1.amazonaws.com'))
        self.assertTrue(rule('my-bucket.s3.us-east-1.amazonaws.com'))
        self.assertFalse(rule('my-bucket.s3.us-east-2.amazonaws.com'))
        self.assertFalse(rule('a.b.s3.us-east-1.amazonaws.com'))
        self.assertFalse(rule('s3.amazonaws.com'))
        self.assertTrue(s.CLIENTS['s3-us-east-2'][3]('b.s3.us-east-2.amazonaws.com'))
        self.assertTrue(s.CLIENTS['s3control'][3]('712107929769.s3-control.us-east-1.amazonaws.com'))
        self.assertFalse(s.CLIENTS['s3control'][3]('111122223333.s3-control.us-east-1.amazonaws.com'))


if __name__ == '__main__':
    unittest.main()
