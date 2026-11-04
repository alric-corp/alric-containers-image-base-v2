"""CL-09 §6.3 and §4.3: the bucket configuration driver over an exclusive client, offline.

The client comes from ``new_s3_client`` of CL-11 and the four one-send mechanisms are the
``S3CallGuard`` of ``drivers/s3.py``, installed for GetBucketVersioning and GetBucketPolicy.
Answers are canned on ``before-send`` (the parser, the retry machinery and the redirector run
for real) or programmed with the ``Stubber`` for the parameters (CL-11 §8.2 rule 4).
Nothing here proves the real bucket, IAM or the real redirect (CL-09 §11.4).
"""
import json
import unittest

import botocore.exceptions
import botocore.stub
import urllib3.exceptions

from distroless_factory.adapters.s3_receipts import ResponseLost, StorageError
from distroless_factory.drivers import s3, s3_configuration
from distroless_factory.drivers.s3 import TransportDefect, client_config, new_s3_client
from distroless_factory.drivers.s3_configuration import S3BucketConfiguration, storage_error
from tests.unit.drivers.aws_offline import (
    OWNER, REGION, CannedResponder, CountingSends, OfflineTestCase, error_xml,
    inject_before_sign,
)

BUCKET = '712107929769-distroless-v2-records-dev'
HOST = f'https://{BUCKET}.s3.{REGION}.amazonaws.com/'
_NS = 'http://s3.amazonaws.com/doc/2006-03-01/'
POLICY = json.dumps({'Version': '2012-10-17', 'Statement': [{'Sid': 'DenyInsecureTransport', 'Effect': 'Deny'}]})


def versioning_xml(status=None):
    inner = '' if status is None else f'<Status>{status}</Status>'
    return f'<?xml version="1.0" encoding="UTF-8"?><VersioningConfiguration xmlns="{_NS}">{inner}' \
           f'</VersioningConfiguration>'.encode()


class Recorder:
    """A passive before-send observer registered after the guard: what was let out."""

    def __init__(self):
        self.requests = []

    def __call__(self, request, **kwargs):
        self.requests.append((kwargs['event_name'], request.url, dict(request.headers)))
        return None


class Base(OfflineTestCase):
    def setUp(self):
        super().setUp()
        self.fresh()

    def fresh(self):
        # A new client and driver under the same hermetic patches; setUp is never re-entered,
        # because the offline harness keeps only its last send patch to stop.
        self.s3client = self.client()
        self.driver = S3BucketConfiguration(self.s3client, BUCKET, OWNER, REGION)

    def canned(self):
        recorder = Recorder()
        self.s3client.meta.events.register('before-send.s3', recorder)
        responder = CannedResponder().register(self.s3client)
        return recorder, responder


class ConstructorTests(OfflineTestCase):
    def test_accepts_the_exclusive_client_of_new_s3_client(self):
        client = self.client()
        self.assertEqual(client.meta.endpoint_url, f'https://s3.{REGION}.amazonaws.com')
        S3BucketConfiguration(client, BUCKET, OWNER, REGION)

    def test_refuses_a_client_of_another_region_or_endpoint_without_any_request(self):
        session = self.session()
        other_region = new_s3_client(session, 'eu-west-1')
        other_endpoint = session.client('s3', region_name=REGION, endpoint_url='https://s3.example.com',
                                        config=client_config(REGION))
        default_config = session.client('s3', region_name=REGION)
        for name, client in (('region', other_region), ('endpoint', other_endpoint), ('config', default_config)):
            counter = CountingSends().register(client)
            with self.subTest(client=name), self.assertRaises(ValueError):
                S3BucketConfiguration(client, BUCKET, OWNER, REGION)
            self.assertEqual(counter.count, 0)

    def test_refuses_bad_bucket_owner_region_and_non_client(self):
        client = self.client()
        for kwargs in ({'bucket': 'Bad_Bucket'}, {'expected_owner': '7121'}, {'region': 'mars-1'}):
            values = {'bucket': BUCKET, 'expected_owner': OWNER, 'region': REGION, **kwargs}
            with self.subTest(**kwargs), self.assertRaises(ValueError):
                S3BucketConfiguration(client, values['bucket'], values['expected_owner'], values['region'])
        with self.assertRaises(TypeError):
            S3BucketConfiguration(object(), BUCKET, OWNER, REGION)

    def test_the_guard_is_the_cl11_piece_with_the_two_operations(self):
        driver = S3BucketConfiguration(self.client(), BUCKET, OWNER, REGION)
        self.assertIsInstance(driver._guard, s3.S3CallGuard)
        self.assertEqual(driver._guard._allowed, frozenset({'GetBucketVersioning', 'GetBucketPolicy'}))
        self.assertEqual(s3_configuration.OPERATIONS, frozenset({'GetBucketVersioning', 'GetBucketPolicy'}))

    def test_the_response_lost_set_is_the_cl11_set(self):
        self.assertEqual(s3_configuration.RESPONSE_LOST, s3._RESPONSE_LOST)


class ParameterTests(Base):
    def test_both_calls_send_bucket_and_expected_bucket_owner_only(self):
        expected = {'Bucket': BUCKET, 'ExpectedBucketOwner': OWNER}
        with botocore.stub.Stubber(self.s3client) as stub:
            stub.add_response('get_bucket_versioning', {'Status': 'Enabled'}, expected)
            stub.add_response('get_bucket_policy', {'Policy': POLICY}, expected)
            self.assertEqual(self.driver.versioning_status(), 'Enabled')
            self.assertEqual(self.driver.policy_document(), POLICY)
            stub.assert_no_pending_responses()

    def test_members_are_returned_as_they_are_and_absence_is_none(self):
        with botocore.stub.Stubber(self.s3client) as stub:
            stub.add_response('get_bucket_versioning', {})
            stub.add_response('get_bucket_versioning', {'Status': 'Suspended', 'MFADelete': 'Disabled'})
            stub.add_response('get_bucket_policy', {})
            self.assertIsNone(self.driver.versioning_status())
            self.assertEqual(self.driver.versioning_status(), 'Suspended')
            self.assertIsNone(self.driver.policy_document())


class WireTests(Base):
    def test_one_send_each_to_the_expected_host_with_the_owner_header(self):
        recorder, responder = self.canned()
        responder.respond(200, versioning_xml('Enabled')).respond(200, POLICY.encode())
        self.assertEqual(self.driver.versioning_status(), 'Enabled')
        self.assertEqual(self.driver.policy_document(), POLICY)
        self.assertEqual(responder.sent, 2)
        self.assertEqual([(name, url.split('?')[0]) for name, url, _ in recorder.requests],
                         [('before-send.s3.GetBucketVersioning', HOST), ('before-send.s3.GetBucketPolicy', HOST)])
        for _, _, headers in recorder.requests:
            owner = headers['x-amz-expected-bucket-owner']
            self.assertEqual(owner.decode() if isinstance(owner, bytes) else owner, OWNER)

    def test_versioning_never_enabled_has_no_status(self):
        _, responder = self.canned()
        responder.respond(200, versioning_xml())
        self.assertIsNone(self.driver.versioning_status())

    def test_client_error_of_the_operation_becomes_storage_error(self):
        for status, code in ((403, 'AccessDenied'), (404, 'NoSuchBucketPolicy'), (405, 'MethodNotAllowed'),
                             (503, 'SlowDown'), (500, 'InternalError')):
            for read in ('versioning_status', 'policy_document'):
                with self.subTest(status=status, read=read):
                    self.fresh()
                    _, responder = self.canned()
                    responder.respond(status, error_xml(code, 'synthetic'))
                    with self.assertRaises(StorageError) as caught:
                        getattr(self.driver, read)()
                    self.assertEqual((caught.exception.status, caught.exception.code, caught.exception.message),
                                     (status, code, 'synthetic'))
                    self.assertEqual(responder.sent, 1)

    def test_301_is_not_followed(self):
        _, responder = self.canned()
        responder.respond(301, error_xml('PermanentRedirect'), {'x-amz-bucket-region': 'eu-west-1'})
        with self.assertRaises(StorageError) as caught:
            self.driver.versioning_status()
        self.assertEqual(caught.exception.status, 301)
        self.assertEqual(responder.sent, 1)

    def test_a_retry_asked_by_another_handler_is_vetoed(self):
        _, responder = self.canned()
        self.s3client.meta.events.register('needs-retry.s3', lambda **kwargs: 0)
        responder.respond(503, error_xml('SlowDown')).respond(200, versioning_xml('Enabled'))
        with self.assertRaises(StorageError):
            self.driver.versioning_status()
        self.assertEqual(responder.sent, 1)

    def test_another_operation_on_the_exclusive_client_is_refused_without_a_send(self):
        _, responder = self.canned()
        with self.assertRaises(TransportDefect):
            self.s3client.get_object(Bucket=BUCKET, Key='v2/x', ExpectedBucketOwner=OWNER)
        with self.assertRaises(TransportDefect):
            self.driver._invoke('versioning_status', 'GetObject', self.s3client.get_bucket_versioning)
        self.assertEqual(responder.sent, 0)

    def test_another_host_is_refused_without_a_send(self):
        _, responder = self.canned()

        def elsewhere(request, **kwargs):
            request.url = request.url.replace(f'{BUCKET}.s3.', f'{BUCKET}.s3-external-1.')
        self.s3client.meta.events.register('before-sign.s3', elsewhere)
        with self.assertRaises(TransportDefect):
            self.driver.policy_document()
        self.assertEqual(responder.sent, 0)

    def test_a_second_send_of_the_call_is_refused(self):
        recorder, responder = self.canned()
        guard = self.driver._guard
        with guard.call('versioning_status', 'GetBucketVersioning'):
            pass
        responder.respond(200, versioning_xml('Enabled'))
        self.driver.versioning_status()
        with guard.call('versioning_status', 'GetBucketVersioning') as scope:
            scope._record.sent = True     # as if this call had already sent once
            with self.assertRaises(TransportDefect):
                self.s3client.get_bucket_versioning(Bucket=BUCKET, ExpectedBucketOwner=OWNER)
        self.assertEqual(responder.sent, 1)

    def test_transport_failures_after_the_send_become_response_lost(self):
        for error in (urllib3.exceptions.ReadTimeoutError(None, None, 'read timed out'),
                      botocore.exceptions.ReadTimeoutError(endpoint_url=HOST),
                      botocore.exceptions.ConnectionClosedError(endpoint_url=HOST),
                      botocore.exceptions.EndpointConnectionError(endpoint_url=HOST)):
            with self.subTest(error=type(error).__name__):
                self.fresh()
                _, responder = self.canned()
                responder.raises(error)
                with self.assertRaises(ResponseLost) as caught:
                    self.driver.versioning_status()
                self.assertIs(caught.exception.__cause__, error)
                self.assertNotIn(BUCKET, str(caught.exception))
                self.assertEqual(responder.sent, 1)

    def test_transport_failures_before_the_send_propagate(self):
        for error in (botocore.exceptions.EndpointConnectionError(endpoint_url=HOST),
                      botocore.exceptions.ConnectTimeoutError(endpoint_url=HOST)):
            with self.subTest(error=type(error).__name__):
                self.fresh()
                _, responder = self.canned()
                inject_before_sign(self.s3client, error)
                with self.assertRaises(type(error)):
                    self.driver.policy_document()
                self.assertEqual(responder.sent, 0)

    def test_a_body_botocore_cannot_parse_becomes_response_lost(self):
        # GetBucketPolicy carries the policy as a text payload: a body that is not UTF-8
        # fails in the parser, after the before-parse marker.
        _, responder = self.canned()
        responder.respond(200, b'{"Statement": "\xff\xfe"}')
        with self.assertRaises(ResponseLost) as caught:
            self.driver.policy_document()
        self.assertIsInstance(caught.exception.__cause__, ValueError)
        self.assertEqual(responder.sent, 1)

    def test_a_truncated_versioning_body_is_turned_into_a_500_by_botocore(self):
        # Reproduced on botocore 1.43.114: _handle_200_error (handlers.py) turns a 200 whose XML
        # does not parse into a 500 for every S3 operation without a text payload. The driver
        # translates that ClientError as any other, and the gate does not conclude (§6.4, 5xx).
        _, responder = self.canned()
        responder.respond(200, b'<VersioningConfiguration><Status>Enabled</Sta')
        with self.assertRaises(StorageError) as caught:
            self.driver.versioning_status()
        self.assertEqual(caught.exception.status, 500)
        self.assertEqual(responder.sent, 1)

    def test_attribute_type_or_value_error_after_the_parse_marker_is_response_lost(self):
        for error in (AttributeError('x'), TypeError('x'), ValueError('x')):
            with self.subTest(error=type(error).__name__):
                self.fresh()
                _, responder = self.canned()
                responder.respond(200, versioning_xml('Enabled'))

                def broken(**kwargs):
                    raise error
                self.s3client.meta.events.register('before-parse.s3', broken)
                with self.assertRaises(ResponseLost) as caught:
                    self.driver.versioning_status()
                self.assertIs(caught.exception.__cause__, error)

    def test_attribute_type_or_value_error_before_the_marker_propagates(self):
        for error in (AttributeError('x'), TypeError('x'), ValueError('x')):
            with self.subTest(error=type(error).__name__):
                self.fresh()
                _, responder = self.canned()
                inject_before_sign(self.s3client, error)
                with self.assertRaises(type(error)):
                    self.driver.versioning_status()
                self.assertEqual(responder.sent, 0)

    def test_the_marker_is_reset_before_each_call(self):
        _, responder = self.canned()
        responder.respond(200, versioning_xml('Enabled'))
        self.driver.versioning_status()
        inject_before_sign(self.s3client, ValueError('before'))
        with self.assertRaises(ValueError):
            self.driver.policy_document()

    def test_other_exceptions_propagate_unchanged(self):
        for error in (botocore.exceptions.NoCredentialsError(), KeyError('x'), RuntimeError('x'),
                      botocore.exceptions.ClientError({'Error': {'Code': 'Throttling'}}, 'AssumeRole')):
            with self.subTest(error=type(error).__name__):
                self.fresh()
                _, responder = self.canned()
                inject_before_sign(self.s3client, error)
                with self.assertRaises(type(error)) as caught:
                    self.driver.policy_document()
                self.assertIs(caught.exception, error)


class TranslationTests(unittest.TestCase):
    """The CL-11 table, with this module's own translation (CL-09 §5.1)."""

    def error(self, response, operation='GetBucketPolicy'):
        return botocore.exceptions.ClientError(response, operation)

    def test_storage_error_fields(self):
        found = storage_error('GetBucketPolicy', self.error(
            {'ResponseMetadata': {'HTTPStatusCode': 403}, 'Error': {'Code': 'AccessDenied', 'Message': 'no'}}))
        self.assertEqual((type(found), found.status, found.code, found.message), (StorageError, 403, 'AccessDenied', 'no'))
        absent = storage_error('GetBucketPolicy', self.error({'ResponseMetadata': {'HTTPStatusCode': 404},
                                                              'Error': {'Code': ''}}))
        self.assertEqual((absent.status, absent.code, absent.message), (404, '', ''))

    def test_illegible_structure_is_a_transport_defect(self):
        for response in ({'Error': {'Code': 'X'}}, {'ResponseMetadata': {'HTTPStatusCode': 403}},
                         {'ResponseMetadata': {'HTTPStatusCode': True}, 'Error': {'Code': 'X'}},
                         {'ResponseMetadata': {'HTTPStatusCode': '403'}, 'Error': {'Code': 'X'}},
                         {'ResponseMetadata': {'HTTPStatusCode': 403}, 'Error': {'Code': None}},
                         {'ResponseMetadata': {'HTTPStatusCode': 403}, 'Error': {'Code': 'X', 'Message': None}}):
            with self.subTest(response=response):
                self.assertIsInstance(storage_error('GetBucketPolicy', self.error(response)), TransportDefect)

    def test_another_operation_is_returned_to_propagate(self):
        error = self.error({'ResponseMetadata': {'HTTPStatusCode': 400}, 'Error': {'Code': 'X'}}, 'AssumeRole')
        self.assertIs(storage_error('GetBucketPolicy', error), error)


if __name__ == '__main__':
    unittest.main()
