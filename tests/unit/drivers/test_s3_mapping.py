"""T-10..T-17 and T-35: operation mapping and error translation via the Stubber (§8.3)."""
import base64
import hashlib
import io
import unittest

import botocore.response
import botocore.stub

from distroless_factory.adapters.s3_receipts import ListingPage, ResponseLost, StorageError
from distroless_factory.drivers import s3

from tests.unit.drivers.aws_offline import BUCKET, OWNER, OfflineTestCase

RECEIPT_KEY = 'v2/DEV/receipts/go1-26/op-promote-r200-a1.json'
STATE_KEY = 'v2/DEV/state/go1-26.json'


def _sha_b64(body):
    return base64.b64encode(hashlib.sha256(body).digest()).decode('ascii')


def _streaming(data):
    return botocore.response.StreamingBody(io.BytesIO(data), len(data))


class MappingTests(OfflineTestCase):
    def setUp(self):
        super().setUp()
        self.client = super().client()
        self.stub = botocore.stub.Stubber(self.client)
        self.stub.activate()
        self.addCleanup(self.stub.deactivate)

    def tx(self, **kwargs):
        return self.transport(client=self.client, **kwargs)

    # -- writes -------------------------------------------------------------- #

    def test_t10_put_if_absent_exact_params_and_version_variants(self):
        body = b'{"a":1}'
        for returned, expected in (('V1', 'V1'), (None, None), ('null', 'null'), ('', '')):
            params = {'Bucket': BUCKET, 'Key': STATE_KEY, 'Body': body,
                      'ChecksumSHA256': _sha_b64(body), 'IfNoneMatch': '*',
                      'ExpectedBucketOwner': OWNER}
            response = {} if returned is None else {'VersionId': returned}
            self.stub.add_response('put_object', response, params)
            self.assertEqual(self.tx().put_if_absent(STATE_KEY, body), expected)
        self.stub.assert_no_pending_responses()

    def test_t11_put_exact_params_without_if_none_match(self):
        body = b'{"a":2}'
        for returned, expected in (('V1', 'V1'), (None, None), ('null', 'null'), ('', '')):
            params = {'Bucket': BUCKET, 'Key': STATE_KEY, 'Body': body,
                      'ChecksumSHA256': _sha_b64(body), 'ExpectedBucketOwner': OWNER}
            response = {} if returned is None else {'VersionId': returned}
            self.stub.add_response('put_object', response, params)
            self.assertEqual(self.tx().put(STATE_KEY, body), expected)
        self.stub.assert_no_pending_responses()

    # -- reads --------------------------------------------------------------- #

    def test_t12_get_version_exact_and_refusals(self):
        data = b'payload'
        params = {'Bucket': BUCKET, 'Key': RECEIPT_KEY, 'VersionId': 'V1',
                  'ExpectedBucketOwner': OWNER}
        self.stub.add_response('get_object', {
            'Body': _streaming(data), 'ContentLength': len(data), 'VersionId': 'V1'}, params)
        self.assertEqual(self.tx().get_version(RECEIPT_KEY, 'V1'), data)

        # different version id -> refused
        self.stub.add_response('get_object', {
            'Body': _streaming(data), 'ContentLength': len(data), 'VersionId': 'OTHER'},
            {'Bucket': BUCKET, 'Key': RECEIPT_KEY, 'VersionId': 'V1', 'ExpectedBucketOwner': OWNER})
        with self.assertRaises(StorageError) as caught:
            self.tx().get_version(RECEIPT_KEY, 'V1')
        self.assertEqual((caught.exception.status, caught.exception.code), (200, s3.REFUSED_CODE))

        # body is never read on a refusal: a stream whose read() explodes still refuses cleanly
        class Boom:
            closed = False
            def read(self): raise AssertionError('body read on a refused response')
            def close(self): type(self).closed = True
        boom = Boom()
        self.stub.add_response('get_object', {
            'Body': boom, 'ContentLength': 3, 'VersionId': 'X', 'DeleteMarker': True},
            {'Bucket': BUCKET, 'Key': RECEIPT_KEY, 'VersionId': 'V1', 'ExpectedBucketOwner': OWNER})
        with self.assertRaises(StorageError):
            self.tx().get_version(RECEIPT_KEY, 'V1')
        self.assertTrue(Boom.closed, 'body must be closed even on refusal')
        self.stub.assert_no_pending_responses()

    def test_t13_get_exact_params_no_version_check(self):
        data = b'current'
        self.stub.add_response('get_object', {'Body': _streaming(data), 'ContentLength': len(data)},
                               {'Bucket': BUCKET, 'Key': STATE_KEY, 'ExpectedBucketOwner': OWNER})
        self.assertEqual(self.tx().get(STATE_KEY), data)
        self.stub.assert_no_pending_responses()

    # -- listing ------------------------------------------------------------- #

    def test_t14_list_versions_pages_and_markers(self):
        # first page, no markers, MaxKeys absent
        self.stub.add_response('list_object_versions', {
            'Versions': [{'Key': 'v2/DEV/receipts/go1-26/op-promote-r200-a1.json',
                          'VersionId': 'V1'}],
            'DeleteMarkers': [{'Key': 'v2/DEV/receipts/go1-26/op-promote-r200-a2.json',
                               'VersionId': 'null'}],
            'IsTruncated': False},
            {'Bucket': BUCKET, 'Prefix': 'v2/DEV/receipts/go1-26/', 'ExpectedBucketOwner': OWNER})
        page = self.tx().list_versions('v2/DEV/receipts/go1-26/', None, None)
        self.assertIsInstance(page, ListingPage)
        self.assertEqual(page.is_truncated, False)
        self.assertEqual(page.next_key_marker, None)
        self.assertEqual(page.entries[0].is_delete_marker, False)
        self.assertEqual(page.entries[1].version_id, 'null')
        self.assertEqual(page.entries[1].is_delete_marker, True)

        # MaxKeys present via constructor, markers echoed verbatim on a truncated page
        self.stub.add_response('list_object_versions', {
            'Versions': [{'Key': 'v2/DEV/receipts/go1-26/x.json', 'VersionId': 'V2'}],
            'IsTruncated': True, 'NextKeyMarker': 'KM', 'NextVersionIdMarker': 'VM'},
            {'Bucket': BUCKET, 'Prefix': 'v2/DEV/receipts/go1-26/', 'MaxKeys': 1,
             'ExpectedBucketOwner': OWNER})
        page = self.tx(max_keys=1).list_versions('v2/DEV/receipts/go1-26/', None, None)
        self.assertEqual((page.next_key_marker, page.next_version_id_marker), ('KM', 'VM'))

        # markers resent exactly as received
        self.stub.add_response('list_object_versions', {'IsTruncated': False},
            {'Bucket': BUCKET, 'Prefix': 'v2/DEV/receipts/go1-26/', 'KeyMarker': 'KM',
             'VersionIdMarker': 'VM', 'ExpectedBucketOwner': OWNER})
        page = self.tx().list_versions('v2/DEV/receipts/go1-26/', 'KM', 'VM')
        self.assertEqual(page.entries, ())

        # final page with empty markers -> normalized to None
        self.stub.add_response('list_object_versions', {
            'IsTruncated': False, 'NextKeyMarker': '', 'NextVersionIdMarker': ''},
            {'Bucket': BUCKET, 'Prefix': 'v2/DEV/receipts/go1-26/', 'ExpectedBucketOwner': OWNER})
        page = self.tx().list_versions('v2/DEV/receipts/go1-26/', None, None)
        self.assertEqual((page.next_key_marker, page.next_version_id_marker), (None, None))
        self.stub.assert_no_pending_responses()

    def test_t15_base_prefix_key_translation(self):
        tx = self.tx(base_prefix='runs/w1/')
        # physical key sent is base_prefix + logical
        body = b'{}'
        self.stub.add_response('put_object', {'VersionId': 'V1'}, {
            'Bucket': BUCKET, 'Key': 'runs/w1/' + STATE_KEY, 'Body': body,
            'ChecksumSHA256': _sha_b64(body), 'ExpectedBucketOwner': OWNER})
        tx.put(STATE_KEY, body)

        # listed key translated back to logical (prefix stripped)
        self.stub.add_response('list_object_versions', {
            'Versions': [{'Key': 'runs/w1/v2/DEV/receipts/go1-26/op-promote-r200-a1.json',
                          'VersionId': 'V1'}], 'IsTruncated': False},
            {'Bucket': BUCKET, 'Prefix': 'runs/w1/v2/DEV/receipts/go1-26/', 'ExpectedBucketOwner': OWNER})
        page = tx.list_versions('v2/DEV/receipts/go1-26/', None, None)
        self.assertEqual(page.entries[0].key, 'v2/DEV/receipts/go1-26/op-promote-r200-a1.json')

        # listed key outside the base prefix -> refused
        self.stub.add_response('list_object_versions', {
            'Versions': [{'Key': 'elsewhere/x.json', 'VersionId': 'V1'}], 'IsTruncated': False},
            {'Bucket': BUCKET, 'Prefix': 'runs/w1/v2/DEV/receipts/go1-26/', 'ExpectedBucketOwner': OWNER})
        with self.assertRaises(StorageError) as caught:
            tx.list_versions('v2/DEV/receipts/go1-26/', None, None)
        self.assertEqual(caught.exception.code, s3.REFUSED_CODE)

        # CommonPrefixes present -> refused
        self.stub.add_response('list_object_versions', {
            'IsTruncated': False, 'CommonPrefixes': [{'Prefix': 'runs/w1/v2/DEV/'}]},
            {'Bucket': BUCKET, 'Prefix': 'runs/w1/v2/DEV/receipts/go1-26/', 'ExpectedBucketOwner': OWNER})
        with self.assertRaises(StorageError) as caught:
            tx.list_versions('v2/DEV/receipts/go1-26/', None, None)
        self.assertEqual(caught.exception.code, s3.REFUSED_CODE)
        self.stub.assert_no_pending_responses()

    def test_t16_invalid_arguments_make_zero_calls(self):
        tx = self.tx()
        counter = _counting_client_calls(self.client)
        for key in ('receipts/x', '/v2/DEV/x', 'v2/DEV/rün', 'v2/DEV/../x', 'v2/' + 'k' * 1100):
            with self.assertRaises(s3.TransportDefect):
                tx.get(key)
        for body in (bytearray(b'x'), 'str', b'x' * (s3.MAX_BODY_BYTES + 1)):
            with self.assertRaises(s3.TransportDefect):
                tx.put(STATE_KEY, body)
        with self.assertRaises(s3.TransportDefect):
            tx.list_versions('v2/DEV/x/', 'only-key', None)
        with self.assertRaises(s3.TransportDefect):
            tx.get_version(RECEIPT_KEY, '')
        self.assertEqual(counter.count, 0)

    def test_t17_client_error_translation_preserves_status_code_message(self):
        cases = [
            (412, 'PreconditionFailed'), (409, 'ConditionalRequestConflict'),
            (403, 'AccessDenied'), (403, 'SignatureDoesNotMatch'),
            (404, 'NoSuchKey'), (404, 'NoSuchBucket'), (405, 'MethodNotAllowed'),
            (400, 'InvalidArgument'), (500, 'InternalError'), (503, 'SlowDown'),
            (301, 'PermanentRedirect'),
        ]
        for status, code in cases:
            self.stub.add_client_error('get_object', code, f'{code} happened', status)
            with self.assertRaises(StorageError) as caught:
                self.tx().get(STATE_KEY)
            self.assertEqual((caught.exception.status, caught.exception.code), (status, code))
            self.assertEqual(caught.exception.message, f'{code} happened')
            self.assertIsInstance(caught.exception.__cause__,
                                  __import__('botocore').exceptions.ClientError)
        self.stub.assert_no_pending_responses()

    def test_t35_illegible_client_error_is_transport_defect(self):
        # The ClientError constructor itself reads response['Error'], so build a valid one
        # and corrupt its response before translating (T-35).
        import botocore.exceptions as be
        tx = self.tx()

        bool_status = be.ClientError(
            {'ResponseMetadata': {'HTTPStatusCode': 403}, 'Error': {'Code': 'X', 'Message': 'm'}},
            'GetObject')
        bool_status.response['ResponseMetadata']['HTTPStatusCode'] = True  # bool, not int
        with self.assertRaises(s3.TransportDefect) as caught:
            tx._translate_client_error('get', STATE_KEY, bool_status)
        self.assertIs(caught.exception.__cause__, bool_status)

        non_dict_error = be.ClientError(
            {'ResponseMetadata': {'HTTPStatusCode': 200}, 'Error': {'Code': 'X'}}, 'GetObject')
        non_dict_error.response['Error'] = 'not-a-dict'
        with self.assertRaises(s3.TransportDefect):
            tx._translate_client_error('get', STATE_KEY, non_dict_error)

        non_text_code = be.ClientError(
            {'ResponseMetadata': {'HTTPStatusCode': 200}, 'Error': {'Code': 'X'}}, 'GetObject')
        non_text_code.response['Error']['Code'] = 123
        with self.assertRaises(s3.TransportDefect):
            tx._translate_client_error('get', STATE_KEY, non_text_code)

        non_text_message = be.ClientError(
            {'ResponseMetadata': {'HTTPStatusCode': 200}, 'Error': {'Code': '', 'Message': 'm'}},
            'GetObject')
        non_text_message.response['Error']['Message'] = 5
        with self.assertRaises(s3.TransportDefect):
            tx._translate_client_error('get', STATE_KEY, non_text_message)


def _counting_client_calls(client):
    class Counter:
        count = 0
    counter = Counter()

    def bump(**kwargs):
        counter.count += 1
    client.meta.events.register('before-send.s3', bump)
    return counter


if __name__ == '__main__':
    unittest.main()
