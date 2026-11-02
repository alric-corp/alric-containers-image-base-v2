"""T-30..T-32: the two S3 adapters driven over S3Transport (CL-11 §8.3)."""
import base64
import hashlib
import io
import unittest

import botocore.response
import botocore.stub

from distroless_factory.adapters.s3_receipts import S3TerminalReceipts
from distroless_factory.adapters.s3_states import S3UnitStates
from distroless_factory.lifecycle.identity import (
    OperationAction, OperationId, ProducerIdentity, ReleaseId, ReleaseRef, RunAttempt, UnitId,
)
from distroless_factory.lifecycle.model import (
    ArtifactState, Environment, TerminalReceipt, TerminalStatus,
)
from distroless_factory.lifecycle.ports import AccessDenied, CreateOutcome, Indeterminate
from distroless_factory.drivers import s3

from tests.unit.drivers import aws_offline
from tests.unit.drivers.aws_offline import BUCKET, OWNER, OfflineTestCase

PRODUCER = ProducerIdentity('factory/v2', 101, 10)
RELEASE = ReleaseRef(PRODUCER, ReleaseId(RunAttempt(100, 1)))
OP = OperationId(OperationAction.PROMOTE, RunAttempt(200, 1))
GO = UnitId('go1-26')

RECEIPT_KEY = 'runs/w1/v2/DEV/receipts/go1-26/op-promote-r200-a1.json'
RECEIPT_PREFIX = 'runs/w1/v2/DEV/receipts/go1-26/'  # history prefix
RECEIPT_KEY_PREFIX = RECEIPT_KEY  # create/read enumerate with the full key as prefix


def _streaming(data):
    return botocore.response.StreamingBody(io.BytesIO(data), len(data))


def _sha_b64(body):
    return base64.b64encode(hashlib.sha256(body).digest()).decode('ascii')


def _v1_receipt():
    from datetime import datetime, timezone
    return TerminalReceipt(
        unit=GO, op_id=OP, environment=Environment.DEV, release=RELEASE,
        status=TerminalStatus.PROMOTED,
        completed_at=datetime(2026, 10, 19, 12, 0, 0, 123456, tzinfo=timezone.utc),
        digests=(('go1-26', 'sha256:' + 'a' * 64), ('go1-26-dev', 'sha256:' + 'b' * 64)))


class AdaptersOverDriverTests(OfflineTestCase):
    def setUp(self):
        super().setUp()
        self.client = super().client()
        self.stub = botocore.stub.Stubber(self.client)
        self.stub.activate()
        self.addCleanup(self.stub.deactivate)
        self.calls = []
        self.client.meta.events.register(
            'before-parameter-build.s3', self._record_call)

    def _record_call(self, model=None, **kwargs):
        if model is not None:
            self.calls.append(model.name)

    def transport_for(self, base_prefix='runs/w1/'):
        return self.transport(client=self.client, base_prefix=base_prefix)

    def test_t30_receipts_create_v1_byte_for_byte(self):
        body = aws_offline.V1_BYTES
        self.assertEqual(len(body), 504)
        self.assertEqual(hashlib.sha256(body).hexdigest(), aws_offline.V1_SHA256)

        # inspect (empty) -> put_if_absent -> inspect (one version) -> get_version
        empty = aws_offline.list_versions_xml(is_truncated=False)
        self.stub.add_response('list_object_versions', {'IsTruncated': False}, {
            'Bucket': BUCKET, 'Prefix': RECEIPT_KEY_PREFIX, 'ExpectedBucketOwner': OWNER})
        self.stub.add_response('put_object', {'VersionId': 'V1'}, {
            'Bucket': BUCKET, 'Key': RECEIPT_KEY, 'Body': body,
            'ChecksumSHA256': _sha_b64(body), 'IfNoneMatch': '*', 'ExpectedBucketOwner': OWNER})
        self.stub.add_response('list_object_versions', {
            'Versions': [{'Key': RECEIPT_KEY, 'VersionId': 'V1'}], 'IsTruncated': False}, {
            'Bucket': BUCKET, 'Prefix': RECEIPT_KEY_PREFIX, 'ExpectedBucketOwner': OWNER})
        self.stub.add_response('get_object', {
            'Body': _streaming(body), 'ContentLength': len(body), 'VersionId': 'V1'}, {
            'Bucket': BUCKET, 'Key': RECEIPT_KEY, 'VersionId': 'V1', 'ExpectedBucketOwner': OWNER})

        receipts = S3TerminalReceipts(self.transport_for())
        self.assertEqual(receipts.create(_v1_receipt()), CreateOutcome.CREATED)
        self.assertEqual(self.calls, ['ListObjectVersions', 'PutObject',
                                      'ListObjectVersions', 'GetObject'])
        self.stub.assert_no_pending_responses()

    def test_t31_unit_states_over_the_driver(self):
        states = S3UnitStates(self.transport_for())
        state_key = 'runs/w1/v2/DEV/state/go1-26.json'

        # read with 404 NoSuchKey -> None
        self.stub.add_client_error('get_object', 'NoSuchKey', 'no key', 404)
        self.assertIsNone(states.read(Environment.DEV, 'go1-26'))

        # write(S1): one unconditional put_object + one get_object confirming the exact bytes
        body = aws_offline.S1_BYTES
        self.assertEqual(len(body), 346)
        self.assertEqual(hashlib.sha256(body).hexdigest(), aws_offline.S1_SHA256)
        self.stub.add_response('put_object', {'VersionId': 'V1'}, {
            'Bucket': BUCKET, 'Key': state_key, 'Body': body,
            'ChecksumSHA256': _sha_b64(body), 'ExpectedBucketOwner': OWNER})
        self.stub.add_response('get_object', {
            'Body': _streaming(body), 'ContentLength': len(body)}, {
            'Bucket': BUCKET, 'Key': state_key, 'ExpectedBucketOwner': OWNER})

        from distroless_factory.lifecycle.model import Hold, HoldCause
        state = ArtifactState(
            environment=Environment.DEV, artifact='go1-26',
            hold=Hold(HoldCause.WRITE_IN_PROGRESS, 'stable write in progress',
                      pending=RELEASE, operation=OP))
        states.write(state)
        self.assertIn('PutObject', self.calls)
        self.assertIn('GetObject', self.calls)
        self.stub.assert_no_pending_responses()

    def test_t32_recommended_paths(self):
        # (a) receipt read with a listed key outside the base prefix -> Indeterminate
        states = S3UnitStates(self.transport_for())

        receipts = S3TerminalReceipts(self.transport_for())
        self.stub.add_response('list_object_versions', {
            'Versions': [{'Key': 'elsewhere/x.json', 'VersionId': 'V1'}], 'IsTruncated': False}, {
            'Bucket': BUCKET, 'Prefix': RECEIPT_KEY_PREFIX, 'ExpectedBucketOwner': OWNER})
        with self.assertRaises(Indeterminate):
            receipts.read(Environment.DEV, GO, OP)

        # (b) S3UnitStates.read with 403 -> AccessDenied
        self.stub.add_client_error('get_object', 'AccessDenied', 'denied', 403)
        with self.assertRaises(AccessDenied):
            states.read(Environment.DEV, 'go1-26')

        # (c) create via the 412 path -> ALREADY_PRESENT
        body = aws_offline.V1_BYTES
        self.stub.add_response('list_object_versions', {'IsTruncated': False}, {
            'Bucket': BUCKET, 'Prefix': RECEIPT_KEY_PREFIX, 'ExpectedBucketOwner': OWNER})
        self.stub.add_client_error('put_object', 'PreconditionFailed', 'exists', 412)
        self.stub.add_response('list_object_versions', {
            'Versions': [{'Key': RECEIPT_KEY, 'VersionId': 'V1'}], 'IsTruncated': False}, {
            'Bucket': BUCKET, 'Prefix': RECEIPT_KEY_PREFIX, 'ExpectedBucketOwner': OWNER})
        self.stub.add_response('get_object', {
            'Body': _streaming(body), 'ContentLength': len(body), 'VersionId': 'V1'}, {
            'Bucket': BUCKET, 'Key': RECEIPT_KEY, 'VersionId': 'V1', 'ExpectedBucketOwner': OWNER})
        self.assertEqual(S3TerminalReceipts(self.transport_for()).create(_v1_receipt()),
                         CreateOutcome.ALREADY_PRESENT)
        self.stub.assert_no_pending_responses()


if __name__ == '__main__':
    unittest.main()
