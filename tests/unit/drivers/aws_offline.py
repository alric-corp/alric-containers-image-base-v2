"""Offline harness for the S3 driver tests (CL-11 §8.2).

Every test of the S3 driver runs hermetically: no AWS variable survives, the shared
config and credentials files are ``os.devnull``, the credential resolver is replaced by
one that raises, and network sends are replaced by one that raises. Clients are built
from the example keys of the AWS documentation, never from a credential chain.

Two response techniques, and no third (§8.2 rule 4):

- ``botocore.stub.Stubber`` for parameters and for mapping responses and ``ClientError``;
- canned ``AWSResponse`` on ``before-send`` (``canned_send``/``CannedResponder``), so the
  parser, checksum validation, ``needs-retry`` and the redirector all run for real, and
  exceptions raised in the same hook stand in for transport failures.

Failures earlier than the send are injected by a test handler on ``before-sign.s3``.
"""
import io
import os
import unittest
from unittest import mock

import boto3
import botocore.awsrequest
import botocore.session
import urllib3

from distroless_factory.drivers import s3

# The example keys of the AWS documentation; never a real credential.
ACCESS_KEY = 'AKIAIOSFODNN7EXAMPLE'
SECRET_KEY = 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY'

# The DEV conformance identities of D-A4; test data only.
BUCKET = '712107929769-distroless-v2-conformance-dev'
UNVERSIONED_BUCKET = '712107929769-distroless-v2-conformance-unversioned-dev'
OWNER = '712107929769'
REGION = 'us-east-1'


def _raise_no_network(*args, **kwargs):
    raise AssertionError('a test opened the network')


def _raise_no_resolver(*args, **kwargs):
    raise AssertionError('a test resolved a credential chain')


class OfflineTestCase(unittest.TestCase):
    """Hermetic base: no AWS env, no credential chain, no real send."""

    def setUp(self):
        patcher = mock.patch.dict(os.environ, clear=False)
        patcher.start()
        self.addCleanup(patcher.stop)
        for name in [key for key in os.environ if key.startswith('AWS_')]:
            del os.environ[name]
        os.environ['AWS_CONFIG_FILE'] = os.devnull
        os.environ['AWS_SHARED_CREDENTIALS_FILE'] = os.devnull
        os.environ['AWS_EC2_METADATA_DISABLED'] = 'true'

        self._send_patch = mock.patch('botocore.httpsession.URLLib3Session.send',
                                      _raise_no_network)
        self._send_patch.start()
        self.addCleanup(self._stop_send_ban)
        resolver = mock.patch('botocore.credentials.create_credential_resolver',
                              _raise_no_resolver)
        resolver.start()
        self.addCleanup(resolver.stop)

    def _stop_send_ban(self):
        try:
            self._send_patch.stop()
        except RuntimeError:
            pass

    def lift_network_ban(self):
        """Stop the send ban so a test can exercise the layer below botocore (T-29)."""
        self._stop_send_ban()

    def session(self):
        return boto3.session.Session(
            region_name=REGION, aws_access_key_id=ACCESS_KEY, aws_secret_access_key=SECRET_KEY)

    def client(self, region=REGION):
        return s3.new_s3_client(self.session(), region)

    def transport(self, *, client=None, bucket=BUCKET, expected_owner=OWNER,
                  region=REGION, base_prefix='', max_keys=None):
        return s3.S3Transport(client if client is not None else self.client(region),
                              bucket=bucket, expected_owner=expected_owner,
                              region=region, base_prefix=base_prefix, max_keys=max_keys)

    def assert_explicit(self, session=None):
        session = session or self.session()
        credentials = session.get_credentials()
        self.assertEqual(credentials.method, 'explicit')


# --------------------------------------------------------------------------- #
# Canned before-send responses (§8.2 rule 4): the parser and the retry/redirect
# machinery run for real against an in-memory urllib3 response.
# --------------------------------------------------------------------------- #

def canned_response(status, body=b'', headers=None):
    """An AWSResponse over an in-memory urllib3 HTTPResponse."""
    raw = urllib3.response.HTTPResponse(
        body=io.BytesIO(body), headers=dict(headers or {}), status=status,
        preload_content=False)
    response = botocore.awsrequest.AWSResponse(
        url='https://example/', status_code=status, headers=dict(headers or {}), raw=raw)
    return response


class CannedResponder:
    """A passive before-send handler, registered after the driver, that answers canned.

    It runs only when the guard lets the request out, counts the sends it answers and
    raises a scripted exception when one is supplied for the send instead of a response.
    """

    def __init__(self):
        self.sent = 0
        self._script = []

    def respond(self, status, body=b'', headers=None):
        self._script.append(('response', (status, body, headers)))
        return self

    def raises(self, exc):
        self._script.append(('raise', exc))
        return self

    def register(self, client):
        client.meta.events.register('before-send.s3', self)
        return self

    def __call__(self, request, **kwargs):
        self.sent += 1
        if not self._script:
            return canned_response(200, b'', {})
        kind, value = self._script.pop(0)
        if kind == 'raise':
            raise value
        status, body, headers = value
        return canned_response(status, body, headers)


class CountingSends:
    """A passive before-send counter (§4.2): increments and returns None, never sends."""

    def __init__(self):
        self.count = 0

    def register(self, client):
        client.meta.events.register('before-send.s3', self)
        return self

    def __call__(self, request, **kwargs):
        self.count += 1
        return None


def inject_before_sign(client, exc):
    """Raise ``exc`` from before-sign.s3, i.e. before any send (§8.2 rule 4)."""
    def handler(request=None, **kwargs):
        raise exc
    client.meta.events.register('before-sign.s3', handler)


# --------------------------------------------------------------------------- #
# S3 XML bodies for canned ListObjectVersions / error responses.
# --------------------------------------------------------------------------- #

_NS = 'http://s3.amazonaws.com/doc/2006-03-01/'


def list_versions_xml(*, versions=(), delete_markers=(), is_truncated=False,
                      next_key_marker=None, next_version_id_marker=None,
                      common_prefixes=(), truncated_literal=None):
    """A ListVersionsResult body; markers/flags omitted when None."""
    parts = [f'<?xml version="1.0" encoding="UTF-8"?>',
             f'<ListVersionsResult xmlns="{_NS}">']
    parts.append('<Name>bucket</Name>')
    flag = truncated_literal if truncated_literal is not None else (
        'true' if is_truncated else 'false')
    parts.append(f'<IsTruncated>{flag}</IsTruncated>')
    if next_key_marker is not None:
        parts.append(f'<NextKeyMarker>{next_key_marker}</NextKeyMarker>')
    if next_version_id_marker is not None:
        parts.append(f'<NextVersionIdMarker>{next_version_id_marker}</NextVersionIdMarker>')
    for key, version_id in versions:
        parts.append(f'<Version><Key>{key}</Key><VersionId>{version_id}</VersionId>'
                     f'<IsLatest>true</IsLatest><Size>1</Size>'
                     f'<StorageClass>STANDARD</StorageClass></Version>')
    for key, version_id in delete_markers:
        parts.append(f'<DeleteMarker><Key>{key}</Key><VersionId>{version_id}</VersionId>'
                     f'<IsLatest>true</IsLatest></DeleteMarker>')
    for prefix in common_prefixes:
        parts.append(f'<CommonPrefixes><Prefix>{prefix}</Prefix></CommonPrefixes>')
    parts.append('</ListVersionsResult>')
    return ''.join(parts).encode('utf-8')


def error_xml(code, message=None):
    """An S3 <Error> body. A real S3 error always carries a human-readable <Message>; the
    default mirrors that (CL-11 §6.1: Message is str or absent). Pass message='' only to
    test the empty-element wire case, which botocore reads as Message=None."""
    if message is None:
        message = f'{code} (synthetic test message)'
    return (f'<?xml version="1.0" encoding="UTF-8"?>'
            f'<Error><Code>{code}</Code><Message>{message}</Message>'
            f'<RequestId>r</RequestId><HostId>h</HostId></Error>').encode('utf-8')


# --------------------------------------------------------------------------- #
# Canonical vectors, built from the real model and codecs so the bytes are exactly
# what the adapters produce. The lengths and SHA-256 are the ones G2/CL-07 fix.
# --------------------------------------------------------------------------- #

def _vectors():
    from datetime import datetime, timedelta, timezone
    from distroless_factory.adapters.receipt_codec import encode_receipt
    from distroless_factory.adapters.state_codec import encode_state
    from distroless_factory.lifecycle.identity import (
        OperationAction, OperationId, ProducerIdentity, ReleaseId, ReleaseRef,
        RunAttempt, UnitId,
    )
    from distroless_factory.lifecycle.model import (
        ArtifactState, Environment, Hold, HoldCause, TerminalReceipt, TerminalStatus,
        Watermark,
    )
    producer = ProducerIdentity('factory/v2', 101, 10)
    release = ReleaseRef(producer, ReleaseId(RunAttempt(100, 1)))
    op = OperationId(OperationAction.PROMOTE, RunAttempt(200, 1))
    go = UnitId('go1-26')

    v1 = encode_receipt(TerminalReceipt(
        unit=go, op_id=op, environment=Environment.DEV, release=release,
        status=TerminalStatus.PROMOTED,
        completed_at=datetime(2026, 10, 19, 12, 0, 0, 123456, tzinfo=timezone.utc),
        digests=(('go1-26', 'sha256:' + 'a' * 64), ('go1-26-dev', 'sha256:' + 'b' * 64))))

    s1 = encode_state(ArtifactState(
        environment=Environment.DEV, artifact='go1-26',
        hold=Hold(HoldCause.WRITE_IN_PROGRESS, 'stable write in progress',
                  pending=release, operation=op)))

    s2 = encode_state(ArtifactState(
        environment=Environment.DEV, artifact='go1-26', current=release,
        digest='sha256:' + 'a' * 64, watermark=Watermark(release)))
    return v1, s1, s2


V1_BYTES, S1_BYTES, S2_BYTES = _vectors()
V1_SHA256 = 'd2fd23840107c32d7612e2cab7faaca8ad2989dcf41074014e0f29a46b7a06e9'
S1_SHA256 = '6b116c4b1b72583ad0dcef9e274ff405b7fbf7d3da656bca3f90b0691918d7b3'
S2_SHA256 = 'dcc7b6f3a9ed74332cb0a7307b38d848afb9c670543953b07708794623e83967'
