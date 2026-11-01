"""T-20..T-29 and T-34: one send per call, refusals, response-lost, below botocore (§8.3)."""
import base64
import hashlib
import io
import unittest
from unittest import mock

import botocore.awsrequest
import botocore.exceptions
import botocore.parsers
import urllib3
import urllib3.exceptions

from distroless_factory.adapters.s3_receipts import ResponseLost, StorageError
from distroless_factory.drivers import s3

from tests.unit.drivers import aws_offline
from tests.unit.drivers.aws_offline import BUCKET, OWNER, OfflineTestCase

STATE_KEY = 'v2/DEV/state/go1-26.json'
RECEIPT_KEY = 'v2/DEV/receipts/go1-26/op-promote-r200-a1.json'


class WireTests(OfflineTestCase):
    def setUp(self):
        super().setUp()
        self._clients = []

    def fresh_client(self):
        client = super().client()
        self._clients.append(client)
        return client

    def tx(self, **kwargs):
        # Each transport gets its OWN client, so guards never stack on one client's events.
        return self.transport(client=self.fresh_client(), **kwargs)

    def responder(self, client):
        return aws_offline.CannedResponder().register(client)

    def _capture_request(self, client):
        holder = {}

        def grab(request, **kwargs):
            holder.setdefault('request', request)
            return None
        # Registered after the guard but before the responder, this records the signed
        # request the guard let through, without answering it.
        client.meta.events.register('before-send.s3', grab)
        return holder

    def test_t20_wire_format(self):
        tx = self.tx(base_prefix='runs/w1/')
        holder = self._capture_request(tx._client)
        r = self.responder(tx._client)
        r.respond(200, b'', {'x-amz-version-id': 'V1'})
        body = b'{"x":1}'
        tx.put_if_absent(STATE_KEY, body)
        request = holder['request']
        headers = {k.lower(): (v.decode() if isinstance(v, bytes) else v)
                   for k, v in request.headers.items()}
        self.assertIn('content-length', headers)
        self.assertNotIn('transfer-encoding', headers)
        self.assertEqual(headers['x-amz-checksum-sha256'],
                         base64.b64encode(hashlib.sha256(body).digest()).decode())
        self.assertEqual(headers['x-amz-content-sha256'], hashlib.sha256(body).hexdigest())
        self.assertTrue(headers['authorization'].startswith('AWS4-HMAC-SHA256 '))
        self.assertIn('if-none-match', headers['authorization'])  # signed header
        self.assertEqual(headers['if-none-match'], '*')
        self.assertEqual(headers['x-amz-expected-bucket-owner'], OWNER)
        self.assertEqual(urllib3.util.parse_url(request.url).host,
                         f'{BUCKET}.s3.us-east-1.amazonaws.com')

    def test_t20_read_and_list_wire(self):
        tx = self.tx()
        holder = self._capture_request(tx._client)
        data = b'hello'
        self.responder(tx._client).respond(200, data, {
            'x-amz-version-id': 'V1', 'Content-Length': str(len(data))})
        # The canned 200 carries no checksum header, so body validation passes.
        tx.get_version(RECEIPT_KEY, 'V1')
        request = holder['request']
        self.assertIn('versionId=V1', request.url)

    def test_t21_no_retry_on_5xx_and_4xx(self):
        for status, code in ((500, 'InternalError'), (503, 'SlowDown'),
                             (400, 'RequestTimeout'), (400, 'BadDigest')):
            tx = self.tx()
            r = self.responder(tx._client)
            r.respond(status, aws_offline.error_xml(code))
            with self.assertRaises(StorageError) as caught:
                tx.get(STATE_KEY)
            self.assertEqual(caught.exception.status, status)
            self.assertEqual(r.sent, 1, f'{code}: exactly one send')

    def test_t22_redirects_send_once_without_headbucket(self):
        redirect_headers = {'x-amz-bucket-region': 'us-west-2'}
        for status, code in ((301, 'PermanentRedirect'), (307, 'TemporaryRedirect'),
                             (400, 'AuthorizationHeaderMalformed'),
                             (400, 'IllegalLocationConstraintException')):
            tx = self.tx()
            r = self.responder(tx._client)
            r.respond(status, aws_offline.error_xml(code), redirect_headers)
            with self.assertRaises(StorageError) as caught:
                tx.get(STATE_KEY)
            self.assertEqual(caught.exception.status, status)
            self.assertEqual(caught.exception.code, code)
            self.assertEqual(r.sent, 1, f'{code}: one send, no HeadBucket')

    # -- guard refusals (T-23) ---------------------------------------------- #

    def test_t23_direct_client_call_is_refused(self):
        tx = self.tx()  # installs the guard on its client
        r = self.responder(tx._client)
        with self.assertRaises(s3.TransportDefect):
            tx._client.get_object(Bucket=BUCKET, Key='v2/DEV/x', ExpectedBucketOwner=OWNER)
        self.assertEqual(r.sent, 0)

    def test_t23_second_driver_on_the_same_client_is_refused(self):
        tx = self.tx()
        # A second transport over the SAME client: its call has no active record in the
        # first guard's registry, so the first guard refuses the send.
        second = s3.S3Transport(tx._client, bucket=BUCKET, expected_owner=OWNER,
                                region='us-east-1', base_prefix='other/')
        r = self.responder(tx._client)
        with self.assertRaises(s3.TransportDefect):
            second.get('v2/DEV/x.json')
        self.assertEqual(r.sent, 0)

    def test_t23_forced_retry_handler_cannot_resend(self):
        tx = self.tx()
        calls = {'n': 0}

        def force_retry(**kwargs):
            calls['n'] += 1
            return 0 if calls['n'] == 1 else None
        tx._client.meta.events.register('needs-retry.s3.GetObject', force_retry)
        r = self.responder(tx._client)
        r.respond(200, b'data', {'Content-Length': '4'})
        # The guard's veto sits on needs-retry.s3 and the second send is refused anyway.
        try:
            tx.get(STATE_KEY)
        except s3.TransportDefect:
            pass
        self.assertLessEqual(r.sent, 1)

    def test_t23_tampering_handlers_are_refused(self):
        # host swap via request-created
        tx = self.tx()

        def swap_host(request, **kwargs):
            request.url = request.url.replace(f'{BUCKET}.s3', 'evil.s3')
        tx._client.meta.events.register('request-created.s3.GetObject', swap_host)
        r = self.responder(tx._client)
        with self.assertRaises(s3.TransportDefect):
            tx.get(STATE_KEY)
        self.assertEqual(r.sent, 0)

    def test_t23_unsigned_request_is_refused(self):
        tx = self.tx()

        def unsign(signature_version=None, **kwargs):
            return botocore.UNSIGNED
        tx._client.meta.events.register('choose-signer.s3.GetObject', unsign)
        r = self.responder(tx._client)
        with self.assertRaises(s3.TransportDefect):
            tx.get(STATE_KEY)
        self.assertEqual(r.sent, 0)

    def test_t23_expected_owner_removed_is_refused(self):
        tx = self.tx()

        def strip_owner(params, **kwargs):
            params.pop('ExpectedBucketOwner', None)
        tx._client.meta.events.register('provide-client-params.s3.GetObject', strip_owner)
        r = self.responder(tx._client)
        with self.assertRaises(s3.TransportDefect):
            tx.get(STATE_KEY)
        self.assertEqual(r.sent, 0)

    def test_t23_reentrant_call_is_refused(self):
        tx = self.tx()
        guard = tx._guard
        with guard.call('outer', 'GetObject'):
            with self.assertRaises(s3.TransportDefect):
                with guard.call('inner', 'GetObject'):
                    pass

    def test_t23_unsigned_payload_after_construction_is_refused(self):
        tx = self.tx()
        tx._client.meta.config.s3['payload_signing_enabled'] = False
        r = self.responder(tx._client)
        with self.assertRaises(s3.TransportDefect):
            tx.put(STATE_KEY, b'{}')
        self.assertEqual(r.sent, 0)

    def test_t23_unparseable_url_in_guard_is_transport_defect(self):
        # F5 regression. A handler that runs before the generic guard tampers the already
        # prepared URL to the SAME host with a malformed port. The guard's own URL analysis
        # then fails: on 0554765 url.port raised a bare ValueError that escaped the guard;
        # the fix translates it narrowly to TransportDefect, with zero sends. Both the
        # non-numeric ':bad' and the out-of-range ':65536' reproduce the manifestation.
        host = f'{BUCKET}.s3.us-east-1.amazonaws.com'
        for bad_port in ('bad', '65536'):
            tx = self.tx()

            def tamper(request, _p=bad_port, **kwargs):
                request.url = request.url.replace(
                    f'{host}/', f'{host}:{_p}/')
            # register_first so it runs before the generic guard's before-send.
            tx._client.meta.events.register_first('before-send.s3.GetObject', tamper)
            r = self.responder(tx._client)
            with self.assertRaises(s3.TransportDefect):
                tx.get(STATE_KEY)
            self.assertEqual(r.sent, 0, f'{bad_port}: zero sends')

    def test_t23_unparseable_url_refusal_has_no_cause(self):
        # F5-R regression. CL-11 §6.1 requires a guard refusal to carry no __cause__
        # (__cause__ is None). On b84c6b4 the unparseable-URL branch raised the
        # TransportDefect `from error`, chaining the urlsplit ValueError onto __cause__;
        # the fix raises `from None`, so the refusal exposes no SDK/parse exception.
        # The refusal and zero-send behaviour (asserted above) are unchanged.
        host = f'{BUCKET}.s3.us-east-1.amazonaws.com'
        for bad_port in ('bad', '65536'):
            tx = self.tx()

            def tamper(request, _p=bad_port, **kwargs):
                request.url = request.url.replace(
                    f'{host}/', f'{host}:{_p}/')
            tx._client.meta.events.register_first('before-send.s3.GetObject', tamper)
            r = self.responder(tx._client)
            with self.assertRaises(s3.TransportDefect) as caught:
                tx.get(STATE_KEY)
            self.assertIsNone(
                caught.exception.__cause__,
                f'{bad_port}: guard refusal must have __cause__ is None (CL-11 §6.1)')
            self.assertEqual(r.sent, 0, f'{bad_port}: zero sends')

    def test_t23_non_text_guard_inputs_are_transport_defect(self):
        # PV-1 regression. A before-send handler that runs before the generic guard writes a
        # NON-TEXT value into the already-prepared request: the Authorization header as a
        # bytearray or an int, or the request URL as an int. On 400315a the guard's own
        # checks then raised TypeError (bytearray.startswith(str)) or AttributeError
        # (int.startswith / urlsplit(int)) instead of TransportDefect -- the same family as
        # F5 by another input (CL-11 §6.1; §7.1 items 4-5). The fix type-checks the values
        # the guard reads before using them, so each is refused with TransportDefect,
        # __cause__ None and zero sends. register_first so the tamper runs before the guard.
        host = f'{BUCKET}.s3.us-east-1.amazonaws.com'  # noqa: F841 (parity with other T-23)

        def set_authorization(value):
            def tamper(request, _v=value, **kwargs):
                request.headers['Authorization'] = _v
            return tamper

        def set_url(value):
            def tamper(request, _v=value, **kwargs):
                request.url = _v
            return tamper

        cases = [
            ('Authorization as bytearray', set_authorization(bytearray(b'AWS4-HMAC-SHA256 x'))),
            ('Authorization as int', set_authorization(1234)),
            ('request URL as int', set_url(1234)),
        ]
        for label, tamper in cases:
            tx = self.tx()
            tx._client.meta.events.register_first('before-send.s3.GetObject', tamper)
            r = self.responder(tx._client)
            with self.assertRaises(s3.TransportDefect) as caught:
                tx.get(STATE_KEY)
            self.assertIsNone(
                caught.exception.__cause__,
                f'{label}: guard refusal must have __cause__ is None (CL-11 §6.1)')
            self.assertEqual(r.sent, 0, f'{label}: zero sends')

    def test_t23_non_text_guard_inputs_preserve_valid_send(self):
        # PV-1 positive control: with the request left intact (text Authorization already
        # SigV4-signed by the real signer, text URL), the guard passes and the request is
        # sent exactly once. The type checks of the fix never reject a well-formed request.
        tx = self.tx()
        r = self.responder(tx._client)
        r.respond(200, b'ok', {'Content-Length': '2'})
        tx.get(STATE_KEY)
        self.assertEqual(r.sent, 1)

    def test_t23_non_text_conditional_header_stays_refused(self):
        # PV-1 regression (guard against the first fix's over-reach). The conditional-header
        # checks in the guard are PRESENCE checks (If-None-Match/If-Match is None, or == '*'
        # for a conditional put). A non-text value a handler writes into a conditional header
        # must keep being refused -- a non-conditional operation allows no conditional header,
        # and a conditional PutObject allows no If-Match -- with TransportDefect, __cause__
        # None and zero sends, exactly as on the base. The type check at Authorization fixes
        # PV-1 WITHOUT turning _header into a non-text->absent map, which would have read the
        # value as absent and let the request through (CL-11 §7.1 item 7; §6.1).
        def set_header(name, value):
            def tamper(request, _n=name, _v=value, **kwargs):
                request.headers[_n] = _v
            return tamper

        # GetObject (non-conditional): a non-text If-Match / If-None-Match must be refused.
        for name, value in (('If-Match', 1234), ('If-None-Match', bytearray(b'*'))):
            tx = self.tx()
            tx._client.meta.events.register_first(
                'before-send.s3.GetObject', set_header(name, value))
            r = self.responder(tx._client)
            with self.assertRaises(s3.TransportDefect) as caught:
                tx.get(STATE_KEY)
            self.assertIsNone(caught.exception.__cause__,
                              f'GetObject {name}: __cause__ must be None (CL-11 §6.1)')
            self.assertEqual(r.sent, 0, f'GetObject {name}: zero sends')

        # Conditional PutObject: a non-text If-Match (never allowed on a conditional put)
        # must be refused, not read as absent.
        tx = self.tx()
        tx._client.meta.events.register_first(
            'before-send.s3.PutObject', set_header('If-Match', 1234))
        r = self.responder(tx._client)
        with self.assertRaises(s3.TransportDefect) as caught:
            tx.put_if_absent(STATE_KEY, b'{}')
        self.assertIsNone(caught.exception.__cause__,
                          'PutObject conditional If-Match: __cause__ must be None (CL-11 §6.1)')
        self.assertEqual(r.sent, 0, 'PutObject conditional If-Match: zero sends')

    def test_t23_non_ascii_conditional_header_present_is_refused(self):
        # CB-01 regression. A conditional header PRESENT on the wire but carrying a non-ASCII
        # value (bytes that do not decode as ASCII, e.g. b'\xff') was read by the guard as
        # ABSENT: _header returns None both for an absent header and for a present, non-ASCII
        # value (UnicodeDecodeError branch), and the conditional-header checks tested presence
        # off that None. So on 9737a44 a non-ASCII If-Match on a non-conditional GET, or on a
        # conditional PutObject, slipped through and the request was SENT. The fix judges
        # presence on the RAW header value, so a present non-decodable conditional header is
        # refused with TransportDefect, __cause__ None, zero sends (CL-11 §7.1 item 2.7; §6.1).
        def set_header(name, value):
            def tamper(request, _n=name, _v=value, **kwargs):
                request.headers[_n] = _v
            return tamper

        def set_param_if_match(value):
            # before-parameter-build: the SDK then signs If-Match and prepares its wire bytes,
            # so this does not depend on tampering an already-signed request.
            def tamper(params, _v=value, **kwargs):
                params['IfMatch'] = _v
            return tamper

        # Non-conditional GetObject: a present non-ASCII If-Match / If-None-Match must refuse.
        get_header_cases = [
            ('If-Match', b'\xff'),            # non-ASCII bytes
            ('If-Match', b'"\xff"'),          # non-ASCII bytes, quoted
            ('If-None-Match', bytearray(b'\xff')),  # non-ASCII bytearray
        ]
        for name, value in get_header_cases:
            tx = self.tx()
            tx._client.meta.events.register_first(
                'before-send.s3.GetObject', set_header(name, value))
            r = self.responder(tx._client)
            with self.assertRaises(s3.TransportDefect) as caught:
                tx.get(STATE_KEY)
            self.assertIsNone(caught.exception.__cause__,
                              f'GET {name}={value!r}: __cause__ must be None (CL-11 §6.1)')
            self.assertEqual(r.sent, 0, f'GET {name}={value!r}: zero sends')

        # Conditional PutObject: a present non-ASCII If-Match (never allowed) must refuse.
        tx = self.tx()
        tx._client.meta.events.register_first(
            'before-send.s3.PutObject', set_header('If-Match', b'\xff'))
        r = self.responder(tx._client)
        with self.assertRaises(s3.TransportDefect) as caught:
            tx.put_if_absent(STATE_KEY, b'{}')
        self.assertIsNone(caught.exception.__cause__,
                          'PUT cond If-Match=non-ASCII: __cause__ must be None (CL-11 §6.1)')
        self.assertEqual(r.sent, 0, 'PUT cond If-Match=non-ASCII: zero sends')

        # Parameter-build injection: the SDK signs the header and prepares UTF-8 bytes; the
        # guard must still refuse the present If-Match on a non-conditional GetObject.
        tx = self.tx()
        tx._client.meta.events.register_first(
            'before-parameter-build.s3.GetObject', set_param_if_match('"\u00ff"'))
        r = self.responder(tx._client)
        with self.assertRaises(s3.TransportDefect) as caught:
            tx.get(STATE_KEY)
        self.assertIsNone(caught.exception.__cause__,
                          'GET IfMatch param (UTF-8): __cause__ must be None (CL-11 §6.1)')
        self.assertEqual(r.sent, 0, 'GET IfMatch param (UTF-8): zero sends')

    def test_t23_conditional_header_controls_preserved(self):
        # CB-01 controls: the fix refuses a present non-decodable conditional header WITHOUT
        # breaking the valid cases.
        # (a) ASCII-value conditional header on a non-conditional GET is still refused (it is
        #     present and forbidden there), as on the base.
        tx = self.tx()

        def set_if_match_ascii(request, **kwargs):
            request.headers['If-Match'] = b'"x"'
        tx._client.meta.events.register_first('before-send.s3.GetObject', set_if_match_ascii)
        r = self.responder(tx._client)
        with self.assertRaises(s3.TransportDefect) as caught:
            tx.get(STATE_KEY)
        self.assertIsNone(caught.exception.__cause__)
        self.assertEqual(r.sent, 0)

        # (b) Positive control, non-conditional GET: intact request, no conditional header,
        #     sent exactly once.
        tx = self.tx()
        r = self.responder(tx._client)
        r.respond(200, b'ok', {'Content-Length': '2'})
        tx.get(STATE_KEY)
        self.assertEqual(r.sent, 1)

        # (c) Positive control, conditional PUT: the real signer sets If-None-Match: * and no
        #     If-Match, so the request passes and is sent once. The fix does not reject it.
        tx = self.tx()
        r = self.responder(tx._client)
        r.respond(200, b'', {'x-amz-version-id': 'V1'})
        tx.put_if_absent(STATE_KEY, b'{}')
        self.assertEqual(r.sent, 1)

    def test_t23_valid_explicit_port_and_other_host_still_refused_as_host(self):
        # Preservation (F5): a parseable but unexpected URL (valid explicit port, http, or a
        # different host) is still refused on the host/scheme/port check, NOT as an
        # unparseable URL -- the narrow translation only covers an actual parse failure.
        host = f'{BUCKET}.s3.us-east-1.amazonaws.com'
        for rewrite in (
            lambda u: u.replace(f'{host}/', f'{host}:8443/'),   # valid explicit port
            lambda u: u.replace('https://', 'http://'),          # wrong scheme
            lambda u: u.replace(f'{BUCKET}.s3', 'evil.s3'),      # wrong host
        ):
            tx = self.tx()

            def tamper(request, _r=rewrite, **kwargs):
                request.url = _r(request.url)
            tx._client.meta.events.register_first('before-send.s3.GetObject', tamper)
            r = self.responder(tx._client)
            with self.assertRaises(s3.TransportDefect):
                tx.get(STATE_KEY)
            self.assertEqual(r.sent, 0)

    # -- response lost (T-24, T-25) ----------------------------------------- #

    def test_t24_transport_exceptions_after_send_are_response_lost(self):
        exceptions = [
            botocore.exceptions.ReadTimeoutError(endpoint_url='https://x/'),
            botocore.exceptions.ConnectTimeoutError(endpoint_url='https://x/'),
            botocore.exceptions.EndpointConnectionError(endpoint_url='https://x/'),
            botocore.exceptions.SSLError(endpoint_url='https://x/', error='bad'),
            botocore.exceptions.ProxyConnectionError(proxy_url='https://p/'),
            botocore.exceptions.ConnectionClosedError(endpoint_url='https://x/'),
            urllib3.exceptions.ProtocolError('raw'),
        ]
        for exc in exceptions:
            tx = self.tx()
            r = self.responder(tx._client)
            r.raises(exc)
            with self.assertRaises(ResponseLost) as caught:
                tx.get(STATE_KEY)
            self.assertIs(caught.exception.__cause__, exc)
            self.assertEqual(r.sent, 1)

    def test_t26_pre_send_transport_error_propagates_untranslated(self):
        # F1 regression. A transport-class exception raised BEFORE the send (injected at
        # before-sign) never reached the store, so ResponseLost (remote uncertainty) must
        # NOT be produced: the original exception propagates. One manifestation per class,
        # across the five methods, each with zero sends. On 0554765 the driver translated
        # every one of these to ResponseLost, ignoring the call's sent state.
        pre_send_classes = [
            lambda: botocore.exceptions.EndpointConnectionError(endpoint_url='https://synthetic.invalid/'),
            lambda: botocore.exceptions.ConnectTimeoutError(endpoint_url='https://synthetic.invalid/'),
            lambda: botocore.exceptions.ConnectionClosedError(endpoint_url='https://synthetic.invalid/'),
            lambda: botocore.exceptions.SSLError(endpoint_url='https://synthetic.invalid/', error='bad'),
            lambda: botocore.exceptions.ProxyConnectionError(proxy_url='https://p/'),
            lambda: urllib3.exceptions.ProtocolError('raw'),
        ]

        def run(method_call):
            for make in pre_send_classes:
                exc = make()
                tx = self.tx()
                counter = aws_offline.CountingSends().register(tx._client)
                aws_offline.inject_before_sign(tx._client, exc)
                with self.assertRaises(type(exc)) as caught:
                    method_call(tx)
                # The SAME original exception, not a ResponseLost wrapping it.
                self.assertIs(caught.exception, exc)
                self.assertNotIsInstance(caught.exception, ResponseLost)
                self.assertEqual(counter.count, 0, 'pre-send: zero sends')

        run(lambda tx: tx.get(STATE_KEY))
        run(lambda tx: tx.get_version(RECEIPT_KEY, 'V1'))
        run(lambda tx: tx.put(STATE_KEY, b'{}'))
        run(lambda tx: tx.put_if_absent(STATE_KEY, b'{}'))
        run(lambda tx: tx.list_versions('v2/DEV/x/', None, None))

    def test_t26_client_error_still_maps_by_operation_before_send(self):
        # Preservation (F1): a ClientError whose operation matches is translated by the
        # operation even when the Stubber never actually sent. This must keep working after
        # the F1 fix, which only gates the _RESPONSE_LOST branch on sent.
        import botocore.stub
        tx = self.tx()
        stub = botocore.stub.Stubber(tx._client)
        stub.activate()
        self.addCleanup(stub.deactivate)
        stub.add_client_error('get_object', 'AccessDenied', 'denied', 403)
        with self.assertRaises(StorageError) as caught:
            tx.get(STATE_KEY)
        self.assertEqual((caught.exception.status, caught.exception.code), (403, 'AccessDenied'))

    def test_t25_body_read_failures_are_response_lost(self):
        # Content-Length larger than the body -> IncompleteReadError on read()
        tx = self.tx()
        self.responder(tx._client).respond(200, b'ab', {'Content-Length': '10'})
        with self.assertRaises(ResponseLost):
            tx.get(STATE_KEY)

        # bad checksum header -> FlexibleChecksumError on read()
        tx = self.tx()
        data = b'abc'
        self.responder(tx._client).respond(200, data, {
            'Content-Length': '3', 'x-amz-checksum-sha256': 'AAAA'})
        with self.assertRaises(ResponseLost):
            tx.get(STATE_KEY)

    # -- 200 malformed / 404 (T-27, T-28) ----------------------------------- #

    def test_t27_malformed_success_bodies(self):
        # listing with truncated XML -> StorageError(500, '500')
        tx = self.tx()
        self.responder(tx._client).respond(200, b'<?xml version="1.0"?><ListVersionsResult><Vers')
        with self.assertRaises(StorageError) as caught:
            tx.list_versions('v2/DEV/x/', None, None)
        self.assertEqual(caught.exception.status, 500)

        # PutObject success body that is actually an <Error> -> StorageError(500, 'InternalError')
        tx = self.tx()
        self.responder(tx._client).respond(200, aws_offline.error_xml('InternalError'))
        with self.assertRaises(StorageError) as caught:
            tx.put_if_absent(STATE_KEY, b'{}')
        self.assertEqual((caught.exception.status, caught.exception.code), (500, 'InternalError'))

    def test_t28_404_without_body(self):
        tx = self.tx()
        self.responder(tx._client).respond(404, b'', {'Content-Type': 'text/plain'})
        with self.assertRaises(StorageError) as caught:
            tx.get(STATE_KEY)
        self.assertEqual((caught.exception.status, caught.exception.code), (404, '404'))

    # -- below botocore (T-29) ---------------------------------------------- #

    def test_t29_urllib3_receives_retry_false(self):
        captured = {}

        def recorder(self_pool, method, url, **kwargs):
            captured['retries'] = kwargs.get('retries')
            captured['preload_content'] = kwargs.get('preload_content')
            raise urllib3.exceptions.ProtocolError('x')

        tx = self.tx()
        # T-29 replaces urlopen specifically; the network ban patches the session send one
        # layer above, so lift it and let the real send reach the patched urlopen. No socket
        # is opened: the recorder raises before any connection.
        self.lift_network_ban()
        with mock.patch('urllib3.connectionpool.HTTPConnectionPool.urlopen', recorder):
            with self.assertRaises(ResponseLost):
                tx.put_if_absent(STATE_KEY, b'{}')
        retries = captured['retries']
        self.assertIsInstance(retries, urllib3.util.Retry)
        self.assertEqual(retries.total, False)
        self.assertEqual(retries.redirect, 0)
        self.assertEqual(retries.raise_on_redirect, False)
        self.assertEqual(captured['preload_content'], False)
        # Retry(False).increment reraises the ProtocolError directly
        with self.assertRaises(urllib3.exceptions.ProtocolError):
            urllib3.util.Retry(False).increment(
                method='PUT', url='/k', error=urllib3.exceptions.ProtocolError('x'))

    # -- T-34: 200 structurally invalid member / before-parse boundary ------ #

    def test_t34_invalid_member_after_parse_is_response_lost(self):
        # A well-formed ListVersions body with a structurally invalid member.
        body = aws_offline.list_versions_xml(
            versions=(('v2/DEV/x.json', 'V1'),), is_truncated=False)
        body = body.replace(b'<Size>1</Size>', b'<Size>x</Size>')
        tx = self.tx()
        self.responder(tx._client).respond(200, body)
        with self.assertRaises(ResponseLost):
            tx.list_versions('v2/DEV/x/', None, None)

    def test_t34_errors_before_the_parse_marker_propagate(self):
        # A TypeError injected before the send/parse (before-sign) propagates untranslated.
        tx = self.tx()
        aws_offline.inject_before_sign(tx._client, TypeError('early'))
        with self.assertRaises(TypeError):
            tx.get(STATE_KEY)


if __name__ == '__main__':
    unittest.main()
