"""S3 transport over boto3 for the two S3 adapters (CL-11).

``S3Transport`` implements both ``ReceiptTransport`` and ``StateTransport`` over one
injected boto3 S3 client, making exactly one HTTP request per method call: no hidden
retry, no region redirect, no second send. ``S3CallGuard`` and ``S3CallScope`` are the
public, reusable pieces the configuration driver of CL-09 builds on; ``TransportDefect``
is the shared exception every ``drivers`` module imports from here.

The driver reads no profile, key, file or environment variable, and holds no
credential: the caller builds the explicit session, and ``new_s3_client`` is the only
way to build the client this driver accepts. Imports, builtins and clock access stay
inside the boundary rules of CL-11 §3 (test_boundaries.py; T-07).
"""
import base64
import hashlib
import threading
from urllib.parse import urlsplit

import boto3
import botocore.client
import botocore.config

from distroless_factory.adapters.s3_receipts import (
    ListedVersion, ListingPage, ResponseLost, StorageError,
)

CONNECT_TIMEOUT_SECONDS = 10
READ_TIMEOUT_SECONDS = 30
MAX_BODY_BYTES = 1_048_576
REFUSED_CODE = 'DriverRefusedResponse'
RETRIES = {'mode': 'standard', 'total_max_attempts': 1}
S3_SETTINGS = {
    'us_east_1_regional_endpoint': 'regional',
    'addressing_style': 'virtual',
    'payload_signing_enabled': True,
    'use_accelerate_endpoint': False,
    'use_dualstack_endpoint': False,
}

# Every operation any S3 client of this module is ever allowed to send.
_ALL_OPERATIONS = frozenset({
    'PutObject', 'GetObject', 'ListObjectVersions', 'GetBucketVersioning', 'GetBucketPolicy',
})
# The three transport operations of S3Transport itself (CL-11 §4.1).
_TRANSPORT_OPERATIONS = frozenset({'PutObject', 'GetObject', 'ListObjectVersions'})

# Key and base-prefix syntax (CL-11 §4.2, §5.1). A logical key starts at v2/.
import re as _re  # noqa: E402  (re is a PURE_STDLIB import; kept with the module body)

_BUCKET = _re.compile(r'[a-z0-9][a-z0-9-]{1,61}[a-z0-9]')
_OWNER = _re.compile(r'[0-9]{12}')
_REGION = _re.compile(r'[a-z]{2}-[a-z]+-[0-9]')
_PREFIX_SEGMENT = _re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,62}')
_LOGICAL_KEY = _re.compile(r'v2/(?:[A-Za-z0-9_-][A-Za-z0-9._-]*/)*(?:[A-Za-z0-9_-][A-Za-z0-9._-]*)?')
_MAX_PHYSICAL_KEY_BYTES = 1024


class TransportDefect(Exception):
    """The driver, the SDK or its caller did what CL-11 forbids; never an answer of the store."""


def client_config(region: str) -> botocore.config.Config:
    """The only Config CL-11 accepts for the S3 client of a driver."""
    return botocore.config.Config(
        region_name=region,
        retries=dict(RETRIES),
        connect_timeout=CONNECT_TIMEOUT_SECONDS,
        read_timeout=READ_TIMEOUT_SECONDS,
        ignore_configured_endpoint_urls=True,
        use_fips_endpoint=False,
        use_dualstack_endpoint=False,
        s3=dict(S3_SETTINGS),
        request_checksum_calculation='when_supported',
        response_checksum_validation='when_supported',
    )


def new_s3_client(session: boto3.session.Session, region: str) -> botocore.client.BaseClient:
    """An S3 client from an explicit session, never from the module-level default session."""
    if not isinstance(session, boto3.session.Session):
        raise TypeError(f'new_s3_client needs a boto3.session.Session, got {session!r}')
    if not isinstance(region, str) or _REGION.fullmatch(region) is None:
        raise TypeError(f'region must match {_REGION.pattern}, got {region!r}')
    return session.client('s3', region_name=region, config=client_config(region))


class S3CallScope:
    """One delimited driver call, tracked in thread-local state for the hooks."""

    def __init__(self, registry: '_CallRegistry', record: '_CallRecord') -> None:
        self._registry = registry
        self._record = record

    @property
    def sent(self) -> bool:
        return self._record.sent

    @property
    def parsing_started(self) -> bool:
        return self._record.parsing_started

    def __enter__(self) -> 'S3CallScope':
        self._registry.enter(self._record)
        return self

    def __exit__(self, exc_type, exc, traceback) -> bool:
        self._registry.leave()
        return False


class _CallRecord:
    """Per-call diagnostic state; the two body checksums are set for a write."""

    __slots__ = ('method', 'operation', 'body', 'conditional', 'sent', 'parsing_started',
                 'redirected', 'content_sha256_hex', 'checksum_sha256_b64')

    def __init__(self, method: str, operation: str, body, conditional: bool) -> None:
        self.method = method
        self.operation = operation
        self.body = body
        self.conditional = conditional
        self.sent = False
        self.parsing_started = False
        self.redirected = False
        if body is None:
            self.content_sha256_hex = None
            self.checksum_sha256_b64 = None
        else:
            digest = hashlib.sha256(body).digest()
            self.content_sha256_hex = hashlib.sha256(body).hexdigest()
            self.checksum_sha256_b64 = base64.b64encode(digest).decode('ascii')


class _CallRegistry:
    """One active call per thread; a reentrant call is a defect."""

    def __init__(self) -> None:
        self._local = threading.local()

    @property
    def active(self):
        return getattr(self._local, 'record', None)

    def enter(self, record: '_CallRecord') -> None:
        if getattr(self._local, 'record', None) is not None:
            raise TransportDefect(f'{record.method}: reentrant driver call')
        self._local.record = record

    def leave(self) -> None:
        self._local.record = None


def _header(headers, name: str):
    """A request header's VALUE decoded as ASCII, or None; a non-ASCII value never matches.

    None here means "no usable ASCII value" -- the header is absent OR present with a
    non-ASCII / non-text value. It must NOT be read as proof of ABSENCE: a present but
    non-decodable value also returns None (CB-01). Callers that need to know whether a
    header is present on the wire test ``headers.get(name) is not None`` directly (the
    conditional-header checks in _before_send do this), and use this helper only to compare
    a header's decoded VALUE (e.g. If-None-Match == '*'). The guard's type checks sit where
    a value is USED as text -- the Authorization ``startswith`` and the URL ``urlsplit``
    (PV-1) -- not here (CL-11 §7.1 items 2.7, 4-7; §6.1).
    """
    value = headers.get(name)
    if value is None:
        return None
    if isinstance(value, bytes):
        try:
            return value.decode('ascii')
        except UnicodeDecodeError:
            return None
    return value


class S3CallGuard:
    """Validates the client and installs the four one-send mechanisms on it (CL-11 §7).

    The client must be exclusive to one guard: any send that did not begin inside a
    ``call`` of this guard is refused with ``TransportDefect``.
    """

    def __init__(self, client: botocore.client.BaseClient, *, bucket: str,
                 expected_owner: str, region: str,
                 allowed_operations: frozenset) -> None:
        if not isinstance(allowed_operations, frozenset) or not allowed_operations \
                or not allowed_operations <= _ALL_OPERATIONS:
            raise ValueError(
                f'allowed_operations must be a non-empty subset of {sorted(_ALL_OPERATIONS)}, '
                f'got {allowed_operations!r}')
        _validate_client(client, bucket=bucket, expected_owner=expected_owner, region=region)
        self._client = client
        self._bucket = bucket
        self._expected_owner = expected_owner
        self._region = region
        self._allowed = allowed_operations
        self._expected_host = f'{bucket}.s3.{region}.amazonaws.com'
        self._registry = _CallRegistry()
        events = client.meta.events
        events.register_first('before-send.s3', self._before_send)
        events.register_first('needs-retry.s3', self._needs_retry)
        events.register_first('before-call.s3', self._suppress_redirect)
        events.register_first('before-parse.s3', self._mark_parsing)

    def call(self, method: str, operation: str, *, body=None,
             conditional: bool = False) -> S3CallScope:
        if operation not in self._allowed:
            raise TransportDefect(f'{method}: {operation} not in allowed_operations')
        if operation == 'PutObject':
            if not isinstance(body, bytes):
                raise TransportDefect(f'{method}: PutObject needs a bytes body')
        else:
            if body is not None:
                raise TransportDefect(f'{method}: {operation} takes no body')
            if conditional:
                raise TransportDefect(f'{method}: {operation} is never conditional')
        if not isinstance(conditional, bool):
            raise TransportDefect(f'{method}: conditional must be a bool')
        return S3CallScope(self._registry, _CallRecord(method, operation, body, conditional))

    # --- hooks -----------------------------------------------------------------

    def _before_send(self, request, **kwargs):
        record = self._registry.active
        operation = _operation_name(kwargs)
        if record is None:
            raise TransportDefect(f'{operation}: send outside a driver call')
        if operation != record.operation or operation not in self._allowed:
            raise TransportDefect(
                f'{record.method}: send of {operation}, expected {record.operation}')
        if record.sent:
            raise TransportDefect(f'{record.method}: second send of {operation}')
        # Parse the prepared URL as part of the guard check. A malformed URL (e.g. a non-
        # numeric or out-of-range port injected into the request) makes urlsplit/.port raise
        # ValueError; that is a guard violation, not caller input, so it becomes a
        # TransportDefect here with zero sends (CL-11 §7.1/§6.1; F5). The narrow scope covers
        # only the URL analysis -- no SDK error is swallowed and no ResponseLost is produced.
        # A prepared URL is str or bytes (what urlsplit accepts); a non-text value a
        # before-send handler wrote into the request (e.g. an int) is checked by type here,
        # BEFORE urlsplit, so it becomes a TransportDefect with __cause__ None rather than an
        # AttributeError from urlsplit calling a string method on a non-string (CL-11 §6.1;
        # PV-1). This is a type check, not a broad except around the URL analysis.
        if not isinstance(request.url, (str, bytes)):
            raise TransportDefect(
                f'{record.method}: send to a non-text URL {request.url!r}') from None
        try:
            url = urlsplit(request.url)
            port = url.port
            scheme = url.scheme
            hostname = url.hostname
        except ValueError:
            raise TransportDefect(
                f'{record.method}: send to an unparseable URL {request.url!r}') from None
        if scheme != 'https' or hostname != self._expected_host or port is not None:
            raise TransportDefect(
                f'{record.method}: send to {request.url!r}, expected host {self._expected_host}')
        headers = request.headers
        # Authorization must be text to be SigV4. A non-text value a before-send handler
        # wrote into the request (a bytearray or an int) is not a signed request, so it is
        # refused here as unsigned rather than reaching str.startswith on a non-string,
        # which raised the wrong class (TypeError/AttributeError) on 400315a (CL-11 §6.1;
        # PV-1). This is a type check at the point of use, so _header stays as the base has
        # it and the conditional-header presence checks below keep refusing a non-text
        # If-Match/If-None-Match instead of reading it as absent.
        authorization = _header(headers, 'Authorization')
        if not isinstance(authorization, str) or not authorization.startswith('AWS4-HMAC-SHA256 '):
            raise TransportDefect(f'{record.method}: request is not SigV4 signed')
        if _header(headers, 'x-amz-expected-bucket-owner') != self._expected_owner:
            raise TransportDefect(f'{record.method}: wrong or missing expected bucket owner')
        # Presence of a conditional header is judged on the RAW value, not the decoded one:
        # a header present on the wire counts as present even when it does not decode as
        # ASCII (CB-01). _header returns None both for an absent header and for a present
        # non-ASCII value, so reading presence off its result let a present, non-decodable
        # If-Match slip through as "absent" and the request was sent (CL-11 §7.1 item 2.7;
        # §6.1). The allowed VALUE (If-None-Match: *) is still compared on the decoded form.
        if_none_match_present = headers.get('If-None-Match') is not None
        if_match_present = headers.get('If-Match') is not None
        if_none_match = _header(headers, 'If-None-Match')
        if record.operation == 'PutObject' and record.conditional:
            if if_none_match != '*' or if_match_present:
                raise TransportDefect(f'{record.method}: conditional write lost If-None-Match: *')
        else:
            if if_none_match_present or if_match_present:
                raise TransportDefect(f'{record.method}: unexpected conditional header')
        if record.operation == 'PutObject':
            if _header(headers, 'x-amz-content-sha256') != record.content_sha256_hex:
                raise TransportDefect(f'{record.method}: payload not SigV4-signed with the body SHA-256')
            if _header(headers, 'x-amz-checksum-sha256') != record.checksum_sha256_b64:
                raise TransportDefect(f'{record.method}: missing or wrong x-amz-checksum-sha256')
        record.sent = True
        return None

    def _needs_retry(self, **kwargs):
        # No handler may ask for a resend: with one attempt and the redirect suppressed,
        # nothing legitimately retries. Returning False means "do not retry".
        return False

    def _suppress_redirect(self, **kwargs):
        context = kwargs.get('context')
        if isinstance(context, dict) and isinstance(context.get('s3_redirect'), dict):
            context['s3_redirect']['redirected'] = True
            record = self._registry.active
            if record is not None:
                record.redirected = True
        return None

    def _mark_parsing(self, **kwargs):
        record = self._registry.active
        if record is not None:
            record.parsing_started = True
        return None


def _operation_name(kwargs) -> str:
    """The S3 operation of the event, read from the aliased event name.

    botocore emits ``before-send.s3.PutObject``; the operation is the last segment.
    """
    event_name = kwargs.get('event_name') or ''
    marker = '.s3.'
    index = event_name.find(marker)
    if index == -1:
        return ''
    return event_name[index + len(marker):]


def _validate_client(client, *, bucket: str, expected_owner: str, region: str) -> None:
    """Reject, before any request, every misconfiguration CL-11 §4.2 can detect."""
    problems = _client_problems(client, bucket=bucket, expected_owner=expected_owner,
                                region=region)
    if problems:
        raise ValueError('S3 client rejected: ' + '; '.join(problems))


def _client_problems(client, *, bucket: str, expected_owner: str, region: str) -> list:
    """The CL-11 §4.2 client/bucket/owner/region problems as a list, without raising for them.

    A wrong-TYPE client still raises ``TypeError`` immediately (§4.2 keeps that class for a
    client that is not a botocore client), because it cannot be inspected further. Every
    other misconfiguration is COLLECTED and returned, so the caller can list it alongside
    the transport-level problems (base_prefix / max_keys) in a single rejection that names
    all violated rules (PV-2, §4.2). This pure collector reads only the client's declared
    configuration and never sends a request or registers a hook.
    """
    problems = []
    if not isinstance(client, botocore.client.BaseClient):
        raise TypeError(f'client must be a botocore client, got {client!r}')
    if not isinstance(bucket, str) or _BUCKET.fullmatch(bucket) is None:
        problems.append(f'bucket must match {_BUCKET.pattern} (3-63 chars, no dot)')
    if not isinstance(expected_owner, str) or _OWNER.fullmatch(expected_owner) is None:
        problems.append('expected_owner must be 12 digits')
    if not isinstance(region, str) or _REGION.fullmatch(region) is None:
        problems.append(f'region must match {_REGION.pattern}')

    meta = client.meta
    service = getattr(getattr(meta, 'service_model', None), 'service_name', None)
    if service != 's3':
        problems.append(f'client service is {service!r}, expected s3')
    if getattr(meta, 'region_name', None) != region:
        problems.append(f'client region {meta.region_name!r} differs from {region!r}')

    config = meta.config
    if _retries(config) != RETRIES:
        problems.append(f'retries must be {RETRIES}, got {getattr(config, "retries", None)!r}')
    if getattr(config, 'connect_timeout', None) != CONNECT_TIMEOUT_SECONDS:
        problems.append(f'connect_timeout must be {CONNECT_TIMEOUT_SECONDS}')
    if getattr(config, 'read_timeout', None) != READ_TIMEOUT_SECONDS:
        problems.append(f'read_timeout must be {READ_TIMEOUT_SECONDS}')
    s3 = getattr(config, 's3', None) or {}
    for key, value in S3_SETTINGS.items():
        if s3.get(key) != value:
            problems.append(f's3.{key} must be {value!r}, got {s3.get(key)!r}')
    if getattr(config, 'request_checksum_calculation', None) != 'when_supported':
        problems.append("request_checksum_calculation must be 'when_supported'")
    if getattr(config, 'response_checksum_validation', None) != 'when_supported':
        problems.append("response_checksum_validation must be 'when_supported'")
    if getattr(config, 'parameter_validation', None) is not True:
        problems.append('parameter_validation must be True')

    if isinstance(region, str) and _REGION.fullmatch(region) is not None:
        expected_endpoint = f'https://s3.{region}.amazonaws.com'
        if getattr(meta, 'endpoint_url', None) != expected_endpoint:
            problems.append(f'endpoint_url must be {expected_endpoint}, '
                            f'got {getattr(meta, "endpoint_url", None)!r}')

    return problems


def _retries(config) -> dict:
    """The effective one-attempt budget; max_attempts: 0 in standard mode is total 1 (P-03)."""
    retries = getattr(config, 'retries', None)
    if not isinstance(retries, dict):
        return {}
    mode = retries.get('mode')
    if 'total_max_attempts' in retries:
        return {'mode': mode, 'total_max_attempts': retries['total_max_attempts']}
    if mode == 'standard' and retries.get('max_attempts') == 0:
        return {'mode': 'standard', 'total_max_attempts': 1}
    return dict(retries)


class S3Transport:
    """ReceiptTransport and StateTransport over one injected boto3 S3 client (CL-11)."""

    def __init__(self, client: botocore.client.BaseClient, *, bucket: str, expected_owner: str,
                 region: str, base_prefix: str = '', max_keys: int | None = None) -> None:
        # Every pure check of BOTH layers runs BEFORE the guard is built, because building
        # the guard registers the four hooks on the injected client. A rejected construction
        # must leave no new hook and the client still usable (CL-11 §4.2; F3), and must list
        # ALL violated rules in one rejection -- the transport-level ones (base_prefix,
        # max_keys) together with the client ones (bucket, owner, region, config). On the
        # base, the transport-level checks raised before _validate_client ran, so when both
        # layers were wrong only the transport rules were named (PV-2). The client problems
        # are now collected and aggregated here; a wrong-TYPE client still raises TypeError
        # inside _client_problems (§4.2 keeps that class). No broad capture.
        problems = _base_prefix_problems(base_prefix)
        if max_keys is not None and (type(max_keys) is not int or not 1 <= max_keys <= 1000):
            problems.append('max_keys must be None or an int in 1..1000')
        problems += _client_problems(client, bucket=bucket, expected_owner=expected_owner,
                                     region=region)
        if problems:
            raise ValueError('S3Transport rejected: ' + '; '.join(problems))
        self._guard = S3CallGuard(client, bucket=bucket, expected_owner=expected_owner,
                                  region=region, allowed_operations=_TRANSPORT_OPERATIONS)
        self._client = client
        self._bucket = bucket
        self._expected_owner = expected_owner
        self._base_prefix = base_prefix
        self._max_keys = max_keys

    # --- writes ----------------------------------------------------------------

    def put_if_absent(self, key: str, body: bytes) -> str | None:
        return self._put(key, body, conditional=True)

    def put(self, key: str, body: bytes) -> str | None:
        return self._put(key, body, conditional=False)

    def _put(self, key: str, body: bytes, *, conditional: bool) -> str | None:
        physical = self._physical_key(key)
        if type(body) is not bytes:
            raise TransportDefect(f'put: body must be bytes, got {type(body).__name__}')
        if len(body) > MAX_BODY_BYTES:
            raise TransportDefect(f'put: body of {len(body)} bytes exceeds {MAX_BODY_BYTES}')
        params = {
            'Bucket': self._bucket,
            'Key': physical,
            'Body': body,
            'ChecksumSHA256': base64.b64encode(hashlib.sha256(body).digest()).decode('ascii'),
            'ExpectedBucketOwner': self._expected_owner,
        }
        if conditional:
            params['IfNoneMatch'] = '*'
        method = 'put_if_absent' if conditional else 'put'
        with self._guard.call(method, 'PutObject', body=body, conditional=conditional):
            response = self._invoke(method, 'put_object', params)
        return response.get('VersionId')

    # --- reads -----------------------------------------------------------------

    def get(self, key: str) -> bytes:
        return self._get('get', key, version_id=None)

    def get_version(self, key: str, version_id: str) -> bytes:
        if not isinstance(version_id, str) or version_id == '':
            raise TransportDefect('get_version: version_id must be non-empty text')
        return self._get('get_version', key, version_id=version_id)

    def _get(self, method: str, key: str, *, version_id: str | None) -> bytes:
        physical = self._physical_key(key)
        params = {'Bucket': self._bucket, 'Key': physical,
                  'ExpectedBucketOwner': self._expected_owner}
        if version_id is not None:
            params['VersionId'] = version_id
        with self._guard.call(method, 'GetObject'):
            response = self._invoke(method, 'get_object', params)
            return self._read_body(method, physical, response, version_id)

    def _read_body(self, method: str, physical: str, response: dict,
                   version_id: str | None) -> bytes:
        if 'Body' not in response:
            raise StorageError(200, REFUSED_CODE, f'{method}: response has no Body')
        body = response['Body']
        try:
            if response.get('DeleteMarker') is True:
                raise StorageError(200, REFUSED_CODE, f'{method}: success response is a delete marker')
            length = response.get('ContentLength')
            if type(length) is not int or isinstance(length, bool) \
                    or not 0 <= length <= MAX_BODY_BYTES:
                raise StorageError(200, REFUSED_CODE,
                                   f'{method}: ContentLength {length!r} absent or out of range')
            if version_id is not None and response.get('VersionId') != version_id:
                raise StorageError(200, REFUSED_CODE,
                                   f'{method}: response VersionId {response.get("VersionId")!r} '
                                   f'differs from the requested version')
            try:
                data = body.read()
            except _RESPONSE_LOST as error:
                raise ResponseLost(
                    f'{method}: GetObject body: {type(error).__name__}: {error}') from error
        finally:
            body.close()
        return data

    # --- listing ---------------------------------------------------------------

    def list_versions(self, prefix: str, key_marker: str | None,
                      version_id_marker: str | None) -> ListingPage:
        physical_prefix = self._physical_key(prefix)
        if (key_marker is None) != (version_id_marker is None):
            raise TransportDefect('list_versions: supply both markers or neither')
        if key_marker is not None:
            # Both markers present must be non-empty text, checked locally before the SDK
            # (CL-11 §5.1; F4). The markers stay opaque: the literal "null" and any valid
            # Unicode string are accepted as-is; only the type and emptiness are enforced,
            # never the logical-key grammar.
            if not isinstance(key_marker, str) or key_marker == '' \
                    or not isinstance(version_id_marker, str) or version_id_marker == '':
                raise TransportDefect('list_versions: markers must be non-empty text when present')
        params = {'Bucket': self._bucket, 'Prefix': physical_prefix,
                  'ExpectedBucketOwner': self._expected_owner}
        if key_marker is not None:
            params['KeyMarker'] = key_marker
            params['VersionIdMarker'] = version_id_marker
        if self._max_keys is not None:
            params['MaxKeys'] = self._max_keys
        with self._guard.call('list_versions', 'ListObjectVersions'):
            response = self._invoke('list_versions', 'list_object_versions', params)
        return self._listing_page(response)

    def _listing_page(self, response: dict) -> ListingPage:
        if response.get('CommonPrefixes'):
            raise StorageError(200, REFUSED_CODE, 'list_versions: unexpected CommonPrefixes')
        entries = []
        for raw, is_marker in ((response.get('Versions') or (), False),
                               (response.get('DeleteMarkers') or (), True)):
            for item in raw:
                key = item.get('Key')
                if not isinstance(key, str):
                    # A non-text key passes through; the adapter refuses it as malformed.
                    entries.append(ListedVersion(key, item.get('VersionId'), is_marker))
                    continue
                if not key.startswith(self._base_prefix):
                    raise StorageError(200, REFUSED_CODE,
                                       'list_versions: listed key outside the base prefix')
                entries.append(ListedVersion(key[len(self._base_prefix):],
                                             item.get('VersionId'), is_marker))
        is_truncated = response.get('IsTruncated')
        next_key = response.get('NextKeyMarker')
        next_version = response.get('NextVersionIdMarker')
        if is_truncated is False:
            if next_key == '':
                next_key = None
            if next_version == '':
                next_version = None
        return ListingPage(tuple(entries), is_truncated, next_key, next_version)

    # --- helpers ---------------------------------------------------------------

    def _invoke(self, method: str, client_method: str, params: dict) -> dict:
        try:
            return getattr(self._client, client_method)(**params)
        except botocore.exceptions.ClientError as error:
            self._translate_client_error(method, params['Key'] if 'Key' in params
                                         else params.get('Prefix', ''), error)
        except _RESPONSE_LOST as error:
            # ResponseLost is remote uncertainty: it applies only once the active call has
            # actually sent (CL-11 §6.1). A transport-class error raised BEFORE the send
            # (e.g. an EndpointConnectionError injected at before-sign) never reached the
            # store, so it propagates untranslated (T-26 pre-send; F1).
            record = self._guard._registry.active
            if record is not None and record.sent:
                raise ResponseLost(
                    f'{method}: {_sdk_operation(client_method)}: '
                    f'{type(error).__name__}: {error}') from error
            raise
        except (AttributeError, TypeError, ValueError) as error:
            record = self._guard._registry.active
            if record is not None and record.parsing_started:
                raise ResponseLost(
                    f'{method}: {_sdk_operation(client_method)}: '
                    f'{type(error).__name__}: {error}') from error
            raise

    def _translate_client_error(self, method: str, key: str,
                                error: 'botocore.exceptions.ClientError') -> None:
        if error.operation_name != _operation_for(method):
            raise error
        response = error.response
        if not isinstance(response, dict):
            raise TransportDefect(f'{method}: ClientError without a dict response') from error
        metadata = response.get('ResponseMetadata')
        info = response.get('Error')
        if not isinstance(metadata, dict) or not isinstance(info, dict):
            raise TransportDefect(f'{method}: ClientError missing ResponseMetadata/Error') from error
        status = metadata.get('HTTPStatusCode')
        if type(status) is not int or isinstance(status, bool):
            raise TransportDefect(f'{method}: ClientError HTTPStatusCode {status!r} not an int') from error
        code = info.get('Code')
        if not isinstance(code, str):
            raise TransportDefect(f'{method}: ClientError Code {code!r} not text') from error
        # CL-11 §6.1/C11-24: Message is str OR absent. Only an ABSENT key is "no message"
        # (-> ''). A Message key PRESENT but not str -- including None, which is how botocore
        # reads an empty <Message/> element off the wire -- is a present non-text value, i.e.
        # an illegible error, so it is a TransportDefect with the ClientError as cause (F2,
        # Option B). Code may be empty and the status keeps its integer value: no new range.
        if 'Message' not in info:
            message = ''
        else:
            message = info['Message']
            if not isinstance(message, str):
                raise TransportDefect(f'{method}: ClientError Message {message!r} not text') from error
        raise StorageError(status, code, message) from error

    def _physical_key(self, key: str) -> str:
        if not isinstance(key, str) or _LOGICAL_KEY.fullmatch(key) is None:
            raise TransportDefect(f'key must match {_LOGICAL_KEY.pattern}, got {key!r}')
        if '//' in key or '/./' in key or '/../' in key \
                or key.endswith(('/.', '/..')) or '/' not in key:
            raise TransportDefect(f'key has an empty or dot segment: {key!r}')
        physical = self._base_prefix + key
        if len(physical.encode('utf-8')) > _MAX_PHYSICAL_KEY_BYTES:
            raise TransportDefect(f'physical key exceeds {_MAX_PHYSICAL_KEY_BYTES} bytes')
        return physical


# Import for exception handling kept at the bottom so the module's public names read
# first; botocore is a granted third-party dependency (CL-11 §3, DRIVER_MODULES).
import botocore.exceptions  # noqa: E402
import botocore.parsers  # noqa: E402
import urllib3.exceptions  # noqa: E402

# Exactly the classes CL-11 §6.1 lists: a response may have reached the store, and no
# usable answer came back. No broad base class, so credential, config and validation
# errors propagate untranslated.
_RESPONSE_LOST = (
    botocore.exceptions.ConnectionError,
    botocore.exceptions.HTTPClientError,
    botocore.exceptions.IncompleteReadError,
    botocore.exceptions.FlexibleChecksumError,
    botocore.parsers.ResponseParserError,
    urllib3.exceptions.HTTPError,
)

_SDK_OPERATION = {
    'put_object': 'PutObject',
    'get_object': 'GetObject',
    'list_object_versions': 'ListObjectVersions',
}
_METHOD_OPERATION = {
    'put_if_absent': 'PutObject',
    'put': 'PutObject',
    'get': 'GetObject',
    'get_version': 'GetObject',
    'list_versions': 'ListObjectVersions',
}


def _sdk_operation(client_method: str) -> str:
    return _SDK_OPERATION[client_method]


def _operation_for(method: str) -> str:
    return _METHOD_OPERATION[method]


def _base_prefix_problems(base_prefix: str) -> list:
    problems = []
    if not isinstance(base_prefix, str):
        return ['base_prefix must be text']
    if base_prefix == '':
        return problems
    if base_prefix.startswith('/'):
        problems.append('base_prefix must not start with /')
    segments = base_prefix.split('/')
    if segments[-1] != '':
        problems.append('base_prefix must end with /')
        body = segments
    else:
        body = segments[:-1]
    if not 1 <= len(body) <= 4:
        problems.append('base_prefix has 1 to 4 segments')
    for index, segment in enumerate(body):
        if _PREFIX_SEGMENT.fullmatch(segment) is None:
            problems.append(f'base_prefix segment {segment!r} is empty or not ASCII-safe')
        if index == 0 and segment == 'v2':
            problems.append("base_prefix first segment must not be 'v2'")
    return problems
