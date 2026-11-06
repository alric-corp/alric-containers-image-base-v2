"""Bucket configuration reads of the DEV destination gates (CL-09 §6.3, §4.3).

``S3BucketConfiguration`` implements ``BucketConfigurationTransport`` over its own S3
client from ``new_s3_client`` (CL-11). It builds no guard of its own: ``S3CallGuard`` of
``drivers/s3.py`` validates the client before any request (service, region, retries,
timeouts, endpoint ``https://s3.<region>.amazonaws.com``) and installs the four one-send
mechanisms (one attempt, the ``before-send`` guard with the operation list and the
expected host, the ``needs-retry`` veto and the suppressed redirector), here with the
list ``GetBucketVersioning`` and ``GetBucketPolicy``. Every read sends
``ExpectedBucketOwner``.

Error translation is this module's own, by the CL-11 table (CL-09 §5.1): a ``ClientError``
of the operation called becomes ``StorageError(status, code, message)``, an illegible
one ``TransportDefect``; an exception of the CL-11 ``ResponseLost`` set becomes
``ResponseLost`` only if this call sent its request; ``AttributeError``, ``TypeError`` or
``ValueError`` raised by the SDK call after the ``before-parse`` marker become
``ResponseLost``; anything else propagates unchanged. The driver does not interpret the
members: botocore does not validate responses, and the adapter checks type and presence.

The one exception is the root of a ``GetBucketVersioning`` answer (owner reading of
2026-11-04 on #17): botocore's REST-XML parser reads ``Status`` under any root and drops
namespaces, so ``<Foo><Status>Enabled</Status></Foo>`` would read as ``Enabled``. A
``before-parse`` hook of this driver, for that operation only, records the root of the
body botocore is about to parse, with botocore's own XML binding (``botocore.compat``) and
the parser settings of ``BaseXMLResponseParser._parse_xml_string_to_dom``. When the SDK call
returns, the answer is used only if that root is ``VersioningConfiguration`` without a
namespace, as in the response syntax of the API page, or in the namespace of its three
examples; another root, another namespace, an empty body or one that is not XML is an
answer that does not interpret, ``ResponseLost`` (the §6.4 path of a body botocore cannot
parse), so the check does not conclude. An answer that did not come through the parser at
all (a short-circuit before the send, as the ``Stubber`` does) is ``TransportDefect``. The
check runs after the SDK returned, so a 200 that botocore itself turns into an error
(``_handle_200_error``: a body that is not XML or an ``Error`` root) keeps its own path,
``StorageError``, whatever the order of the two hooks. ``GetBucketPolicy`` has no root to
check: its payload is the policy text itself.

What this does not cover: the real bucket, IAM, the real redirect and a configuration
change after the read (CL-09 §6.5, §11.4).
"""
import threading

from botocore.compat import ETree, XMLParseError
import botocore.exceptions
import botocore.parsers
import urllib3.exceptions

from distroless_factory.adapters.s3_receipts import ResponseLost, StorageError
from distroless_factory.drivers.s3 import S3CallGuard, TransportDefect

OPERATIONS = frozenset({'GetBucketVersioning', 'GetBucketPolicy'})
S3_NAMESPACE = 'http://s3.amazonaws.com/doc/2006-03-01/'
# The roots of a GetBucketVersioning answer that interpret: the response syntax of the API
# page has no namespace, and its three examples use the S3 one (owner reading of 2026-11-04).
VERSIONING_ROOTS = frozenset({'VersioningConfiguration', f'{{{S3_NAMESPACE}}}VersioningConfiguration'})

# Exactly the classes of the CL-11 ResponseLost set (CL-11 §6.1; CL-09 §5.1).
RESPONSE_LOST = (
    botocore.exceptions.ConnectionError,
    botocore.exceptions.HTTPClientError,
    botocore.exceptions.IncompleteReadError,
    botocore.exceptions.FlexibleChecksumError,
    botocore.parsers.ResponseParserError,
    urllib3.exceptions.HTTPError,
)


def xml_root(body: object) -> object:
    """The root element of ``body`` as botocore's XML parser builds it, or None when the body
    is not bytes or not XML: the binding and settings of
    ``BaseXMLResponseParser._parse_xml_string_to_dom`` (botocore 1.43.114)."""
    if not isinstance(body, bytes):
        return None
    try:
        parser = ETree.XMLParser(target=ETree.TreeBuilder(), encoding='utf-8')
        parser.feed(body)
        return parser.close()
    except XMLParseError:
        return None


def root_problem(body: object, roots: frozenset, name: str) -> str | None:
    """Why ``body`` does not have one of ``roots`` (None when it does); never echoes the body."""
    if body == b'':
        return 'the body is empty'
    root = xml_root(body)
    if root is None:
        return 'the body is not XML'
    if root.tag not in roots:
        return f'the root of the body is not {name}, without a namespace or in the documented one'
    return None


def storage_error(operation: str, error: botocore.exceptions.ClientError) -> Exception:
    """The CL-11 translation of a ClientError of ``operation`` (BC-01); one of another
    operation is returned unchanged, for the caller to re-raise."""
    if error.operation_name != operation:
        return error
    response = error.response
    if not isinstance(response, dict):
        return TransportDefect(f'{operation}: ClientError without a dict response')
    metadata, info = response.get('ResponseMetadata'), response.get('Error')
    if not isinstance(metadata, dict) or not isinstance(info, dict):
        return TransportDefect(f'{operation}: ClientError missing ResponseMetadata/Error')
    status = metadata.get('HTTPStatusCode')
    if type(status) is not int:
        return TransportDefect(f'{operation}: ClientError HTTPStatusCode {status!r} not an int')
    code = info.get('Code')
    if not isinstance(code, str):
        return TransportDefect(f'{operation}: ClientError Code {code!r} not text')
    message = info.get('Message', '')
    if not isinstance(message, str):
        return TransportDefect(f'{operation}: ClientError Message {message!r} not text')
    return StorageError(status, code, message)


class S3BucketConfiguration:
    """BucketConfigurationTransport over its own S3 client from new_s3_client (CL-11), with the
    four one-send mechanisms of the CL-11 driver installed for GetBucketVersioning and GetBucketPolicy."""

    def __init__(self, client: object, bucket: str, expected_owner: str, region: str) -> None:
        # The guard validates the client as the CL-11 constructor does, without any
        # request, and only then registers its hooks (ValueError or TypeError otherwise).
        self._guard = S3CallGuard(client, bucket=bucket, expected_owner=expected_owner, region=region,
                                  allowed_operations=OPERATIONS)
        self._client = client
        self._bucket = bucket
        self._expected_owner = expected_owner
        # What the before-parse hook saw for the GetBucketVersioning call of this thread.
        self._seen = threading.local()
        client.meta.events.register('before-parse.s3.GetBucketVersioning', self._versioning_body)

    def versioning_status(self) -> object:
        """GetBucketVersioning: the Status member as returned, None when absent, from a body
        whose root is VersioningConfiguration (ResponseLost otherwise)."""
        return self._invoke('versioning_status', 'GetBucketVersioning',
                            self._client.get_bucket_versioning, roots=VERSIONING_ROOTS).get('Status')

    def policy_document(self) -> object:
        """GetBucketPolicy: the Policy member as returned."""
        return self._invoke('policy_document', 'GetBucketPolicy', self._client.get_bucket_policy).get('Policy')

    def _versioning_body(self, response_dict=None, **kwargs):
        seen = self._seen
        if getattr(seen, 'waiting', False):
            seen.waiting = False
            seen.parsed = True
            body = response_dict.get('body') if isinstance(response_dict, dict) else None
            seen.problem = root_problem(body, VERSIONING_ROOTS, 'VersioningConfiguration')
        return None

    def _invoke(self, method, operation, call, roots=None):
        with self._guard.call(method, operation) as scope:
            seen = self._seen
            seen.waiting, seen.parsed, seen.problem = roots is not None, False, None
            try:
                response = call(Bucket=self._bucket, ExpectedBucketOwner=self._expected_owner)
            except botocore.exceptions.ClientError as error:
                translated = storage_error(operation, error)
                if translated is error:
                    raise
                raise translated from error
            except RESPONSE_LOST as error:
                if scope.sent:
                    raise ResponseLost(f'{method}: {operation}: {type(error).__name__}') from error
                raise
            except (AttributeError, TypeError, ValueError) as error:
                if scope.parsing_started:
                    raise ResponseLost(f'{method}: {operation}: {type(error).__name__}') from error
                raise
            finally:
                seen.waiting = False
            if roots is not None:
                if not seen.parsed:
                    raise TransportDefect(f'{method}: {operation}: the answer did not come from a parsed response')
                if seen.problem is not None:
                    raise ResponseLost(f'{method}: {operation}: an answer that does not interpret: {seen.problem}')
            return response
