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
answer: botocore does not validate responses, and the adapter checks type and presence.

What this does not cover: the real bucket, IAM, the real redirect and a configuration
change after the read (CL-09 §6.5, §11.4).
"""
import botocore.exceptions
import botocore.parsers
import urllib3.exceptions

from distroless_factory.adapters.s3_receipts import ResponseLost, StorageError
from distroless_factory.drivers.s3 import S3CallGuard, TransportDefect

OPERATIONS = frozenset({'GetBucketVersioning', 'GetBucketPolicy'})

# Exactly the classes of the CL-11 ResponseLost set (CL-11 §6.1; CL-09 §5.1).
RESPONSE_LOST = (
    botocore.exceptions.ConnectionError,
    botocore.exceptions.HTTPClientError,
    botocore.exceptions.IncompleteReadError,
    botocore.exceptions.FlexibleChecksumError,
    botocore.parsers.ResponseParserError,
    urllib3.exceptions.HTTPError,
)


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

    def versioning_status(self) -> object:
        """GetBucketVersioning: the Status member as returned, None when absent."""
        return self._invoke('versioning_status', 'GetBucketVersioning',
                            self._client.get_bucket_versioning).get('Status')

    def policy_document(self) -> object:
        """GetBucketPolicy: the Policy member as returned."""
        return self._invoke('policy_document', 'GetBucketPolicy', self._client.get_bucket_policy).get('Policy')

    def _invoke(self, method, operation, call):
        with self._guard.call(method, operation) as scope:
            try:
                return call(Bucket=self._bucket, ExpectedBucketOwner=self._expected_owner)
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
