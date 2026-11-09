"""ECR transport over boto3 for the ImageRegistry adapter (CL-13 §3.4).

``Boto3EcrTransport`` implements ``RegistryTransport`` over one injected boto3 ECR
client: one ECR API operation per call, copied into the typed results of CL-13 §3.2
without coercion, with the SDK errors translated in the order of §3.4. It never
creates a session or a client, reads no environment, file or credential, corrects no
answer and writes no log. It validates one thing only: a success body must be a JSON
object (below). ``client_config`` and ``new_ecr_client`` are the public factories the
composition uses (decision G2); they use only the session they receive.

What "one request per call" rests on: the client's effective
``retries == {'total_max_attempts': 1, 'mode': 'standard'}``, checked at construction
on ``client.meta.config``, which already merges ``AWS_MAX_ATTEMPTS`` and
``AWS_RETRY_MODE``. The driver adds no resend of its own and registers no retry
handler; a handler registered on the client by someone else is not covered.

What the two markers mean: ``before-send.ecr`` fires when the SDK hands the signed
request to the HTTP layer, so "sent" means "may have reached ECR", not "reached ECR";
``before-parse.ecr`` fires when an HTTP answer is about to be parsed. Both are reset
before each call and belong to that call only. The transport is not safe for
concurrent use from several threads: the markers are per instance (``drivers.ecr``
has no ``threading`` grant), and a reentrant call is refused.

A success body that is not a JSON object is an answer that cannot be interpreted
(the owner's reading (a) of CL-13 §6.5 and §7.4 A, 2026-11-03). botocore 1.43.114 reads
a body that is not JSON, and an empty one, as ``{}``, the same as a valid JSON object
without members, so the check cannot be made on the parsed answer. It is made on the
bytes that ``before-parse.ecr`` receives, in every operation, for every answer the SDK
would return as success (status below 300); error answers keep botocore's error parsing
and rule 1. A body that fails it ends the call as ``ResponseLost`` (rule 3: after the
parse marker), with the reason and the size, never the content. A body whose first
non-whitespace character is ``{`` is decoded as botocore decodes it (UTF-8, then
``json.loads``); any other body is refused without being parsed, so no nesting limit
applies to it. Python's ``json`` also accepts the tokens ``NaN``, ``Infinity`` and
``-Infinity``, which are not JSON (RFC 8259 §6); the check decodes with a
``parse_constant`` that refuses them in any position (CO-08 F1-R01, owner 2026-11-04),
while the string ``"NaN"`` and a number such as ``1e400`` stay accepted. Not covered,
by the owner's scope and without changing what botocore does:

- a JSON object nested beyond the decoder's recursion limit, which depends on the Python
  version; ``json.loads`` raises ``RecursionError`` here, as botocore's own decoding of the
  same text would, and it propagates;
- repeated names in an object: RFC 8259 §4 says they SHOULD be unique and leaves the
  behaviour open; Python's ``json``, and so botocore, keep the last value;
- a lone surrogate escape such as ``"\\ud800"``: the ABNF of RFC 8259 admits it and §8.2
  calls it unpredictable; Python's ``json`` accepts it as the code point.
"""
import json
import re

import boto3
import botocore.client
import botocore.config

from distroless_factory.adapters.ecr_registry import (
    DescribedImage, DescribedRepository, FetchedManifest, FetchFailure, ImageDescription,
    ManifestFetch, PutImageEcho, RepositoryDescription,
)
from distroless_factory.adapters.s3_receipts import ResponseLost, StorageError
from distroless_factory.drivers.s3 import TransportDefect

CONNECT_TIMEOUT_SECONDS = 10
READ_TIMEOUT_SECONDS = 30
RETRIES = {'total_max_attempts': 1, 'mode': 'standard'}
SERVICE_NAME = 'ecr'

_REGION = re.compile(r'^[a-z]{2}-[a-z]+-[0-9]$')


def _require_region(region) -> str:
    if not isinstance(region, str) or _REGION.fullmatch(region) is None:
        raise ValueError(f'region must match {_REGION.pattern}, got {region!r}')
    return region


def _endpoint(region: str) -> str:
    """The regional endpoint of the ECR API (EP-01)."""
    return f'https://api.ecr.{region}.amazonaws.com'


def client_config(region: str) -> botocore.config.Config:
    """The only Config CL-13 §3.4 accepts for the ECR client of this driver."""
    _require_region(region)
    return botocore.config.Config(
        retries=dict(RETRIES),
        connect_timeout=CONNECT_TIMEOUT_SECONDS,
        read_timeout=READ_TIMEOUT_SECONDS,
        ignore_configured_endpoint_urls=True,
        use_fips_endpoint=False,
        use_dualstack_endpoint=False,
    )


def new_ecr_client(session: boto3.session.Session, region: str) -> botocore.client.BaseClient:
    """An ECR client from the injected session only; creating it sends no ECR operation."""
    if not isinstance(session, boto3.session.Session):
        raise TypeError(f'new_ecr_client needs a boto3.session.Session, got {session!r}')
    config = client_config(region)
    return session.client(SERVICE_NAME, region_name=region, config=config)


def _client_problems(client, region) -> list:
    """Every rule of CL-13 §3.4 "Construção" the client breaks; reads only its declared state."""
    problems = []
    region_valid = isinstance(region, str) and _REGION.fullmatch(region) is not None
    if not region_valid:
        problems.append(f'region must match {_REGION.pattern}, got {region!r}')
    meta = getattr(client, 'meta', None)
    service = getattr(getattr(meta, 'service_model', None), 'service_name', None)
    if service != SERVICE_NAME:
        problems.append(f'client service is {service!r}, expected {SERVICE_NAME!r}')
    client_region = getattr(meta, 'region_name', None)
    if client_region != region:
        problems.append(f'client region {client_region!r} differs from {region!r}')
    retries = getattr(getattr(meta, 'config', None), 'retries', None)
    if not isinstance(retries, dict) or type(retries.get('total_max_attempts')) is not int \
            or retries.get('total_max_attempts') != 1 or retries.get('mode') != 'standard':
        problems.append(f'effective retries must have total_max_attempts == 1 and mode == '
                        f"'standard', got {retries!r}")
    endpoint = getattr(meta, 'endpoint_url', None)
    if region_valid and endpoint != _endpoint(region):
        problems.append(f'endpoint_url must be {_endpoint(region)}, got {endpoint!r}')
    if getattr(meta, 'events', None) is None:
        problems.append('client has no event system for the send and parse markers')
    return problems


class _Marks:
    """The two markers of one call (CL-13 §3.4): never inferred from an exception type."""

    __slots__ = ('operation', 'sent', 'parsing')

    def __init__(self, operation: str) -> None:
        self.operation = operation
        self.sent = False
        self.parsing = False


def _event_operation(kwargs) -> str:
    """The ECR operation of an event such as ``before-send.ecr.PutImage``."""
    event_name = kwargs.get('event_name') or ''
    return event_name.rpartition('.')[2]


# The JSON whitespace of RFC 8259 §2, the only characters that may precede the top-level value.
_JSON_WHITESPACE = ' \t\n\r'


def _object_problem(body: bytes) -> str | None:
    """Why a success body is not a JSON object, or None when it is one. Never quotes the body."""
    if not body:
        return 'empty'
    try:
        text = body.decode('utf-8')  # botocore's decoding of a JSON body
    except UnicodeDecodeError:
        return 'not UTF-8 text'
    start = text.lstrip(_JSON_WHITESPACE)
    if not start:
        return 'only whitespace'
    if not start.startswith('{'):
        return 'does not start with {'
    try:
        json.loads(text, parse_constant=_refuse_constant)  # starts with {, decodes: an object
    except _NonJsonConstant:
        return 'NaN, Infinity or -Infinity token'
    except ValueError:
        return 'invalid JSON'
    return None


class _NonJsonConstant(Exception):
    """``json.loads`` met NaN, Infinity or -Infinity, which JSON does not have (RFC 8259 §6)."""


def _refuse_constant(name: str):
    """The ``parse_constant`` of the check: Python's json calls it only for those three tokens."""
    raise _NonJsonConstant(name)


class _NotAJsonObject(Exception):
    """A success body is not a JSON object; raised by the parse marker, converted by ``_call``."""

    def __init__(self, http_status: int, problem: str, size: int) -> None:
        super().__init__(f'the HTTP {http_status} body is not a JSON object ({problem}, {size} bytes)')


class Boto3EcrTransport:
    """RegistryTransport over one injected boto3 ECR client (CL-13 §3.4)."""

    def __init__(self, client: botocore.client.BaseClient, *, region: str) -> None:
        problems = _client_problems(client, region)
        if problems:
            raise ValueError('Boto3EcrTransport rejected: ' + '; '.join(problems))
        # The markers are registered only after every check passed: a rejected
        # construction leaves no handler on the client.
        self._client = client
        self.region = region
        self._active: _Marks | None = None
        client.meta.events.register_first('before-send.ecr', self._mark_sent)
        client.meta.events.register_first('before-parse.ecr', self._mark_parsing)

    # --- the four operations (CL-13 §3.2, §3.4 "Requisições") -----------------------

    def describe_tag(self, registry_id: str, repository: str, tag: str) -> ImageDescription:
        response = self._call('DescribeImages', 'describe_images', {
            'registryId': registry_id, 'repositoryName': repository,
            'imageIds': [{'imageTag': tag}],
        })
        return ImageDescription(entries=_structures(response.get('imageDetails'), _described_image),
                                next_token=response.get('nextToken'))

    def get_manifest(self, registry_id: str, repository: str, digest: str,
                     accepted_media_types: tuple[str, ...]) -> ManifestFetch:
        response = self._call('BatchGetImage', 'batch_get_image', {
            'registryId': registry_id, 'repositoryName': repository,
            'imageIds': [{'imageDigest': digest}],
            'acceptedMediaTypes': list(accepted_media_types),
        })
        return ManifestFetch(images=_structures(response.get('images'), _fetched_manifest),
                             failures=_structures(response.get('failures'), _fetch_failure))

    def put_image(self, registry_id: str, repository: str, manifest: str,
                  media_type: str, tag: str, digest: str) -> PutImageEcho:
        response = self._call('PutImage', 'put_image', {
            'registryId': registry_id, 'repositoryName': repository,
            'imageManifest': manifest, 'imageManifestMediaType': media_type,
            'imageTag': tag, 'imageDigest': digest,
        })
        image = response.get('image')
        if not isinstance(image, dict):
            return PutImageEcho(None, None, None, None)
        image_id = _image_id(image)
        return PutImageEcho(registry_id=image.get('registryId'), repository=image.get('repositoryName'),
                            digest=image_id.get('imageDigest'), tag=image_id.get('imageTag'))

    def describe_repository(self, registry_id: str, repository: str) -> RepositoryDescription:
        response = self._call('DescribeRepositories', 'describe_repositories', {
            'registryId': registry_id, 'repositoryNames': [repository],
        })
        return RepositoryDescription(
            repositories=_structures(response.get('repositories'), _described_repository),
            next_token=response.get('nextToken'))

    # --- one SDK call and its errors (CL-13 §3.4 "Erros", in this order) -------------

    def _call(self, operation: str, client_method: str, params: dict) -> dict:
        if self._active is not None:
            raise TransportDefect(f'{operation}: reentrant driver call during {self._active.operation}')
        sdk_call = getattr(self._client, client_method)
        marks = _Marks(operation)
        self._active = marks
        try:
            # The try covers the SDK call only; converting the answer happens outside,
            # and an exception there is a defect (rule 3).
            return sdk_call(**params)
        except botocore.exceptions.ClientError as error:
            if error.operation_name != operation:
                raise  # a ClientError of another operation propagates untranslated
            raise _storage_error(operation, error) from error
        except _RESPONSE_LOST as error:
            if marks.sent:
                raise ResponseLost(f'{operation}: {type(error).__name__} after the request was '
                                   f'handed to the HTTP layer: {error}') from error
            raise
        except _NotAJsonObject as error:  # rule 3: raised only by the parse marker of this call
            raise ResponseLost(f'{operation}: the answer could not be parsed: {error}') from error
        except (AttributeError, TypeError, ValueError) as error:
            if marks.parsing:
                raise ResponseLost(f'{operation}: the answer could not be parsed') from error
            raise
        finally:
            self._active = None

    def _mark_sent(self, **kwargs):
        marks = self._active
        if marks is not None and _event_operation(kwargs) == marks.operation:
            marks.sent = True
        return None

    def _mark_parsing(self, **kwargs):
        marks = self._active
        if marks is None or _event_operation(kwargs) != marks.operation:
            return None
        marks.parsing = True
        response = kwargs.get('response_dict')
        response = response if isinstance(response, dict) else {}
        http_status, body = response.get('status_code'), response.get('body')
        if type(http_status) is int and http_status >= 300:
            return None  # an error answer: botocore's error parsing and rule 1 decide
        if type(http_status) is not int or not isinstance(body, bytes):
            raise TransportDefect(f'{marks.operation}: the before-parse event carries no int status '
                                  f'and bytes body to check')
        problem = _object_problem(body)
        if problem is not None:
            raise _NotAJsonObject(http_status, problem, len(body))
        return None


def _storage_error(operation: str, error) -> Exception:
    """Rule 1: a ClientError of this operation as StorageError, or TransportDefect if illegible."""
    response = error.response
    metadata = response.get('ResponseMetadata') if isinstance(response, dict) else None
    info = response.get('Error') if isinstance(response, dict) else None
    if not isinstance(metadata, dict) or not isinstance(info, dict):
        return TransportDefect(f'{operation}: ClientError without ResponseMetadata and Error dictionaries')
    status = metadata.get('HTTPStatusCode')
    if type(status) is not int:
        return TransportDefect(f'{operation}: ClientError HTTPStatusCode {status!r} is not an int')
    code = info.get('Code')
    if not isinstance(code, str):
        return TransportDefect(f'{operation}: ClientError Code {code!r} is not text')
    if 'Message' in info:
        message = info['Message']
        if not isinstance(message, str):
            return TransportDefect(f'{operation}: ClientError Message {message!r} is not text')
    else:
        message = ''
    return StorageError(status, code, message)


# --- answer conversion (CL-13 §3.4 "Conversão da resposta") --------------------------
# Absent member: None; list: tuple; a dict element of a list of structures: the typed
# result; any other element and every scalar: as received. botocore validates no answer.

def _structures(value, convert):
    if isinstance(value, list):
        return tuple(convert(item) if isinstance(item, dict) else item for item in value)
    return value


def _scalars(value):
    return tuple(value) if isinstance(value, list) else value


def _image_id(item: dict) -> dict:
    image_id = item.get('imageId')
    return image_id if isinstance(image_id, dict) else {}


def _described_image(item: dict) -> DescribedImage:
    return DescribedImage(registry_id=item.get('registryId'), repository=item.get('repositoryName'),
                          digest=item.get('imageDigest'), tags=_scalars(item.get('imageTags')),
                          status=item.get('imageStatus'))


def _fetched_manifest(item: dict) -> FetchedManifest:
    return FetchedManifest(registry_id=item.get('registryId'), repository=item.get('repositoryName'),
                           digest=_image_id(item).get('imageDigest'),
                           media_type=item.get('imageManifestMediaType'),
                           manifest=item.get('imageManifest'))


def _fetch_failure(item: dict) -> FetchFailure:
    image_id = _image_id(item)
    return FetchFailure(digest=image_id.get('imageDigest'), tag=image_id.get('imageTag'),
                        code=item.get('failureCode'), reason=item.get('failureReason'))


def _exclusion_pair(item):
    return (item.get('filterType'), item.get('filter')) if isinstance(item, dict) else item


def _described_repository(item: dict) -> DescribedRepository:
    filters = item.get('imageTagMutabilityExclusionFilters')
    if isinstance(filters, list):
        filters = tuple(_exclusion_pair(entry) for entry in filters)
    return DescribedRepository(registry_id=item.get('registryId'), name=item.get('repositoryName'),
                               arn=item.get('repositoryArn'), tag_mutability=item.get('imageTagMutability'),
                               exclusion_filters=filters)


# Kept at the bottom so the public names read first; botocore and urllib3 are granted
# third-party dependencies of drivers.ecr (DRIVER_MODULES).
import botocore.exceptions  # noqa: E402
import botocore.parsers  # noqa: E402
import urllib3.exceptions  # noqa: E402

# Exactly the ResponseLost set of CL-11, shared with the S3 driver: no broad base class,
# so credential, configuration and parameter-validation errors propagate untranslated.
_RESPONSE_LOST = (
    botocore.exceptions.ConnectionError,
    botocore.exceptions.HTTPClientError,
    botocore.exceptions.IncompleteReadError,
    botocore.exceptions.FlexibleChecksumError,
    botocore.parsers.ResponseParserError,
    urllib3.exceptions.HTTPError,
)
