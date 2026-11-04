"""Session of the named profile and the identity preflight (CL-09 §4.4, §5.1).

``open_session`` pins, on the botocore session and before the boto3 session, any client
or credential exists, the variables and the default ``Config`` of CL-09 §4.4: expected
region, regional STS endpoint, configured endpoints ignored, FIPS and dual-stack off,
one attempt and 10 s / 30 s. The variables win over the environment and the profile, and
the default ``Config`` reaches the internal STS client of the credential provider too
(``AssumeRole`` or ``AssumeRoleWithWebIdentity``, by the profile; V-17, V-20). With an
explicit profile botocore drops the environment provider (V-04); this driver also drops
the four providers that follow the profile's own in the chain (``ec2-credentials-file``,
``boto-config``, ``container-role`` and ``iam-role``), so the only requests before the
``GetCallerIdentity`` are the ones of the profile's credential provider: a profile without
credentials ends in ``NoCredentialsError``, never in a container or instance metadata call.

``caller_identity`` sends one ``GetCallerIdentity`` on ``https://sts.<region>.amazonaws.com``
from a client of that session: the endpoint, retries and timeouts are checked before any
request (``TransportDefect`` otherwise), and its own hooks refuse a send to another URL or
a second send, veto any retry and mark the start of parsing. Errors follow the CL-11 table
(CL-09 §5.1), with this module's own translation.

What this does not cover: the real STS, IAM and trust, a hosted OIDC token and the
renewal of a session near its end (CL-09 §10.4, §11.4).
"""
import re

import boto3
import botocore.config
import botocore.credentials
import botocore.exceptions
import botocore.parsers
import botocore.session
import urllib3.exceptions

from distroless_factory.adapters.s3_receipts import ResponseLost, StorageError
from distroless_factory.drivers.s3 import TransportDefect

CONNECT_TIMEOUT_SECONDS = 10
READ_TIMEOUT_SECONDS = 30
RETRIES = {'mode': 'standard', 'total_max_attempts': 1}
OPERATION = 'GetCallerIdentity'
_REGION = re.compile(r'[a-z]{2}-[a-z]+-[0-9]')
_PROFILE = re.compile(r'[A-Za-z0-9][A-Za-z0-9._@+=,-]{0,127}')
# Providers after the profile's own in botocore's chain; none of them reads the profile.
_NOT_THE_PROFILE = ('ec2-credentials-file', 'boto-config', 'container-role', 'iam-role')

# Exactly the classes of the CL-11 ResponseLost set (CL-11 §6.1; CL-09 §5.1).
RESPONSE_LOST = (
    botocore.exceptions.ConnectionError,
    botocore.exceptions.HTTPClientError,
    botocore.exceptions.IncompleteReadError,
    botocore.exceptions.FlexibleChecksumError,
    botocore.parsers.ResponseParserError,
    urllib3.exceptions.HTTPError,
)


class ProfileNotConfigured(Exception):
    """The named profile is not in the local AWS configuration (a configuration fact, exit 2)."""


def session_variables(region: str) -> dict:
    """The botocore session variables of CL-09 §4.4."""
    return {
        'region': region,
        'sts_regional_endpoints': 'regional',
        'retry_mode': 'standard',
        'max_attempts': 1,
        'ignore_configured_endpoint_urls': True,
        'use_fips_endpoint': False,
        'use_dualstack_endpoint': False,
    }


def client_config(region: str) -> botocore.config.Config:
    """The default Config of the session and the Config of the preflight client."""
    return botocore.config.Config(
        region_name=region,
        connect_timeout=CONNECT_TIMEOUT_SECONDS,
        read_timeout=READ_TIMEOUT_SECONDS,
        retries=dict(RETRIES),
        ignore_configured_endpoint_urls=True,
        use_fips_endpoint=False,
        use_dualstack_endpoint=False,
    )


def _require_region(region):
    if not isinstance(region, str) or _REGION.fullmatch(region) is None:
        raise ValueError(f'region must match {_REGION.pattern}, got {region!r}')


def open_session(profile: str, region: str) -> object:
    """A boto3 session bound to exactly this named profile, over a botocore session pinned as in CL-09 §4.4."""
    if not isinstance(profile, str) or _PROFILE.fullmatch(profile) is None or profile.lower() == 'default':
        raise ValueError(f'profile must be an explicit named profile, got {profile!r}')
    _require_region(region)
    core = botocore.session.Session()
    for name, value in session_variables(region).items():
        core.set_config_variable(name, value)
    core.set_default_client_config(client_config(region))
    try:
        session = boto3.session.Session(botocore_session=core, profile_name=profile)
    except botocore.exceptions.ProfileNotFound as error:
        raise ProfileNotConfigured(f'the profile {profile!r} is not in the AWS configuration') from error
    resolver = botocore.credentials.create_credential_resolver(core, region_name=region)
    for name in _NOT_THE_PROFILE:
        resolver.remove(name)
    core.register_component('credential_provider', resolver)
    return session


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


class _OneSend:
    """The hooks of one preflight client: one send to the expected URL, no retry."""

    def __init__(self, url: str) -> None:
        self.url = url
        self.sent = False
        self.parsing_started = False

    def before_send(self, request, **kwargs):
        operation = (kwargs.get('event_name') or '').rpartition('.')[2]
        if operation != OPERATION:
            raise TransportDefect(f'caller_identity: send of {operation!r}, expected {OPERATION}')
        if self.sent:
            raise TransportDefect(f'caller_identity: second send of {OPERATION}')
        if request.url != self.url:
            raise TransportDefect(f'caller_identity: send to {request.url!r}, expected {self.url}')
        self.sent = True
        return None

    def no_retry(self, **kwargs):
        return False

    def parsing(self, **kwargs):
        self.parsing_started = True
        return None


def _client_problems(client, region):
    expected = f'https://sts.{region}.amazonaws.com'
    config = client.meta.config
    problems = []
    if client.meta.endpoint_url != expected:
        problems.append(f'endpoint {client.meta.endpoint_url!r}, expected {expected}')
    if client.meta.region_name != region:
        problems.append(f'region {client.meta.region_name!r}, expected {region}')
    if config.retries != RETRIES:
        problems.append(f'retries {config.retries!r}, expected {RETRIES}')
    if (config.connect_timeout, config.read_timeout) != (CONNECT_TIMEOUT_SECONDS, READ_TIMEOUT_SECONDS):
        problems.append(f'timeouts {(config.connect_timeout, config.read_timeout)!r}, expected '
                        f'{(CONNECT_TIMEOUT_SECONDS, READ_TIMEOUT_SECONDS)}')
    return expected, problems


def caller_identity(session: object, region: str) -> object:
    """One GetCallerIdentity on https://sts.<region>.amazonaws.com, never retried.

    Returns the parsed answer as botocore returned it, unvalidated. Errors follow the
    CL-11 S3 driver table (CL-09 §5.1): a ClientError of GetCallerIdentity becomes
    StorageError(status, code, message), and one of another operation propagates; an
    exception of the CL-11 ResponseLost set becomes ResponseLost only if this call sent
    its request; AttributeError, TypeError or ValueError raised by the SDK call after the
    before-parse marker fired become ResponseLost; anything else propagates unchanged.
    """
    if not isinstance(session, boto3.session.Session):
        raise TypeError(f'caller_identity needs a boto3.session.Session, got {session!r}')
    _require_region(region)
    client = session.client('sts', region_name=region, config=client_config(region))
    expected, problems = _client_problems(client, region)
    if problems:
        raise TransportDefect('caller_identity: STS client rejected: ' + '; '.join(problems))
    hooks = _OneSend(expected + '/')
    events = client.meta.events
    events.register_first('before-send.sts', hooks.before_send)
    events.register_first('needs-retry.sts', hooks.no_retry)
    events.register_first('before-parse.sts', hooks.parsing)
    try:
        return client.get_caller_identity()
    except botocore.exceptions.ClientError as error:
        translated = storage_error(OPERATION, error)
        if translated is error:
            raise
        raise translated from error
    except RESPONSE_LOST as error:
        if hooks.sent:
            raise ResponseLost(f'caller_identity: {OPERATION}: {type(error).__name__}') from error
        raise
    except (AttributeError, TypeError, ValueError) as error:
        if hooks.parsing_started:
            raise ResponseLost(f'caller_identity: {OPERATION}: {type(error).__name__}') from error
        raise
