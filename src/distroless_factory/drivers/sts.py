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

The answer's envelope is checked before botocore parses it (owner readings of 2026-11-04 on
#17). botocore's query parser looks for ``GetCallerIdentityResult`` under any root and drops
namespaces: a 200 whose root is not ``GetCallerIdentityResponse`` but holds a result would
parse as an identity, and one without a result raises ``KeyError``. The ``before-parse``
hook of the preflight client reads the body with botocore's own XML binding and parser
settings (``xml_root`` of ``drivers/s3_configuration.py``) and, for an answer botocore
would parse as a success (status below 301, its branch in ``ResponseParser.parse``), stops
the call unless the root is ``GetCallerIdentityResponse``, without a namespace or in
``https://sts.amazonaws.com/doc/2011-06-15/`` (the namespace of the examples of the API
page), with exactly one ``GetCallerIdentityResult`` child in the same namespace and no other
child of that local name, in any namespace. The stop is this module's own exception, raised
from that hook and turned into ``ResponseLost``, so the preflight does not conclude; no
``KeyError`` is ever caught. A body that is empty or not XML is left to botocore, whose
``ResponseParserError`` is already ``ResponseLost``. The members of the result stay
unvalidated here: ``judge_identity`` checks them (CL-09 §5.2).

The identity the preflight judges is the one of the result this hook accepted (owner
decision of 2026-11-04 on #17, CO07-D-F03). botocore 1.43.114 takes the result by its local
name among the children of the root (``QueryParser._find_result_wrapped_shape`` over
``_build_name_to_xml_node``, whose ``_node_tag`` drops ``{...}``) and parses the first of
several, so a second ``GetCallerIdentityResult`` in another namespace, before the accepted one,
would be the identity judged. Counted by the text after the last ``}`` of the tag, every child
botocore could name ``GetCallerIdentityResult`` is counted, and one more case is refused that
botocore would not select (a namespace with a line break, which its pattern does not drop).
With a single child of that local name, the one botocore parses is the one accepted here,
whatever its rule among elements of the same name. What this does not bind: the members of
the accepted result, whose namespace is not checked (owner, outside this correction), and a
botocore that looked for the result elsewhere than among the children of the root.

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
from distroless_factory.drivers.s3_configuration import xml_root

CONNECT_TIMEOUT_SECONDS = 10
READ_TIMEOUT_SECONDS = 30
RETRIES = {'mode': 'standard', 'total_max_attempts': 1}
OPERATION = 'GetCallerIdentity'
STS_NAMESPACE = 'https://sts.amazonaws.com/doc/2011-06-15/'
# The roots of a GetCallerIdentity answer that interpret (owner reading of 2026-11-04).
IDENTITY_ROOTS = frozenset({'GetCallerIdentityResponse', f'{{{STS_NAMESPACE}}}GetCallerIdentityResponse'})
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


class _Uninterpretable(Exception):
    """A GetCallerIdentity answer botocore would parse as a success, without the documented envelope."""


def envelope_problem(response_dict: object) -> str | None:
    """Why an answer botocore would parse as a success lacks the documented envelope; None when it
    has it, when botocore takes its error branch (status 301 or more) or when the body is empty or
    not XML, which botocore refuses itself. Never echoes the body."""
    if not isinstance(response_dict, dict):
        return 'the answer has no response dictionary'
    status = response_dict.get('status_code')
    if type(status) is not int:
        return f'the status {status!r} is not an int'
    if status >= 301:
        return None
    root = xml_root(response_dict.get('body'))
    if root is None:
        return None
    if root.tag not in IDENTITY_ROOTS:
        return 'the root of the body is not GetCallerIdentityResponse, without a namespace or in the documented one'
    namespace = root.tag[:-len('GetCallerIdentityResponse')]
    results = sum(1 for child in root if child.tag == namespace + 'GetCallerIdentityResult')
    if results != 1:
        return f'the body has {results} GetCallerIdentityResult elements in the namespace of its root, not one'
    # botocore would parse the first child of this local name, whatever its namespace (CO07-D-F03).
    others = sum(1 for child in root if child.tag.rpartition('}')[2] == 'GetCallerIdentityResult') - results
    if others:
        return (f'the body has {others} GetCallerIdentityResult elements outside the namespace of its root '
                f'besides the one in it, an ambiguous result')
    return None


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

    def parsing(self, response_dict=None, **kwargs):
        self.parsing_started = True
        problem = envelope_problem(response_dict)
        if problem is not None:
            raise _Uninterpretable(problem)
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

    Returns the parsed answer as botocore returned it, parsed from the one result the envelope
    check accepted, with its members unvalidated. Errors follow the
    CL-11 S3 driver table (CL-09 §5.1): a ClientError of GetCallerIdentity becomes
    StorageError(status, code, message), and one of another operation propagates; an
    exception of the CL-11 ResponseLost set becomes ResponseLost only if this call sent
    its request; AttributeError, TypeError or ValueError raised by the SDK call after the
    before-parse marker fired become ResponseLost; an answer without the documented envelope,
    stopped by the before-parse hook, becomes ResponseLost; anything else propagates unchanged.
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
    except _Uninterpretable as error:
        raise ResponseLost(f'caller_identity: {OPERATION}: an answer that does not interpret: {error}') from error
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
