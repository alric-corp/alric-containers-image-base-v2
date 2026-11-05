"""Session, clients and the read-only guard (lição 8: every read is bound to DEV and to a host).

The session follows CL-09 §4.4 (as CL-11 §9.3, step 1, does for the KI-08 runner): set on the
botocore session, before any client or credential, the region, the regional STS endpoint, one
attempt, the 10/30 s timeouts, configured endpoints ignored and no FIPS or dual-stack, then the
explicit named profile. Three environment variables that would move a request to another host are
refused before the session exists: any ``AWS_ENDPOINT_URL*``, ``AWS_USE_FIPS_ENDPOINT`` and
``AWS_USE_DUALSTACK_ENDPOINT``.

The guard has two layers, both installed on the session before any client exists, so every
client inherits them:

* ``provide-client-params``, the first event of every call, refuses any operation outside the
  phase's closed list. It runs before the request is built, so a refused operation sends nothing.
* ``before-send``, the last event before the network, checks the operation again and the host,
  and counts each send. A send to any other host (another region, a redirect) is refused.

Neither layer is a permission: they are what this tool can call. AWS still applies the owner's
IAM permissions. What the guard does not cover: a botocore credential provider sends its own
STS request (``AssumeRole`` or ``AssumeRoleWithWebIdentity``) when the named profile is of that
kind; that request is not an operation of a client and is outside the closed list.
"""

import urllib.parse

import boto3.session
import botocore.config
import botocore.session

from . import ACCOUNT, REGION, V1_TFSTATE_REGION

REFUSED_ENVIRONMENT_EXACT = ('AWS_USE_FIPS_ENDPOINT', 'AWS_USE_DUALSTACK_ENDPOINT')
REFUSED_ENVIRONMENT_PREFIX = 'AWS_ENDPOINT_URL'

# CL-09 §4.4, text of the recipe.
SESSION_VARIABLES = {
    'region': REGION,
    'sts_regional_endpoints': 'regional',
    'retry_mode': 'standard',
    'max_attempts': 1,
    'ignore_configured_endpoint_urls': True,
    'use_fips_endpoint': False,
    'use_dualstack_endpoint': False,
}


def default_client_config(region=REGION):
    return botocore.config.Config(
        region_name=region,
        connect_timeout=10,
        read_timeout=30,
        retries={'mode': 'standard', 'total_max_attempts': 1},
        ignore_configured_endpoint_urls=True,
        use_fips_endpoint=False,
        use_dualstack_endpoint=False,
    )


# Client key -> (service name, region, endpoint the client must resolve, host rule for sends).
def _exact(host):
    return lambda candidate: candidate == host


def _s3_hosts(region):
    base = f's3.{region}.amazonaws.com'
    return lambda candidate: candidate == base or (candidate.endswith('.' + base) and candidate.count('.') == base.count('.') + 1)


CLIENTS = {
    'sts': ('sts', REGION, 'https://sts.us-east-1.amazonaws.com', _exact('sts.us-east-1.amazonaws.com')),
    's3': ('s3', REGION, 'https://s3.us-east-1.amazonaws.com', _s3_hosts(REGION)),
    's3-us-east-2': ('s3', V1_TFSTATE_REGION, 'https://s3.us-east-2.amazonaws.com', _s3_hosts(V1_TFSTATE_REGION)),
    's3control': ('s3control', REGION, 'https://s3-control.us-east-1.amazonaws.com',
                  _exact(f'{ACCOUNT}.s3-control.us-east-1.amazonaws.com')),
    'ecr': ('ecr', REGION, 'https://api.ecr.us-east-1.amazonaws.com', _exact('api.ecr.us-east-1.amazonaws.com')),
    'iam': ('iam', REGION, 'https://iam.amazonaws.com', _exact('iam.amazonaws.com')),
    'cloudtrail': ('cloudtrail', REGION, 'https://cloudtrail.us-east-1.amazonaws.com',
                   _exact('cloudtrail.us-east-1.amazonaws.com')),
    'glue': ('glue', REGION, 'https://glue.us-east-1.amazonaws.com', _exact('glue.us-east-1.amazonaws.com')),
    'athena': ('athena', REGION, 'https://athena.us-east-1.amazonaws.com', _exact('athena.us-east-1.amazonaws.com')),
}


class GuardRefusal(Exception):
    """The tool tried something outside its closed list or its hosts. Nothing was sent."""


class EnvironmentRefused(Exception):
    """A setting would bind a read to something other than DEV; refused before any session."""


def refused_environment(environ):
    """Names of the refused variables present in ``environ`` (values are never read)."""
    return sorted(name for name in environ
                  if name.startswith(REFUSED_ENVIRONMENT_PREFIX) or name in REFUSED_ENVIRONMENT_EXACT)


class Guard:
    """The closed list of (service id, operation) and the send counter of one phase."""

    def __init__(self, allowed):
        self.allowed = frozenset(allowed)
        self.sends = []

    def _check(self, event_name):
        parts = event_name.split('.')
        if len(parts) < 3:
            raise GuardRefusal(f'unexpected event {event_name!r}')
        service, operation = parts[1], parts[2]
        if (service, operation) not in self.allowed:
            raise GuardRefusal(f'operation {service}.{operation} is outside the closed list')
        return service, operation

    def before_build(self, event_name, **_):
        self._check(event_name)

    def before_send_for(self, client_key, host_rule):
        def handler(event_name, request, **_):
            service, operation = self._check(event_name)
            host = urllib.parse.urlsplit(request.url).hostname or ''
            if not host_rule(host):
                raise GuardRefusal(f'host of {service}.{operation} is outside the hosts of {client_key}')
            self.sends.append((client_key, operation))
        return handler


def botocore_session(files=None):
    """The botocore session of CL-09 §4.4. ``files`` = (config, credentials) paths, for tests."""
    core = botocore.session.Session()
    if files is not None:
        core.set_config_variable('config_file', str(files[0]))
        core.set_config_variable('credentials_file', str(files[1]))
    for name, value in SESSION_VARIABLES.items():
        core.set_config_variable(name, value)
    core.set_default_client_config(default_client_config())
    return core


class Clients:
    """One client per key, created on first use from the guarded session, endpoint checked."""

    def __init__(self, session, guard):
        self._session = session
        self._guard = guard
        self._clients = {}

    def get(self, key):
        if key not in self._clients:
            service, region, endpoint, host_rule = CLIENTS[key]
            extra = {'s3': {'us_east_1_regional_endpoint': 'regional'}} if service == 's3' else {}
            config = default_client_config(region).merge(botocore.config.Config(**extra)) if extra \
                else default_client_config(region)
            client = self._session.client(service, region_name=region, config=config)
            if client.meta.endpoint_url != endpoint:
                raise EnvironmentRefused(f'{key} resolved another endpoint')
            client.meta.events.register(f'before-send.{client.meta.service_model.service_id.hyphenize()}',
                                        self._guard.before_send_for(key, host_rule))
            self._clients[key] = client
        return self._clients[key]

    def region(self, key):
        """The region the client actually signs for (``aws-global`` for IAM), for the evidence."""
        return self.get(key).meta.region_name


def open_session(guard, *, profile=None, files=None, credentials=None):
    """The guarded boto3 session: a named profile (the owner's runs) or explicit credentials (tests).

    The guard's first layer is registered on the botocore session before the boto3 session and
    any client exist. ``ProfileNotFound`` propagates: it is a fact of the local configuration.
    """
    if (profile is None) == (credentials is None):
        raise ValueError('give either a profile or explicit credentials')
    core = botocore_session(files)
    core.register('provide-client-params', guard.before_build)
    if credentials is not None:
        core.set_credentials(*credentials)
        return boto3.session.Session(botocore_session=core)
    return boto3.session.Session(botocore_session=core, profile_name=profile)
