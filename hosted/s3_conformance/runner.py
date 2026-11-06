"""KI-08 slice 1: the runner of the hosted S3 conformance (CL-11 §9).

``plan`` makes no AWS call: it prints the scenarios, their physical keys and the requests they may
send. ``run`` validates the invocation (§9.2), runs the preflight (§9.3), the scenarios H-01 to H-16
(§9.6) and the cleanup (§9.8, in a ``finally``), and writes the masked report (§9.9).

The differences from §9 of CL-11 at the base, all imposed by the owner's decisions (6631481817 and
6637974319 on #20, 6648266892 on #19) and to be written into CL-11 by the amendment:

- the identity is the single pipeline role, assumed by the web identity profile of the job: the
  profile holds the role ARN, the token file and the session name, with no ``source_profile``, no
  local IAM principal and no static key; the expected caller ARN is
  ``arn:aws:sts::<D-A2 account>:assumed-role/<role of that ARN>/<session>`` (§9.3, step 2);
- the runner makes no trust proof (§9.3, opening; §11.1, step 10): T-3 is the owner's;
- the report and every line it prints are masked: account, ARNs, role, session and bucket names
  become fixed markers (as in KI-11), and a report with any residue is withheld;
- ``--keep-objects`` and ``--with-tls-probe`` are refused: the owner's decision keeps them out of
  this slice, so H-17 is NAO_EXECUTADO and the cleanup always runs;
- the cleanup deletes only what this run created, proved by the success response of each write it sent
  (the VersionId in the versioned bucket, the ETag with ``If-Match`` in the never-versioned one), and
  never an item that only a listing shows (owner's contractual exception 6667177383 on #19, which changes
  the application of §9.8).

What sustains each boundary, and what it does not cover, is in README.md.
"""
import argparse
import base64
import configparser
import dataclasses
import datetime
import hashlib
import json
import os
import pathlib
import platform
import re
import secrets
import signal
import subprocess
import sys
import time
import urllib.parse

import boto3
import botocore
import botocore.config
import botocore.exceptions
import botocore.session
import urllib3

from distroless_factory.adapters.s3_receipts import ResponseLost, StorageError
from distroless_factory.drivers.s3 import S3Transport, TransportDefect, new_s3_client
from distroless_factory.lifecycle.ports import PortError
from hosted.s3_conformance import scenarios as sc

# -- the contract (CL-10 §1.1, §3.1, §3.3; CL-11 §9.2, §9.6) -----------------------------------------
ACCOUNT = '712107929769'                                        # D-A2
REGION = 'us-east-1'                                            # D-A2
OTHER_REGION = 'us-east-2'                                      # H-16
VERSIONED_BUCKET = f'{ACCOUNT}-distroless-v2-conformance-dev'    # D-A4
UNVERSIONED_BUCKET = f'{ACCOUNT}-distroless-v2-conformance-unversioned-dev'
REFUSED_BUCKETS = {f'{ACCOUNT}-distroless-v2-records-dev': 'the records bucket',
                   f'{ACCOUNT}-distroless-v2-tfstate': 'the Terraform state bucket'}
WRONG_OWNER = '000000000000'                                    # H-13
STS_ENDPOINT = 'https://sts.us-east-1.amazonaws.com'
S3_ENDPOINT = 'https://s3.us-east-1.amazonaws.com'
FOUNDATION_WAIT = datetime.timedelta(minutes=15)                # §9.3 step 8 (SRV-01, S3-06)
CONNECT_TIMEOUT, READ_TIMEOUT = 10, 30
RETRIES = {'mode': 'standard', 'total_max_attempts': 1}

SESSION_PATTERN = re.compile(r'kiro-ki08(?:-[a-z0-9]+)*')       # §9.2 (D-A7)
WINDOW_PATTERN = re.compile(r'[a-z0-9][a-z0-9-]{2,38}[a-z0-9]')  # §9.2
ROLE_ARN_PATTERN = re.compile(r'arn:aws:iam::([0-9]{12}):role/([A-Za-z0-9+=,.@_-]{1,64})')  # no path
INSTANT_PATTERN = re.compile(r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z')
SESSION_MAX = 64  # RoleSessionName of AssumeRoleWithWebIdentity
TOKEN_BYTES = 16  # 128 bits of randomness per run in every write to the never-versioned bucket (F3)

# §9.2: the runner refuses these instead of trusting that each client ignores them (REV-04).
REFUSED_ENVIRONMENT = ('AWS_USE_FIPS_ENDPOINT', 'AWS_USE_DUALSTACK_ENDPOINT')
# No other identity than the web identity profile: with an explicit profile, botocore 1.43.114 already
# drops the environment providers (credentials.create_credential_resolver, disable_env_vars), and the
# runner refuses them as well, so no local principal can take part.
REFUSED_IDENTITY_ENVIRONMENT = (
    'AWS_ACCESS_KEY_ID', 'AWS_SECRET_ACCESS_KEY', 'AWS_SESSION_TOKEN', 'AWS_SECURITY_TOKEN', 'AWS_PROFILE',
    'AWS_DEFAULT_PROFILE', 'AWS_ROLE_ARN', 'AWS_WEB_IDENTITY_TOKEN_FILE', 'AWS_ROLE_SESSION_NAME',
    'AWS_CONTAINER_CREDENTIALS_RELATIVE_URI', 'AWS_CONTAINER_CREDENTIALS_FULL_URI')
# The web identity profile: what it must hold, and what would bring another principal in.
PROFILE_REQUIRED = ('role_arn', 'web_identity_token_file', 'role_session_name')
PROFILE_FORBIDDEN = ('source_profile', 'credential_source', 'credential_process', 'aws_access_key_id',
                     'aws_secret_access_key', 'aws_session_token', 'sso_session', 'sso_start_url',
                     'sso_account_id', 'sso_role_name', 'mfa_serial', 'login_session')

# CL-09 §4.4: the variables and the default Config fixed on the botocore session before any client.
SESSION_VARIABLES = {
    'region': REGION,
    'sts_regional_endpoints': 'regional',
    'retry_mode': 'standard',
    'max_attempts': 1,
    'ignore_configured_endpoint_urls': True,
    'use_fips_endpoint': False,
    'use_dualstack_endpoint': False,
}

# §9.9: the only response headers a step keeps.
ALLOWED_HEADERS = ('x-amz-version-id', 'x-amz-delete-marker', 'x-amz-checksum-sha256',
                   'x-amz-server-side-encryption', 'x-amz-bucket-region', 'content-length')
# §9.6: a step without a usable answer (5xx, throttling, lost response) stops its scenario.
THROTTLING_CODES = frozenset({'SlowDown', 'Throttling', 'ThrottlingException', 'RequestLimitExceeded',
                              'TooManyRequests', 'RequestTimeout'})

EXIT_PASS, EXIT_FAIL, EXIT_USAGE, EXIT_NO_GO, EXIT_CLEANUP, EXIT_INCONCLUSIVE = 0, 1, 2, 3, 4, 5

# The S3 operations each client may send; anything else is refused before the send.
OBSERVER_OPERATIONS = frozenset({'HeadBucket', 'GetBucketVersioning', 'GetBucketPolicy', 'ListObjectVersions',
                                 'DeleteObject', 'PutObject', 'GetObject'})


class UsageError(Exception):
    """§9.2: the invocation is refused before any AWS call (exit 2)."""

    def __init__(self, problems):
        super().__init__('; '.join(problems))
        self.problems = list(problems)


class Refused(Exception):
    """A request of the runner that would leave a boundary of §9.4: refused before the send."""


class Inconclusive(Exception):
    """A step without a usable answer: its scenario stops as INCONCLUSIVO and is never repeated."""


class StopRun(Exception):
    """The run stops (§11.2, item 8): a TransportDefect or a refused boundary. Only the cleanup runs."""


class Interrupted(BaseException):
    """SIGTERM during the scenarios (a cancelled or timed-out job): the run stops, the cleanup runs."""


# -- masking ------------------------------------------------------------------------------------------
_ARN = re.compile(r'arn:aws[A-Za-z-]*:[^\s"\'<>\\]*')
_TWELVE_DIGITS = re.compile(r'(?<![0-9A-Za-z])[0-9]{12}(?![0-9A-Za-z])')
ACCOUNT_MASK = '************'
ARN_MASK = 'arn:***'
BUCKET_MASKS = {VERSIONED_BUCKET: '<bucket>', UNVERSIONED_BUCKET: '<unversioned-bucket>',
                f'{ACCOUNT}-distroless-v2-records-dev': '<records-bucket>',
                f'{ACCOUNT}-distroless-v2-tfstate': '<state-bucket>'}


class Masker:
    """Replaces the account, the ARNs, the role, the session and the bucket names by fixed markers.

    Order: bucket names (they contain the account), then ARNs (the caller ARN holds role and session),
    then the session and the role, then the account and any isolated 12-digit number. ``residue`` names
    what would survive, so a report is written only when nothing does.
    """

    def __init__(self, *, role_arn='', role_name='', session_name='', extra=()):
        self._role_arn, self._role_name, self._session = role_arn, role_name, session_name
        self._extra = tuple(value for value in extra if value)

    def __call__(self, text):
        text = str(text)
        for value in self._extra:
            text = text.replace(value, '<value>')
        for name in sorted(BUCKET_MASKS, key=len, reverse=True):
            text = text.replace(name, BUCKET_MASKS[name])
        text = _ARN.sub(ARN_MASK, text)
        for value, mask in ((self._session, '<session>'), (self._role_name, '<role>')):
            if value:
                text = text.replace(value, mask)
        text = text.replace(ACCOUNT, ACCOUNT_MASK)
        return _TWELVE_DIGITS.sub(ACCOUNT_MASK, text)

    def residue(self, text):
        found = []
        for label, value in (('account', ACCOUNT), ('role ARN', self._role_arn), ('role', self._role_name),
                             ('session', self._session)):
            if value and value in text:
                found.append(label)
        if any(name in text for name in BUCKET_MASKS):
            found.append('a bucket name')
        if _ARN.search(text):
            found.append('an ARN')
        if _TWELVE_DIGITS.search(text):
            found.append('a 12-digit number')
        if any(value in text for value in self._extra):
            found.append('a masked value')
        return found


# -- the invocation (§9.2) ---------------------------------------------------------------------------

@dataclasses.dataclass(frozen=True)
class Plan:
    window: str
    base_prefix: str
    only: tuple


@dataclasses.dataclass(frozen=True)
class Run:
    profile: str
    account: str
    region: str
    session_name: str
    bucket: str
    unversioned_bucket: str
    window: str
    base_prefix: str
    foundation_applied_at: datetime.datetime
    out: pathlib.Path
    only: tuple
    role_arn: str
    role_name: str
    git_sha: str
    command_line: tuple


class _ArgumentError(Exception):
    pass


class _Parser(argparse.ArgumentParser):
    """argparse that raises instead of printing: the message is masked before it reaches the log."""

    def error(self, message):
        raise _ArgumentError(message)


def _parser():
    parser = _Parser(prog='python -P -m hosted.s3_conformance')
    commands = parser.add_subparsers(dest='command', required=True, parser_class=_Parser)
    plan = commands.add_parser('plan', help='no AWS call: scenarios, physical keys and planned requests')
    run = commands.add_parser('run', help='only inside the authorized window (CL-11 §11)')
    for command in (plan, run):
        command.add_argument('--window', required=True)
        command.add_argument('--base-prefix', required=True)
        command.add_argument('--only', default=None)
    for name in ('--profile', '--account', '--region', '--session-name', '--bucket', '--unversioned-bucket',
                 '--foundation-applied-at', '--out', '--confirm-window'):
        run.add_argument(name, required=True)
    run.add_argument('--keep-objects', action='store_true')
    run.add_argument('--with-tls-probe', action='store_true')
    return parser


def parse(argv):
    try:
        return _parser().parse_args(argv)
    except _ArgumentError as error:
        raise UsageError([f'invalid usage: {error}']) from None


def _only(value):
    if value is None:
        return sc.REQUIRED
    chosen = tuple(item for item in value.split(',') if item)
    problems = []
    if not chosen or len(set(chosen)) != len(chosen):
        problems.append('--only must name distinct scenarios')
    if any(item not in sc.REQUIRED for item in chosen):
        problems.append('--only names only H-01 to H-16 (H-17 needs an authorization this slice does not offer)')
    if problems:
        raise UsageError(problems)
    return tuple(item for item in sc.REQUIRED if item in chosen)


def _window_problems(window, base_prefix):
    problems = []
    if not isinstance(window, str) or WINDOW_PATTERN.fullmatch(window) is None:
        problems.append(f'--window does not match ^{WINDOW_PATTERN.pattern}$')
    elif base_prefix != f'runs/{window}/':
        problems.append('--base-prefix must be runs/<window>/')
    return problems


def validate_plan(args):
    problems = _window_problems(args.window, args.base_prefix)
    if problems:
        raise UsageError(problems)
    return Plan(args.window, args.base_prefix, _only(args.only))


def environment_problems(environ):
    problems = []
    for name in sorted(environ):
        if name == 'AWS_ENDPOINT_URL' or name.startswith('AWS_ENDPOINT_URL_') or name in REFUSED_ENVIRONMENT:
            problems.append(f'the environment variable {name} is set; the runner refuses it (REV-04)')
        elif name in REFUSED_IDENTITY_ENVIRONMENT:
            problems.append(f'the environment variable {name} is set; the only identity is the web identity '
                            'profile of the job')
    return problems


def profile_problems(core, profile, session_name):
    """The profile must be the web identity profile of the job, and nothing else (decision 6637974319)."""
    profiles = core.full_config.get('profiles', {})
    settings = profiles.get(profile)
    if not isinstance(settings, dict):
        return ['the profile is not in the AWS configuration file'], None
    problems = []
    for key in PROFILE_REQUIRED:
        if not isinstance(settings.get(key), str) or not settings.get(key):
            problems.append(f'the profile has no {key}')
    for key in PROFILE_FORBIDDEN:
        if key in settings:
            problems.append(f'the profile sets {key}: another principal than the web identity of the job')
    role_arn = settings.get('role_arn')
    match = ROLE_ARN_PATTERN.fullmatch(role_arn) if isinstance(role_arn, str) else None
    if role_arn and match is None:
        problems.append('the role_arn of the profile is not an IAM role ARN without a path')
    elif match is not None and match.group(1) != ACCOUNT:
        problems.append('the role_arn of the profile is not in the account of D-A2')
    if settings.get('role_session_name') and settings.get('role_session_name') != session_name:
        problems.append('--session-name is not the role_session_name of the profile')
    if 'region' in settings and settings['region'] != REGION:
        problems.append('the region of the profile is not the one of D-A2')
    token = settings.get('web_identity_token_file')
    if isinstance(token, str) and token and not (os.path.isfile(token) and not os.path.islink(token)):
        problems.append('the web identity token file of the profile is not a regular file')
    credentials_file = core.get_config_variable('credentials_file')
    if credentials_file and os.path.exists(os.path.expanduser(credentials_file)):
        reader = configparser.RawConfigParser()
        try:
            reader.read(os.path.expanduser(credentials_file), encoding='utf-8')
        except (configparser.Error, UnicodeDecodeError):
            problems.append('the shared credentials file cannot be read')
        else:
            if reader.has_section(profile):
                problems.append('the shared credentials file has a section for the profile')
    return problems, match


def _git(root):
    status = subprocess.run(['git', '-C', str(root), 'status', '--porcelain'], capture_output=True, text=True)
    head = subprocess.run(['git', '-C', str(root), 'rev-parse', 'HEAD'], capture_output=True, text=True)
    return status.returncode == 0 and status.stdout == '', head.stdout.strip()


def _out_problems(out):
    problems = []
    path = pathlib.Path(out)
    if not path.is_absolute():
        return ['--out must be an absolute path']
    if os.path.lexists(path):  # a dangling link counts: mkdir would fail on it
        problems.append('--out already exists')
    # The effective destination: every link resolved, so an alias cannot hide a worktree. Both chains of
    # ancestors are checked, the one typed and the one the report would be written under.
    for ancestor in (*path.parents, *path.resolve().parents):
        if (ancestor / '.git').exists():
            problems.append('--out is inside a Git worktree')
            break
    return problems


def validate_run(args, environ, core, *, root, git=_git):
    problems = []
    if args.keep_objects:
        problems.append('--keep-objects is refused: the owner keeps it out of slice 1 (6648266892)')
    if args.with_tls_probe:
        problems.append('--with-tls-probe is refused: H-17 needs an authorization slice 1 does not offer')
    problems += environment_problems(environ)
    if not args.profile or args.profile == 'default':
        problems.append('--profile must be named and different from default')
    if args.account != ACCOUNT:
        problems.append('--account is not the account of D-A2')
    if args.region != REGION:
        problems.append('--region is not the region of D-A2')
    session = args.session_name
    if not isinstance(session, str) or SESSION_PATTERN.fullmatch(session) is None or len(session) > SESSION_MAX:
        problems.append(f'--session-name does not match ^{SESSION_PATTERN.pattern}$ within {SESSION_MAX} characters')
    problems += _window_problems(args.window, args.base_prefix)
    if args.confirm_window != args.window:
        problems.append('--confirm-window does not repeat --window')
    for option, value, expected in (('--bucket', args.bucket, VERSIONED_BUCKET),
                                    ('--unversioned-bucket', args.unversioned_bucket, UNVERSIONED_BUCKET)):
        if value in REFUSED_BUCKETS:
            problems.append(f'{option} names {REFUSED_BUCKETS[value]}, which the conformance never touches')
        elif value != expected:
            problems.append(f'{option} is not the name of D-A4')
    applied = None
    if not isinstance(args.foundation_applied_at, str) or not INSTANT_PATTERN.fullmatch(args.foundation_applied_at):
        problems.append('--foundation-applied-at is not a UTC instant YYYY-MM-DDTHH:MM:SSZ')
    else:
        try:
            applied = datetime.datetime.strptime(args.foundation_applied_at, '%Y-%m-%dT%H:%M:%SZ').replace(
                tzinfo=datetime.timezone.utc)
        except ValueError:
            problems.append('--foundation-applied-at is not a valid instant')
    problems += _out_problems(args.out)
    match = None
    if args.profile and args.profile != 'default':
        found, match = profile_problems(core, args.profile, session)
        problems += found
    clean, sha = git(root)
    if not clean:
        problems.append('the worktree is not clean')
    if re.fullmatch(r'[0-9a-f]{40}', sha or '') is None:
        problems.append('the commit of the worktree cannot be read')
    only = None
    try:
        only = _only(args.only)
    except UsageError as error:
        problems += error.problems
    if problems:
        raise UsageError(problems)
    return Run(args.profile, args.account, args.region, session, args.bucket, args.unversioned_bucket, args.window,
               args.base_prefix, applied, pathlib.Path(args.out).resolve(), only, match.group(0), match.group(2), sha,
               tuple(getattr(args, 'argv', ())))


# -- the session (CL-09 §4.4) ------------------------------------------------------------------------

def default_client_config():
    return botocore.config.Config(region_name=REGION, connect_timeout=CONNECT_TIMEOUT, read_timeout=READ_TIMEOUT,
                                  retries=dict(RETRIES), ignore_configured_endpoint_urls=True,
                                  use_fips_endpoint=False, use_dualstack_endpoint=False)


def open_session(core, profile):
    """CL-09 §4.4: the variables and the default Config on the botocore session, then the boto3
    session over it with the explicit profile. No client exists and no credential is resolved yet."""
    for name, value in SESSION_VARIABLES.items():
        core.set_config_variable(name, value)
    core.set_default_client_config(default_client_config())
    return boto3.session.Session(botocore_session=core, profile_name=profile)


def session_problems(core):
    """What of CL-09 §4.4 the botocore session does not hold."""
    problems = []
    for name, value in SESSION_VARIABLES.items():
        if core.get_config_variable(name) != value:
            problems.append(f'the session variable {name} is not {value!r}')
    config = core.get_default_client_config()
    expected = default_client_config()
    for name in ('region_name', 'connect_timeout', 'read_timeout', 'retries', 'ignore_configured_endpoint_urls',
                 'use_fips_endpoint', 'use_dualstack_endpoint'):
        if config is None or getattr(config, name, None) != getattr(expected, name):
            problems.append(f'the default client Config has another {name}')
    return problems


def sts_client(session):
    return session.client('sts', config=botocore.config.Config(
        region_name=REGION, retries=dict(RETRIES), connect_timeout=CONNECT_TIMEOUT, read_timeout=READ_TIMEOUT,
        ignore_configured_endpoint_urls=True, use_fips_endpoint=False, use_dualstack_endpoint=False))


# -- the clients of a run (§9.4) ---------------------------------------------------------------------

class Wire:
    """Every request a client of the run lets out, in order (§14.2, item 6): the actor, the operation,
    the host, the path and the query parameters that name the target (a listing prefix, its markers,
    a version id). Signatures and credentials never reach this record."""

    TARGET_QUERY = ('prefix', 'key-marker', 'version-id-marker', 'max-keys', 'versionId')

    def __init__(self):
        self.calls = []

    def handler(self, actor):
        def record(request, event_name='', **kwargs):
            url = urllib.parse.urlsplit(request.url if isinstance(request.url, str) else '')
            query = urllib.parse.parse_qs(url.query, keep_blank_values=True)
            self.calls.append({'actor': actor, 'operation': event_name.rsplit('.', 1)[-1], 'host': url.hostname,
                               'path': urllib.parse.unquote(url.path or '/'),
                               'query': {name: query[name][0] for name in self.TARGET_QUERY if name in query}})
            return None
        return record


class Capture:
    """The status and the allowed headers of the last response a client received."""

    def __init__(self):
        self.status, self.headers = None, {}

    def __call__(self, http_response=None, **kwargs):
        if http_response is not None:
            self.status = http_response.status_code
            self.headers = {name: http_response.headers.get(name) for name in ALLOWED_HEADERS
                            if http_response.headers.get(name) is not None}


@dataclasses.dataclass
class Client:
    actor: str
    client: object
    capture: Capture
    transport: object = None

    @property
    def sends(self):
        return self._sends

    _sends: int = 0


class _Counter:
    def __init__(self, holder):
        self.holder = holder

    def __call__(self, **kwargs):
        self.holder._sends += 1
        return None


def _instrument(holder, wire):
    events = holder.client.meta.events
    # After the driver guard (registered first by S3Transport), before any other handler: a passive
    # count of the sends the guard let out (§9.4), and the wire record of the request.
    events.register_first('before-send.s3', wire.handler(holder.actor))
    events.register_first('before-send.s3', _Counter(holder))
    events.register('after-call.s3', holder.capture)


class Creations:
    """What this run created, proved by the success response of each write it sent.

    CL-11 §9.8 as the owner's exception 6667177383 changes it: the cleanup deletes only what is here.
    A listing of the prefix never adds anything; it only reports what is left.

    - versioned bucket: the ``VersionId`` of each ``PutObject`` and, of each ``DeleteObject`` without a
      ``VersionId``, the one of the marker (with ``x-amz-delete-marker: true``);
    - never-versioned bucket: the ETag of the last own ``PutObject`` of each key;
    - a write whose answer does not prove what was stored (lost response, timeout, connection error, 5xx,
      or a success without the VersionId or the ETag) is a possible leftover, never attributed by listing.

    The proof is read off every client of the run (the drivers and the observer) from botocore's own
    events, so an adapter that swallows the answer still leaves it here. shortcut: the ETag proves the
    content, not the writer (README); revisit if the contract gives the writer an identity of its own.
    """

    def __init__(self, buckets):
        self._roles = {name: role for role, name in buckets.items()}
        self.versions = []   # (role, key, version_id, kind): kind is 'version' or 'marker'
        self.etags = {}      # (role, key) -> ETag of the last own write in the never-versioned bucket
        self.possible = []   # {'bucket': role, 'key', 'where', 'why'}
        self.where = ''      # the scenario and step being run, for a possible leftover
        self._open = []      # writes that were sent and have no answer yet

    def role(self, bucket):
        return self._roles.get(bucket)

    def attach(self, client):
        events = client.meta.events
        events.register('before-parameter-build.s3', self._attempt)
        events.register_last('before-send.s3', self._left)
        events.register('after-call.s3', self._answered)

    def has_version(self, role, key, version_id):
        return any(item[:3] == (role, key, version_id) for item in self.versions)

    def etag(self, role, key):
        return self.etags.get((role, key))

    def owned(self, role):
        """(key, version id, ETag, kind) of every creation of this run in the bucket, in order."""
        if role == 'versioned':
            return [(key, version_id, None, kind) for owner, key, version_id, kind in self.versions
                    if owner == role]
        return [(key, None, etag, 'object') for (owner, key), etag in self.etags.items() if owner == role]

    def settle(self):
        """A write that left and was never answered is a possible leftover (a lost response)."""
        for attempt in self._open:
            if attempt['sent'] and not attempt['answered']:
                self._possible(attempt, 'no answer: lost response, timeout or connection error')
        self._open = []

    def _possible(self, attempt, why):
        self.possible.append({'bucket': attempt['role'], 'key': attempt['key'], 'where': attempt['where'],
                              'why': why})

    def _attempt(self, params=None, model=None, context=None, **kwargs):
        operation = getattr(model, 'name', None)
        role = self._roles.get(params.get('Bucket')) if isinstance(params, dict) else None
        if not isinstance(context, dict) or role is None:
            return None
        # A write that stores something: every PutObject, and a DeleteObject that names no version (a
        # marker in the versioned bucket). A delete by VersionId or by If-Match stores nothing.
        if operation == 'PutObject' or (operation == 'DeleteObject' and role == 'versioned'
                                        and 'VersionId' not in params and 'IfMatch' not in params):
            attempt = {'operation': operation, 'role': role, 'key': params.get('Key'), 'where': self.where,
                       'sent': False, 'answered': False}
            context['ki08_creation'] = attempt
            self._open.append(attempt)
        return None

    def _left(self, request=None, **kwargs):
        attempt = (getattr(request, 'context', None) or {}).get('ki08_creation')
        if attempt is not None:
            attempt['sent'] = True
        return None

    def _answered(self, http_response=None, parsed=None, context=None, **kwargs):
        attempt = context.get('ki08_creation') if isinstance(context, dict) else None
        if attempt is None or http_response is None:
            return None
        attempt['answered'] = True
        parsed = parsed if isinstance(parsed, dict) else {}
        status = http_response.status_code
        code = (parsed.get('Error') or {}).get('Code')
        if 200 <= status < 300:
            self._created(attempt, parsed)
        elif status >= 500 or code in THROTTLING_CODES:  # same reading as inconclusive(): conservative
            self._possible(attempt, f'{status} {code or ""}'.strip())
        return None

    def _created(self, attempt, parsed):
        role, key = attempt['role'], attempt['key']
        if role == 'versioned' and parsed.get('VersionId') == 'null':
            self._possible(attempt, 'success with a null VersionId: no immutable creation proved')
            return
        if attempt['operation'] == 'DeleteObject':
            if parsed.get('DeleteMarker') is True and parsed.get('VersionId'):
                self.versions.append((role, key, parsed['VersionId'], 'marker'))
            else:
                self._possible(attempt, 'success without the VersionId of the delete marker')
        elif role == 'versioned':
            if parsed.get('VersionId'):
                self.versions.append((role, key, parsed['VersionId'], 'version'))
            else:
                self._possible(attempt, 'success without a VersionId')
        elif parsed.get('ETag'):
            self.etags[(role, key)] = parsed['ETag']
        else:
            self._possible(attempt, 'success without an ETag')


TRANSPORTS = {
    # name: (region, bucket role, base prefix of the window?, expected owner, max_keys)
    'versioned': (REGION, 'versioned', True, ACCOUNT, None),
    'versioned_paged': (REGION, 'versioned', True, ACCOUNT, 1),
    'unversioned': (REGION, 'unversioned', True, ACCOUNT, None),
    'unversioned_paged': (REGION, 'unversioned', True, ACCOUNT, 1),
    'outside': (REGION, 'versioned', False, ACCOUNT, None),         # H-11: base_prefix ''
    'wrong_owner': (REGION, 'versioned', True, WRONG_OWNER, None),  # H-13
    'other_region': (OTHER_REGION, 'versioned', True, ACCOUNT, None),  # H-16
}


def build_transports(session, config, wire, creations):
    """One client per S3Transport (§9.4; P-06, B21), each from new_s3_client and the same session."""
    buckets = {'versioned': config.bucket, 'unversioned': config.unversioned_bucket}
    built = {}
    for name, (region, role, windowed, owner, max_keys) in TRANSPORTS.items():
        client = new_s3_client(session, region)
        transport = S3Transport(client, bucket=buckets[role], expected_owner=owner, region=region,
                                base_prefix=config.base_prefix if windowed else '', max_keys=max_keys)
        holder = Client(f'driver:{name}', client, Capture(), transport)
        _instrument(holder, wire)
        creations.attach(client)
        built[name] = holder
    return built


class Observer:
    """The client without a driver, for what the driver does not offer (§9.3 step 3, §9.4, §9.8).

    Every request carries ExpectedBucketOwner, names one of the two conformance buckets and, for an
    object or a listing, stays under ``runs/<window>/``. The rule is checked on the parameters of every
    form of each call (a listing with only a continuation marker included: KI-11 F2) and again on the
    wire, before the send. It never sustains a hypothesis about the driver.
    """

    def __init__(self, client, *, buckets, base_prefix, wire, creations):
        self.holder = Client('observer', client, Capture())
        self._buckets = dict(buckets)
        self._names = frozenset(buckets.values())
        self._prefix = base_prefix
        self.creations = creations
        events = client.meta.events
        events.register_first('before-parameter-build.s3', self._check_parameters)
        events.register_first('before-send.s3', self._check_wire)
        _instrument(self.holder, wire)
        creations.attach(client)

    # boundary -------------------------------------------------------------------------------------
    def _check_parameters(self, params=None, model=None, **kwargs):
        operation = getattr(model, 'name', None)
        if operation not in OBSERVER_OPERATIONS:
            raise Refused(f'the observer never sends {operation}')
        if not isinstance(params, dict) or params.get('Bucket') not in self._names:
            raise Refused(f'{operation}: the bucket is not a conformance bucket')
        if params.get('ExpectedBucketOwner') != ACCOUNT:
            raise Refused(f'{operation}: ExpectedBucketOwner is missing or wrong')
        if operation in ('DeleteObject', 'PutObject', 'GetObject'):
            if not isinstance(params.get('Key'), str) or not params['Key'].startswith(self._prefix):
                raise Refused(f'{operation}: the key is outside runs/<window>/')
        if operation == 'PutObject' and params.get('IfNoneMatch') != '*':
            raise Refused('PutObject: the observer writes only with If-None-Match: *')
        if operation == 'DeleteObject':
            self._check_delete(params)
        if operation == 'ListObjectVersions':
            if not isinstance(params.get('Prefix'), str) or not params['Prefix'].startswith(self._prefix):
                raise Refused('ListObjectVersions: the prefix is missing or outside runs/<window>/')
            if 'Delimiter' in params:
                raise Refused('ListObjectVersions: no delimiter')
            marker = params.get('KeyMarker')
            if marker is not None and (not isinstance(marker, str) or not marker.startswith(self._prefix)):
                raise Refused('ListObjectVersions: the key marker is outside runs/<window>/')
        return None

    def _check_delete(self, params):
        """A cleanup delete names a creation of this run (F3); a scenario's marker delete names no version.

        Versioned bucket: no ``If-Match``, and a ``VersionId`` only if the run recorded it. Never-versioned
        bucket: always ``If-Match`` with exactly the ETag the run recorded for that key (``*`` included),
        and no ``VersionId``, which proves nothing there.
        """
        creations = self.creations
        role = creations.role(params['Bucket'])
        key, version_id, if_match = params['Key'], params.get('VersionId'), params.get('IfMatch')
        if role == 'versioned':
            if if_match is not None:
                raise Refused('DeleteObject: no If-Match in the versioned bucket')
            if version_id == 'null':
                raise Refused('DeleteObject: null is not an immutable creation of this run')
            if version_id is not None and not creations.has_version(role, key, version_id):
                raise Refused('DeleteObject: the VersionId is not a creation of this run')
            return None
        recorded = creations.etag(role, key)
        if version_id is not None or recorded is None or if_match != recorded:
            raise Refused('DeleteObject: the never-versioned bucket takes only If-Match with the recorded ETag')
        return None

    def _check_wire(self, request=None, **kwargs):
        url = request.url if isinstance(getattr(request, 'url', None), str) else ''
        host = url.split('://', 1)[-1].split('/', 1)[0]
        if not url.startswith('https://') or host not in {f'{name}.s3.{REGION}.amazonaws.com' for name in self._names}:
            raise Refused('the observer sends only to the two conformance buckets in us-east-1, over HTTPS')
        owner = request.headers.get('x-amz-expected-bucket-owner')
        if isinstance(owner, bytes):
            owner = owner.decode('ascii', 'replace')
        if owner != ACCOUNT:
            raise Refused('the observer request lost ExpectedBucketOwner')
        return None

    # calls ---------------------------------------------------------------------------------------
    def _invoke(self, method, **params):
        params['ExpectedBucketOwner'] = ACCOUNT
        try:
            response = getattr(self.holder.client, method)(**params)
        except botocore.exceptions.ClientError as error:
            info = error.response.get('Error', {}) if isinstance(error.response, dict) else {}
            status = (error.response.get('ResponseMetadata', {}) if isinstance(error.response, dict) else {}).get(
                'HTTPStatusCode')
            raise StorageError(status if isinstance(status, int) else 0, str(info.get('Code', '')),
                               str(info.get('Message', '') or '')) from error
        except (botocore.exceptions.ConnectionError, botocore.exceptions.HTTPClientError,
                botocore.exceptions.ReadTimeoutError, urllib3.exceptions.HTTPError) as error:
            raise ResponseLost(f'{method}: {type(error).__name__}') from error
        return response

    def bucket(self, role):
        return self._buckets[role]

    def head_bucket(self, role):
        return self._invoke('head_bucket', Bucket=self._buckets[role])

    def get_bucket_versioning(self, role):
        return self._invoke('get_bucket_versioning', Bucket=self._buckets[role])

    def get_bucket_policy(self, role):
        return self._invoke('get_bucket_policy', Bucket=self._buckets[role])

    def list_physical(self, role, prefix, *, max_keys=None, key_marker=None, version_id_marker=None):
        params = {'Bucket': self._buckets[role], 'Prefix': prefix}
        if max_keys is not None:
            params['MaxKeys'] = max_keys
        if key_marker is not None:
            params['KeyMarker'], params['VersionIdMarker'] = key_marker, version_id_marker
        return self._invoke('list_object_versions', **params)

    def list_versions(self, role, logical, *, max_keys=None):
        """Every page of the listing of runs/<window>/<logical>, as botocore parsed them."""
        pages, markers = [], (None, None)
        while True:
            page = self.list_physical(role, self._prefix + logical, max_keys=max_keys, key_marker=markers[0],
                                      version_id_marker=markers[1])
            pages.append(page)
            if page.get('IsTruncated') is not True:
                return pages
            following = (page.get('NextKeyMarker'), page.get('NextVersionIdMarker'))
            if not all(following) or following == markers or len(pages) > 1000:
                raise StorageError(200, 'RunnerRefusedListing', 'truncated page without a new continuation')
            markers = following

    def delete(self, role, logical, version_id=None):
        return self.delete_physical(role, self._prefix + logical, version_id)

    def delete_physical(self, role, key, version_id=None, *, if_match=None):
        params = {'Bucket': self._buckets[role], 'Key': key}
        if version_id is not None:
            params['VersionId'] = version_id
        if if_match is not None:
            params['IfMatch'] = if_match
        return self._invoke('delete_object', **params)

    def put_if_absent(self, role, logical, body):
        # The checksum of the body, as the driver sends it: no aws-chunked trailer (CL-11 §5.1, CKS).
        checksum = base64.b64encode(hashlib.sha256(body).digest()).decode('ascii')
        return self._invoke('put_object', Bucket=self._buckets[role], Key=self._prefix + logical, Body=body,
                            IfNoneMatch='*', ChecksumSHA256=checksum)

    def get(self, role, logical, version_id=None):
        params = {'Bucket': self._buckets[role], 'Key': self._prefix + logical}
        if version_id is not None:
            params['VersionId'] = version_id
        response = self._invoke('get_object', **params)
        body = response['Body']
        try:
            return body.read()
        finally:
            body.close()


# -- steps and the context of a scenario ---------------------------------------------------------------

def inconclusive(error):
    """A lost response, a 5xx or a throttling answer, here or in the cause of an adapter error."""
    seen = set()
    while error is not None and id(error) not in seen:
        seen.add(id(error))
        if isinstance(error, ResponseLost):
            return True
        if isinstance(error, StorageError) and isinstance(error.status, int) and (
                error.status >= 500 or error.code in THROTTLING_CODES):
            return True
        error = error.__cause__
    return False


@dataclasses.dataclass
class Step:
    actor: str
    call: str
    bucket: str
    key: str
    value: object = None
    error: Exception = None
    sends: int = 0
    status: int = None
    code: str = None
    message: str = None
    headers: dict = dataclasses.field(default_factory=dict)
    duration_ms: int = 0
    adapter_result: str = None

    def describe(self):
        if self.error is None:
            return 'ok'
        cause = self.error
        while cause is not None and not isinstance(cause, StorageError) and cause.__cause__ is not None:
            cause = cause.__cause__
        if isinstance(cause, StorageError):
            return f'{type(self.error).__name__}: {cause.status} {cause.code}'
        return type(self.error).__name__


class Counted:
    """A transport proxy that counts put_if_absent and may act just before forwarding it (H-04)."""

    def __init__(self, transport, before_put=None):
        self._transport = transport
        self._before = before_put
        self.put_if_absent_calls = 0

    def put_if_absent(self, key, body):
        self.put_if_absent_calls += 1
        if self._before is not None:
            self._before(key, body)
        return self._transport.put_if_absent(key, body)

    def put(self, key, body):
        return self._transport.put(key, body)

    def get(self, key):
        return self._transport.get(key)

    def get_version(self, key, version_id):
        return self._transport.get_version(key, version_id)

    def list_versions(self, prefix, key_marker, version_id_marker):
        return self._transport.list_versions(prefix, key_marker, version_id_marker)


@dataclasses.dataclass
class Walk:
    sizes: list
    markers_ok: bool
    first_markers: tuple
    detail: str

    def describe(self):
        return self.detail


class Context:
    """What a scenario sees: the transports, the observer, and the record of its steps."""

    def __init__(self, *, transports, observer, base_prefix, masker, clock, token):
        self._transports = transports
        self.observer = observer
        self.base_prefix = base_prefix
        self.mask = masker
        self._clock = clock
        # Random per run, at least 128 bits: the content of every write to the never-versioned bucket
        # carries it, so the ETag of a write identifies that write and not only equal bytes (F3).
        self.token = token
        self.scenario = None
        self.pagination = []

    def begin(self, scenario):
        self.scenario = scenario
        self.steps, self.checks, self.facts, self.notes = [], [], {}, []
        self.observed_reasons = []

    def transport(self, name):
        return self._transports[name].transport

    def counting(self, name, before_put=None):
        return Counted(self.transport(name), before_put)

    def physical(self, logical):
        return self.base_prefix + logical

    @staticmethod
    def sha256(data):
        return hashlib.sha256(data).hexdigest()

    @staticmethod
    def checksum(data):
        return base64.b64encode(hashlib.sha256(data).digest()).decode('ascii')

    def observation(self, step, label):
        """A required observation of §9.6: the step must have succeeded, or the scenario fails (F1).

        A refusal the contract does not name (a 403 on a read of the observer, say) is neither skipped nor
        read as a valid observation. The 5xx, throttling and lost-response cases already stop the scenario
        as INCONCLUSIVO inside ``call``. Returns whether the observation was made.
        """
        self.check(label, step.error is None, step.describe())
        return step.error is None

    def check(self, name, ok, detail=''):
        self.checks.append({'check': name, 'ok': bool(ok), 'detail': self.mask(detail) if detail else ''})

    def fact(self, name, value):
        self.facts[name] = self.mask(value) if isinstance(value, str) else value

    def observed(self, reason):
        self.observed_reasons.append(reason)

    def call(self, actor, call, bucket, logical, fn, *, outside_prefix=False, wrong_owner=False,
             other_region=False):
        holder = (self.observer.holder if actor == 'observer'
                  else self._transports[actor.split(':', 1)[1]])
        key = logical if outside_prefix else self.physical(logical)
        step = Step(actor, call, bucket, key)
        before = holder._sends
        holder.capture.status, holder.capture.headers = None, {}
        creations = self.observer.creations
        outer, creations.where = creations.where, f'{self.scenario.id} {actor} {call}'
        started = time.monotonic()
        try:
            step.value = fn()
        except (TransportDefect, Refused) as error:
            step.error = error
            self._finish(step, holder, before, started)
            raise StopRun(f'{actor} {call}: {type(error).__name__}') from error
        except (StorageError, ResponseLost, PortError) as error:
            step.error = error
        finally:
            creations.settle()
            creations.where = outer
        self._finish(step, holder, before, started)
        if step.error is not None and inconclusive(step.error):
            raise Inconclusive(f'{actor} {call}: {step.describe()}')
        return step

    def _finish(self, step, holder, before, started):
        step.duration_ms = int((time.monotonic() - started) * 1000)
        step.sends = holder._sends - before
        step.status = holder.capture.status
        step.headers = dict(holder.capture.headers)
        cause = step.error
        while cause is not None and not isinstance(cause, StorageError) and cause.__cause__ is not None:
            cause = cause.__cause__
        if isinstance(cause, StorageError):
            step.status, step.code, step.message = cause.status, self.mask(cause.code), self.mask(cause.message)
        if step.actor.startswith('adapter:'):
            step.adapter_result = type(step.error).__name__ if step.error is not None else _result_text(step.value)
        self.steps.append(step)

    def walk(self, transport_name, bucket, logical_prefix):
        """The listing of the driver, page by page, recorded for the pagination section (B-CL06-1)."""
        transport = self.transport(transport_name)
        markers, sizes, ok, first, pages, total = (None, None), [], True, None, 0, 0
        while True:
            step = self.call(f'driver:{transport_name}', 'list_versions', bucket, logical_prefix,
                             lambda m=markers: transport.list_versions(logical_prefix, *m))
            pages += 1
            total += step.duration_ms
            if step.error is not None:
                ok = False
                break
            page = step.value
            sizes.append(len(page.entries))
            following = (page.next_key_marker, page.next_version_id_marker)
            if page.is_truncated:
                if first is None:
                    first = following
                if not all(isinstance(marker, str) and marker for marker in following) or following == markers:
                    ok = False
                    break
                markers = following
                if pages > 100:
                    ok = False
                    break
            else:
                ok = ok and following == (None, None)
                break
        self.pagination.append({'scenario': self.scenario.id, 'transport': transport_name,
                                'prefix': self.physical(logical_prefix), 'pages': pages, 'sizes': sizes,
                                'duration_ms': total})
        return Walk(sizes, ok, first, f'{pages} pages, sizes {sizes}')


def _result_text(value):
    if value is None:
        return 'None'
    if hasattr(value, 'value') and isinstance(getattr(value, 'value'), str):
        return value.value
    return type(value).__name__


def judge(ctx, aborted):
    if not all(item['ok'] for item in ctx.checks):
        return sc.FAIL
    if aborted is not None:
        return sc.INCONCLUSIVO
    if ctx.observed_reasons:
        return sc.OBSERVADO
    return sc.PASS


def _step_record(step):
    return {'actor': step.actor, 'call': step.call, 'bucket': step.bucket, 'key': step.key,
            'status': step.status if step.error is not None or step.status is not None else None,
            'code': step.code, 'message': step.message, 'headers': step.headers,
            'adapter_result': step.adapter_result, 'driver_sends': step.sends if step.actor != 'observer' else None,
            'duration_ms': step.duration_ms,
            'error': None if step.error is None else type(step.error).__name__}


def run_scenarios(ctx, selected, wire):
    results, records, facts, stop = {}, [], {}, None
    for scenario in sc.SCENARIOS:
        record = {'id': scenario.id, 'hypotheses': list(scenario.hypotheses), 'expected': scenario.expected}
        if scenario.id == 'H-17':
            results['H-17'] = sc.NAO_EXECUTADO
            records.append(dict(record, result=sc.NAO_EXECUTADO, notes=['no authorization in slice 1 (OD-4)'],
                                steps=[], checks=[], facts={}, calls=[]))
            continue
        if stop is not None or scenario.id not in selected:
            reason = f'the run stopped: {stop}' if stop is not None else 'not selected by --only'
            results[scenario.id] = sc.NAO_EXECUTADO
            records.append(dict(record, result=sc.NAO_EXECUTADO, notes=[ctx.mask(reason)], steps=[], checks=[],
                                facts={}, calls=[]))
            continue
        ctx.begin(scenario)
        first_call = len(wire.calls)
        aborted = None
        notes = []
        try:
            scenario.run(ctx)
        except Inconclusive as error:
            aborted = error
            notes.append(f'stopped at a step without a usable answer: {error}')
        except StopRun as error:
            stop = str(error)
            ctx.check('no TransportDefect and no refused boundary', False, str(error))
            notes.append(f'the run stops here: {error}')
        except (KeyboardInterrupt, Interrupted) as error:  # the job is being cancelled: stop, clean, report
            aborted = error
            stop = f'interrupted during {scenario.id} ({type(error).__name__})'
            notes.append(stop)
        except Exception as error:  # a defect of the runner: the scenario does not conclude, the run stops
            aborted = error
            stop = f'runner error in {scenario.id}: {type(error).__name__}'
            notes.append(stop)
        result = judge(ctx, aborted)
        results[scenario.id] = result
        facts[scenario.id] = dict(ctx.facts)
        records.append(dict(record, result=result, notes=[ctx.mask(note) for note in notes + ctx.observed_reasons],
                            steps=[_step_record(step) for step in ctx.steps], checks=list(ctx.checks),
                            facts=dict(ctx.facts), calls=list(wire.calls[first_call:])))
    return results, records, facts


# -- preflight (§9.3) ---------------------------------------------------------------------------------

@dataclasses.dataclass
class Preflight:
    go: bool
    checks: list
    observer: Observer = None
    sts_endpoint: str = None
    identity: dict = None
    buckets: list = None


def preflight(session, core, config, *, clock, wire, masker):
    checks = []

    def check(ident, expected, observed, ok, detail=''):
        checks.append({'check': ident, 'expected': masker(expected), 'observed': masker(observed),
                       'result': 'PASS' if ok else 'FAIL', 'detail': masker(detail)})
        return ok

    def stop():
        return Preflight(False, checks, sts_endpoint=endpoint)

    endpoint = None
    problems = session_problems(core)
    if not check('session', 'CL-09 §4.4 variables and default Config', 'as configured' if not problems
                 else '; '.join(problems), not problems):
        return stop()
    credentials = session.get_credentials()
    method = getattr(credentials, 'method', None)
    if not check('credential source', 'assume-role-with-web-identity', str(method),
                 method == 'assume-role-with-web-identity'):
        return stop()
    sts = sts_client(session)
    endpoint = sts.meta.endpoint_url
    if not check('sts endpoint', STS_ENDPOINT, endpoint, endpoint == STS_ENDPOINT):
        return stop()
    expected_arn = f'arn:aws:sts::{ACCOUNT}:assumed-role/{config.role_name}/{config.session_name}'
    try:
        answer = sts.get_caller_identity()
    except Exception as error:  # credential, AssumeRoleWithWebIdentity, network: no identity, NO_GO
        check('identity', expected_arn, f'not concluded: {type(error).__name__}', False)
        return stop()
    account, arn = answer.get('Account'), answer.get('Arn')
    identity = {'account': masker(account), 'arn': masker(arn)}
    ok = check('identity: account', ACCOUNT, account, account == ACCOUNT)
    ok = check('identity: caller ARN', expected_arn, arn, arn == expected_arn) and ok
    if not ok:
        result = stop()
        result.identity = identity
        return result
    names = {'versioned': config.bucket, 'unversioned': config.unversioned_bucket}
    observer = Observer(new_s3_client(session, REGION), wire=wire, base_prefix=config.base_prefix, buckets=names,
                        creations=Creations(names))
    observer_endpoint = observer.holder.client.meta.endpoint_url
    if not check('observer endpoint', S3_ENDPOINT, observer_endpoint, observer_endpoint == S3_ENDPOINT):
        return Preflight(False, checks, sts_endpoint=endpoint, identity=identity)
    buckets = []
    for role in ('versioned', 'unversioned'):
        entry = {'name': masker(observer.bucket(role)), 'role': role}
        buckets.append(entry)
        try:
            head = observer.head_bucket(role)
            region = head.get('ResponseMetadata', {}).get('HTTPHeaders', {}).get('x-amz-bucket-region')
            entry['region'] = region
            if not check(f'{role}: HeadBucket', f'200 in {REGION}', f'200 in {region}', region == REGION):
                return Preflight(False, checks, observer, endpoint, identity, buckets)
            versioning = observer.get_bucket_versioning(role)
            status = versioning.get('Status')
            entry['versioning'] = status
            wanted = 'Enabled' if role == 'versioned' else None
            if not check(f'{role}: versioning', str(wanted), str(status), status == wanted):
                return Preflight(False, checks, observer, endpoint, identity, buckets)
            listed = observer.list_physical(role, config.base_prefix, max_keys=1)
            empty = not listed.get('Versions') and not listed.get('DeleteMarkers')
            if not check(f'{role}: runs/<window>/ is empty', 'nothing listed', 'empty' if empty else 'not empty',
                         empty, 'a reused window is NO_GO (SRV-10)'):
                return Preflight(False, checks, observer, endpoint, identity, buckets)
        except (StorageError, ResponseLost, Refused) as error:
            check(f'{role}: bucket reads', 'answered', f'not concluded: {_describe(error)}', False)
            return Preflight(False, checks, observer, endpoint, identity, buckets)
        try:
            policy = observer.get_bucket_policy(role).get('Policy')
            entry['policy_sha256'] = hashlib.sha256(policy.encode('utf-8')).hexdigest() if isinstance(
                policy, str) else None
        except (StorageError, ResponseLost) as error:  # a record, never a gate (§9.3 step 7)
            entry['policy_sha256'] = None
            entry['policy_read'] = _describe(error)
    now = clock()
    ready = config.foundation_applied_at + FOUNDATION_WAIT
    if not check('clock', 'at least 15 minutes after --foundation-applied-at', now.strftime('%Y-%m-%dT%H:%M:%SZ'),
                 now >= ready):
        return Preflight(False, checks, observer, endpoint, identity, buckets)
    return Preflight(True, checks, observer, endpoint, identity, buckets)


def _describe(error):
    if isinstance(error, StorageError):
        return f'{error.status} {error.code}'
    return type(error).__name__


# -- cleanup (§9.8, as the owner's exception 6667177383 changes it) ----------------------------------

def cleanup(observer, base_prefix, masker):
    """Delete what this run created, and only that, then read the prefix back.

    The deletions come from the creation record (``observer.creations``): in the versioned bucket each
    VersionId of a version or marker the run's own responses proved, in the never-versioned bucket the key
    with ``If-Match`` and the ETag of the last own write. A listing never adds to the record; it only
    decides the result. Reading ``runs/<window>/`` back, an item that is not in the record is preserved
    and reported as of unproven origin, an own creation still there is a failed deletion, and a write
    whose answer did not prove what was stored is a possible leftover. Only an empty prefix, with no
    unproven item and no possible leftover, is PASS. What this does not cover is in README.md.
    """
    creations = observer.creations
    report = {'result': 'PASS', 'buckets': []}
    for role in ('versioned', 'unversioned'):
        entry = {'bucket': masker(observer.bucket(role)), 'deleted_versions': 0, 'deleted_markers': 0,
                 'refused_outside_prefix': 0, 'deleted': [], 'preserved': [], 'delete_errors': [], 'errors': [],
                 'possible_leftovers': [{'key': masker(item['key']), 'where': masker(item['where']),
                                         'why': item['why']}
                                        for item in creations.possible if item['bucket'] == role],
                 'remaining': None}
        report['buckets'].append(entry)
        own = []
        for key, version_id, etag, kind in creations.owned(role):
            if not isinstance(key, str) or not key.startswith(base_prefix):
                entry['refused_outside_prefix'] += 1
                continue
            own.append((key, version_id, etag, kind))
            try:
                observer.delete_physical(role, key, version_id, if_match=etag)
            except (StorageError, ResponseLost, Refused) as error:
                # Not decisive: a lost response may have been applied. The read-back below decides.
                entry['delete_errors'].append(f'{masker(key)}: {_describe(error)}')
        try:
            pages = observer.list_versions(role, '')
        except (StorageError, ResponseLost, Refused) as error:
            entry['errors'].append(f'reading back: {_describe(error)}')
            report['result'] = 'FAIL'
            continue
        listed = [('version', item) for page in pages for item in page.get('Versions', [])]
        listed += [('marker', item) for page in pages for item in page.get('DeleteMarkers', [])]
        entry['remaining'] = len(listed)
        present = set()
        for kind, item in listed:
            key, version_id = item.get('Key'), item.get('VersionId')
            if not isinstance(key, str) or not key.startswith(base_prefix) or not version_id:
                entry['refused_outside_prefix'] += 1
                continue
            mine = {(own_key, own_version, own_etag) for own_key, own_version, own_etag, _ in own}
            if role == 'versioned':
                own_item = (key, version_id, None) in mine
                present.add((key, version_id))
            else:
                own_item = kind == 'version' and (key, None, item.get('ETag')) in mine
                present.add(key)
            if own_item:
                entry['delete_errors'].append(f'{masker(key)}: still there after the delete')
            else:
                entry['preserved'].append({'key': masker(key), 'version_id': version_id, 'kind': kind,
                                           'why': 'not in the creation record of this run'})
        for key, version_id, etag, kind in own:
            if ((key, version_id) if role == 'versioned' else key) not in present:
                entry['deleted'].append({'key': masker(key), 'version_id': version_id, 'kind': kind})
                entry['deleted_markers' if kind == 'marker' else 'deleted_versions'] += 1
        if (entry['errors'] or entry['remaining'] != 0 or entry['refused_outside_prefix']
                or entry['possible_leftovers']):
            report['result'] = 'FAIL'
    return report


# -- the report (§9.9) --------------------------------------------------------------------------------

def exit_code(results, cleanup_report, residue=False):
    """§9.9: after the first write, 4 before 1 and 1 before 5."""
    if cleanup_report is not None and cleanup_report.get('result') != 'PASS':
        return EXIT_CLEANUP
    if residue or any(results.get(item) == sc.FAIL for item in sc.REQUIRED):
        return EXIT_FAIL
    if any(results.get(item) in (sc.INCONCLUSIVO, sc.NAO_EXECUTADO) for item in sc.REQUIRED):
        return EXIT_INCONCLUSIVE
    return EXIT_PASS


def _instant(value):
    return value.strftime('%Y-%m-%dT%H:%M:%SZ')


def write_report(out, document, masker):
    """report.json and report.md, masked; on any residue only a note naming what survived is written."""
    out.mkdir(parents=True, exist_ok=False)
    text = masker(json.dumps(document, indent=2, sort_keys=True, ensure_ascii=False, default=str)) + '\n'
    problems = masker.residue(text)
    try:
        json.loads(text)
    except ValueError:
        problems.append('the masked report is not JSON')
    if problems:
        (out / 'report-withheld.txt').write_text(
            'the report was withheld: the masking left ' + ', '.join(sorted(set(problems))) + '\n', encoding='utf-8')
        return None
    (out / 'report.json').write_text(text, encoding='utf-8')
    lines = [f"# KI-08 — hosted S3 conformance (masked), window {document['window']}", '',
             f"Exit status {document['exit_code']}; preflight {document['preflight']['result']}; cleanup "
             f"{(document.get('cleanup') or {}).get('result', 'not run')}.", '',
             '| Scenario | Result |', '| --- | --- |']
    lines += [f"| {item['id']} | {item['result']} |" for item in document['scenarios']]
    lines += ['', '| Hypothesis | Classification |', '| --- | --- |']
    lines += [f"| {item['id']} | {item['classification']} |" for item in document['hypotheses']]
    markdown = masker('\n'.join(lines) + '\n')
    if masker.residue(markdown):
        markdown = 'the summary was withheld by the masking; see report.json\n'
    (out / 'report.md').write_text(markdown, encoding='utf-8')
    return hashlib.sha256(text.encode('utf-8')).hexdigest()


def plan_document(plan):
    """The plan: no AWS call, only what the scenarios declare (§9.2)."""
    def physical(key):
        return key.logical if key.outside else plan.base_prefix + key.logical
    return {
        'contract': 'CL-11', 'command': 'plan', 'window': plan.window, 'base_prefix': plan.base_prefix,
        'preflight_calls': ['sts GetCallerIdentity', 'observer HeadBucket', 'observer GetBucketVersioning',
                            'observer ListObjectVersions (runs/<window>/, MaxKeys 1)', 'observer GetBucketPolicy'],
        'cleanup_calls': ['observer DeleteObject (VersionId of a version or marker this run created)',
                          'observer DeleteObject (If-Match with the ETag of the last own write of a key)',
                          'observer ListObjectVersions (runs/<window>/, to read back)'],
        'scenarios': [{'id': scenario.id, 'title': scenario.title, 'hypotheses': list(scenario.hypotheses),
                       'expected': scenario.expected, 'selected': scenario.id in plan.only,
                       'transports': list(scenario.transports), 'calls': list(scenario.calls),
                       'keys': [{'bucket': key.bucket, 'physical_key': physical(key), 'prefix': key.prefix,
                                 'outside_runs': key.outside} for key in scenario.keys]}
                      for scenario in sc.SCENARIOS],
    }


def _versions():
    return {'python': platform.python_version(), 'boto3': boto3.__version__, 'botocore': botocore.__version__,
            'urllib3': urllib3.__version__}


def execute(config, core, *, clock, token=None):
    """Preflight, scenarios and cleanup of one run; returns (exit code, report document)."""
    masker = Masker(role_arn=config.role_arn, role_name=config.role_name, session_name=config.session_name)
    started = clock()
    wire = Wire()
    document = {'schema_version': 1, 'contract': 'CL-11', 'window': config.window, 'started_at': _instant(started),
                'runner': dict(_versions(), git_sha=config.git_sha, clean=True,
                               command_line=[masker(item) for item in config.command_line]),
                'region': REGION, 'base_prefix': config.base_prefix, 'scenarios': [], 'pagination': [],
                'hypotheses': [], 'unverified': [], 'cleanup': None}
    session = open_session(core, config.profile)
    checked = preflight(session, core, config, clock=clock, wire=wire, masker=masker)
    document['runner']['sts_endpoint'] = checked.sts_endpoint
    document['identity'] = checked.identity
    document['buckets'] = checked.buckets
    document['preflight'] = {'result': 'GO' if checked.go else 'NO_GO', 'checks': checked.checks,
                             'calls': list(wire.calls)}
    if not checked.go:
        results = {}
        document['scenarios'] = [{'id': scenario.id, 'result': sc.NAO_EXECUTADO, 'notes': ['NO_GO']}
                                 for scenario in sc.SCENARIOS]
        document['hypotheses'] = sc.classify(results, {})
        document['unverified'] = sc.unverified(results, {})
        document['finished_at'] = _instant(clock())
        document['exit_code'] = EXIT_NO_GO
        return EXIT_NO_GO, document, masker
    transports = build_transports(session, config, wire, checked.observer.creations)
    token = secrets.token_bytes(TOKEN_BYTES) if token is None else token
    ctx = Context(transports=transports, observer=checked.observer, base_prefix=config.base_prefix,
                  masker=masker, clock=clock, token=token)
    results, records, facts = {}, [], {}
    previous = _signals(_interrupt, signal.default_int_handler)
    try:
        results, records, facts = run_scenarios(ctx, config.only, wire)
    finally:
        # From here on a signal no longer stops the run: the cleanup of runs/<window>/ goes to the end.
        _signals(signal.SIG_IGN, signal.SIG_IGN)
        try:
            first_cleanup_call = len(wire.calls)
            cleaned = cleanup(checked.observer, config.base_prefix, masker)
            cleaned['calls'] = list(wire.calls[first_cleanup_call:])
            document['cleanup'] = cleaned
        finally:
            _signals(*previous)
    document['scenarios'] = records
    document['pagination'] = ctx.pagination
    document['hypotheses'] = sc.classify(results, facts)
    document['unverified'] = sc.unverified(results, facts)
    document['finished_at'] = _instant(clock())
    code = exit_code(results, document['cleanup'])
    document['exit_code'] = code
    return code, document, masker


def _interrupt(signum, frame):
    raise Interrupted(f'signal {signum}')


def _signals(term, interrupt):
    """Install the SIGTERM and SIGINT handlers, returning the previous pair; outside the main thread, or
    for a handler that is None (not installed by Python), leave that signal as it is."""
    previous = []
    for number, handler in ((signal.SIGTERM, term), (signal.SIGINT, interrupt)):
        if handler is None:
            previous.append(None)
            continue
        try:
            previous.append(signal.signal(number, handler))
        except ValueError:
            previous.append(None)
    return tuple(previous)


def _utc_now():
    return datetime.datetime.now(datetime.timezone.utc)


def main(argv, *, environ=None, root=None, git=_git, clock=_utc_now, core_factory=botocore.session.Session,
         stdout=None, stderr=None, token=None):
    environ = os.environ if environ is None else environ
    root = pathlib.Path(__file__).resolve().parents[2] if root is None else root
    stdout = sys.stdout if stdout is None else stdout
    stderr = sys.stderr if stderr is None else stderr
    try:
        args = parse(argv)
        if args.command == 'plan':
            plan = validate_plan(args)
            stdout.write(json.dumps(plan_document(plan), indent=2, sort_keys=True) + '\n')
            return EXIT_PASS
        args.argv = tuple(argv)
        if environment_problems(environ):  # before the botocore session reads any of them
            raise UsageError(environment_problems(environ))
        core = core_factory()
        config = validate_run(args, environ, core, root=root, git=git)
    except UsageError as error:
        masker = Masker()
        for problem in error.problems:
            stderr.write(masker(f'usage: {problem}') + '\n')
        return EXIT_USAGE
    code, document, masker = execute(config, core, clock=clock, token=token)
    digest = write_report(config.out, document, masker)
    if digest is None:
        stderr.write('the masked report was withheld: the masking left a value; see report-withheld.txt\n')
        code = EXIT_CLEANUP if code == EXIT_CLEANUP else EXIT_FAIL
    summary = [f"preflight {document['preflight']['result']}"]
    summary += [f"{item['id']} {item['result']}" for item in document['scenarios']]
    if document.get('cleanup'):
        summary.append(f"cleanup {document['cleanup']['result']}")
    for line in summary:
        stdout.write(masker(line) + '\n')
    stdout.write(f'report.json sha256 {digest}\n' if digest else 'report.json withheld\n')
    stdout.write(f'exit status {code}\n')
    return code
