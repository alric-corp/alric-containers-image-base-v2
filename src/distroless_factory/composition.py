"""Composition root of the operational commands (CL-09 §3 to §6).

``compose`` turns one invocation into ``LifecyclePorts`` in the order of CL-09 §4.2:
configuration, environment, command restrictions, backends, policies, identity preflight,
assembly. Nothing reaches the network before step 6, and no port exists before the
preflight ``MATCH``. The drivers are imported only inside ``compose``, after step 4;
importing this module loads neither boto3, botocore nor urllib3.

Until CL-12, CL-13 and CL-14 deliver the backends of ``ReleaseRecords``, ``ImageRegistry``
and ``ArtifactVerifier``, the default ``compose`` refuses at step 4 (exit 2) without
touching AWS: the AWS mode is refused (M1-09). Tests inject complete compositions.

Environment binding: every environment section must carry the (account, region) of the
fixed table below (O-12), the records bucket is read with ``ExpectedBucketOwner`` equal to
that account, and the preflight confirms that the session's identity is the configured
role of that account. None of this proves that no other writer exists (G1).
"""
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import StrEnum
import hashlib
import json
import os
import re
import stat
import tomllib
from typing import Protocol

from distroless_factory.adapters.destination import (
    BucketConfigurationTransport, DestinationCheck, check_records_bucket,
)
from distroless_factory.adapters.s3_receipts import ResponseLost, S3TerminalReceipts, StorageError
from distroless_factory.adapters.s3_releases import S3ReleaseRecords
from distroless_factory.adapters.s3_states import S3UnitStates
from distroless_factory.adapters.verifier_report import VerifierCallLog
from distroless_factory.catalog.units import catalog_artifacts
from distroless_factory.lifecycle.identity import OperationId
from distroless_factory.lifecycle.model import Environment
from distroless_factory.lifecycle.usecases import LifecyclePorts, ReconcileMode

SCHEMA_VERSION = 1
MAX_CONFIGURATION_BYTES = 65_536
# The reviewed (account, region) of each environment (O-12, decision C).
ACCOUNTS = {
    Environment.DEV: ('712107929769', 'us-east-1'),
    Environment.HOM: ('248908662184', 'sa-east-1'),
}
DEV_REPOSITORY_PREFIX = 'image-base-'
REGISTRY_CHECK = 'registry-repositories'
# Each backend the composition needs, with the contract that delivers it.
BACKENDS = (('releases', 'CL-12'), ('registry', 'CL-13'), ('verifier', 'CL-14'))
# Each backend has a real default now: when the caller injects none, compose builds releases
# (CL-12) from the records transport, registry (CL-13) over the ECR transport, and verifier
# (CL-14) with build_dev_verifier. So the AWS mode no longer refuses at step 4 for lack of them
# (M1-09 closed). The verifier stays fail-closed: until the tools transport declares E5 and E1,
# TRUST and SCAN are Indeterminate, never PASSED.
DEFAULT_RELEASES = 'default-releases'
DEFAULT_REGISTRY = 'default-registry'
DEFAULT_VERIFIER = 'default-verifier'
# The accepted signing identity of the gates (DEC-35). The signer is the identity sign-dev.yml
# uses: the signing workflow on the published develop. The tool pins are not copied here: X-4
# (CL-14 §4.2, item 4) keeps them in drivers/verifier_tools.py, the single source that
# _default_verifier reads. The vulnerability database directory
# and the tool executables are provided by the promote-dev workflow before the run; these defaults
# are the fixed values, not configuration, so no new config field is introduced.
VERIFIER_DATABASE_DIRECTORY = '/opt/factory-v2/trivy-db'
VERIFIER_COSIGN_PATH = '/opt/factory-v2/bin/cosign'
VERIFIER_TRIVY_PATH = '/opt/factory-v2/bin/trivy'
# Option B of the E5/E1 confinement: the promote-dev workflow pre-fetches each candidate's OCI
# layout by digest, under VERIFIER_LAYOUT_DIRECTORY/<artifact>/<digest>, before the confined run.
# The composition turns option B on only when that directory exists on the runner (so the other
# alternatives leave the remote scan unchanged); without it, no confinement and no local layout,
# and the verifier stays fail-closed (Indeterminate) as before. These are fixed values, not
# configuration, so no new config field is introduced.
VERIFIER_LAYOUT_DIRECTORY = '/opt/factory-v2/layouts'
# The Sigstore trusted root the workflow fetches (with --with-default-services) outside the
# confinement; cosign reads it offline with --trusted-root. A fixed value, not configuration.
VERIFIER_TRUSTED_ROOT = '/opt/factory-v2/trusted_root.json'
ACCEPTED_SIGNER_IDENTITY = ('https://github.com/alric-corp/alric-containers-image-base-v2'
                            '/.github/workflows/sign-dev.yml@refs/heads/develop')
# §6.2: after the two bucket checks, registry-repositories and then the checks of the other
# backends, in the order releases, registry, verifier. The registry backend contributes at
# most one check, registry-repositories (CL-13 §13.1; owner decision of 2026-11-04 on #17),
# so its slot after releases is always empty and its check runs right after the bucket's.
CHECK_ORDER = ('registry', 'releases', 'verifier')

_ACCOUNT = re.compile(r'[0-9]{12}')
_REGION = re.compile(r'[a-z]{2}-[a-z]+-[0-9]')
_PROFILE = re.compile(r'[A-Za-z0-9][A-Za-z0-9._@+=,-]{0,127}')
_ROLE_ARN = re.compile(r'arn:aws:iam::([0-9]{12}):role/([A-Za-z0-9+=,.@_-]{1,64})')
_WINDOW = re.compile(r'[a-z0-9][a-z0-9-]{2,62}')
_BUCKET = re.compile(r'[a-z0-9][a-z0-9-]{1,61}[a-z0-9]')
_PREFIX_SEGMENT = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,62}')
_SID = re.compile(r'[A-Za-z0-9]{1,128}')
_ECR_NAME = re.compile(r'[a-z0-9]+((\.|_|__|-+)[a-z0-9]+)*(/[a-z0-9]+((\.|_|__|-+)[a-z0-9]+)*)*')
_ASSUMED_ROLE = re.compile(
    r'arn:aws:sts::([0-9]{12}):assumed-role/([A-Za-z0-9+=,.@_-]{1,64})/([A-Za-z0-9+=,.@_-]{2,64})')
_OTHER_PRINCIPALS = (re.compile(r'arn:aws:iam::[0-9]{12}:root'), re.compile(r'arn:aws:iam::[0-9]{12}:user/.+'),
                     re.compile(r'arn:aws:sts::[0-9]{12}:federated-user/.+'))
_BOM = b'\xef\xbb\xbf'

_TOP_KEYS = ('schema_version', 'environments')
_SECTION_KEYS = ('account', 'region', 'profile', 'role_arn', 'policies_dir', 'clock', 'fixed_now',
                 'authorized_window', 'records', 'registry')
_RECORDS_KEYS = ('bucket', 'base_prefix', 'policy_deny_sids')
_REGISTRY_KEYS = ('repository_prefix',)


# --- types (CL-09 §4.1) -------------------------------------------------------------------------

class ConfigurationError(Exception):
    """The configuration, the policies or the composition refuse the invocation (exit 2)."""

    def __init__(self, detail: str, *, config_sha256: str | None = None,
                 configuration: 'EnvironmentConfiguration | None' = None) -> None:   # both for the report (§9.2)
        super().__init__(detail)
        self.detail = detail
        self.config_sha256 = config_sha256
        self.configuration = configuration


class Command(StrEnum):
    PLAN = 'plan'
    PROMOTE = 'promote'
    RECONCILE = 'reconcile'


@dataclass(frozen=True)
class Invocation:
    """The parsed command line; argparse already validated every field (§7.2)."""

    command: Command
    config: str                         # --config, as given
    environment: Environment
    op_id: OperationId
    release: str | None = None          # --release text, resolved by the CLI (§7.3)
    resume: bool = False
    mode: ReconcileMode | None = None   # reconcile only
    operation: OperationId | None = None
    window: str | None = None

    @property
    def writes(self) -> bool:
        return self.command is Command.PROMOTE or self.mode is ReconcileMode.REPAIR


@dataclass(frozen=True)
class RecordsConfiguration:
    bucket: str
    base_prefix: str
    policy_deny_sids: tuple[str, ...]


@dataclass(frozen=True)
class RegistryConfiguration:
    repository_prefix: str


@dataclass(frozen=True)
class EnvironmentConfiguration:
    """One validated environment section (§3.2); built only by parse_configuration."""

    environment: Environment
    account: str
    region: str
    profile: str
    role_arn: str
    policies_dir: str                 # as written; compose makes it absolute against the configuration file's directory
    clock: str                        # 'system' or 'fixed'
    fixed_now: datetime | None        # UTC, only with clock 'fixed'
    authorized_window: str | None
    records: RecordsConfiguration
    registry: RegistryConfiguration


@dataclass(frozen=True)
class FactoryConfiguration:
    environments: tuple[EnvironmentConfiguration, ...]   # in Environment order


@dataclass(frozen=True)
class PolicyDigest:
    path: str      # relative POSIX path under policies_dir
    sha256: str    # of the exact bytes the CL-08 provider parsed


class PreflightResult(StrEnum):
    MATCH = 'MATCH'
    MISMATCH = 'MISMATCH'
    NOT_CONCLUDED = 'NOT_CONCLUDED'


@dataclass(frozen=True)
class CallerIdentity:
    account: str
    arn: str
    user_id: str


@dataclass(frozen=True)
class Preflight:
    result: PreflightResult
    expected_account: str
    expected_role_arn: str
    observed: CallerIdentity | None   # None when the answer could not be read
    detail: str = ''

    @property
    def operator(self) -> str | None:
        """The session name in an observed assumed-role ARN, or None."""
        match = _ASSUMED_ROLE.fullmatch(self.observed.arn) if self.observed is not None else None
        return match[3] if match else None


class PreflightRefused(Exception):
    """The preflight did not MATCH (exit 2); carries what the report needs."""

    def __init__(self, preflight: Preflight, *, config_sha256: str,
                 policies: tuple[PolicyDigest, ...], configuration: EnvironmentConfiguration) -> None:
        super().__init__(f'preflight: {preflight.result}: {preflight.detail}')
        self.preflight = preflight
        self.config_sha256 = config_sha256
        self.policies = policies
        self.configuration = configuration


@dataclass(frozen=True)
class BackendParts:
    port: object
    checks: tuple[Callable[[], DestinationCheck], ...] = ()
    # CL-09 §9.9, item 3: the verifier backend's evidence channel, read in memory once per call
    # by the VerifierCallLog; None for every other backend and for a verifier without one.
    verification_evidence: Callable[[], tuple] | None = None


Backend = Callable[[object, EnvironmentConfiguration], BackendParts]   # (session, configuration)


class AwsDrivers(Protocol):
    """Everything compose needs from the AWS drivers; tests pass a stand-in."""

    def open_session(self, profile: str, region: str) -> object: ...
    def caller_identity(self, session: object, region: str) -> object: ...
    def records_transport(self, session: object, configuration: EnvironmentConfiguration) -> object: ...
    def bucket_configuration(self, session: object,
                             configuration: EnvironmentConfiguration) -> BucketConfigurationTransport: ...
    def ecr_transport(self, session: object, configuration: EnvironmentConfiguration) -> object: ...


@dataclass(frozen=True)
class Composition:
    ports: LifecyclePorts
    configuration: EnvironmentConfiguration       # the validated environment section (§3.2)
    preflight: Preflight                           # always MATCH here (§5)
    config_sha256: str
    policies: tuple[PolicyDigest, ...]             # sorted by path
    destination: Callable[[], tuple[DestinationCheck, ...]]   # the global checks (§6), run by the CLI
    verifier_log: VerifierCallLog                  # the decorator around ports.verifier (CL-09 §9.9, item 1)
    verifier_evidence: Callable[[], tuple] | None = None   # the verifier backend's channel, if any


# --- configuration (CL-09 §3) -------------------------------------------------------------------

def _refuse(path, problem):
    raise ConfigurationError(f'configuration: {path}: {problem}')


def _table(value, path, keys):
    """A TOML table with exactly ``keys`` (minus absent optional ones); the first problem refuses."""
    if type(value) is not dict:
        _refuse(path, f'must be a table, got {type(value).__name__}')
    for key in value:
        if key not in keys:
            _refuse(f'{path}.{key}' if path else key, 'unknown key')
    return value


def _field(table, path, key, optional=False):
    if key not in table:
        if optional:
            return None
        _refuse(f'{path}.{key}' if path else key, 'missing key')
    return table[key]


def _text(value, path, pattern=None, what=''):
    if type(value) is not str:
        _refuse(path, f'must be text, got {type(value).__name__}')
    if pattern is not None and pattern.fullmatch(value) is None:
        _refuse(path, f'must match {what or pattern.pattern}, got {value!r}')
    return value


def base_prefix_problems(value: str) -> list[str]:
    """CL-09 §3.2 with the stricter rule of the CL-11 S3 driver, which prevails: '' or 1 to 4
    segments of [A-Za-z0-9][A-Za-z0-9._-]{0,62}, each ending in '/', the first not 'v2'
    (``_base_prefix_problems`` of drivers/s3.py), and at most 256 characters."""
    if value == '':
        return []
    problems = []
    if len(value) > 256:
        problems.append('has more than 256 characters')
    if not value.endswith('/'):
        problems.append("must end with '/'")
    segments = value[:-1].split('/') if value.endswith('/') else value.split('/')
    if not 1 <= len(segments) <= 4:
        problems.append('has 1 to 4 segments')
    for index, segment in enumerate(segments):
        if _PREFIX_SEGMENT.fullmatch(segment) is None:
            problems.append(f'segment {segment!r} is empty or not [A-Za-z0-9][A-Za-z0-9._-]{{0,62}}')
        elif index == 0 and segment == 'v2':
            problems.append("first segment must not be 'v2'")
    return problems


def _section(environment, value):
    path = f'environments.{environment.value}'
    table = _table(value, path, _SECTION_KEYS)
    expected_account, expected_region = ACCOUNTS[environment]
    account = _text(_field(table, path, 'account'), f'{path}.account', _ACCOUNT)
    if account != expected_account:
        _refuse(f'{path}.account', f'{environment.value} is account {expected_account}, got {account!r}')
    region = _text(_field(table, path, 'region'), f'{path}.region', _REGION)
    if region != expected_region:
        _refuse(f'{path}.region', f'{environment.value} is region {expected_region}, got {region!r}')
    profile = _text(_field(table, path, 'profile'), f'{path}.profile', _PROFILE)
    if profile.lower() == 'default':
        _refuse(f'{path}.profile', f'must be an explicit named profile, never default, got {profile!r}')
    role_arn = _text(_field(table, path, 'role_arn'), f'{path}.role_arn', _ROLE_ARN)
    if _ROLE_ARN.fullmatch(role_arn)[1] != account:
        _refuse(f'{path}.role_arn', f'the role must be of account {account}, got {role_arn!r}')
    policies_dir = _text(_field(table, path, 'policies_dir'), f'{path}.policies_dir')
    if not policies_dir or '\x00' in policies_dir:
        _refuse(f'{path}.policies_dir', 'must be a non-empty path without NUL')
    clock = _text(_field(table, path, 'clock'), f'{path}.clock')
    if clock not in ('system', 'fixed'):
        _refuse(f'{path}.clock', f"must be 'system' or 'fixed', got {clock!r}")
    fixed_now = _field(table, path, 'fixed_now', optional=True)
    if clock == 'fixed':
        if fixed_now is None:
            _refuse(f'{path}.fixed_now', "missing key: required with clock 'fixed'")
        if type(fixed_now) is not datetime:
            _refuse(f'{path}.fixed_now', f'must be a date-time with offset, got {type(fixed_now).__name__}')
        if fixed_now.tzinfo is None or fixed_now.utcoffset() is None:
            _refuse(f'{path}.fixed_now', 'must have an offset; a local date-time is refused')
        fixed_now = fixed_now.astimezone(timezone.utc)
    elif fixed_now is not None:
        _refuse(f'{path}.fixed_now', "is forbidden with clock 'system'")
    window = _field(table, path, 'authorized_window', optional=True)
    if window is not None:
        _text(window, f'{path}.authorized_window', _WINDOW)
    records = _table(_field(table, path, 'records'), f'{path}.records', _RECORDS_KEYS)
    bucket = _text(_field(records, f'{path}.records', 'bucket'), f'{path}.records.bucket', _BUCKET,
                   '3 to 63 characters of [a-z0-9-], starting and ending with a letter or digit')
    if '--' in bucket:
        _refuse(f'{path}.records.bucket', f"must not contain '--', got {bucket!r}")
    base_prefix = _text(_field(records, f'{path}.records', 'base_prefix'), f'{path}.records.base_prefix')
    problems = base_prefix_problems(base_prefix)
    if problems:
        _refuse(f'{path}.records.base_prefix', f'{base_prefix!r} ' + '; '.join(problems))
    sids = _field(records, f'{path}.records', 'policy_deny_sids')
    sids_path = f'{path}.records.policy_deny_sids'
    if type(sids) is not list:
        _refuse(sids_path, f'must be a list of texts, got {type(sids).__name__}')
    if not 1 <= len(sids) <= 32:
        _refuse(sids_path, f'must have 1 to 32 items, has {len(sids)}')
    for index, sid in enumerate(sids):
        _text(sid, f'{sids_path}[{index}]', _SID)
    if len(set(sids)) != len(sids):
        _refuse(sids_path, 'items must be distinct')
    registry = _table(_field(table, path, 'registry'), f'{path}.registry', _REGISTRY_KEYS)
    prefix_path = f'{path}.registry.repository_prefix'
    prefix = _text(_field(registry, f'{path}.registry', 'repository_prefix'), prefix_path)
    if environment is Environment.DEV and prefix != DEV_REPOSITORY_PREFIX:
        _refuse(prefix_path, f'in DEV must be exactly {DEV_REPOSITORY_PREFIX!r}, got {prefix!r}')
    for artifact in catalog_artifacts():
        name = prefix + artifact
        if not 2 <= len(name) <= 256 or _ECR_NAME.fullmatch(name) is None:
            _refuse(prefix_path, f'{name!r} is not a valid ECR repository name (DR-04)')
    return EnvironmentConfiguration(environment, account, region, profile, role_arn, policies_dir, clock,
                                    fixed_now, window, RecordsConfiguration(bucket, base_prefix, tuple(sids)),
                                    RegistryConfiguration(prefix))


def _validate(document) -> FactoryConfiguration:
    top = _table(document, '', _TOP_KEYS)
    version = _field(top, '', 'schema_version')
    if type(version) is not int or version != SCHEMA_VERSION:
        _refuse('schema_version', f'must be the integer {SCHEMA_VERSION}, got {version!r}')
    environments = _table(_field(top, '', 'environments'), 'environments', tuple(item.value for item in Environment))
    if not environments:
        _refuse('environments', 'must name at least one environment')
    return FactoryConfiguration(tuple(_section(environment, environments[environment.value])
                                      for environment in Environment if environment.value in environments))


def parse_configuration(text: str) -> FactoryConfiguration:
    """The only validation of the configuration (§3.2); the first violation refuses."""
    if type(text) is not str:
        raise TypeError(f'text must be str, got {type(text).__name__}')
    try:
        document = tomllib.loads(text)
    except tomllib.TOMLDecodeError as error:
        raise ConfigurationError(f'configuration: invalid TOML: {error}') from None
    return _validate(document)


def _read_bytes(path):
    """At most MAX + 1 bytes of a regular file; never blocks on a FIFO or reads a directory."""
    descriptor = os.open(path, os.O_RDONLY | os.O_NONBLOCK | getattr(os, 'O_CLOEXEC', 0))
    try:
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            raise ConfigurationError(f'configuration: {path}: not a regular file')
        chunks, size = [], 0
        while size <= MAX_CONFIGURATION_BYTES:
            chunk = os.read(descriptor, MAX_CONFIGURATION_BYTES + 1 - size)
            if not chunk:
                break
            chunks.append(chunk)
            size += len(chunk)
        return b''.join(chunks)
    finally:
        os.close(descriptor)


def load_configuration(path: str) -> tuple[FactoryConfiguration, str]:
    """(configuration, sha256 hex): the file is read once, at most 65 536 bytes (§3.1)."""
    try:
        data = _read_bytes(path)
    except OSError as error:
        raise ConfigurationError(f'configuration: {path}: cannot read: {error.strerror or type(error).__name__}') \
            from None
    if len(data) > MAX_CONFIGURATION_BYTES:
        raise ConfigurationError(f'configuration: {path}: more than {MAX_CONFIGURATION_BYTES} bytes')
    digest = hashlib.sha256(data).hexdigest()
    try:
        if data.startswith(_BOM):
            raise ConfigurationError(f'configuration: {path}: starts with a UTF-8 BOM')
        try:
            text = data.decode('utf-8')
        except UnicodeDecodeError as error:
            raise ConfigurationError(f'configuration: {path}: not UTF-8: {error}') from None
        try:
            document = tomllib.loads(text)
        except tomllib.TOMLDecodeError as error:
            raise ConfigurationError(f'configuration: {path}: invalid TOML: {error}') from None
        return _validate(document), digest
    except ConfigurationError as error:
        raise ConfigurationError(error.detail, config_sha256=digest) from None


# --- preflight (CL-09 §5) -----------------------------------------------------------------------

def judge_identity(answer: object, configuration: EnvironmentConfiguration) -> Preflight:
    """The pure judgement of one GetCallerIdentity answer (§5.2)."""
    expected = configuration.account, configuration.role_arn
    role = _ROLE_ARN.fullmatch(configuration.role_arn)[2]
    fields = ('Account', 'Arn', 'UserId')
    if not isinstance(answer, Mapping) or not all(type(answer.get(name)) is str for name in fields):
        return Preflight(PreflightResult.NOT_CONCLUDED, *expected, None,
                         'the answer lacks Account, Arn or UserId as text')
    observed = CallerIdentity(answer['Account'], answer['Arn'], answer['UserId'])
    match = _ASSUMED_ROLE.fullmatch(observed.arn)
    if match is not None:
        if match[1] == observed.account == configuration.account and match[2] == role:
            return Preflight(PreflightResult.MATCH, *expected, observed)
        return Preflight(PreflightResult.MISMATCH, *expected, observed,
                         f'assumed role {match[2]} of account {match[1]} (Account {observed.account}), '
                         f'expected role {role} of account {configuration.account}')
    if any(pattern.fullmatch(observed.arn) for pattern in _OTHER_PRINCIPALS):
        return Preflight(PreflightResult.MISMATCH, *expected, observed,
                         f'the principal is not an assumed role of {role}')
    return Preflight(PreflightResult.NOT_CONCLUDED, *expected, observed, 'the Arn has no known principal form')


# --- composition (CL-09 §4) ---------------------------------------------------------------------

def _restrictions(invocation, configuration, refuse):
    """§3.3, checked after the environment and before any backend or network."""
    path = f'environments.{configuration.environment.value}'
    if invocation.writes:
        if configuration.authorized_window is None:
            refuse(f'{path}.authorized_window', f'a {invocation.command} that writes needs an authorized window')
        if invocation.window != configuration.authorized_window:
            refuse(f'{path}.authorized_window', f'--window {invocation.window!r} is not the authorized window')
        if configuration.clock != 'system':
            refuse(f'{path}.clock', "a command that writes needs clock 'system'")
        if configuration.records.base_prefix != '':
            refuse(f'{path}.records.base_prefix', "a command that writes needs base_prefix ''")
    elif invocation.window is not None:
        if configuration.authorized_window is None:
            refuse(f'{path}.authorized_window', f'--window {invocation.window!r} given, but none is authorized')
        if invocation.window != configuration.authorized_window:
            refuse(f'{path}.authorized_window', f'--window {invocation.window!r} is not the authorized window')


def _policies_root(config_path, policies_dir):
    """policies_dir against the configuration file's directory, never the current one."""
    return os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(config_path)), policies_dir))


class _Drivers:
    """The real AwsDrivers, over the driver modules compose imported."""

    def __init__(self, sts, s3, s3_configuration):
        self._sts, self._s3, self._s3_configuration = sts, s3, s3_configuration

    def open_session(self, profile, region):
        return self._sts.open_session(profile, region)

    def caller_identity(self, session, region):
        return self._sts.caller_identity(session, region)

    def records_transport(self, session, configuration):
        return self._s3.S3Transport(self._s3.new_s3_client(session, configuration.region),
                                    bucket=configuration.records.bucket, expected_owner=configuration.account,
                                    region=configuration.region, base_prefix=configuration.records.base_prefix)

    def bucket_configuration(self, session, configuration):
        return self._s3_configuration.S3BucketConfiguration(
            self._s3.new_s3_client(session, configuration.region), configuration.records.bucket,
            configuration.account, configuration.region)

    def ecr_transport(self, session, configuration):
        from distroless_factory.drivers import ecr
        return ecr.Boto3EcrTransport(ecr.new_ecr_client(session, configuration.region),
                                     region=configuration.region)


def _registry_destination(aws, session, configuration, repositories):
    """One ``RegistryDestination`` for the environment, from the given repositories and the ECR transport."""
    from distroless_factory.adapters.ecr_registry import RegistryDestination
    transport = aws.ecr_transport(session, configuration)
    return RegistryDestination(configuration.environment, configuration.account, configuration.region,
                               repositories, transport)


def _default_registry(aws, session, configuration):
    """The CL-13 registry backend over the ECR transport, contributing the registry-repositories check.

    The default serves DEV only (CL-13 §1.3, §4.1): ``compose`` never selects it for another
    environment. Its repositories are the decided names of the whole catalog (CL-13 §13.1).
    """
    from distroless_factory.adapters.ecr_registry import EcrImageRegistry, image_base_repositories
    artifacts = tuple(catalog_artifacts())
    repositories = image_base_repositories(artifacts)
    registry = EcrImageRegistry((_registry_destination(aws, session, configuration, repositories),))
    # CL-13 §13.1: the detail summarises the catalog checked and includes the findings, in order.
    scope = f'checked {len(artifacts)} of {len(artifacts)} catalog repositories: ' + ', '.join(
        name for _, name in repositories)

    def check():
        from distroless_factory.adapters.destination import CheckResult, DestinationCheck
        found = registry.check_destination(configuration.environment, artifacts)
        result = (CheckResult.PASSED if found.passed is True else
                  CheckResult.FAILED if found.passed is False else CheckResult.NOT_CONCLUDED)
        detail = scope + '; ' + (' | '.join(found.findings) if found.findings
                                 else 'every image-base repository is as expected')
        return DestinationCheck(REGISTRY_CHECK, result, 'ecr:DescribeRepositories', detail)

    return BackendParts(registry, (check,))


def _default_verifier(aws, session, configuration):
    """The CL-14 verifier backend (build_dev_verifier) with the DEC-23 judge and DEC-35 trust.

    The index reader and the per-platform manifest-digest resolver come from EcrIndexReader over
    the same ECR transport. The verifier stays fail-closed: the process tools transport declares
    no E5/E1 without a proven confinement, so TRUST and SCAN are Indeterminate, never PASSED.

    X-4 (CL-14 §4.2, item 4): the pins come from the single source, drivers/verifier_tools.py
    (COSIGN_PIN and TRIVY_PIN). Its two SHA-256 names have no reader here: the composition and
    ToolPins take no hash, and the promote-dev workflow is the one that checks each asset.

    X-15 (CL-14 §9bis.2, item 4): the port handed to BackendParts removes, when each ``verify``
    ends, the area where that call's resolvers wrote their views, however the call ends. A failed
    removal raises a fixed text with no path (owner's decision D-X15-1 (a)), so the call ends
    DEFECT, or, if it had raised ``Indeterminate``, the barrier refuses it (C-6 (c)). With a
    ``BaseException`` that is not an ``Exception`` already crossing (Ctrl-C), a failed removal
    raises nothing, so that exception crosses unchanged (CL-09 §8.1) and the area stays. Not
    covered: an abrupt end (SIGKILL, ``os._exit``), another process of the same uid acting in the
    area during the call, and a descendant of a tool that outlives it.
    """
    import shutil
    from distroless_factory.adapters.dev_verifier import build_dev_verifier
    from distroless_factory.adapters.ecr_index import EcrIndexReader
    from distroless_factory.adapters.trust_policy import AcceptedSigner
    from distroless_factory.adapters.verifier import ToolPins, VerifierDestination
    from distroless_factory.drivers.verifier_tools import COSIGN_PIN, TRIVY_PIN, SubprocessVerifierTools
    from distroless_factory.adapters.verifier import Tool
    from distroless_factory.adapters.verifier_evidence import project
    repositories = tuple((artifact, configuration.registry.repository_prefix + artifact)
                         for artifact in catalog_artifacts())
    destination = _registry_destination(aws, session, configuration, repositories)
    index = EcrIndexReader((destination,))
    registry_host = f'{configuration.account}.dkr.ecr.{configuration.region}.amazonaws.com'
    verifier_destination = VerifierDestination(configuration.environment, registry_host, repositories)
    # Option B is on only when the pre-fetched layouts exist on the runner and the preflight proved
    # the confinement; otherwise no confinement and no local layout, so TRUST and SCAN stay
    # Indeterminate (fail-closed) as before. ``views`` holds the views area of the call in progress
    # (X-15): the resolvers create it on first use, and the port below removes it when the call ends.
    views = []
    confinement, scan_layout, trust_layout, trusted_root = _option_b_confinement_and_layout(views)
    # X-5 (#64): the TrustCheck reads no file, so the trusted root goes as a resolver, asked before
    # each cosign run, that answers the path only while it is a regular file; otherwise the TRUST
    # input is absent and the call is Indeterminate (CL-14 §8.4), never FAILED nor PASSED.
    present_root = None if trusted_root is None else (
        lambda path=trusted_root: path if os.path.isfile(path) else None)
    tools = SubprocessVerifierTools(((Tool.COSIGN, (VERIFIER_COSIGN_PATH,)),
                                     (Tool.TRIVY, (VERIFIER_TRIVY_PATH,))), confinement=confinement)
    verifier = build_dev_verifier(
        destinations=(verifier_destination,), index=index, tools=tools,
        pins=ToolPins(cosign=COSIGN_PIN, trivy=TRIVY_PIN),
        database_directory=VERIFIER_DATABASE_DIRECTORY,
        accepted_signer=AcceptedSigner(ACCEPTED_SIGNER_IDENTITY),
        manifest_digests=index.manifest_digests, local_layout=scan_layout,
        trust_local_layout=trust_layout, trusted_root=present_root)

    def remove_views(interrupted):
        """Remove the views area of the call that just ended, if one was created (X-15)."""
        if not views:
            return
        area = views.pop()
        failed = False
        try:
            shutil.rmtree(area)
        except OSError:
            failed = True
        if failed and not interrupted:
            # Fixed text, raised outside the handler and from None: neither the message nor the
            # traceback carries the area's path (the OSError has it; the command line prints both).
            raise RuntimeError('the verifier could not remove the views of the call') from None

    class ViewsRemovingVerifier:
        """The verifier port: ``verify`` runs the verifier, then removes the call's views area.

        Every other attribute (``records`` among them) is the verifier's own.
        """
        __slots__ = ()

        def verify(self, environment, producer, image):
            interrupted = False
            try:
                return verifier.verify(environment, producer, image)
            except BaseException as error:
                interrupted = not isinstance(error, Exception)
                raise
            finally:
                remove_views(interrupted)

        def __getattr__(self, name):
            return getattr(verifier, name)

    # The evidence channel of CL-09 §9.9 (#64): the projection of this instance's records, read by
    # the VerifierCallLog once per call. One verifier per composition, so one per invocation. The
    # views area is gone before that read: the port removes it before ``verify`` hands back.
    return BackendParts(ViewsRemovingVerifier(), verification_evidence=lambda: project(verifier.records()))


_PLATFORM_ARCH = {'linux/amd64': 'amd64', 'linux/arm64': 'arm64'}
_OCI_INDEX_MEDIA_TYPES = ('application/vnd.oci.image.index.v1+json',
                          'application/vnd.docker.distribution.manifest.list.v2+json')
_HEX64 = re.compile(r'[0-9a-f]{64}')


def _option_b_confinement_and_layout(views):
    """Option B's confinement and the SCAN/TRUST local-layout resolvers, else None, None, None, None.

    The workflow pre-fetches each candidate under VERIFIER_LAYOUT_DIRECTORY/<artifact>/<digest> and
    the Sigstore root at VERIFIER_TRUSTED_ROOT before the confined run (a separate signed-API step).
    When the layout directory is present and the preflight proved the no-network namespace, the
    composition runs the tools in it and returns two resolvers and the trusted-root path:

    - the SCAN resolver, a single-platform view by ``(environment, artifact, digest, platform)`` for
      ``trivy --input`` (Trivy reads one manifest and ignores ``--platform``);
    - the TRUST resolver, a per-subject view by ``(environment, artifact, subject_digest)`` for
      ``cosign verify --local-image`` (the subject is the index digest for the signature, index SBOM
      and provenance, and each manifest digest for its per-arch SBOM); cosign resolves the target of
      a local layout from its ``kind=dev.cosignproject.cosign/image`` annotation, so each subject
      gets its own view whose target is that subject, with that subject's referrer bundles.

    When the directory is absent — every alternative other than option B — all four are None, the
    tools transport declares no proof and the verifier stays fail-closed. So the wiring presupposes
    option B but does not force it.

    X-3 (CL-14 §9bis.2, rule 1, and §12): the confinement is handed on only when its ``proven()``
    returns exactly ``True``. Without that proof, all four are None, as without the directory: no
    confinement, no layout, no trusted root, and the verifier stays fail-closed.

    X-15 (CL-14 §9bis.2, item 4): the views are written in an area of the verifier's own, a new
    ``tempfile.mkdtemp`` directory (mode 0700, absolute path) created by the first resolver that
    needs it and kept in ``views``, the one-element holder whose owner removes it when the call
    ends (the port of _default_verifier). The views live at ``<area>/scan/<hex>/<arch>`` and
    ``<area>/trust/<hex>``, never under VERIFIER_LAYOUT_DIRECTORY: an area whose real path falls
    inside the layouts directory (a temporary directory pointed there), or one that cannot be
    created, makes the resolver answer None, which the verifier reads as an absent input
    (Indeterminate). The area is created in ``tempfile.gettempdir()`` (TMPDIR, TEMP, TMP, then
    /tmp); its value on the runner is not checked here.
    """
    import tempfile
    from distroless_factory.drivers.verifier_tools import NoNetworkNamespaceConfinement
    if not os.path.isdir(VERIFIER_LAYOUT_DIRECTORY):
        return None, None, None, None
    confinement = NoNetworkNamespaceConfinement.preflight()
    if confinement.proven() is not True:
        return None, None, None, None

    def area():
        """The views area of the call in progress, created on first use, or None (fail-closed)."""
        if not views:
            try:
                views.append(tempfile.mkdtemp(prefix='factory-verifier-views-'))
            except OSError:
                return None
        layouts = os.path.realpath(VERIFIER_LAYOUT_DIRECTORY)
        if os.path.commonpath((os.path.realpath(views[0]), layouts)) == layouts:
            return None
        return views[0]

    def scan_resolve(_environment, artifact, digest, platform):
        """A single-platform view of the pre-fetched layout for ``platform``, or None (fail-closed)."""
        candidate = os.path.join(VERIFIER_LAYOUT_DIRECTORY, artifact, digest)
        if not os.path.isdir(candidate) or not _HEX64.fullmatch(digest.split(':', 1)[-1]):
            return None
        own = area()
        if own is None:
            return None
        view = os.path.join(own, 'scan', digest.split(':', 1)[-1], _PLATFORM_ARCH.get(platform, platform))
        return _platform_view(candidate, platform, view)

    def trust_resolve(_environment, artifact, subject_digest):
        """A per-subject view whose cosign target is ``subject_digest``, or None (fail-closed).

        ``subject_digest`` is the index digest (signature, index SBOM, provenance) or a per-arch
        manifest digest (its SBOM). The candidate layout is always keyed by the index digest; the
        view re-annotates ``subject_digest`` as the cosign ``kind=image`` target so its referrer
        bundles (``Subject.Digest == subject_digest``) are the ones cosign verifies offline.
        """
        if not _HEX64.fullmatch(subject_digest.split(':', 1)[-1]):
            return None
        candidate = _candidate_for_subject(artifact, subject_digest)
        if candidate is None:
            return None
        own = area()
        if own is None:
            return None
        view = os.path.join(own, 'trust', subject_digest.split(':', 1)[-1])
        return _subject_view(candidate, subject_digest, view)

    return confinement, scan_resolve, trust_resolve, VERIFIER_TRUSTED_ROOT


def _candidate_for_subject(artifact, subject_digest):
    """The pre-fetched layout directory of ``artifact`` whose index or a per-arch manifest is
    ``subject_digest``; None when none matches. Each candidate is keyed by its index digest, so a
    per-arch manifest digest is found by reading each candidate's index for a matching manifest."""
    artifact_dir = os.path.join(VERIFIER_LAYOUT_DIRECTORY, artifact)
    if not os.path.isdir(artifact_dir):
        return None
    direct = os.path.join(artifact_dir, subject_digest)
    if os.path.isdir(direct):
        return direct   # the subject is the index digest
    try:
        names = sorted(os.listdir(artifact_dir))
    except OSError:
        return None
    for name in names:
        candidate = os.path.join(artifact_dir, name)
        if name == '.views' or not os.path.isdir(candidate):
            continue
        if subject_digest in _index_manifest_digests(candidate):
            return candidate
    return None


def _index_manifest_digests(layout):
    """The per-platform manifest digests listed in ``layout``'s index, or () when unreadable."""
    try:
        entries = json.loads(_read_regular(os.path.join(layout, 'index.json')))['manifests']
        if len(entries) != 1 or entries[0].get('mediaType') not in _OCI_INDEX_MEDIA_TYPES:
            return ()
        index_hex = entries[0]['digest'].split(':', 1)[-1]
        if not _HEX64.fullmatch(index_hex):
            return ()
        index = json.loads(_read_regular(os.path.join(layout, 'blobs', 'sha256', index_hex)))
        return tuple(m['digest'] for m in index.get('manifests', [])
                     if isinstance(m, dict) and isinstance(m.get('digest'), str) and 'platform' in m)
    except (OSError, ValueError, KeyError, TypeError):
        return ()


def _platform_view(layout, platform, destination):
    """A colon-free OCI layout exposing only ``platform`` of the pre-fetched ``layout``, or None.

    Reads the layout's single index entry, loads the index blob, keeps the one manifest whose
    platform matches, and writes a view with that manifest in index.json plus a symlink to the
    pre-fetched blobs (the view reuses the proven blobs; it copies no bytes). Returns the view path
    or None when the layout is malformed or the platform is absent/ambiguous, so the caller fails
    closed. It never follows a symlink in the layout's own metadata files.
    """
    arch = _PLATFORM_ARCH.get(platform)
    if arch is None:
        return None
    try:
        entries = json.loads(_read_regular(os.path.join(layout, 'index.json')))['manifests']
        if len(entries) != 1 or entries[0].get('mediaType') not in _OCI_INDEX_MEDIA_TYPES:
            return None
        index_hex = entries[0]['digest'].split(':', 1)[-1]
        if not _HEX64.fullmatch(index_hex):
            return None
        index = json.loads(_read_regular(os.path.join(layout, 'blobs', 'sha256', index_hex)))
        if index.get('mediaType') not in _OCI_INDEX_MEDIA_TYPES:
            return None
        matches = [m for m in index.get('manifests', [])
                   if isinstance(m, dict) and isinstance(m.get('platform'), dict)
                   and m['platform'].get('os') == 'linux' and m['platform'].get('architecture') == arch]
    except (OSError, ValueError, KeyError, TypeError):
        return None
    if len(matches) != 1:
        return None
    return _write_view(destination, layout, {'schemaVersion': 2, 'mediaType': index['mediaType'],
                                             'manifests': matches})


def _subject_view(layout, subject_digest, destination):
    """A colon-free OCI layout whose cosign target is ``subject_digest``, or None (fail-closed).

    cosign's offline reader (v3.1.3 ``getLocalBundleDescriptors``) resolves the target from the
    ``index.json`` entry annotated ``kind=dev.cosignproject.cosign/image`` and then scans
    ``blobs/sha256`` for referrer manifests whose ``Subject.Digest`` equals it. The pre-fetched
    layout already holds every subject's referrer bundles in ``blobs/sha256``; this view only
    writes an ``index.json`` whose single entry is ``subject_digest`` with that annotation and
    symlinks the proven blobs (it copies no bytes). The subject descriptor's size is read from the
    pre-fetched blob so the entry is well formed. Returns the view path, or None when the blob is
    missing or malformed. It never follows a symlink in the layout's own metadata files.
    """
    hexd = subject_digest.split(':', 1)[-1]
    if not _HEX64.fullmatch(hexd):
        return None
    subject_blob = os.path.join(layout, 'blobs', 'sha256', hexd)
    try:
        if os.path.islink(subject_blob):
            return None
        size = os.path.getsize(subject_blob)
        media_type = json.loads(_read_regular(subject_blob)).get('mediaType')
    except (OSError, ValueError):
        return None
    if not isinstance(media_type, str):
        return None
    entry = {'mediaType': media_type, 'digest': subject_digest, 'size': size,
             'annotations': {'kind': 'dev.cosignproject.cosign/image'}}
    return _write_view(destination, layout,
                       {'schemaVersion': 2, 'mediaType': media_type, 'manifests': [entry]})


def _write_view(destination, layout, index_json):
    """Write ``index_json`` and oci-layout into ``destination`` and symlink the pre-fetched blobs."""
    os.makedirs(destination, exist_ok=True)
    with open(os.path.join(destination, 'index.json'), 'w', encoding='utf-8') as handle:
        json.dump(index_json, handle)
    with open(os.path.join(destination, 'oci-layout'), 'w', encoding='utf-8') as handle:
        handle.write('{"imageLayoutVersion":"1.0.0"}')
    blobs = os.path.join(destination, 'blobs')
    if os.path.islink(blobs):
        os.remove(blobs)
    if not os.path.exists(blobs):
        os.symlink(os.path.join(layout, 'blobs'), blobs, target_is_directory=True)
    return destination


def _read_regular(path):
    """The bytes of a regular file, refusing a symbolic link (the layout metadata must not be one)."""
    if os.path.islink(path):
        raise ValueError(f'{path} is a symbolic link')
    with open(path, 'rb') as handle:
        return handle.read()


def _registry_contribution(parts, configuration, digest):
    """§6.2 and CL-13 §13.1 on the number of registry checks, known at assembly without running any."""
    count = len(parts['registry'].checks)
    if count > 1:
        raise ConfigurationError(
            f'configuration: the registry backend contributes {count} checks; at most one, {REGISTRY_CHECK}',
            config_sha256=digest, configuration=configuration)
    if count == 0 and configuration.environment is Environment.DEV:
        raise ConfigurationError(
            f'configuration: the registry backend contributes no {REGISTRY_CHECK} check in DEV',
            config_sha256=digest, configuration=configuration)


def _destination(transport, configuration, parts):
    """The global checks, in the order of §6.2; each is a read, and all of them run."""
    def run():
        checks = list(check_records_bucket(transport, configuration.records.policy_deny_sids))
        for name in CHECK_ORDER:
            for check in parts[name].checks:
                found = check()
                if not isinstance(found, DestinationCheck):
                    raise TypeError(f'the {name} backend check returned {found!r}, not a DestinationCheck')
                if name == 'registry' and found.check != REGISTRY_CHECK:
                    # Its name is known only now; refused before any later check runs.
                    raise ConfigurationError(
                        f'configuration: the registry backend check is {found.check!r}, not {REGISTRY_CHECK}',
                        configuration=configuration)
                checks.append(found)
        return tuple(checks)
    return run


def compose(invocation: Invocation, *, aws: AwsDrivers | None = None,
            backends: Mapping[str, Backend | None] | None = None) -> Composition:
    """The composition of one invocation, in the order of CL-09 §4.2."""
    if not isinstance(invocation, Invocation):
        raise TypeError(f'invocation must be an Invocation, got {invocation!r}')
    # 1. configuration
    factory, digest = load_configuration(invocation.config)
    # 2. environment
    configuration = next((item for item in factory.environments if item.environment is invocation.environment), None)
    if configuration is None:
        raise ConfigurationError(f'configuration: environments.{invocation.environment.value}: missing key',
                                 config_sha256=digest)

    def refuse(path, problem, cause=None):
        error = ConfigurationError(f'configuration: {path}: {problem}', config_sha256=digest,
                                   configuration=configuration)
        if cause is not None:
            raise error from cause
        raise error

    # 3. command restrictions
    _restrictions(invocation, configuration, refuse)
    # 4. backends: no driver has been imported up to here
    table = {name: None for name, _ in BACKENDS}
    if backends is not None:
        unknown = set(backends) - set(table)
        if unknown:
            raise ValueError(f'unknown backends {sorted(unknown)}')
        table.update(backends)
    # Each backend has a default now; a caller may still override one, and the None of an
    # explicit ``{'releases': None}`` is honoured as "no such backend".
    # The default registry serves DEV only (CL-13 §1.3): another environment keeps None here and
    # refuses below, before any session or ECR transport, unless a registry is injected.
    for name, sentinel in (('releases', DEFAULT_RELEASES), ('registry', DEFAULT_REGISTRY),
                           ('verifier', DEFAULT_VERIFIER)):
        if name == 'registry' and configuration.environment is not Environment.DEV:
            continue
        if backends is None or name not in backends:
            table[name] = sentinel
    missing = [f'{name} ({contract})' for name, contract in BACKENDS if table[name] is None]
    if missing:
        refuse('AWS mode cannot be composed yet', 'no backend for ' + ', '.join(missing))
    # 5. policies, read once into the CL-08 snapshot
    from distroless_factory.adapters.file_policies import FilePolicies
    from distroless_factory.adapters.policy_codec import PolicyConfigurationError
    from distroless_factory.drivers.policy_files import PolicyDirectory
    try:
        policies = FilePolicies(PolicyDirectory(_policies_root(invocation.config, configuration.policies_dir)))
    except PolicyConfigurationError as error:
        # The CL-08 error is the explicit cause (§4.2, step 5; owner reading 4 of 2026-11-04).
        # The message carries only its fields, never its text or its own __cause__, which may
        # name a local path; the report renders the message, never the cause.
        refuse(f'environments.{configuration.environment.value}.policies_dir',
               f'{error.name}{"#" + error.field if error.field else ""}: {error.code}: {error.detail}',
               cause=error)
    digests = tuple(sorted((PolicyDigest(name, sha256) for name, sha256 in policies.provenance),
                           key=lambda item: item.path))
    # 6. identity preflight: the first network of the invocation
    from distroless_factory.drivers import s3, s3_configuration, sts
    aws = _Drivers(sts, s3, s3_configuration) if aws is None else aws
    try:
        session = aws.open_session(configuration.profile, configuration.region)
    except sts.ProfileNotConfigured as error:
        refuse(f'environments.{configuration.environment.value}.profile', str(error))
    try:
        answer = aws.caller_identity(session, configuration.region)
    except (StorageError, ResponseLost) as error:
        preflight = Preflight(PreflightResult.NOT_CONCLUDED, configuration.account, configuration.role_arn, None,
                              f'{type(error).__name__}: {error}')
    else:
        preflight = judge_identity(answer, configuration)
    if preflight.result is not PreflightResult.MATCH:
        raise PreflightRefused(preflight, config_sha256=digest, policies=digests, configuration=configuration)
    # 7. assembly, without any call
    from distroless_factory.drivers.clock import FixedClock, SystemClock
    transport = aws.records_transport(session, configuration)
    parts = {}
    for name, _ in BACKENDS:
        chosen = table[name]
        if chosen is DEFAULT_RELEASES:
            # The default releases backend shares the records transport with states and
            # receipts (one S3 client), bound to the invocation's environment (CL-12).
            built = BackendParts(S3ReleaseRecords(transport, configuration.environment))
        elif chosen is DEFAULT_REGISTRY:
            built = _default_registry(aws, session, configuration)
        elif chosen is DEFAULT_VERIFIER:
            built = _default_verifier(aws, session, configuration)
        else:
            built = chosen(session, configuration)
        if not isinstance(built, BackendParts):
            raise TypeError(f'the {name} backend built {built!r}, not BackendParts')
        parts[name] = built
    clock = SystemClock() if configuration.clock == 'system' else FixedClock(configuration.fixed_now)
    bucket = aws.bucket_configuration(session, configuration)
    # 8. the ports, whose construction checks each type
    evidence = parts['verifier'].verification_evidence
    if evidence is not None and not callable(evidence):
        raise TypeError(f'the verifier backend built an evidence channel {evidence!r} that is not callable')
    if invocation.command is Command.PROMOTE and table['verifier'] is DEFAULT_VERIFIER and evidence is None:
        # CL-09 §9.9, item 7 (D2): the real verifier without an evidence channel cannot promote.
        # Refused here, before LifecyclePorts and any port call: exit 2, CONFIGURATION (§8.5,
        # backend absent). Only an injected verifier (backends= or a stand-in) may run without one.
        raise ConfigurationError(
            'configuration: the verifier backend (CL-14) gives no evidence channel; promote needs one '
            'for the real verifier (CL-09 §9.9, item 7)', config_sha256=digest, configuration=configuration)
    log = VerifierCallLog(parts['verifier'].port, environment=configuration.environment, op_id=invocation.op_id,
                          evidence=evidence)
    ports = LifecyclePorts(releases=parts['releases'].port, states=S3UnitStates(transport),
                           receipts=S3TerminalReceipts(transport), registry=parts['registry'].port,
                           verifier=log, clock=clock, policies=policies)
    # still the assembly: the number of registry checks (§6.2, CL-13 §13.1), known without
    # running any, refused before the CLI reads anything
    _registry_contribution(parts, configuration, digest)
    return Composition(ports, configuration, preflight, digest, digests, _destination(bucket, configuration, parts),
                       log, evidence)
