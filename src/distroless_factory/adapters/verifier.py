"""``ArtifactVerifier`` over pinned cosign and Trivy: KI-20 part 1, CL-14 increment 1.

Pure. The tools run behind an injected ``VerifierTools`` transport (the process runner is
``drivers.verifier_tools.SubprocessVerifierTools``). The index of the candidate is read
through an injected ``IndexReader``: the real read is the one of CL-13 (§2.2 item 3) and
arrives with the composition, after CO-08. The signature check of increment 2 (DEC-35) and
the scan policy of increment 3 (DEC-23, KI-12) arrive as an injected ``TrustCheck`` and
``ScanJudge``. Without them a gate never concludes, so ``verify`` raises ``Indeterminate``
and never returns ``PASSED``. In this part cosign runs only to print its version.

One call of ``verify``, in order:

1. the reference ``<registry>/<repository>@sha256:<digest>`` of the candidate's index
   digest, from the destination of the environment; never a tag (CL-14 §2.2 rule 1);
2. the versions, ``cosign version --json`` and ``trivy version --format json``, read from
   the tools themselves and compared with the pins (§4.2 items 1 and 4);
3. the index read: confirmed absence fails both gates and says nothing was verified
   (§2.4); a different digest fails both gates (§2.2 rule 2); an error propagates (§2.3);
4. with both tools at their pins and the vulnerability database identified (§2.3, §4.2
   item 3): TRUST through the injected check; SCAN as one Trivy scan per platform of the
   index (Trivy loads ``linux/amd64`` unless told otherwise), the database never updated,
   the scan cache in memory, and each report bound to the reference and the platform; then
   the injected judge. The versions are read again after the scans and must not have
   changed;
5. one ``GateResult`` per gate, in ``Gate`` order, or ``Indeterminate`` when either gate
   does not conclude: no partial result (§2.3).

Every call appends one ``VerifierRecord`` (§4.1, §4.2), also when it fails or raises.
``records()`` exposes them for the composition to read later (form 1 of §4.3, P-2). The key,
schema and binding in the command-line report belong to the CL-09 §9 amendment, not here.

Quarantine (P-1 = A): this verifier never consults it and receives no ``PolicyProvider``.
The plan and the lock refuse a quarantined index digest (CL-08 §7.4).

Secrets (§5.1, owner's strict reading of L-20): a secret comes only from the injected
``RegistryCredentials``. It is requested once per call, only when the scans are about to
run, and goes only into ``ToolCall.secrets``, which the transport turns into the child's
environment. It never enters an argument, a record, a ``detail`` or a message. Text that
reaches a ``detail``, a record or a message is built here from validated fields; text that
comes from a tool or an injected check is withheld when it contains a secret value.

What the mechanisms cover, and what they do not:

- Digest: every reference carries the candidate's digest. Trivy's report has no documented
  field for the digest it resolved, so the binding rests on the reference by digest, the
  index read and ``ArtifactName``. The platform is checked against
  ``Metadata.ImageConfig``.
- Versions: read from the running tools, never from configuration. A binary replaced
  between the version read and the scan is not detected; the Trivy version and the
  database identity are read again after the scans, which detects a change between the two
  reads, not one that leaves the metadata unchanged.
- Secrets: only the literal secret values are looked for in tool text; an encoded form
  printed by a tool is not recognized. The secret stays in this process's memory and in
  the child's environment during the call. The strict reading does not cover that.
- Access: a tool failure is ``AccessDenied`` only when its error output carries a
  documented denial code (OCI distribution ``UNAUTHORIZED`` or ``DENIED``, AWS
  ``AccessDeniedException``). Any other failure is ``Indeterminate``. If the wording
  changes, the result degrades to ``Indeterminate``, never to ``PASSED``.
- Not thread-safe: one verifier serves the sequential calls of one use-case invocation.
"""
from dataclasses import dataclass, field
from enum import StrEnum
import json
import re
from typing import Protocol, runtime_checkable

from distroless_factory.lifecycle.identity import ProducerIdentity
from distroless_factory.lifecycle.model import DIGEST, Environment, Gate, GateResult, GateStatus, ImageCandidate
from distroless_factory.lifecycle.ports import (
    AccessDenied, Indeterminate, PortError, RecordConflict, RecordIntegrityError,
)

TOOL_VERSION = re.compile(r'v?[0-9]+\.[0-9]+\.[0-9]+(?:[-+][0-9A-Za-z.-]{1,40})?')
MOMENT = re.compile(r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?(?:Z|[+-][0-9]{2}:[0-9]{2})')
PLATFORM = re.compile(r'[a-z0-9]+/[a-z0-9_]+(?:/[a-z0-9]+)?')
REGISTRY = re.compile(r'[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+(?::[0-9]{1,5})?')
REPOSITORY = re.compile(r'[a-z0-9]+(?:[._-][a-z0-9]+)*(?:/[a-z0-9]+(?:[._-][a-z0-9]+)*)*')
ENVIRONMENT_NAME = re.compile(r'[A-Z_][A-Z0-9_]*')
# Variables the transport sets itself; a secret never takes one of these names.
RESERVED_ENVIRONMENT = frozenset({'PATH', 'HOME', 'DOCKER_CONFIG', 'AWS_EC2_METADATA_DISABLED'})
# Denial codes from the OCI distribution specification and the AWS common errors.
DENIAL_CODES = re.compile(r'\b(?:UNAUTHORIZED|DENIED|AccessDeniedException)\b')
ZERO_MOMENT = '0001-01-01T00:00:00Z'
VERSION_SOURCE = 'read from the running tool'
WITHHELD = '<withheld: the text contained a secret value>'
REPORT_SCHEMA = 2
_GRACE_SECONDS = 30


class Tool(StrEnum):
    """The pinned tools of the verifier."""

    COSIGN = 'cosign'
    TRIVY = 'trivy'


class ToolError(Exception):
    """The transport could not run the tool to its end. The message names the tool only."""


class ToolUnavailable(ToolError):
    """The tool is not configured, not found or not executable."""


class ToolTimedOut(ToolError):
    """The tool did not end within the call's timeout; the transport killed it."""


class SecretEnvironment:
    """Variables for one child process. Their values are secrets: never shown, never kept."""

    __slots__ = ('_items',)

    def __init__(self, items: tuple[tuple[str, str], ...] = ()) -> None:
        if not isinstance(items, tuple) or not all(isinstance(item, tuple) and len(item) == 2 for item in items):
            raise TypeError('secret variables must be a tuple of (name, value) pairs')
        names = [name for name, _ in items]
        for name, value in items:
            if not isinstance(name, str) or ENVIRONMENT_NAME.fullmatch(name) is None:
                raise ValueError(f'not a variable name: {name!r}')
            if name in RESERVED_ENVIRONMENT:
                raise ValueError(f'{name} is set by the transport, never by a secret')
            if not isinstance(value, str) or not value or '\x00' in value:
                raise ValueError(f'{name}: a secret value must be non-empty text without NUL')
        if len(set(names)) != len(names):
            raise ValueError('a secret variable is repeated')
        self._items = items

    def names(self) -> tuple[str, ...]:
        return tuple(name for name, _ in self._items)

    def items(self) -> tuple[tuple[str, str], ...]:
        """The pairs, for the transport to put in the child's environment and nowhere else."""
        return self._items

    def values(self) -> tuple[str, ...]:
        return tuple(value for _, value in self._items)

    def __bool__(self) -> bool:
        return bool(self._items)

    def __repr__(self) -> str:
        return f'SecretEnvironment(names={self.names()!r})'

    __str__ = __repr__

    def __reduce__(self):
        raise TypeError('secret variables are not copied or serialized')


NO_SECRETS = SecretEnvironment()


@dataclass(frozen=True)
class ToolCall:
    """One run of one tool: arguments without secrets, secrets only for the environment."""

    tool: Tool
    arguments: tuple[str, ...]
    timeout_seconds: int
    secrets: SecretEnvironment = field(default=NO_SECRETS, repr=False, compare=False)

    def __post_init__(self):
        if not isinstance(self.tool, Tool):
            raise TypeError(f'tool must be a Tool, got {self.tool!r}')
        if not isinstance(self.arguments, tuple) or not all(isinstance(item, str) and '\x00' not in item
                                                           for item in self.arguments):
            raise ValueError('arguments must be a tuple of text without NUL')
        if not isinstance(self.timeout_seconds, int) or isinstance(self.timeout_seconds, bool) \
                or not 1 <= self.timeout_seconds <= 7200:
            raise ValueError(f'timeout must be 1 to 7200 seconds, got {self.timeout_seconds!r}')
        if not isinstance(self.secrets, SecretEnvironment):
            raise TypeError('secrets must be a SecretEnvironment')


@dataclass(frozen=True)
class ToolCompletion:
    """How the process ended. Output stays out of ``repr``: a tool may print anything."""

    exit_code: int
    stdout: bytes = field(repr=False)
    stderr: bytes = field(repr=False)
    isolated_writes: tuple[str, ...] = ()       # names the tool left in the isolated configuration directory

    def __post_init__(self):
        if not isinstance(self.exit_code, int) or isinstance(self.exit_code, bool):
            raise TypeError('exit code must be an int')
        if not isinstance(self.stdout, bytes) or not isinstance(self.stderr, bytes):
            raise TypeError('output must be bytes')
        if not isinstance(self.isolated_writes, tuple) or not all(isinstance(name, str)
                                                                  for name in self.isolated_writes):
            raise TypeError('isolated writes must be a tuple of names')


@runtime_checkable
class VerifierTools(Protocol):
    """Runs one pinned tool once (``drivers.verifier_tools``)."""

    def run(self, call: ToolCall) -> ToolCompletion:
        """How the process ended, or ``ToolUnavailable`` / ``ToolTimedOut``."""
        ...


@dataclass(frozen=True)
class IndexObservation:
    """What the index read confirmed: the digest of the bytes it read and their platforms."""

    environment: Environment
    artifact: str
    digest: str
    platforms: tuple[str, ...]                 # 'os/architecture[/variant]' of each platform manifest

    def __post_init__(self):
        if not isinstance(self.environment, Environment):
            raise TypeError('environment must be an Environment')
        if not isinstance(self.artifact, str) or not self.artifact:
            raise ValueError('artifact must be non-empty text')
        if not isinstance(self.digest, str) or DIGEST.fullmatch(self.digest) is None:
            raise ValueError(f'not a sha256 digest: {self.digest!r}')
        if not isinstance(self.platforms, tuple) or not all(
                isinstance(item, str) and PLATFORM.fullmatch(item) for item in self.platforms):
            raise ValueError(f'platforms must be a tuple of os/architecture[/variant], got {self.platforms!r}')
        if len(set(self.platforms)) != len(self.platforms):
            raise ValueError('a platform is repeated')


@runtime_checkable
class IndexReader(Protocol):
    """The index of one candidate, read by digest in one environment's registry."""

    def read_index(self, environment: Environment, artifact: str, digest: str) -> IndexObservation | None:
        """The observation, ``None`` when the image is confirmed absent, or a port error."""
        ...


@dataclass(frozen=True)
class Conclusion:
    """What an injected check concluded; a reason is required when it is not satisfied."""

    satisfied: bool
    detail: str = ''


@runtime_checkable
class TrustCheck(Protocol):
    """Signature check of increment 2 (DEC-35); injected and simulated in part 1."""

    def check(self, environment: Environment, producer: ProducerIdentity, image: ImageCandidate,
              reference: str) -> Conclusion:
        ...


@dataclass(frozen=True)
class ScanFinding:
    """One vulnerability of a Trivy report, as reported."""

    target: str
    vulnerability_id: str
    package: str
    installed_version: str
    fixed_version: str
    status: str
    severity: str


@dataclass(frozen=True)
class PlatformScan:
    """The findings of one platform manifest, and the OS Trivy detected ('' when none)."""

    platform: str
    os_family: str
    os_name: str
    findings: tuple[ScanFinding, ...]


@runtime_checkable
class ScanJudge(Protocol):
    """Scan policy of increment 3 (DEC-23, KI-12); injected and simulated in part 1."""

    def judge(self, environment: Environment, image: ImageCandidate,
              scans: tuple[PlatformScan, ...]) -> Conclusion:
        ...


@runtime_checkable
class RegistryCredentials(Protocol):
    """Secrets for the scan's child process in one environment (P-4; proof in M3-11)."""

    def child_environment(self, environment: Environment) -> SecretEnvironment:
        ...


@dataclass(frozen=True)
class VerifierDestination:
    """The registry that serves one environment, and the repository of each artifact."""

    environment: Environment
    registry: str                               # host[:port], no scheme, no user
    repositories: tuple[tuple[str, str], ...]   # (artifact, repository name)

    def __post_init__(self):
        if not isinstance(self.environment, Environment):
            raise TypeError('environment must be an Environment')
        if not isinstance(self.registry, str) or REGISTRY.fullmatch(self.registry) is None:
            raise ValueError(f'not a registry host: {self.registry!r}')
        if not isinstance(self.repositories, tuple) or not self.repositories or not all(
                isinstance(pair, tuple) and len(pair) == 2 and all(isinstance(part, str) for part in pair)
                for pair in self.repositories):
            raise ValueError('repositories must be a non-empty tuple of (artifact, name)')
        artifacts = [artifact for artifact, _ in self.repositories]
        if len(set(artifacts)) != len(artifacts):
            raise ValueError('an artifact is repeated')
        for artifact, name in self.repositories:
            if not artifact or REPOSITORY.fullmatch(name) is None:
                raise ValueError(f'not a repository name for {artifact!r}: {name!r}')


@dataclass(frozen=True)
class ToolPins:
    """The exact versions the tools must print (cosign ``gitVersion``, Trivy ``Version``)."""

    cosign: str
    trivy: str

    def __post_init__(self):
        for tool, value in ((Tool.COSIGN, self.cosign), (Tool.TRIVY, self.trivy)):
            if not isinstance(value, str) or TOOL_VERSION.fullmatch(value) is None:
                raise ValueError(f'{tool} pin is not a version: {value!r}')

    def of(self, tool: Tool) -> str:
        return self.cosign if tool is Tool.COSIGN else self.trivy


@dataclass(frozen=True)
class VerifierTimeouts:
    """Seconds: a version read, and Trivy's own timeout per platform scan."""

    version_seconds: int = 30
    scan_seconds: int = 600

    def __post_init__(self):
        for name in ('version_seconds', 'scan_seconds'):
            value = getattr(self, name)
            if not isinstance(value, int) or isinstance(value, bool) or not 1 <= value <= 3600:
                raise ValueError(f'{name} must be 1 to 3600, got {value!r}')


@dataclass(frozen=True)
class Reading:
    """A value read from a tool, or why it was not determined. Never empty, never guessed."""

    value: str | None = None
    reason: str = ''

    def __post_init__(self):
        if self.value is None:
            if not isinstance(self.reason, str) or not self.reason:
                raise ValueError('a value not determined needs a reason')
        elif not isinstance(self.value, str) or not self.value or self.reason:
            raise ValueError('a read value is non-empty text without a reason')

    @property
    def determined(self) -> bool:
        return self.value is not None

    @property
    def state(self) -> str:
        return 'READ' if self.determined else 'NOT_DETERMINED'


NOT_REACHED = Reading(reason='not reached in this call')


@dataclass(frozen=True)
class ToolVersion:
    tool: Tool
    pinned: str
    executed: Reading
    source: str = VERSION_SOURCE

    @property
    def at_pin(self) -> bool:
        return self.executed.value == self.pinned


@dataclass(frozen=True)
class DatabaseVersion:
    """The Trivy vulnerability database as ``trivy version`` reports it."""

    version: Reading
    updated_at: Reading
    downloaded_at: Reading

    @property
    def identified(self) -> bool:
        return self.version.determined and self.updated_at.determined


def _database(reason):
    return DatabaseVersion(Reading(reason=reason), Reading(reason=reason), Reading(reason=reason))


DATABASE_NOT_REACHED = _database('not reached in this call')


class Ending(StrEnum):
    """How the call ended."""

    CONCLUDED = 'CONCLUDED'
    INDETERMINATE = 'INDETERMINATE'
    ACCESS_DENIED = 'ACCESS_DENIED'
    RECORD_CONFLICT = 'RECORD_CONFLICT'
    RECORD_INTEGRITY = 'RECORD_INTEGRITY'
    INVALID = 'INVALID'
    ERROR = 'ERROR'


@dataclass(frozen=True)
class VerifierRecord:
    """The tools and the database of one ``verify`` call, for one image in one environment."""

    call: int                                   # 1, 2, ... in this verifier's call order
    environment: Environment
    artifact: str
    digest: str
    cosign: ToolVersion
    trivy: ToolVersion
    vulnerability_db: DatabaseVersion
    trivy_after_scan: ToolVersion               # read again after the scans
    vulnerability_db_after_scan: DatabaseVersion
    platforms: tuple[str, ...]                  # scanned, in index order
    results: tuple[GateResult, ...]             # empty unless the call concluded
    ending: Ending
    reason: str = ''                            # why it did not conclude; no secret, no path


_ENDINGS = ((AccessDenied, Ending.ACCESS_DENIED), (RecordConflict, Ending.RECORD_CONFLICT),
            (RecordIntegrityError, Ending.RECORD_INTEGRITY), (Indeterminate, Ending.INDETERMINATE),
            (ValueError, Ending.INVALID))


def _ending(error):
    return next((ending for kind, ending in _ENDINGS if isinstance(error, kind)), Ending.ERROR)


class _Call:
    """Mutable state of one ``verify`` call; frozen into a record at the end."""

    def __init__(self, number, environment, image, pins):
        self.number, self.environment, self.image = number, environment, image
        self.secrets = NO_SECRETS
        self.cosign = ToolVersion(Tool.COSIGN, pins.cosign, NOT_REACHED)
        self.trivy = self.trivy_after = ToolVersion(Tool.TRIVY, pins.trivy, NOT_REACHED)
        self.database = self.database_after = DATABASE_NOT_REACHED
        self.platforms = ()

    def safe(self, text):
        """``text`` unless it contains a secret value of this call."""
        return WITHHELD if any(value in text for value in self.secrets.values()) else text

    def where(self):
        return f'{self.environment.value} {self.image.artifact} {self.image.digest}'

    def indeterminate(self, why):
        return Indeterminate(self.safe(f'ArtifactVerifier: {why} ({self.where()}).'))

    def record(self, results, ending, reason):
        return VerifierRecord(self.number, self.environment, self.image.artifact, self.image.digest, self.cosign,
                              self.trivy, self.database, self.trivy_after, self.database_after, self.platforms,
                              results, ending, self.safe(reason))


class ToolsArtifactVerifier:
    """ArtifactVerifier over pinned cosign and Trivy (CL-14 increment 1; KI-20 part 1)."""

    __slots__ = ('_destinations', '_index', '_tools', '_pins', '_database_directory', '_trust', '_judge',
                 '_credentials', '_timeouts', '_records')

    def __init__(self, destinations: tuple[VerifierDestination, ...], *, index: IndexReader,
                 tools: VerifierTools, pins: ToolPins, database_directory: str,
                 trust: TrustCheck | None = None, judge: ScanJudge | None = None,
                 credentials: RegistryCredentials | None = None,
                 timeouts: VerifierTimeouts = VerifierTimeouts()) -> None:
        if not isinstance(destinations, tuple) or not destinations \
                or not all(isinstance(item, VerifierDestination) for item in destinations):
            raise TypeError('destinations must be a non-empty tuple of VerifierDestination')
        environments = [item.environment for item in destinations]
        if len(set(environments)) != len(environments):
            raise ValueError('two destinations for one environment')
        for value, kind, name in ((index, IndexReader, 'index'), (tools, VerifierTools, 'tools'),
                                  (pins, ToolPins, 'pins'), (timeouts, VerifierTimeouts, 'timeouts')):
            if not isinstance(value, kind):
                raise TypeError(f'{name} must be a {kind.__name__}, got {value!r}')
        for value, kind, name in ((trust, TrustCheck, 'trust'), (judge, ScanJudge, 'judge'),
                                  (credentials, RegistryCredentials, 'credentials')):
            if value is not None and not isinstance(value, kind):
                raise TypeError(f'{name} must be a {kind.__name__} or None, got {value!r}')
        if not isinstance(database_directory, str) or not database_directory.startswith('/') \
                or '\x00' in database_directory:
            raise ValueError('the database directory must be an absolute path')
        self._destinations = {item.environment: item for item in destinations}
        self._index, self._tools, self._pins = index, tools, pins
        self._database_directory = database_directory
        self._trust, self._judge, self._credentials = trust, judge, credentials
        self._timeouts = timeouts
        self._records = []

    def records(self) -> tuple[VerifierRecord, ...]:
        """One record per ``verify`` call, in call order; no secret and no local path."""
        return tuple(self._records)

    def reference(self, environment: Environment, image: ImageCandidate) -> str:
        """``<registry>/<repository>@<digest>`` of the candidate; ValueError without a destination."""
        if not isinstance(environment, Environment) or not isinstance(image, ImageCandidate):
            raise TypeError('reference needs an Environment and an ImageCandidate')
        destination = self._destinations.get(environment)
        if destination is None:
            raise ValueError(f'no verifier destination for {environment.value}')
        repository = dict(destination.repositories).get(image.artifact)
        if repository is None:
            raise ValueError(f'no repository for {image.artifact} in {environment.value}')
        return f'{destination.registry}/{repository}@{image.digest}'

    def verify(self, environment: Environment, producer: ProducerIdentity,
               image: ImageCandidate) -> tuple[GateResult, ...]:
        if not isinstance(environment, Environment) or not isinstance(producer, ProducerIdentity) \
                or not isinstance(image, ImageCandidate):
            raise TypeError('verify needs an Environment, a ProducerIdentity and an ImageCandidate')
        call = _Call(len(self._records) + 1, environment, image, self._pins)
        try:
            results = self._verify(call, producer)
            self._records.append(call.record(results, Ending.CONCLUDED, ''))
            return results
        except BaseException as error:
            self._records.append(call.record((), _ending(error), str(error) if isinstance(error, PortError)
                                             else type(error).__name__))
            raise
        finally:
            call.secrets = NO_SECRETS

    # --- one call ---------------------------------------------------------------------------
    def _verify(self, call, producer):
        environment, image = call.environment, call.image
        reference = self.reference(environment, image)
        call.cosign = self._version(call, Tool.COSIGN)
        call.trivy, call.database = self._trivy_version(call)
        observation = self._index.read_index(environment, image.artifact, image.digest)
        if observation is None:
            return _both(image, GateStatus.FAILED,
                         f'{image.artifact} {image.digest} is absent from the {environment.value} registry '
                         '(confirmed by the index read): no signature check and no scan were run.')
        if not isinstance(observation, IndexObservation) or observation.environment is not environment \
                or observation.artifact != image.artifact:
            raise call.indeterminate('the index read answered for another environment or artifact')
        if observation.digest != image.digest:
            return _both(image, GateStatus.FAILED,
                         f'the {environment.value} registry answered {observation.digest} for {image.digest}: '
                         'digest mismatch, nothing was verified on those bytes.')
        self._require_tools(call)
        if not observation.platforms:
            raise call.indeterminate('the index lists no platform to scan')
        trust = self._trust_conclusion(call, producer, reference)
        scan = self._scan_conclusion(call, reference, observation.platforms)
        # Built after both, when the call's secrets are known, so either detail can be withheld.
        return _result(call, Gate.TRUST, trust), _result(call, Gate.SCAN, scan)

    def _require_tools(self, call):
        for version in (call.cosign, call.trivy):
            if not version.executed.determined:
                raise call.indeterminate(f'{version.tool} version not determined: {version.executed.reason}')
            if not version.at_pin:
                raise call.indeterminate(f'{version.tool} {version.executed.value} is not the pinned {version.pinned}')
        if not call.database.identified:
            raise call.indeterminate('the vulnerability database has no identifiable version')

    def _trust_conclusion(self, call, producer, reference):
        if self._trust is None:
            raise call.indeterminate('no signature check is configured (CL-14 increment 2)')
        return _conclusion(call, self._trust.check(call.environment, producer, call.image, reference),
                           'signature check')

    def _scan_conclusion(self, call, reference, platforms):
        if self._judge is None:
            raise call.indeterminate('no scan policy is configured (CL-14 increment 3)')
        call.secrets = self._secrets(call)
        scans = []
        for platform in platforms:
            completion = self._run(call, Tool.TRIVY, _scan_arguments(
                self._database_directory, self._timeouts.scan_seconds, platform, reference),
                self._timeouts.scan_seconds + _GRACE_SECONDS, secrets=call.secrets)
            scans.append(_platform_scan(call, completion, reference, platform))
            call.platforms = (*call.platforms, platform)
        call.trivy_after, call.database_after = self._trivy_version(call)
        if call.trivy_after != call.trivy or call.database_after != call.database:
            raise call.indeterminate('Trivy or its vulnerability database changed during the call')
        return _conclusion(call, self._judge.judge(call.environment, call.image, tuple(scans)), 'scan policy')

    def _secrets(self, call):
        if self._credentials is None:
            return NO_SECRETS
        secrets = failure = None
        try:
            secrets = self._credentials.child_environment(call.environment)
        except AccessDenied:
            failure = AccessDenied(f'ArtifactVerifier: registry credentials denied ({call.where()}).')
        except PortError:
            failure = call.indeterminate('registry credentials could not be obtained')
        # Raised outside the handler: the provider's own error, which may quote a secret, is not kept.
        if failure is not None:
            raise failure
        if not isinstance(secrets, SecretEnvironment):
            raise call.indeterminate('registry credentials are not a SecretEnvironment')
        return secrets

    def _run(self, call, tool, arguments, timeout, secrets=NO_SECRETS):
        """The completion of an exit code 0 run that wrote nothing in the isolated directory."""
        completion = failure = None
        try:
            completion = self._tools.run(ToolCall(tool, arguments, timeout, secrets))
        except ToolTimedOut:
            failure = call.indeterminate(f'{tool} did not end within {timeout} s')
        except ToolUnavailable:
            failure = call.indeterminate(f'{tool} is not available')
        if failure is not None:
            raise failure
        if not isinstance(completion, ToolCompletion):
            raise call.indeterminate(f'the transport answered {tool} with something else')
        if completion.isolated_writes:
            raise call.indeterminate(f'{tool} wrote into the isolated configuration directory')
        if completion.exit_code != 0:
            if DENIAL_CODES.search(completion.stderr.decode('utf-8', 'replace')):
                raise AccessDenied(call.safe(f'ArtifactVerifier: {tool} was denied by the registry '
                                             f'(exit code {completion.exit_code}; {call.where()}).'))
            raise call.indeterminate(f'{tool} ended with exit code {completion.exit_code}')
        return completion

    def _version(self, call, tool):
        try:
            completion = self._run(call, tool, ('version', '--json'), self._timeouts.version_seconds)
        except (Indeterminate, AccessDenied) as error:
            return ToolVersion(tool, self._pins.of(tool), Reading(reason=_why(error)))
        document = _json_object(completion.stdout)
        executed = _version_reading(call, document.get('gitVersion') if document is not None else None)
        return ToolVersion(tool, self._pins.of(tool), executed)

    def _trivy_version(self, call):
        arguments = ('version', '--format', 'json', '--cache-dir', self._database_directory)
        try:
            completion = self._run(call, Tool.TRIVY, arguments, self._timeouts.version_seconds)
        except (Indeterminate, AccessDenied) as error:
            why = _why(error)
            return ToolVersion(Tool.TRIVY, self._pins.trivy, Reading(reason=why)), _database(why)
        document = _json_object(completion.stdout)
        if document is None:
            why = 'unreadable output'
            return ToolVersion(Tool.TRIVY, self._pins.trivy, Reading(reason=why)), _database(why)
        version = ToolVersion(Tool.TRIVY, self._pins.trivy, _version_reading(call, document.get('Version')))
        database = document.get('VulnerabilityDB')
        if not isinstance(database, dict):
            return version, _database('trivy reports no vulnerability database')
        return version, DatabaseVersion(_schema_reading(database.get('Version')),
                                        _moment_reading(call, database.get('UpdatedAt')),
                                        _moment_reading(call, database.get('DownloadedAt')))


def _why(error):
    """The reason kept in a reading: the message without the location suffix."""
    text = str(error).removeprefix('ArtifactVerifier: ')
    return text.rpartition(' (')[0] or text


def _both(image, status, detail):
    return tuple(GateResult(gate, image.artifact, image.digest, status, detail) for gate in Gate)


def _conclusion(call, conclusion, what):
    """The injected check's answer, if it is one; a failure needs a reason."""
    if not isinstance(conclusion, Conclusion) or not isinstance(conclusion.satisfied, bool) \
            or not isinstance(conclusion.detail, str):
        raise call.indeterminate(f'the {what} answered with something else')
    if not conclusion.satisfied and not conclusion.detail.strip():
        raise call.indeterminate(f'the {what} failed without a reason')
    return conclusion


def _result(call, gate, conclusion):
    status = GateStatus.PASSED if conclusion.satisfied else GateStatus.FAILED
    return GateResult(gate, call.image.artifact, call.image.digest, status, call.safe(conclusion.detail))


def _scan_arguments(database_directory, seconds, platform, reference):
    """``trivy image``: remote source only, database never updated, cache in memory, JSON out."""
    return ('image', '--format', 'json', '--quiet', '--scanners', 'vuln', '--image-src', 'remote',
            '--skip-db-update', '--skip-java-db-update', '--skip-check-update', '--skip-vex-repo-update',
            '--skip-version-check', '--disable-telemetry', '--offline-scan', '--cache-backend', 'memory',
            '--cache-dir', database_directory, '--timeout', f'{seconds}s', '--platform', platform, reference)


def _json_object(raw):
    try:
        document = json.loads(raw.decode('utf-8'))
    except (UnicodeDecodeError, ValueError):
        return None
    return document if isinstance(document, dict) else None


def _version_reading(call, value):
    if not isinstance(value, str) or TOOL_VERSION.fullmatch(value) is None:
        return Reading(reason='unrecognized or missing version')
    if call.safe(value) != value:
        return Reading(reason='withheld: matched a secret value')
    return Reading(value)


def _schema_reading(value):
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        return Reading(reason='unrecognized or missing database version')
    return Reading(str(value))


def _moment_reading(call, value):
    if not isinstance(value, str) or MOMENT.fullmatch(value) is None or value.startswith('0001-01-01'):
        return Reading(reason='unrecognized, missing or zero time')
    if call.safe(value) != value:
        return Reading(reason='withheld: matched a secret value')
    return Reading(value)


def _platform_scan(call, completion, reference, platform):
    document = _json_object(completion.stdout)
    if document is None:
        raise call.indeterminate(f'unreadable Trivy report for {platform}')
    if document.get('SchemaVersion') != REPORT_SCHEMA:
        raise call.indeterminate(f'Trivy report schema is not {REPORT_SCHEMA} for {platform}')
    if document.get('ArtifactName') != reference:
        raise call.indeterminate(f'the Trivy report for {platform} names another artifact')
    metadata = document.get('Metadata')
    config = metadata.get('ImageConfig') if isinstance(metadata, dict) else None
    if not isinstance(config, dict) or not _same_platform(config, platform):
        raise call.indeterminate(f'the Trivy report does not show the platform {platform}')
    found = metadata.get('OS')
    os_family = found.get('Family', '') if isinstance(found, dict) else ''
    os_name = found.get('Name', '') if isinstance(found, dict) else ''
    results = document.get('Results')
    results = [] if results is None else results
    if not isinstance(results, list) or not isinstance(os_family, str) or not isinstance(os_name, str):
        raise call.indeterminate(f'unreadable Trivy report for {platform}')
    findings = []
    for result in results:
        if not isinstance(result, dict):
            raise call.indeterminate(f'unreadable Trivy report for {platform}')
        vulnerabilities = result.get('Vulnerabilities') or []
        if not isinstance(vulnerabilities, list) or not isinstance(result.get('Target', ''), str):
            raise call.indeterminate(f'unreadable Trivy report for {platform}')
        for item in vulnerabilities:
            fields = _finding_fields(item)
            if fields is None:
                raise call.indeterminate(f'unreadable vulnerability in the Trivy report for {platform}')
            findings.append(ScanFinding(result.get('Target', ''), *fields))
    return PlatformScan(platform, os_family, os_name, tuple(findings))


def _same_platform(config, platform):
    """OS and architecture equal; the variant, optional in an image config, equal when both carry one."""
    wanted_os, wanted_architecture, *variant = platform.split('/')
    found_os, found_architecture, found_variant = (config.get('os'), config.get('architecture'),
                                                   config.get('variant'))
    if found_variant is not None and not isinstance(found_variant, str):
        return False
    if (found_os, found_architecture) != (wanted_os, wanted_architecture):
        return False
    return not (variant and found_variant) or variant[0] == found_variant


_FINDING_KEYS = ('VulnerabilityID', 'PkgName', 'InstalledVersion', 'FixedVersion', 'Status', 'Severity')


def _finding_fields(item):
    if not isinstance(item, dict) or not isinstance(item.get('VulnerabilityID'), str) \
            or not item['VulnerabilityID']:
        return None
    values = tuple(item.get(key, '') for key in _FINDING_KEYS)
    return values if all(isinstance(value, str) for value in values) else None
