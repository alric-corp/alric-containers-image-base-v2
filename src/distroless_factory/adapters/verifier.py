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
2. the index read, first (decision D-P3; CL-14 §4.4 item 4): confirmed absence fails both
   gates and says nothing was verified (§2.4); a different digest fails both gates (§2.2
   rule 2); an error ends the call with its class (§2.3). In the three cases no tool runs,
   so no version is read and the record keeps both tools and the database not determined,
   with the pins;
3. the versions, ``cosign version --json`` and ``trivy version --format json``, read from
   the tools themselves and compared with the pins (§4.2 items 1 and 4). A version read and
   different from its pin decides the cause, ``TOOL_VERSION_DIFFERS``, even when the other
   tool was not determined (the C-6 (d) of CL-09; CL-14 §4.4 item 5); then the first tool
   not determined, with the cause of its reading; then the database not identified;
4. with both tools at their pins and the vulnerability database identified (§2.3, §4.2
   item 3): TRUST through the injected check; SCAN as one Trivy scan per platform of the
   index (Trivy loads ``linux/amd64`` unless told otherwise), the database never updated,
   the scan cache in memory, and each report bound to the reference and the platform; then
   the injected judge. The versions are read again after the scans and must not have
   changed;
5. one ``GateResult`` per gate, in ``Gate`` order, or ``Indeterminate`` when either gate
   does not conclude: no partial result (§2.3).

Every call appends one ``VerifierRecord`` (§4.1, §4.2), also when it fails or raises.
``records()`` exposes them for the composition (form 1 of §4.3, P-2); the projection into
the evidence of the CL-09 ``verifier`` section is ``adapters/verifier_evidence.py``.

The cause of an ``Indeterminate`` (CL-09 §9.8; CL-14 §4.4; decision D-P2) is a value of the
closed set of CL-09, written where this module decides it and never inferred from the text
of the reason. A record carries a cause if, and only if, the exception ``verify`` raises is
``Indeterminate``: an unexpected error raised again as ``Indeterminate`` has one
(``INFRASTRUCTURE``); ``AccessDenied``, ``RecordConflict``, ``RecordIntegrityError``,
``ValueError`` and ``TypeError`` have none. A not-determined reading keeps the cause of its
failure, so the cause of a tool not determined is the one of that failure.

Quarantine (P-1 = A): this verifier never consults it and receives no ``PolicyProvider``.
The plan and the lock refuse a quarantined index digest (CL-08 §7.4).

Secrets (§5.1, owner's decision on L-20, #25): a secret comes only from the injected
``RegistryCredentials``, as the temporary credentials of an AWS session: exactly
``AWS_ACCESS_KEY_ID``, ``AWS_SECRET_ACCESS_KEY`` and ``AWS_SESSION_TOKEN``, the variables the
AWS SDK for Go V2 inside Trivy reads (AWS SDKs reference guide). Any other name, including
``TRIVY_USERNAME``, ``TRIVY_PASSWORD`` and ``TRIVY_REGISTRY_TOKEN``, is refused and the scan
does not run. The secret is requested once per call, only when the scans are about to run,
and goes only into ``ToolCall.secrets``, which the transport turns into the child's
environment.

What reaches a ``detail``, a record or an exception is text of this module, built from the
call's environment, the candidate, validated digests and platforms, tool names and
integers. No text that a tool printed after it held the call's secret, and no text or
exception of injected code (index read, checks, credentials provider, transport), is
reproduced: an injected check that is not satisfied gives a fixed ``detail``, and an
injected error ends the call as a new exception of the same port class with a message of
this module, raised outside the handler, so ``__cause__`` and ``__context__`` stay empty and
its traceback holds no frame below ``verify``. That covers the secret and every derivative of it,
reversible or not, in that text. The values a tool prints that the record keeps (versions,
database schema and times) are read before the call's secret exists, through strict
formats; after the scans they are kept only when equal to the first read.

What the mechanisms cover, and what they do not:

- Digest: every reference carries the candidate's digest. Trivy's report has no documented
  field for the digest it resolved, so the binding rests on the reference by digest, the
  index read and ``ArtifactName``. The platform is checked against
  ``Metadata.ImageConfig``.
- Versions: read from the running tools, never from configuration. A binary replaced
  between the version read and the scan is not detected; the Trivy version and the
  database identity are read again after the scans, which detects a change between the two
  reads, not one that leaves the metadata unchanged.
- Reports: only the JSON forms the pinned Trivy writes (``omitempty`` fields absent, lists,
  strings) are read; any other type, a repeated key or a non-JSON constant is
  ``Indeterminate``, never an empty scan.
- Secrets: the secret stays in this process's memory and in the child's environment during
  the call; the owner's decision states that limit. A tool that kept a secret of an earlier
  call outside the isolated directory and printed it inside a version string in the pin's
  format would not be recognized.
- Proofs (E1, E5, E6; owner's decision of 2026-11-04 on the third BLOCKED): no run starts
  unless the transport declares, before it, every proof the run needs
  (``VerifierTools.declared_proofs``): that no host is reached but the destination registry
  (E5), for every run, the version reads included, since any process can reach the
  network; and that the secret reaches no file (E1), for a run that holds it. A missing
  declaration ends the call as ``Indeterminate`` naming the proof, and the transport is not
  called. After a run, its completion must still carry those proofs and the untouched
  isolated directory (``ToolCompletion``). The process driver declares neither E1 nor E5,
  so over it no process starts: the versions stay not determined, with the reason, and a
  call with the index present is ``Indeterminate``; a confirmed absence or a different
  digest still fails both gates, as before, without any tool run. A mechanism that would
  let a run start (a confinement of the process by the operating system) is a separate
  decision of the owner; the real tools with a real credential remain the M3-11 proof.
- Access: a tool failure is ``AccessDenied`` only when its error output carries a
  documented denial code (OCI distribution ``UNAUTHORIZED`` or ``DENIED``, AWS
  ``AccessDeniedException``). Any other failure is ``Indeterminate``. If the wording
  changes, the result degrades to ``Indeterminate``, never to ``PASSED``.
- Not thread-safe: one verifier serves the sequential calls of one use-case invocation.
"""
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from enum import StrEnum
import json
import re
from typing import Protocol, runtime_checkable

from distroless_factory.adapters.verifier_report import Cause, ScanEvidence, scan_formed
from distroless_factory.lifecycle.identity import BuildTag, ProducerIdentity
from distroless_factory.lifecycle.model import DIGEST, Environment, Gate, GateResult, GateStatus, ImageCandidate
from distroless_factory.lifecycle.ports import (
    AccessDenied, Indeterminate, RecordConflict, RecordIntegrityError,
)

TOOL_VERSION = re.compile(r'v?[0-9]+\.[0-9]+\.[0-9]+(?:[-+][0-9A-Za-z.-]{1,40})?')
MOMENT = re.compile(r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?(?:Z|[+-][0-9]{2}:[0-9]{2})')
_MOMENT_PARTS = re.compile(r'([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.([0-9]{1,9}))?'
                           r'(?:Z|([+-])([0-9]{2}):([0-9]{2}))')
# The longest version text the CL-09 evidence takes (§9.8: [A-Za-z0-9._+-]{1,64}; CL-14 §4.3 item 1, X-14).
MAX_VERSION_TEXT = 64
PLATFORM = re.compile(r'[a-z0-9]+/[a-z0-9_]+(?:/[a-z0-9]+)?')
REGISTRY = re.compile(r'[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+(?::[0-9]{1,5})?')
REPOSITORY = re.compile(r'[a-z0-9]+(?:[._-][a-z0-9]+)*(?:/[a-z0-9]+(?:[._-][a-z0-9]+)*)*')
# The only secret variables of a child process: the temporary credentials of an AWS session
# (owner's decision on L-20; AWS SDKs reference guide, "AWS access keys"). All three or none.
SESSION_CREDENTIALS = ('AWS_ACCESS_KEY_ID', 'AWS_SECRET_ACCESS_KEY', 'AWS_SESSION_TOKEN')
# Variables the transport sets itself; a secret never takes one of these names.
RESERVED_ENVIRONMENT = frozenset({'PATH', 'HOME', 'DOCKER_CONFIG', 'AWS_EC2_METADATA_DISABLED'})
# Denial codes from the OCI distribution specification and the AWS common errors.
DENIAL_CODES = re.compile(r'\b(?:UNAUTHORIZED|DENIED|AccessDeniedException)\b')
VERSION_SOURCE = 'read from the running tool'
WITHHELD = '<withheld: the text contained a secret value>'
CHANGED_DURING_THE_CALL = 'differs from the read before the scans; the value is not kept'
# The detail of a gate an injected check did not accept: the check's own text is never
# reproduced (CL-14 §5.1 rule 4), so the reason is this module's.
NOT_ACCEPTED = {Gate.TRUST: 'the signature check did not accept the image (its own text is not reproduced)',
                Gate.SCAN: 'the scan policy did not accept the scans (its own text is not reproduced)'}
REPORT_SCHEMA = 2
_GRACE_SECONDS = 30


class Tool(StrEnum):
    """The pinned tools of the verifier."""

    COSIGN = 'cosign'
    TRIVY = 'trivy'


class Proof(StrEnum):
    """A guarantee a transport may declare before a run and must then report in its completion."""

    SECRET_NEVER_WRITTEN = 'secret_never_written'              # E1
    REGISTRY_CONTACT_CONFINED = 'registry_contact_confined'    # E5


class ToolError(Exception):
    """The transport could not run the tool to its end. The message names the tool only."""


class ToolUnavailable(ToolError):
    """The tool is not configured, not found or not executable."""


class ToolTimedOut(ToolError):
    """The tool did not end within the call's timeout; the transport killed it."""


class ToolIsolationUnproven(ToolError):
    """The transport could not prove the isolated directory would receive nothing: not run."""


class ToolProofUndeclared(ToolError):
    """The transport declares no proof the run needs (E1 or E5): not run."""


class SecretEnvironment:
    """Variables for one child process. Their values are secrets: never shown, never kept.

    Either empty or exactly ``SESSION_CREDENTIALS``; the messages name neither a variable nor
    a value.
    """

    __slots__ = ('_items',)

    def __init__(self, items: tuple[tuple[str, str], ...] = ()) -> None:
        self._items = SecretEnvironment.checked(items)

    @staticmethod
    def checked(items):
        """``items`` itself when it is a valid set of secret variables: the rule of the constructor.

        A tuple of (name, value) pairs of the built-in types only, each name once, the names
        either none or exactly ``SESSION_CREDENTIALS``, each value non-empty text without NUL.
        Otherwise ``TypeError`` or ``ValueError``, naming neither a variable nor a value.
        """
        if type(items) is not tuple or not all(type(item) is tuple and len(item) == 2 for item in items):
            raise TypeError('secret variables must be a tuple of (name, value) pairs')
        names = [name for name, _ in items]
        if not all(type(name) is str for name in names) or len(set(names)) != len(names) \
                or set(names) not in (set(), set(SESSION_CREDENTIALS)):
            raise ValueError('secret variables must be exactly the temporary AWS session credentials, or none')
        if not all(type(value) is str and value and '\x00' not in value for _, value in items):
            raise ValueError('a secret value must be non-empty text without NUL')
        return items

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


def secret_pairs(secrets: SecretEnvironment) -> tuple[tuple[str, str], ...]:
    """The pairs a transport puts in a child's environment: read once, checked again (F4).

    Only a ``SecretEnvironment`` itself is accepted, never a subclass, which could answer
    ``names()`` and ``items()`` differently. The pairs are read once, through the class's own
    method, and checked with the constructor's rule, so a state set after construction is
    refused too. The tuple and its texts are immutable: the transport builds the environment
    from the returned value and from nothing else.
    """
    if type(secrets) is not SecretEnvironment:
        raise TypeError('secrets must be a SecretEnvironment itself, not a subclass')
    try:
        items = SecretEnvironment.items(secrets)
    except AttributeError:
        raise TypeError('the secret variables were never set') from None
    return SecretEnvironment.checked(items)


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
        if type(self.secrets) is not SecretEnvironment:
            raise TypeError('secrets must be a SecretEnvironment itself, not a subclass')


@dataclass(frozen=True)
class ToolCompletion:
    """How the process ended, and what the transport proved of the run.

    Output stays out of ``repr``: a tool may print anything. Each proof is true only when
    the transport demonstrated it with a mechanism while the tool ran; its default is false,
    and an unproven guarantee never counts (owner's decision on L-20, E6):

    - ``isolated_untouched``: nothing was created, removed or changed in the isolated
      configuration directory (E1 and E2, for that directory only);
    - ``secret_never_written``: the run's secret reached no file anywhere, kept or removed
      (E1); trivially true for a run that received no secret, and only then;
    - ``registry_contact_confined``: the process reached no host other than the registry
      endpoints of the destination (E5).
    """

    exit_code: int
    stdout: bytes = field(repr=False)
    stderr: bytes = field(repr=False)
    isolated_untouched: bool = False
    secret_never_written: bool = False
    registry_contact_confined: bool = False

    def __post_init__(self):
        if not isinstance(self.exit_code, int) or isinstance(self.exit_code, bool):
            raise TypeError('exit code must be an int')
        if not isinstance(self.stdout, bytes) or not isinstance(self.stderr, bytes):
            raise TypeError('output must be bytes')
        if not isinstance(self.isolated_untouched, bool):
            raise TypeError('isolated_untouched must be a bool')
        if type(self.secret_never_written) is not bool or type(self.registry_contact_confined) is not bool:
            raise TypeError('every proof must be a bool')


@runtime_checkable
class VerifierTools(Protocol):
    """Runs one pinned tool once (``drivers.verifier_tools``).

    A transport declares, in a ``declared_proofs`` attribute, a ``frozenset`` of ``Proof``: the
    proofs it establishes for every run before the run starts. Without the attribute it
    declares none, and nothing runs through it.
    """

    def run(self, call: ToolCall) -> ToolCompletion:
        """How the process ended, or a ``ToolError``."""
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
    """What an injected check concluded; a reason is required when it is not satisfied.

    The reason stays with the check: the verifier never reproduces it (CL-14 §5.1 rule 4).
    """

    satisfied: bool
    detail: str = ''
    scan: ScanEvidence | None = None    # X-16: the counts of the scan policy, for the report; never its text


@runtime_checkable
class TrustCheck(Protocol):
    """Signature check of increment 2 (DEC-35); injected and simulated in part 1."""

    def check(self, environment: Environment, producer: ProducerIdentity, image: ImageCandidate,
              reference: str) -> Conclusion:
        ...


@dataclass(frozen=True)
class ScanFinding:
    """One vulnerability of a Trivy report, as reported.

    ``result_class`` and ``result_type`` are the ``Class`` and ``Type`` of the result that holds
    it (``os-pkgs`` and ``wolfi`` for a Wolfi OS package). Both are ``omitempty`` in Trivy, so ''
    when absent; a value that is not text is read as '' too. They only feed the installability
    of CL-14 §9.3: an empty one removes that proof, never relaxes a verdict and never ends a call.
    """

    target: str
    vulnerability_id: str
    package: str
    installed_version: str
    fixed_version: str
    status: str
    severity: str
    result_class: str = ''
    result_type: str = ''


@dataclass(frozen=True)
class SecretFinding:
    """One exposed secret of a Trivy report. Never carries the secret itself.

    Only the metadata Trivy writes (``RuleID``, ``Category``, ``Severity``, ``Title``) and the
    ``target`` are kept; ``Match`` and ``Code``, which hold the secret text, are never read.
    """

    target: str
    rule_id: str
    category: str
    severity: str
    title: str


@dataclass(frozen=True)
class PlatformScan:
    """The findings of one platform manifest, and the OS Trivy detected ('' when none).

    ``secrets`` holds the exposed-secret findings (secret scanner, DEC-23); it defaults to
    empty so a scan without the secret scanner, or an older caller, stays valid.
    """

    platform: str
    os_family: str
    os_name: str
    findings: tuple[ScanFinding, ...]
    secrets: tuple[SecretFinding, ...] = ()


@runtime_checkable
class ScanJudge(Protocol):
    """Scan policy of increment 3 (DEC-23, KI-12); injected and simulated in part 1."""

    def judge(self, environment: Environment, image: ImageCandidate,
              scans: tuple[PlatformScan, ...]) -> Conclusion:
        ...


@runtime_checkable
class RegistryCredentials(Protocol):
    """The temporary AWS session credentials for the scan's child process (P-4; proof in M3-11)."""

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
    """A value read from a tool, or why it was not determined. Never empty, never guessed.

    ``cause`` is the closed cause of the failure that left the value not determined (CL-14
    §4.4 item 1), or None for a value read and for a value never asked for.
    """

    value: str | None = None
    reason: str = ''
    cause: Cause | None = None

    def __post_init__(self):
        if self.value is None:
            if not isinstance(self.reason, str) or not self.reason:
                raise ValueError('a value not determined needs a reason')
            if self.cause is not None and type(self.cause) is not Cause:
                raise TypeError('the cause of a reading is a Cause or None')
        elif not isinstance(self.value, str) or not self.value or self.reason or self.cause is not None:
            raise ValueError('a read value is non-empty text without a reason or a cause')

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
    trivy_after_scan: ToolVersion               # read again after the scans; kept only when unchanged
    vulnerability_db_after_scan: DatabaseVersion
    platforms: tuple[str, ...]                  # scanned, in index order
    results: tuple[GateResult, ...]             # empty unless the call concluded
    ending: Ending
    reason: str = ''                            # why it did not conclude; this module's text only
    build_tag: BuildTag | None = None           # of the image received: with artifact and digest, its identity
    cause: Cause | None = None                  # set if, and only if, verify raised Indeterminate
    scan: ScanEvidence | None = None            # the counts the scan policy gave; none if it gave none


_ENDINGS = ((AccessDenied, Ending.ACCESS_DENIED), (RecordConflict, Ending.RECORD_CONFLICT),
            (RecordIntegrityError, Ending.RECORD_INTEGRITY), (Indeterminate, Ending.INDETERMINATE),
            (ValueError, Ending.INVALID))
# Port classes an error of injected code keeps (CL-14 §2.3), with this module's wording.
_INJECTED_ENDINGS = ((AccessDenied, 'was denied'), (RecordConflict, 'reported a record conflict'),
                     (RecordIntegrityError, 'reported a record it cannot trust'),
                     (Indeterminate, 'did not conclude'))
# Classes whose message this module wrote; ``verify`` re-raises them as new exceptions.
_OWN = (AccessDenied, RecordConflict, RecordIntegrityError, Indeterminate, ValueError, TypeError)
_TRANSPORT_ERRORS = ((ToolTimedOut, 'did not end within {timeout} s'), (ToolUnavailable, 'is not available'),
                     (ToolIsolationUnproven, 'was not run: its isolation could not be proven'),
                     (ToolProofUndeclared, 'was not run: the transport declares no proof the run needs'))
# The reason of a run not asked for, one clause per missing proof, in this order.
_PROOF_WORDING = ((Proof.SECRET_NEVER_WRITTEN, 'that the registry credentials reach no file (E1)'),
                  (Proof.REGISTRY_CONTACT_CONFINED, 'that the process reaches no host other than the destination '
                                                    'registry (E5)'))


def _needed(secrets):
    """The proofs a run needs before it starts (owner's decision of 2026-11-04 on the third BLOCKED)."""
    needed = {Proof.REGISTRY_CONTACT_CONFINED}      # E5: any process can reach the network, version reads too
    if secrets:
        needed.add(Proof.SECRET_NEVER_WRITTEN)      # E1: the run would hold the secret
    return needed


def _ending(error):
    return next((ending for kind, ending in _ENDINGS if issubclass(type(error), kind)), Ending.ERROR)


class _Call:
    """Mutable state of one ``verify`` call; frozen into a record at the end."""

    def __init__(self, number, environment, image, pins):
        self.number, self.environment, self.image = number, environment, image
        self.secrets = NO_SECRETS
        self.cosign = ToolVersion(Tool.COSIGN, pins.cosign, NOT_REACHED)
        self.trivy = self.trivy_after = ToolVersion(Tool.TRIVY, pins.trivy, NOT_REACHED)
        self.database = self.database_after = DATABASE_NOT_REACHED
        self.platforms = ()
        self.scan = None

    def safe(self, text):
        """``text`` unless it contains a secret value of this call: a second barrier on own text."""
        return WITHHELD if any(value in text for value in self.secrets.values()) else text

    def where(self):
        return f'{self.environment.value} {self.image.artifact} {self.image.digest}'

    def message(self, why):
        return self.safe(f'ArtifactVerifier: {why} ({self.where()}).')

    def indeterminate(self, why, cause):
        """``Indeterminate`` with this module's text, carrying the closed cause decided here."""
        return _with_cause(Indeterminate(self.message(why)), cause)

    def record(self, results, ending, reason, cause=None):
        return VerifierRecord(self.number, self.environment, self.image.artifact, self.image.digest, self.cosign,
                              self.trivy, self.database, self.trivy_after, self.database_after, self.platforms,
                              results, ending, self.safe(reason), self.image.build_tag, cause, self.scan)


def _with_cause(error, cause):
    """``error`` with the cause this module decided; kept on the inner exception only, never on
    the one ``verify`` raises (``_public`` builds a new one)."""
    if type(cause) is not Cause:
        raise TypeError(f'the cause must be a Cause, got {cause!r}')
    error.cause = cause
    return error


def _cause_of(error):
    """The cause a record keeps for the error that ended the call (CL-14 §4.4 item 2).

    ``Indeterminate`` raised here carries its cause; an unexpected error, raised again as
    ``Indeterminate``, is ``INFRASTRUCTURE`` (D-P2); every other class, and an interruption, has
    none. An ``Indeterminate`` without a cause (a point that decided none) gives None, which the
    CL-09 barrier refuses: a defect of this module, never a guessed cause.
    """
    if isinstance(error, Indeterminate):
        cause = getattr(error, 'cause', None)
        return cause if type(cause) is Cause else None
    if issubclass(type(error), KeyboardInterrupt) or any(issubclass(type(error), kind) for kind in _OWN):
        return None
    return Cause.INFRASTRUCTURE


def _injected(call, what, function, *arguments):
    """``function(*arguments)``, a call into injected code; its exceptions never leave as they are.

    An error keeps its port class (CL-14 §2.3) or becomes ``Indeterminate``, always with this
    module's message, and is raised outside the handler: the injected exception, its text and
    its traceback are not attached. A keyboard interrupt stays one, without arguments.
    """
    answer = failure = None
    try:
        answer = function(*arguments)
    except KeyboardInterrupt:
        failure = KeyboardInterrupt()
    except BaseException as error:  # any error of injected code; nothing of it is kept
        kind, wording = next(((kind, wording) for kind, wording in _INJECTED_ENDINGS
                              if issubclass(type(error), kind)), (Indeterminate, 'failed'))
        failure = kind(call.message(f'the {what} {wording}'))
        if kind is Indeterminate:
            # Injected code that did not conclude, or failed: D-P2 (CL-14 §4.4, its table).
            _with_cause(failure, Cause.INFRASTRUCTURE)
    if failure is not None:
        raise failure
    return answer


def _public(call, error):
    """The exception ``verify`` raises for ``error``: a new one, with this module's text only."""
    if issubclass(type(error), KeyboardInterrupt):
        return KeyboardInterrupt()
    kind = next((kind for kind in _OWN if issubclass(type(error), kind)), None)
    if kind is None:
        return call.indeterminate(f'the verification stopped on an unexpected {type(error).__name__}',
                                  Cause.INFRASTRUCTURE)
    return kind(call.safe(str(error)))


class ToolsArtifactVerifier:
    """ArtifactVerifier over pinned cosign and Trivy (CL-14 increment 1; KI-20 part 1)."""

    __slots__ = ('_destinations', '_index', '_tools', '_pins', '_database_directory', '_trust', '_judge',
                 '_credentials', '_timeouts', '_records', '_local_layout')

    def __init__(self, destinations: tuple[VerifierDestination, ...], *, index: IndexReader,
                 tools: VerifierTools, pins: ToolPins, database_directory: str,
                 trust: TrustCheck | None = None, judge: ScanJudge | None = None,
                 credentials: RegistryCredentials | None = None, local_layout=None,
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
        if local_layout is not None and not callable(local_layout):
            raise TypeError('local_layout must be a callable resolver or None')
        self._destinations = {item.environment: item for item in destinations}
        self._index, self._tools, self._pins = index, tools, pins
        self._database_directory = database_directory
        self._trust, self._judge, self._credentials = trust, judge, credentials
        self._local_layout = local_layout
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
        results = failure = ending = cause = None
        try:
            results = self._verify(call, producer)
        except BaseException as error:  # replaced below by a new exception with this module's text
            failure, ending, cause = _public(call, error), _ending(error), _cause_of(error)
        finally:
            call.secrets = NO_SECRETS
        if failure is not None:
            # Raised here, after the handler: no __context__, and no frame of the call below.
            self._records.append(call.record((), ending, str(failure) or type(failure).__name__,
                                             cause if isinstance(failure, Indeterminate) else None))
            raise failure
        self._records.append(call.record(results, Ending.CONCLUDED, ''))
        return results

    # --- one call ---------------------------------------------------------------------------
    def _verify(self, call, producer):
        environment, image = call.environment, call.image
        reference = self.reference(environment, image)
        # D-P3: the index first. Absence, a different digest and a failed read end the call with
        # no tool run, so no version is read (CL-14 §4.4 item 4).
        observation = _injected(call, 'index read', self._index.read_index, environment, image.artifact,
                                image.digest)
        if observation is None:
            return _both(image, GateStatus.FAILED,
                         f'{image.artifact} {image.digest} is absent from the {environment.value} registry '
                         '(confirmed by the index read): no signature check and no scan were run.')
        platforms = _observed(call, observation)
        if observation.digest != image.digest:
            return _both(image, GateStatus.FAILED,
                         f'the {environment.value} registry answered {observation.digest} for {image.digest}: '
                         'digest mismatch, nothing was verified on those bytes.')
        call.cosign = self._version(call, Tool.COSIGN)
        call.trivy, call.database = self._trivy_version(call)
        self._require_tools(call)
        if not platforms:
            raise call.indeterminate('the index lists no platform to scan', Cause.OUTPUT_UNREADABLE)
        trust = self._trust_conclusion(call, producer, reference)
        scan = self._scan_conclusion(call, reference, platforms)
        return _result(call, Gate.TRUST, trust), _result(call, Gate.SCAN, scan)

    def _require_tools(self, call):
        """Both tools read and at their pins, and the database identified, in the order of CL-14 §4.4 item 5.

        A version read and different from its pin comes first, whatever the other tool: the
        evidence then shows a divergent version, which the CL-09 barrier accepts only with
        ``TOOL_VERSION_DIFFERS`` (C-6 (d)). Then the first tool not determined, cosign before
        Trivy, with the cause of its reading; then the database not identified.
        """
        tools = (call.cosign, call.trivy)
        for version in tools:
            if version.executed.determined and not version.at_pin:
                raise call.indeterminate(f'{version.tool} {version.executed.value} is not the pinned {version.pinned}',
                                         Cause.TOOL_VERSION_DIFFERS)
        for version in tools:
            if not version.executed.determined:
                failure = Indeterminate(call.message(f'{version.tool} version not determined: '
                                                     f'{version.executed.reason}'))
                if version.executed.cause is not None:   # never guessed: without one, the record has none
                    _with_cause(failure, version.executed.cause)
                raise failure
        if not call.database.identified:
            raise call.indeterminate('the vulnerability database has no identifiable version', Cause.DB_UNIDENTIFIED)

    def _trust_conclusion(self, call, producer, reference):
        if self._trust is None:
            raise call.indeterminate('no signature check is configured (CL-14 increment 2)', Cause.INFRASTRUCTURE)
        answer = _injected(call, 'signature check', self._trust.check, call.environment, producer, call.image,
                           reference)
        return _satisfied(call, answer, 'signature check')

    def _scan_conclusion(self, call, reference, platforms):
        if self._judge is None:
            raise call.indeterminate('no scan policy is configured (CL-14 increment 3)', Cause.INFRASTRUCTURE)
        # Option B: a local pre-fetched layout scanned with no network. The scan then takes no
        # secret. The resolver gives one single-platform view per platform (Trivy's --input reads
        # the first manifest and ignores --platform), so the Trivy ArtifactName is that view path
        # and the report is bound to the exact reference passed.
        option_b = self._local_layout is not None
        call.secrets = NO_SECRETS if option_b else self._secrets(call)
        scans = []
        for platform in platforms:
            local_layout = self._local_layout_path(call, platform) if option_b else None
            scan_reference = local_layout if local_layout is not None else reference
            completion = self._run(call, Tool.TRIVY, _scan_arguments(
                self._database_directory, self._timeouts.scan_seconds, platform, reference, local_layout),
                self._timeouts.scan_seconds + _GRACE_SECONDS, secrets=call.secrets)
            scans.append(_platform_scan(call, completion, scan_reference, platform))
            call.platforms = (*call.platforms, platform)
        after = self._trivy_version(call)
        if after != (call.trivy, call.database):
            # Printed by a tool that held the call's secret: kept only when equal to the first read.
            # Cause: a Trivy version read again and different is TOOL_VERSION_DIFFERS; a changed
            # database, or a second read that did not conclude, is INFRASTRUCTURE (CL-14 §4.4).
            trivy_changed = after[0].executed.determined and after[0].executed != call.trivy.executed
            call.trivy_after = ToolVersion(Tool.TRIVY, self._pins.trivy, Reading(reason=CHANGED_DURING_THE_CALL))
            call.database_after = _database(CHANGED_DURING_THE_CALL)
            raise call.indeterminate('Trivy or its vulnerability database changed during the call',
                                     Cause.TOOL_VERSION_DIFFERS if trivy_changed else Cause.INFRASTRUCTURE)
        call.trivy_after, call.database_after = after
        answer = _injected(call, 'scan policy', self._judge.judge, call.environment, call.image, tuple(scans))
        satisfied = _satisfied(call, answer, 'scan policy')
        if answer.scan is not None and not scan_formed(answer.scan):
            raise call.indeterminate('the scan policy answered with counts of another form', Cause.INFRASTRUCTURE)
        call.scan = answer.scan
        return satisfied

    def _local_layout_path(self, call, platform):
        """The pre-fetched single-platform view path for ``platform`` (option B), or Indeterminate.

        The resolver is injected and is called once per platform, because Trivy's ``--input`` reads
        the first manifest of a layout and ignores ``--platform``: a per-platform view is the only
        way each scan reads its own architecture. The result is accepted only as a non-empty
        absolute path without ``:`` (Trivy cuts an ``--input`` path at the first ``:`` looking for a
        tag or digest). The pre-fetch (a separate signed-API step) built the multi-arch layout by
        digest; this names where the scan reads one platform of it with no network.
        """
        answer = _injected(call, 'local layout resolver', self._local_layout, call.environment,
                           call.image.artifact, call.image.digest, platform)
        if type(answer) is not str or not answer.startswith('/') or '\x00' in answer or ':' in answer:
            raise call.indeterminate('the local layout resolver did not return an absolute path without ":"',
                                     Cause.INFRASTRUCTURE)
        return answer

    def _secrets(self, call):
        if self._credentials is None:
            return NO_SECRETS
        answer = _injected(call, 'registry credentials provider', self._credentials.child_environment,
                           call.environment)
        return _session_credentials(call, answer)

    def _run(self, call, tool, arguments, timeout, secrets=NO_SECRETS):
        """The completion of an exit code 0 run that carries every proof it needs (E6).

        Before the run: the transport must declare every proof the run needs (``_needed``), or
        the run is not asked for at all. After it: the completion must carry those proofs and
        the untouched isolated directory. The proofs come before the exit code: an unproven
        run concludes nothing, not even a denial.
        """
        needed = _needed(secrets) - self._declared(call, tool)
        missing = [wording for proof, wording in _PROOF_WORDING if proof in needed]
        if missing:
            raise call.indeterminate(f'{tool} was not run: the transport declares no proof ' + ', nor '.join(missing),
                                     Cause.INFRASTRUCTURE)
        request = ToolCall(tool, arguments, timeout, secrets)
        completion = failure = None
        try:
            completion = self._tools.run(request)
        except KeyboardInterrupt:
            failure = KeyboardInterrupt()
        except BaseException as error:  # the transport is injected: its text is never kept
            wording = next((wording for kind, wording in _TRANSPORT_ERRORS if issubclass(type(error), kind)),
                           'could not be run by the transport')
            absent = issubclass(type(error), ToolUnavailable)
            failure = call.indeterminate(f'{tool} {wording.format(timeout=timeout)}',
                                         Cause.TOOL_ABSENT if absent else Cause.INFRASTRUCTURE)
        if failure is not None:
            raise failure
        if type(completion) is not ToolCompletion or type(completion.exit_code) is not int \
                or type(completion.stdout) is not bytes or type(completion.stderr) is not bytes:
            raise call.indeterminate(f'the transport answered {tool} with something else', Cause.INFRASTRUCTURE)
        if completion.isolated_untouched is not True:
            raise call.indeterminate(f'{tool} ran without proof that the isolated configuration directory '
                                     'received nothing', Cause.INFRASTRUCTURE)
        if secrets and completion.secret_never_written is not True:
            raise call.indeterminate(f'{tool} held the registry credentials without proof that they reached '
                                     'no file (E1)', Cause.INFRASTRUCTURE)
        if completion.registry_contact_confined is not True:
            raise call.indeterminate(f'{tool} ran without proof that it reached no host other than the '
                                     'destination registry (E5)', Cause.INFRASTRUCTURE)
        if completion.exit_code != 0:
            if DENIAL_CODES.search(completion.stderr.decode('utf-8', 'replace')):
                raise AccessDenied(call.message(f'{tool} was denied by the registry '
                                                f'(exit code {completion.exit_code})'))
            raise call.indeterminate(f'{tool} ended with exit code {completion.exit_code}', Cause.INFRASTRUCTURE)
        return completion

    def _declared(self, call, tool):
        """The proofs the transport declares before any run: a frozenset of ``Proof``, none if absent."""
        declared = getattr(self._tools, 'declared_proofs', frozenset())
        if type(declared) is not frozenset or not all(type(item) is Proof for item in declared):
            raise call.indeterminate(f'{tool} was not run: the transport declared its proofs in another form',
                                     Cause.INFRASTRUCTURE)
        return declared

    def _version(self, call, tool):
        try:
            completion = self._run(call, tool, ('version', '--json'), self._timeouts.version_seconds)
        except (Indeterminate, AccessDenied) as error:
            return ToolVersion(tool, self._pins.of(tool), Reading(reason=_why(error), cause=_reading_cause(error)))
        document = _json_object(completion.stdout)
        executed = _version_reading(call, document.get('gitVersion') if document is not None else None)
        return ToolVersion(tool, self._pins.of(tool), executed)

    def _trivy_version(self, call):
        arguments = ('version', '--format', 'json', '--cache-dir', self._database_directory)
        try:
            completion = self._run(call, Tool.TRIVY, arguments, self._timeouts.version_seconds)
        except (Indeterminate, AccessDenied) as error:
            why = _why(error)
            return (ToolVersion(Tool.TRIVY, self._pins.trivy, Reading(reason=why, cause=_reading_cause(error))),
                    _database(why))
        document = _json_object(completion.stdout)
        if document is None:
            why = 'unreadable output'
            return (ToolVersion(Tool.TRIVY, self._pins.trivy, Reading(reason=why, cause=Cause.OUTPUT_UNREADABLE)),
                    _database(why))
        version = ToolVersion(Tool.TRIVY, self._pins.trivy, _version_reading(call, document.get('Version')))
        if 'VulnerabilityDB' not in document:
            return version, _database('trivy reports no vulnerability database')
        database = document['VulnerabilityDB']
        if type(database) is not dict:
            return version, _database('unreadable vulnerability database metadata')
        return version, DatabaseVersion(_schema_reading(database.get('Version')),
                                        _moment_reading(call, database.get('UpdatedAt')),
                                        _moment_reading(call, database.get('DownloadedAt')))


def _reading_cause(error):
    """The cause of a version read that ended in ``error``: its own, or ``INFRASTRUCTURE`` for a
    documented denial (D-P2: CL-14 §4.4, "Negação documentada numa leitura de versão")."""
    if isinstance(error, Indeterminate):
        cause = getattr(error, 'cause', None)
        return cause if type(cause) is Cause else None
    return Cause.INFRASTRUCTURE


def _why(error):
    """The reason kept in a reading: the message without the location suffix."""
    text = str(error).removeprefix('ArtifactVerifier: ')
    return text.rpartition(' (')[0] or text


def _both(image, status, detail):
    return tuple(GateResult(gate, image.artifact, image.digest, status, detail) for gate in Gate)


def _observed(call, observation):
    """The platforms of the index read, accepted only as the plain types of this module."""
    if type(observation) is not IndexObservation or observation.environment is not call.environment \
            or type(observation.artifact) is not str or observation.artifact != call.image.artifact:
        raise call.indeterminate('the index read answered for another environment or artifact',
                                 Cause.OUTPUT_UNREADABLE)
    platforms = observation.platforms
    if type(observation.digest) is not str or DIGEST.fullmatch(observation.digest) is None \
            or type(platforms) is not tuple or len(set(platforms)) != len(platforms) \
            or not all(type(item) is str and PLATFORM.fullmatch(item) for item in platforms):
        raise call.indeterminate('the index read answered with something else', Cause.OUTPUT_UNREADABLE)
    return platforms


def _satisfied(call, conclusion, what):
    """Whether the injected check was satisfied; its answer is read only as a plain ``Conclusion``."""
    if type(conclusion) is not Conclusion or type(conclusion.satisfied) is not bool \
            or type(conclusion.detail) is not str:
        raise call.indeterminate(f'the {what} answered with something else', Cause.INFRASTRUCTURE)
    if not conclusion.satisfied and not conclusion.detail.strip():
        raise call.indeterminate(f'the {what} failed without a reason', Cause.INFRASTRUCTURE)
    return conclusion.satisfied


def _result(call, gate, satisfied):
    if satisfied:
        return GateResult(gate, call.image.artifact, call.image.digest, GateStatus.PASSED)
    return GateResult(gate, call.image.artifact, call.image.digest, GateStatus.FAILED, NOT_ACCEPTED[gate])


def _session_credentials(call, answer):
    """The provider's answer, rebuilt from plain text: none, or exactly the AWS session credentials."""
    if type(answer) is not SecretEnvironment:
        raise call.indeterminate('the registry credentials are not a SecretEnvironment', Cause.INFRASTRUCTURE)
    items = answer.items() if type(getattr(answer, '_items', None)) is tuple else None
    if items is None or not all(type(item) is tuple and len(item) == 2 and type(item[0]) is str
                                and type(item[1]) is str for item in items):
        raise call.indeterminate('the registry credentials are malformed', Cause.INFRASTRUCTURE)
    names = [name for name, _ in items]
    if len(set(names)) != len(names) or set(names) not in (set(), set(SESSION_CREDENTIALS)):
        raise call.indeterminate('the registry credentials name variables other than the temporary AWS '
                                 'session credentials', Cause.INFRASTRUCTURE)
    rebuilt = failure = None
    try:
        rebuilt = SecretEnvironment(tuple(items))
    except (TypeError, ValueError):
        failure = call.indeterminate('the registry credentials carry an invalid value', Cause.INFRASTRUCTURE)
    if failure is not None:
        raise failure
    return rebuilt


def _scan_arguments(database_directory, seconds, platform, reference, local_layout=None):
    """``trivy image``: the database never updated, cache in memory, JSON out, secret scanner on.

    The secret scanner runs beside the vulnerability scanner (DEC-23: a confirmed secret is a
    FAILED), so the report carries ``Results[].Secrets``. Secret rules are built into the pinned
    Trivy and need no database update. ``--ignore-unfixed`` is never passed, so vulnerabilities
    without a fix are in the report (DEC-23 records them).

    Source: by default ``--image-src remote`` on the registry reference. Under option B of the
    E5/E1 confinement ``local_layout`` is the pre-fetched OCI layout path and the scan reads it
    with ``--input`` (no network), so the Trivy ``ArtifactName`` is that path and the caller binds
    the report to it.
    """
    common = ('image', '--format', 'json', '--quiet', '--scanners', 'vuln,secret',
              '--skip-db-update', '--skip-java-db-update', '--skip-check-update', '--skip-vex-repo-update',
              '--skip-version-check', '--disable-telemetry', '--offline-scan', '--cache-backend', 'memory',
              '--cache-dir', database_directory, '--timeout', f'{seconds}s', '--platform', platform)
    if local_layout is not None:
        return (*common, '--input', local_layout)
    return (*common, '--image-src', 'remote', reference)


class _NotJson(ValueError):
    """A document Go's encoder never writes: a repeated key or a non-JSON constant."""


def _unique_keys(pairs):
    keys = [key for key, _ in pairs]
    if len(set(keys)) != len(keys):
        raise _NotJson('repeated key')
    return dict(pairs)


def _no_constant(name):
    raise _NotJson('not a JSON value')


def _json_object(raw):
    """The JSON object a tool printed, or None: no repeated key, no NaN or Infinity."""
    try:
        document = json.loads(raw.decode('utf-8'), object_pairs_hook=_unique_keys, parse_constant=_no_constant)
    except (UnicodeDecodeError, ValueError, RecursionError):
        return None
    return document if type(document) is dict else None


def _version_reading(call, value):
    """A version in the pin's form and in the CL-09 text form (X-14: at most 64 characters)."""
    if type(value) is not str or TOOL_VERSION.fullmatch(value) is None or len(value) > MAX_VERSION_TEXT:
        return Reading(reason='unrecognized or missing version', cause=Cause.OUTPUT_UNREADABLE)
    if call.safe(value) != value:
        return Reading(reason='withheld: matched a secret value', cause=Cause.INFRASTRUCTURE)
    return Reading(value)


def _schema_reading(value):
    if type(value) is not int or value < 1 or len(str(value)) > MAX_VERSION_TEXT:
        return Reading(reason='unrecognized or missing database version')
    return Reading(str(value))


def _moment_reading(call, value):
    """A time Trivy printed: read only when it is a valid instant in UTC microseconds (D-P1).

    The text is kept as printed; ``utc_microseconds`` gives the value the evidence carries.
    A time outside the calendar, or one whose offset leaves the year range, is not read.
    """
    if type(value) is not str or MOMENT.fullmatch(value) is None or value.startswith('0001-01-01') \
            or utc_microseconds(value) is None:
        return Reading(reason='unrecognized, missing or zero time')
    if call.safe(value) != value:
        return Reading(reason='withheld: matched a secret value')
    return Reading(value)


def utc_microseconds(text):
    """``text`` (the ``MOMENT`` form: 0 to 9 fraction digits, ``Z`` or an offset) as the CL-09
    §9.4 instant, ``AAAA-MM-DDTHH:MM:SS.ffffffZ`` in UTC, or None when it is not a valid instant.

    Decision D-P1: the offset is applied; the fraction is **truncated** to six digits, never
    rounded, and completed with zeros when shorter; no fraction gives ``.000000``. The digits
    below the microsecond do not reach the report: two instants that differ only there become
    equal. A date or time outside the calendar (month 13, second 60), an offset beyond 23:59
    and a conversion that leaves the years 1 to 9999 give None. Example of the J2:
    ``2026-11-07T12:52:01.765289267Z`` gives ``2026-11-07T12:52:01.765289Z``.
    """
    match = _MOMENT_PARTS.fullmatch(text) if type(text) is str else None
    if match is None:
        return None
    year, month, day, hour, minute, second = (int(match[index]) for index in range(1, 7))
    fraction = (match[7] or '')[:6].ljust(6, '0')
    try:
        moment = datetime(year, month, day, hour, minute, second, int(fraction), tzinfo=timezone.utc)
        if match[8] is not None:
            hours, minutes = int(match[9]), int(match[10])
            if hours > 23 or minutes > 59:
                return None
            offset = timedelta(hours=hours, minutes=minutes)
            moment = moment - offset if match[8] == '+' else moment + offset
    except (ValueError, OverflowError):
        return None
    return (f'{moment.year:04d}-{moment.month:02d}-{moment.day:02d}T{moment.hour:02d}:{moment.minute:02d}:'
            f'{moment.second:02d}.{moment.microsecond:06d}Z')


def _platform_scan(call, completion, reference, platform):
    """One Trivy report, read in the JSON forms Trivy v0.74.0 writes (``pkg/types``).

    ``Results``, ``Vulnerabilities`` and ``Metadata.OS`` are ``omitempty``: absent is a valid
    form, and the lists may be empty. ``Target`` and the OS ``Family`` and ``Name`` are always
    written. Any other type, ``null`` included, is unreadable: ``Indeterminate``, never an
    empty scan (CL-14 §2.3, D-5).
    """
    document = _json_object(completion.stdout)
    if document is None:
        raise call.indeterminate(f'unreadable Trivy report for {platform}', Cause.OUTPUT_UNREADABLE)
    schema = document.get('SchemaVersion')
    if type(schema) is not int or schema != REPORT_SCHEMA:
        raise call.indeterminate(f'Trivy report schema is not {REPORT_SCHEMA} for {platform}', Cause.OUTPUT_UNREADABLE)
    if type(document.get('ArtifactName')) is not str or document['ArtifactName'] != reference:
        raise call.indeterminate(f'the Trivy report for {platform} names another artifact', Cause.OUTPUT_UNREADABLE)
    metadata = document.get('Metadata')
    config = metadata.get('ImageConfig') if type(metadata) is dict else None
    if type(config) is not dict or not _same_platform(config, platform):
        raise call.indeterminate(f'the Trivy report does not show the platform {platform}', Cause.OUTPUT_UNREADABLE)
    detected = _detected_os(metadata)
    results = document['Results'] if 'Results' in document else []
    if detected is None or type(results) is not list:
        raise call.indeterminate(f'unreadable Trivy report for {platform}', Cause.OUTPUT_UNREADABLE)
    findings, secrets = [], []
    for result in results:
        if type(result) is not dict or type(result.get('Target')) is not str:
            raise call.indeterminate(f'unreadable Trivy report for {platform}', Cause.OUTPUT_UNREADABLE)
        origin = tuple(result[key] if type(result.get(key)) is str else '' for key in ('Class', 'Type'))
        vulnerabilities = result['Vulnerabilities'] if 'Vulnerabilities' in result else []
        if type(vulnerabilities) is not list:
            raise call.indeterminate(f'unreadable vulnerability list in the Trivy report for {platform}',
                                     Cause.OUTPUT_UNREADABLE)
        for item in vulnerabilities:
            fields = _finding_fields(item)
            if fields is None:
                raise call.indeterminate(f'unreadable vulnerability in the Trivy report for {platform}',
                                         Cause.OUTPUT_UNREADABLE)
            findings.append(ScanFinding(result['Target'], *fields, *origin))
        # Secrets is omitempty: absent is valid; a present value must be a list of secret objects.
        exposed = result['Secrets'] if 'Secrets' in result else []
        if type(exposed) is not list:
            raise call.indeterminate(f'unreadable secret list in the Trivy report for {platform}',
                                     Cause.OUTPUT_UNREADABLE)
        for item in exposed:
            fields = _secret_fields(item)
            if fields is None:
                raise call.indeterminate(f'unreadable secret in the Trivy report for {platform}',
                                         Cause.OUTPUT_UNREADABLE)
            secrets.append(SecretFinding(result['Target'], *fields))
    return PlatformScan(platform, *detected, tuple(findings), tuple(secrets))


def _detected_os(metadata):
    """``(family, name)`` of ``Metadata.OS``, ``('', '')`` when Trivy detected none, or None."""
    if 'OS' not in metadata:
        return '', ''
    found = metadata['OS']
    if type(found) is not dict or type(found.get('Family')) is not str or type(found.get('Name')) is not str:
        return None
    return found['Family'], found['Name']


def _same_platform(config, platform):
    """OS and architecture equal; the variant, optional in an image config, equal when both carry one."""
    wanted_os, wanted_architecture, *variant = platform.split('/')
    if type(config.get('os')) is not str or type(config.get('architecture')) is not str:
        return False
    if 'variant' in config and type(config['variant']) is not str:
        return False
    if (config['os'], config['architecture']) != (wanted_os, wanted_architecture):
        return False
    found_variant = config.get('variant')
    return not (variant and found_variant) or variant[0] == found_variant


_FINDING_KEYS = ('VulnerabilityID', 'PkgName', 'InstalledVersion', 'FixedVersion', 'Status', 'Severity')


def _finding_fields(item):
    """The fields of one vulnerability: an ID, then text or absent (``omitempty``) for the rest."""
    if type(item) is not dict or type(item.get('VulnerabilityID')) is not str or not item['VulnerabilityID']:
        return None
    values = tuple(item.get(key, '') for key in _FINDING_KEYS)
    return values if all(type(value) is str for value in values) else None


_SECRET_KEYS = ('RuleID', 'Category', 'Severity', 'Title')


def _secret_fields(item):
    """The safe metadata of one exposed secret; ``Match`` and ``Code`` (the secret) are never read.

    A secret needs a ``RuleID``; the rest is text or absent (``omitempty``). Returns None for any
    other shape, which the caller turns into Indeterminate (never an empty scan).
    """
    if type(item) is not dict or type(item.get('RuleID')) is not str or not item['RuleID']:
        return None
    values = tuple(item.get(key, '') for key in _SECRET_KEYS)
    return values if all(type(value) is str for value in values) else None
