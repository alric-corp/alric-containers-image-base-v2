"""Three-state health of one destination, from CLI reports and injected readings (KI-34 slice 1).

The specification is docs/engineering/saude-operacional-ki-33.md at 1e018a93 (KI-33): the
classes of §4, the signals of §5.2, the three-state contract and the coherence rule of §6,
the listing edges of §7.3 and the report of §11.1. Nothing here reads a port, the AWS, the
GitHub API or the clock: the reports are bytes in the CL-09 §9 format and every other
reading arrives as a value, in the types of ``lifecycle.model`` and ``lifecycle.ports``.

How the classification decides, and what sustains each part:

- **Reading classes (§4.1).** A port error becomes a ``Read`` class: ``AccessDenied`` is
  UNAVAILABLE, ``RecordIntegrityError`` and ``RecordConflict`` are CONFLICT, and every other
  ``PortError`` is INDETERMINATE (``lifecycle/ports.py``). A port value of ``None`` is the
  port's confirmed absence. A CLI report that cannot be read, has another shape, contradicts
  its own exit code, or binds another environment, command, interval or query (a plan with
  ``--release`` or ``--resume``, an inspect with ``--operation``) is INDETERMINATE.
- **Three states (§6).** FAILURE when a signal failed; else INCONCLUSIVE when a reading did
  not conclude or a signal is INCONCLUSIVE; else HEALTHY. Every observation carries the plan,
  the inspect and the Actions listings, and the catalog except under alternative (c) of
  D-KI33-5, whose signals then show as NOT_AVAILABLE. A reading the rules need and do not
  find (an artifact, a unit history, the approval of an EXECUTABLE winner, the artifacts of a
  completed run) is INDETERMINATE, never absence. Which write reports a reading consumes is
  the caller's choice: after a run, the run's own (§11.2).
- **Coherence (§6).** The caller asserts ``coherent`` when every reading ran inside the
  destination's serialization (D-KI33-6 (a)). The classifier cannot see the serialization;
  it only withdraws the assertion when a consumed write report overlaps the reading or
  cannot be read. Under coherence a composite signal is FAILURE with its severity; outside
  it, INCONCLUSIVE with the severity of SH-04 until a coherent confirmation.
- **Failed destination gates (SL-05).** The rule is §6 of the accepted amendment of KI-33 at
  86fe0cf4: one FAILURE per FAILED check and per report, the check as subject, from the
  ``gates`` block of the plan (A-4) and of each promote or repair the reading consumes (A-5).
  A report is evidence only after the six checks of §6, each sustained as follows:
  1. *form*: the report shape above, ``passed`` a boolean or null, every check with the four
     keys and a known result, no check twice and, in DEV, the three contracted checks. The shape
     is dispatched by ``schema_version`` (CL-09 §9.10 at 879b339f; §6, check 1, as amended by
     the KI-34 reader on schema 2): 1 with the 16 keys of §9.2, 2 with those and ``verifier``,
     any other value INDETERMINATE. In a schema 2 report the ``verifier`` section has the form of
     CL-09 §9.8 and its minimal coherence with the rest of the report (see ``_verifier``);
     ``NOT_PROVIDED`` is INDETERMINATE, since it exists only with the injected stand-in and the
     absence of evidence is never success (CL-09 §9.9, item 7); and a ``promote`` that ended 0, 1
     or 3 (CL-09 §7.4), or 2 with ``RELEASE`` (the release is resolved after the composition, §7.3),
     ran after the composition, where the section is an object (CL-09 L857), so a null section
     there is INDETERMINATE;
  2. *aggregate*: ``passed`` is what CL-09 §6.2 gives to the checks, and the exit code, its
     ``outcome`` and the ``error`` are what CL-09 §7.4, §8 and §9.2 give to that ``passed`` and
     to the rest of the report, for every ``passed``, ``true`` included: the plan by §8.2, the
     promote by §8.3 and §8.5, the repair by §6.2, §8.4 and §8.5;
  3. *same environment*: the environments above, and a ``MATCH`` preflight for any report
     that carries checks;
  4. *same destination*: ``provenance.config_sha256`` is the ``config_sha256`` of the
     observation, the SHA-256 of the configuration file the reading passed to the CLI;
  5. *same invocation*: the report is the one JSON document of the standard output, its
     ``op_id`` is the one the job passed and its ``exit_code`` the one the process returned,
     both from the ``Invocation``, never from the report;
  6. *current*: no write the reading consumes has a later ``step``. The order is the one the
     caller counts from the job and the serialization (D-KI33-6 (a)), never a clock.
  Checks 1 to 5 bind the document: a report that fails one is INDETERMINATE as a whole, as
  every other report this module refuses. Check 6 binds only the gates: a superseded report
  gives no SL-05, its gates are INDETERMINATE, and the rest of the report stays as before. A
  NOT_CONCLUDED check is a reading that did not conclude, listed by name. SL-05 is not a
  composite signal, so coherence does not change it, and ``known[]`` never holds it (R-5).
  What this does not cover: check 2 binds only the reports that carry checks, so a write
  report without them keeps the rules of slice 1 (SA-01 reads its 3 and 70); the classifier
  sees only the invocations it is given, so a write that ran and is not among ``writes``
  cannot supersede anything; that the ``op_id`` of a write is the run of the window's write
  workflow (A-7) is the caller's binding; and the reading by the ports (D-KI33-5 (b) by the
  ports only, D-KI33-6 (b)) and D-KI33-5 (c) are outside this module. The ``verifier`` section
  gives no signal: the exit code 2 of a promote refused for want of the evidence channel is a
  later item of KI-33 and KI-34, outside this cut. A null section is refused in a promote that
  ended 0, 1 or 3 (owner decision on #97) or 2 with ``RELEASE`` (owner decision on #103); in a
  promote that ended 2 before the composition (``CONFIGURATION``, ``PREFLIGHT``) or 70 it is read
  as before, since a 70 may come before or after the composition (CL-09 §8.5).
- **Run status (SH-01).** A hold of a run read as in progress is IN_PROGRESS. A run read as
  not in progress before the ``inspect`` began left the hold behind: FAILURE. Read after it
  began, it may have ended between the two readings: INCONCLUSIVE. Without the status, the
  hold is FAILURE (§7.1, I-3).
- **Events (R-4).** One per alerting signal and subject, dated by the UTC day the reading
  started, with the owner and destination of the contract. INFORMATIONAL signals are never
  alerts (§5.1).
- **No secret in the report (§11.1).** The report carries only closed values, identifiers
  validated by the lifecycle types or by a fixed pattern (artifact, unit, op_id, release,
  workflow path, run status), instants, and the owner, destination and motive of the
  contract, which ``health_contract`` refuses with the shapes of ``credential_shape``. No
  free text of a report or reading is copied. A pattern of allowed characters does not
  exclude those shapes: a workflow path, a run status and the repository of a release may
  hold ``ghp_`` or ``github_pat_``. So every subject and every text detail enters the report
  through ``_Classifier.add`` or ``_Classifier.remember``, which give a text with one of
  those shapes as ``withheld:sha256:<hex>``, the SHA-256 of the text: the finding and its
  event stay, the value is never copied, and the same text gives the same subject (R-4).
  Neither catches a secret without those shapes, nor one inside the contract's own texts
  beyond what its load refuses.

Pure: no I/O, no clock, no environment.
"""
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from enum import StrEnum
import hashlib
import json
import re

from distroless_factory.adapters.health_contract import (
    Deadline, Event, HealthContract, KNOWN_REASONS, Outcome, Severity, credential_shape, event_id, load_contract,
)
from distroless_factory.adapters.json_records import (
    _dump, _parse_release, _reject_constant, _unique_object, _validate_strings,
)
from distroless_factory.lifecycle.identity import (
    BuildTag, OperationAction, OperationId, ProducerOrderUndefined, UnitId,
)
from distroless_factory.lifecycle.model import (
    Approval, ArtifactState, BlockReason, Eligibility, Environment, Gate, GateStatus, ImageCandidate, PromotionPolicy,
    StableObservation, TerminalReceipt, TerminalStatus,
)
from distroless_factory.lifecycle.ports import AccessDenied, PortError, RecordConflict, RecordIntegrityError
from distroless_factory.lifecycle.usecases import Attempt, EndCause, PlanStatus, ReconcileClass, UnitOutcome

# GitHub REST listings: at most 100 items per page, and up to 1,000 results for the runs
# listing filtered by actor, branch, check_suite_id, created, event, head_sha or status (D01).
PAGE_MAXIMUM = 100
FILTER_CAP = 1000
# Workflow states of D04, and those of SA-04.
WORKFLOW_STATES = frozenset({'active', 'deleted', 'disabled_fork', 'disabled_inactivity', 'disabled_manually'})
DISABLED_STATES = frozenset({'disabled_fork', 'disabled_inactivity', 'disabled_manually'})
# SA-05 conclusions of a write run (D01, D02).
STOPPED_CONCLUSIONS = frozenset({'cancelled', 'timed_out'})
# SH-01: open classes of a hold (CL-05A §5.3).
OPEN_CLASSES = frozenset({ReconcileClass.INCOMPLETE, ReconcileClass.PROMOTED_INCOMPLETE,
                          ReconcileClass.PROMOTED_UNVERIFIED, ReconcileClass.FAILED})
# SL-02: reasons that are facts, not decisions (§5.2).
FACT_REASONS = (BlockReason.STABLE_DIVERGED, BlockReason.WATERMARK_AHEAD, BlockReason.PRODUCER_ORDER_UNDEFINED)
# CL-09 §8.4, rule 1 of the reconcile exit code.
_INSPECT_THREE = frozenset({ReconcileClass.PROMOTED_UNVERIFIED, ReconcileClass.PROMOTED_INCOMPLETE,
                            ReconcileClass.INCOMPLETE, ReconcileClass.INDETERMINATE,
                            ReconcileClass.CONFLICT, ReconcileClass.V1_HOLD})
_OUTCOMES = {0: 'DONE', 1: 'DECLINED', 2: 'INVALID_INVOCATION', 3: 'NOT_CONCLUDED', 70: 'DEFECT'}  # CL-09 §8.1
_REPORT = {'command', 'configuration', 'environment', 'error', 'execution', 'exit_code', 'gates', 'op_id',
           'outcome', 'plan', 'preflight', 'provenance', 'reconciliation', 'record', 'schema_version',
           'window'}  # CL-09 §9.2
# CL-09 §9.10 at 879b339f: readers dispatch by ``schema_version``; 2 is 1 plus ``verifier`` (§9.2).
_REPORTS = {1: _REPORT, 2: _REPORT | {'verifier'}}
# CL-09 §9.8 at 879b339f: the ``verifier`` section.
_VERIFIER = {'calls', 'channel'}
_CHANNELS = frozenset({'PROVIDED', 'NOT_PROVIDED', 'REFUSED'})
_CALL = {'environment', 'evidence', 'gates', 'image', 'op_id', 'result', 'sequence'}
_IMAGE = {'artifact', 'build_tag', 'digest'}  # CL-09 §9.4, ImageCandidate
_CALL_RESULTS = frozenset({'PASSED', 'FAILED', 'INDETERMINATE', 'ACCESS_DENIED', 'STOPPED', 'DEFECT'})
_GATE = {'detail', 'gate', 'status'}
_EVIDENCE = {'cause', 'cosign', 'scan', 'trivy', 'vulnerability_db'}  # the keys the writer emits (CL-09 §9.8)
_EVIDENCE_BEFORE = _EVIDENCE - {'scan'}  # the reports written before the A8 exception carry no ``scan``
# X-16 (CL-14 §9.5): the ``scan`` counts are optional, so the reports written before them still read.
_SCAN = {'classes', 'secrets', 'severities'}
_SCAN_SEVERITIES = ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN', 'OTHER')
_SCAN_CLASSES = ('ANUNCIADA_INSTALAVEL', 'ANUNCIADA_NAO_INSTALAVEL', 'ANUNCIADA_SEM_PROVA', 'SEM_CORRECAO',
                 'EXCECAO_VIGENTE')
_TOOL = {'executed', 'pinned', 'source'}
_DATABASE = {'digest', 'downloaded_at', 'source', 'updated_at', 'version'}
_SOURCES = frozenset({'RUNNING_TOOL', 'NOT_DETERMINED'})
_CAUSES = frozenset({'INFRASTRUCTURE', 'TOOL_ABSENT', 'TOOL_VERSION_DIFFERS', 'DB_UNIDENTIFIED', 'OUTPUT_UNREADABLE'})
_VERSION = re.compile(r'[A-Za-z0-9._+-]{1,64}')
_PROVENANCE = {'arguments', 'caller_arn', 'config_sha256', 'executor', 'finished_at', 'operator', 'policies',
               'started_at'}  # CL-09 §9.3
_ARGUMENTS = {'command', 'config', 'environment', 'mode', 'op_id', 'operation', 'release', 'resume', 'window'}
_PLAN = {'decisions', 'environment', 'history', 'now', 'observations', 'op_id', 'operation', 'release',
         'requested', 'resume', 'status', 'units'}  # CL-09 §9.5
_DECISION = {'environment', 'ready_at', 'reasons', 'release', 'status'}  # CL-09 §9.4
_RELEASE = {'images', 'ref', 'source_sha', 'units'}
_RECONCILIATION = {'mode', 'operation', 'operations'}
_OPERATION = {'op_id', 'release', 'units'}
_RECONCILED = {'classification', 'detail', 'evidence', 'repaired', 'unconfirmed', 'unit'}
_EXECUTION = {'aggregate_ready', 'attempt', 'cause', 'detail', 'promoted', 'replan', 'units'}
_EXECUTED = {'confirmed', 'effects', 'holds', 'outcome', 'phase', 'reasons', 'receipt', 'unit', 'unknown'}
_ERROR = {'kind', 'type', 'detail'}
_GATES = {'passed', 'checks'}
_CHECK = {'check', 'detail', 'permission', 'result'}  # CL-09 §9.2
_CHECK_RESULTS = frozenset({'PASSED', 'FAILED', 'NOT_CONCLUDED'})  # CL-09 §6.3, CheckResult
# The checks CL-09 §6.1 contracts in DEV; HOM has none yet (CL-09 §6, KI-33 §6).
DEV_CHECKS = ('records-bucket-versioning', 'records-bucket-policy', 'registry-repositories')
# With ``passed`` false no unit is executed (CL-09 §6.2, A2-13).
_EXECUTED_OUTCOMES = frozenset({UnitOutcome.PROMOTED, UnitOutcome.FAILED, UnitOutcome.UNRESOLVED})
_SHA256 = re.compile(r'[0-9a-f]{64}')
_INSTANT = re.compile(r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}Z')  # CL-09 §9.4
# The exception class names a CL-09 report gives in ``error.type`` for a plan that did not conclude.
_ERROR_CLASSES = {'AccessDenied': 'UNAVAILABLE', 'Indeterminate': 'INDETERMINATE',
                  'RecordIntegrityError': 'CONFLICT', 'RecordConflict': 'CONFLICT'}
_WORD = re.compile(r'[a-z_]{1,40}')
_PATH = re.compile(r'[A-Za-z0-9._/-]{1,255}')


class ReadClass(StrEnum):
    """How one reading ended (§4.1). A concluded read may hold the port's confirmed absence."""

    CONCLUDED = 'CONCLUDED'
    UNAVAILABLE = 'UNAVAILABLE'
    INDETERMINATE = 'INDETERMINATE'
    CONFLICT = 'CONFLICT'


class Result(StrEnum):
    """The three states of §6: SAUDÁVEL, FALHA and INCONCLUSIVO."""

    HEALTHY = 'HEALTHY'
    FAILURE = 'FAILURE'
    INCONCLUSIVE = 'INCONCLUSIVE'


class Written(StrEnum):
    """Whether the health report was written and read back identical (§11.1)."""

    CONFIRMED = 'CONFIRMED'
    INDETERMINATE = 'INDETERMINATE'


def _require(condition, message):
    if not condition:
        raise ValueError(message)


def _instance(value, kind, what):
    if not isinstance(value, kind):
        raise TypeError(f'{what} must be {kind}, got {type(value).__name__}')


def _moment(value, what):
    _instance(value, datetime, what)
    _require(value.utcoffset() is not None, f'{what} must be timezone-aware')


@dataclass(frozen=True)
class Read:
    """One reading as it ended. ``value`` exists only when it concluded."""

    status: ReadClass
    value: object = None

    def __post_init__(self):
        _instance(self.status, ReadClass, 'read status')
        _require(self.status is ReadClass.CONCLUDED or self.value is None, 'a failed read carries no value')

    @classmethod
    def of(cls, value):
        return cls(ReadClass.CONCLUDED, value)

    @classmethod
    def unavailable(cls):
        return cls(ReadClass.UNAVAILABLE)

    @classmethod
    def indeterminate(cls):
        return cls(ReadClass.INDETERMINATE)

    @classmethod
    def conflict(cls):
        return cls(ReadClass.CONFLICT)

    @classmethod
    def failed(cls, error):
        """The class of a port error (``lifecycle/ports.py``); anything else is a defect, not a reading."""
        if isinstance(error, AccessDenied):
            return cls.unavailable()
        if isinstance(error, (RecordIntegrityError, RecordConflict)):
            return cls.conflict()
        if isinstance(error, PortError):
            return cls.indeterminate()
        raise TypeError(f'not a port error: {type(error).__name__}')


@dataclass(frozen=True)
class Page:
    """One page of a GitHub REST listing as received: its items, its ``total_count`` and
    whether its ``link`` header carried ``rel="next"`` (D05)."""

    items: tuple
    total_count: int
    next_link: bool

    def __post_init__(self):
        _instance(self.items, tuple, 'page items')
        _require(type(self.total_count) is int and self.total_count >= 0, 'total_count is a natural number')
        _require(type(self.next_link) is bool, 'next_link is a boolean')


@dataclass(frozen=True)
class Listing:
    """The pages of one listing, in the order fetched. ``filtered``: a runs listing with one of
    the D01 filters that cap the results at 1,000."""

    pages: tuple[Page, ...]
    filtered: bool = False

    def __post_init__(self):
        _require(isinstance(self.pages, tuple) and all(isinstance(page, Page) for page in self.pages),
                 'pages must be a tuple of Page')
        _require(type(self.filtered) is bool, 'filtered is a boolean')


def listing_read(listing) -> Read:
    """The completeness rule of §7.3 for one listing: complete, or INDETERMINATE.

    A listing is complete only if it was read to its last page (every page but the last has
    a next link, the last has none), no page exceeds the page maximum, every page reports the
    same ``total_count`` and the items read are exactly that many and distinct, and a filtered
    runs listing stays below the 1,000 cap. A count that changes between pages means the
    listing changed while it was read.
    """
    if isinstance(listing, Read):
        return listing
    _instance(listing, Listing, 'listing')
    pages = listing.pages
    if not pages:
        return Read.indeterminate()
    if any(len(page.items) > PAGE_MAXIMUM for page in pages):
        return Read.indeterminate()
    if any(not page.next_link for page in pages[:-1]) or pages[-1].next_link:
        return Read.indeterminate()
    totals = {page.total_count for page in pages}
    items = tuple(item for page in pages for item in page.items)
    if len(totals) != 1:
        return Read.indeterminate()
    total = totals.pop()
    if listing.filtered and max(total, len(items)) >= FILTER_CAP:
        return Read.indeterminate()
    if len(items) != total or len({_identity(item) for item in items}) != len(items):
        return Read.indeterminate()
    return Read.of(items)


def _identity(item):
    identity = getattr(item, 'identity', None)
    _require(identity is not None, f'a listing item needs an identity, got {type(item).__name__}')
    return identity


def _word(value, what):
    _require(value is None or (isinstance(value, str) and _WORD.fullmatch(value) is not None),
             f'{what} must be a lowercase word or None')


@dataclass(frozen=True)
class WorkflowRun:
    """One attempt of a write workflow run (A-6). ``op_id`` is ``op-promote-r<run_id>-a<run_attempt>``
    (CL-09 §7.5); ``status`` and ``conclusion`` are the run's, each string or null (D01)."""

    op_id: OperationId
    status: str | None
    conclusion: str | None

    def __post_init__(self):
        _instance(self.op_id, OperationId, 'run op_id')
        _word(self.status, 'run status')
        _word(self.conclusion, 'run conclusion')

    @property
    def identity(self):
        return self.op_id


@dataclass(frozen=True)
class RunStatus:
    """The status of the run attempt of one ``op_id`` (A-7) and the instant it was read."""

    op_id: OperationId
    status: str | None
    read_at: datetime

    def __post_init__(self):
        _instance(self.op_id, OperationId, 'run op_id')
        _word(self.status, 'run status')
        _moment(self.read_at, 'read_at')


@dataclass(frozen=True)
class ArtifactEntry:
    """One artifact of a run (A-8, D03)."""

    artifact_id: int
    name: str
    expired: bool

    def __post_init__(self):
        _require(type(self.artifact_id) is int and self.artifact_id > 0, 'artifact id is a positive integer')
        _require(isinstance(self.name, str) and self.name != '', 'artifact name is text')
        _require(type(self.expired) is bool, 'expired is a boolean')

    @property
    def identity(self):
        return self.artifact_id


@dataclass(frozen=True)
class WorkflowState:
    """One workflow and its ``state`` (A-9, D04)."""

    path: str
    state: str

    def __post_init__(self):
        _require(isinstance(self.path, str) and _PATH.fullmatch(self.path) is not None, 'workflow path')
        _word(self.state, 'workflow state')
        _require(self.state is not None, 'a workflow has a state')

    @property
    def identity(self):
        return self.path


@dataclass(frozen=True)
class CatalogReading:
    """The destination's records by the ports (A-1 to A-3; D-KI33-7 (b) for approval and policy).

    ``units``: every unit the destination may hold, from the catalog. ``states`` and ``stable``
    by artifact, ``histories`` by unit. ``approval`` (of the plan winner) and ``policy`` exist
    only when the plan is EXECUTABLE. A missing reading is never a confirmed absence.
    """

    units: tuple[UnitId, ...]
    states: Mapping[str, Read]
    stable: Mapping[str, Read]
    histories: Mapping[UnitId, Read]
    approval: Read | None = None
    policy: Read | None = None

    def __post_init__(self):
        _require(isinstance(self.units, tuple) and self.units != ()
                 and all(isinstance(unit, UnitId) for unit in self.units)
                 and len(set(self.units)) == len(self.units), 'units must be distinct UnitId values')
        for name, mapping, keys in (('states', self.states, set(self.artifacts)),
                                    ('stable', self.stable, set(self.artifacts)),
                                    ('histories', self.histories, set(self.units))):
            _instance(mapping, Mapping, name)
            _require(set(mapping) <= keys, f'{name} has keys outside the catalog units')
            _require(all(isinstance(item, Read) for item in mapping.values()), f'{name} values are Read')
        for name in ('approval', 'policy'):
            _require(getattr(self, name) is None or isinstance(getattr(self, name), Read), f'{name} is a Read')

    @property
    def artifacts(self):
        return tuple(name for unit in self.units for name in unit.unit.members)


@dataclass(frozen=True)
class ActionsReading:
    """The GitHub Actions readings of §9 (A-6 to A-9), by value."""

    runs: Listing | Read
    run_status: Mapping[OperationId, Read]
    artifacts: Mapping[OperationId, Listing | Read]
    report_artifact: str
    workflows: Listing | Read

    def __post_init__(self):
        for name in ('runs', 'workflows'):
            _require(isinstance(getattr(self, name), (Listing, Read)), f'{name} is a Listing or a Read')
        _instance(self.run_status, Mapping, 'run_status')
        _require(all(isinstance(key, OperationId) and isinstance(value, Read)
                     for key, value in self.run_status.items()), 'run_status maps OperationId to Read')
        _instance(self.artifacts, Mapping, 'artifacts')
        _require(all(isinstance(key, OperationId) and isinstance(value, (Listing, Read))
                     for key, value in self.artifacts.items()), 'artifacts maps OperationId to listings')
        _require(isinstance(self.report_artifact, str) and self.report_artifact != '', 'report artifact name')


@dataclass(frozen=True)
class Invocation:
    """One CLI invocation whose report the reading consumes, as the job ran it (KI-33 §6, SL-05).

    The job knows ``step``, ``op_id`` and ``exit_code`` because it ran the process; a report never
    supplies them. ``step`` is the position of the invocation in the order the job and the
    destination's serialization give (D-KI33-6 (a)), counted by the caller and never read from a
    clock; ``op_id`` is the value passed in ``--op-id``; ``exit_code`` is the code the process
    returned. ``report`` is the reading of its standard output, the bytes of one CL-09 §9 document.
    """

    step: int
    op_id: OperationId
    exit_code: int
    report: Read

    def __post_init__(self):
        _require(type(self.step) is int and self.step >= 0, 'step is a natural number')
        _instance(self.op_id, OperationId, 'invocation op_id')
        _require(type(self.exit_code) is int, 'exit_code is an integer')
        _instance(self.report, Read, 'invocation report')


@dataclass(frozen=True)
class Observation:
    """Everything one health reading of one destination read, by value.

    ``started_at`` and ``finished_at`` bound the reading. ``coherent`` is the caller's
    assertion that every reading ran inside the destination's serialization, with no write
    between the first and the last (§6). ``catalog`` is ``None`` only under D-KI33-5 (c).
    ``writes`` are the promote or repair invocations this reading consumes, by their ``op_id``.
    ``plan`` and each write are ``Invocation`` values, with distinct steps. ``config_sha256`` is
    the SHA-256 of the configuration file of the destination that the reading passed to the CLI
    (KI-33 §6, check 4).
    """

    environment: Environment
    started_at: datetime
    finished_at: datetime
    coherent: bool
    plan: Invocation
    inspect: Read
    catalog: CatalogReading | None
    actions: ActionsReading
    writes: Mapping[OperationId, Invocation] = field(default_factory=dict)
    config_sha256: str = field(kw_only=True)

    def __post_init__(self):
        _instance(self.environment, Environment, 'environment')
        _moment(self.started_at, 'started_at')
        _moment(self.finished_at, 'finished_at')
        _require(self.started_at <= self.finished_at, 'the reading ends after it starts')
        _require(type(self.coherent) is bool, 'coherent is a boolean')
        _instance(self.plan, Invocation, 'plan')
        _instance(self.inspect, Read, 'inspect')
        _require(self.catalog is None or isinstance(self.catalog, CatalogReading), 'catalog')
        _instance(self.actions, ActionsReading, 'actions')
        _instance(self.writes, Mapping, 'writes')
        _require(all(isinstance(key, OperationId) and isinstance(value, Invocation) and value.op_id == key
                     for key, value in self.writes.items()), 'writes maps OperationId to its Invocation')
        steps = [self.plan.step, *(value.step for value in self.writes.values())]
        _require(len(set(steps)) == len(steps), 'two invocations cannot share a step')
        _require(isinstance(self.config_sha256, str) and _SHA256.fullmatch(self.config_sha256) is not None,
                 'config_sha256 is a lowercase SHA-256')


@dataclass(frozen=True)
class Finding:
    """What one signal said about one subject. ``severity`` and ``deadline`` are the effective
    ones: under §6 a composite signal outside the serialization takes those of SH-04."""

    signal: str
    outcome: Outcome
    subject: str
    severity: Severity
    deadline: Deadline
    detail: tuple[tuple[str, object], ...] = ()


@dataclass(frozen=True)
class KnownFinding:
    """A plan state that is a decision, with the owner and motive of the contract (SL-03, R-5)."""

    reason: BlockReason
    subject: str
    owner: str
    motive: str


@dataclass(frozen=True)
class HealthReport:
    """The result of one reading of one destination (§6, §11.1)."""

    contract_sha256: str
    environment: Environment
    started_at: datetime
    finished_at: datetime
    coherent_claimed: bool
    coherent: bool
    catalog_read: bool
    result: Result
    plan_status: str | None
    gates: str
    catalog: tuple[tuple[str, str], ...]
    findings: tuple[Finding, ...]
    events: tuple[Event, ...]
    known: tuple[KnownFinding, ...]


@dataclass(frozen=True)
class Confirmation:
    """The outcome after writing the report: HEALTHY only if it was read back identical."""

    report_sha256: str
    written: Written
    result: Result


def classify(contract, observation) -> HealthReport:
    """The three-state result of one destination (§6), its findings, events and known states."""
    _instance(contract, HealthContract, 'contract')
    _instance(observation, Observation, 'observation')
    _require(observation.environment in contract.environments,
             f'the contract does not cover {observation.environment}')
    return _Classifier(contract, observation).run()


def read_health(contract_body, environment, observe: Callable) -> HealthReport:
    """Load the contract, then read, then classify. A refused contract raises ``ContractRefused``
    and ``observe`` is never called: no reading runs on an invalid contract (R-1, SM-02)."""
    contract = load_contract(contract_body)
    _instance(environment, Environment, 'environment')
    _require(environment in contract.environments, f'the contract does not cover {environment}')
    observation = observe(contract, environment)
    _instance(observation, Observation, 'observation')
    _require(observation.environment is environment, 'the observation binds another environment')
    return classify(contract, observation)


def render(report) -> bytes:
    """Canonical bytes of the report (sorted keys, ASCII, no NaN): what is written and read back."""
    _instance(report, HealthReport, 'report')
    return _dump(_document(report))


def confirm_written(report, read_back) -> Confirmation:
    """A report that could not be written or read back identical is INDETERMINATE, never
    HEALTHY (§11.1). A FAILURE stays a FAILURE: a known failure prevails (§6)."""
    expected = render(report)
    _instance(read_back, Read, 'read-back')
    confirmed = read_back.status is ReadClass.CONCLUDED and read_back.value == expected
    result = report.result
    if not confirmed and result is Result.HEALTHY:
        result = Result.INCONCLUSIVE
    return Confirmation(hashlib.sha256(expected).hexdigest(),
                        Written.CONFIRMED if confirmed else Written.INDETERMINATE, result)


class _Malformed(Exception):
    """A report that is not a CL-09 §9 document of the expected reading."""


def _check(condition):
    if not condition:
        raise _Malformed()


def _object(value, keys):
    _check(type(value) is dict and value.keys() == keys)
    return value


def _list(value):
    _check(type(value) is list)
    return value


def _instant(value):
    _check(isinstance(value, str) and _INSTANT.fullmatch(value) is not None)
    try:
        return datetime.fromisoformat(value[:-1]).replace(tzinfo=timezone.utc)
    except ValueError:
        raise _Malformed() from None


def _enum(value, kind):
    _check(isinstance(value, str))
    try:
        return kind(value)
    except ValueError:
        raise _Malformed() from None


def _ref(value):
    try:
        return _parse_release(value)
    except (TypeError, ValueError):
        raise _Malformed() from None


def _parse(value, parse):
    try:
        return parse(value)
    except (TypeError, ValueError):
        raise _Malformed() from None


def _decode_report(body):
    _check(isinstance(body, bytes))
    try:
        text = body.decode('ascii')
        value = json.loads(text, object_pairs_hook=_unique_object, parse_constant=_reject_constant)
        _validate_strings(value)
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise _Malformed() from None
    # The version picks the keys (CL-09 §9.10): a 1 with ``verifier``, a 2 without it, a boolean or
    # another version are INDETERMINATE; no version is taken for another by tolerance.
    _check(type(value) is dict)
    version = value.get('schema_version')
    _check(type(version) is int and version in _REPORTS)
    return _object(value, _REPORTS[version])


@dataclass(frozen=True)
class _Report:
    command: str
    mode: str | None
    operation: object
    release: object
    resume: object
    exit_code: int
    op_id: OperationId
    started_at: datetime
    finished_at: datetime
    error_kind: str | None
    error_type: str | None
    gates: object
    plan: dict | None
    reconciliation: tuple | None
    execution: tuple | None
    checks: tuple = ()
    preflight: object = None
    config_sha256: object = None


def _report(body, environment):
    """The fields of a CL-09 §9 report the classification reads, after its shape checks."""
    document = _decode_report(body)
    _check(document['record'] == 'operation-report')  # ``schema_version`` is 1 or 2 (_decode_report)
    command = document['command']
    _check(command in ('plan', 'promote', 'reconcile'))
    _check(document['environment'] == environment.value)
    exit_code = document['exit_code']
    _check(type(exit_code) is int and exit_code in _OUTCOMES and document['outcome'] == _OUTCOMES[exit_code])
    op_id = _parse(document['op_id'], OperationId.parse)
    _check(op_id.action is OperationAction.PROMOTE)
    configuration = document['configuration']
    _check(configuration is None or (type(configuration) is dict and configuration.get('environment')
                                     == environment.value))
    provenance = _object(document['provenance'], _PROVENANCE)
    arguments = _object(provenance['arguments'], _ARGUMENTS)
    _check(arguments['command'] == command and arguments['environment'] == environment.value
           and arguments['op_id'] == document['op_id'])
    started_at, finished_at = _instant(provenance['started_at']), _instant(provenance['finished_at'])
    _check(started_at <= finished_at)
    error = document['error']
    if error is not None:
        _object(error, _ERROR)
        _check(isinstance(error['kind'], str) and (error['type'] is None or isinstance(error['type'], str)))
    gates = document['gates']
    checks = ()
    if gates is not None:
        _object(gates, _GATES)
        _check(gates['passed'] is None or type(gates['passed']) is bool)
        checks = _checks(gates['checks'], environment)
        _check(gates['passed'] is _gates_passed(checks))  # KI-33 §6, check 2: CL-09 §6.2
        gates = gates['passed']
    else:
        gates = 'NOT_RUN'
    plan = None if document['plan'] is None else _plan_block(document['plan'], environment)
    reconciliation = (None if document['reconciliation'] is None
                      else _reconciliation_block(document['reconciliation']))
    execution = None if document['execution'] is None else _execution_block(document['execution'])
    blocks = (document['plan'], document['reconciliation'], document['execution'], document['gates'])
    _check(configuration is not None or all(block is None for block in blocks))
    if plan is not None:
        _check(plan['op_id'] == document['op_id'])
    if document['schema_version'] == 2:
        _verifier(document['verifier'], command, environment, document['op_id'], exit_code, error,
                  document['execution'])
    preflight = document['preflight']
    return _Report(command, arguments['mode'], arguments['operation'], arguments['release'], arguments['resume'],
                   exit_code, op_id, started_at, finished_at,
                   None if error is None else error['kind'], None if error is None else error['type'],
                   gates, plan, reconciliation, execution, checks,
                   preflight.get('result') if type(preflight) is dict else None, provenance['config_sha256'])


def _verifier(value, command, environment, op_id, exit_code, error, execution):
    """KI-33 §6, check 1, as amended, for the ``verifier`` section of a schema 2 report: the form of
    CL-09 §9.8 at 879b339f and its minimal coherence with the rest of the report.

    - ``null`` is the section of ``plan``, of ``reconcile`` and of any invocation that ended
      before the composition existed; ``plan`` and ``reconcile`` never call ``verify``. A
      ``promote`` calls ``compose`` before ``plan_promotion`` (§7.4) and resolves the release after
      it (§7.3), so one that ended 0, 1 or 3, or 2 with ``RELEASE``, ran after the composition and
      its section is an object (L857): null there is refused.
    - Each call is bound to the report: ``sequence`` 1, 2, 3… in order, and the environment and
      ``op_id`` of the report (§9.8).
    - ``REFUSED`` if and only if the report is the refusal of §9.9, item 6: exit 70 with
      ``DEFECT``, ``error.type`` ``VerifierEvidenceError``, ``execution`` null and the refused
      call last, ``DEFECT``.
    - ``NOT_PROVIDED`` is INDETERMINATE even when well formed (§9.9, item 7).

    What this does not cover: whether the evidence sustains each gate (C-6 (a) and (b)), that the
    images are those of the plan (C-3), the identity of the evidence (C-1, C-5) and how each call
    relates to the units of ``execution``. Those are the barrier of §9.9, item 5, which the
    composition applies before the use case receives the gates; repeating them here would bind
    the reader to the backend. That the evidence is true, and that the free text of ``detail``
    and of the base ``digest`` holds no secret, are the backend's (§9.8, declared limit). A null
    section in a promote that ended 2 before the composition (``CONFIGURATION``, ``PREFLIGHT``) or
    70 is read: a 70 may come before or after the composition (§8.5), and the exit alone does not
    say which. No value of this section reaches the health report."""
    refusal = error is not None and error['type'] == 'VerifierEvidenceError'
    if value is None:
        _check(not refusal)
        # CL-09 L857, §7.3 and §7.4 at 879b339f: a promote that ended 0, 1 or 3, or 2 with RELEASE, ran after
        # the composition.
        release = exit_code == 2 and error is not None and error['kind'] == 'RELEASE'
        _check(command != 'promote' or not (exit_code in (0, 1, 3) or release))
        return
    _check(command == 'promote')
    section = _object(value, _VERIFIER)
    channel = section['channel']
    _check(isinstance(channel, str) and channel in _CHANNELS)
    calls = _list(section['calls'])
    for sequence, item in enumerate(calls, start=1):
        _call(item, sequence, environment, op_id, channel)
    _check(channel != 'NOT_PROVIDED')
    _check((channel == 'REFUSED') is refusal)
    if refusal:
        _check(exit_code == 70 and error['kind'] == 'DEFECT' and execution is None
               and bool(calls) and calls[-1]['result'] == 'DEFECT')


def _call(value, sequence, environment, op_id, channel):
    """One call of CL-09 §9.8: its keys and values, the derivation of ``result`` from its gates, and
    ``evidence`` null unless the channel is ``PROVIDED``."""
    call = _object(value, _CALL)
    _check(type(call['sequence']) is int and call['sequence'] == sequence)
    _check(call['environment'] == environment.value and call['op_id'] == op_id)
    image = _object(call['image'], _IMAGE)
    _parse(image, lambda item: ImageCandidate(item['artifact'], item['digest'], BuildTag.parse(item['build_tag'])))
    result = call['result']
    _check(isinstance(result, str) and result in _CALL_RESULTS)
    gates = []
    for item in _list(call['gates']):
        gate = _object(item, _GATE)
        status = _enum(gate['status'], GateStatus)
        detail = gate['detail']
        # ``detail`` only in FAILED, the text the use case receives: non-blank after ``strip()``, as GateResult
        # requires it there (``lifecycle.model._text``).
        _check(isinstance(detail, str) and detail.strip() != '' if status is GateStatus.FAILED else detail is None)
        gates.append((_enum(gate['gate'], Gate), status))
    if result in ('PASSED', 'FAILED'):
        # Exactly one TRUST and one SCAN, in the order returned; FAILED if either is, else PASSED.
        _check(sorted(gate for gate, _ in gates) == [Gate.SCAN, Gate.TRUST])
        _check((result == 'FAILED') is any(status is GateStatus.FAILED for _, status in gates))
    else:
        _check(not gates)  # an exception, or a call the barrier refused, returns no gates
    if channel == 'PROVIDED':
        _evidence(call['evidence'], result)
    else:
        _check(call['evidence'] is None)


def _evidence(value, result):
    """The ``evidence`` of one call (CL-09 §9.8): ``cause`` not null exactly in INDETERMINATE; each
    tool read (``RUNNING_TOOL``, both versions) or not (``NOT_DETERMINED``, ``executed`` null, the
    known pin kept), and read and different from the pin only with ``TOOL_VERSION_DIFFERS``; the
    base read with a version, or ``NOT_DETERMINED`` without one, and its instants in §9.4 format."""
    _check(type(value) is dict)
    evidence = _object(value, _EVIDENCE if 'scan' in value else _EVIDENCE_BEFORE)
    if evidence.get('scan') is not None:
        scan = _object(evidence['scan'], _SCAN)
        for key, names in (('severities', _SCAN_SEVERITIES), ('classes', _SCAN_CLASSES)):
            counts = scan[key]
            _check(type(counts) is dict and counts.keys() == set(names)
                   and all(type(count) is int and count >= 0 for count in counts.values()))
        _check(type(scan['secrets']) is int and scan['secrets'] >= 0)
    cause = evidence['cause']
    if result == 'INDETERMINATE':
        _check(isinstance(cause, str) and cause in _CAUSES)
    else:
        _check(cause is None)
    for name in ('cosign', 'trivy'):
        tool = _object(evidence[name], _TOOL)
        pinned, executed = tool['pinned'], tool['executed']
        _check(all(text is None or (isinstance(text, str) and _VERSION.fullmatch(text) is not None)
                   for text in (pinned, executed)))
        _check(isinstance(tool['source'], str) and tool['source'] in _SOURCES)
        if tool['source'] == 'NOT_DETERMINED':
            _check(executed is None)
        else:
            _check(executed is not None and pinned is not None)
            _check(executed == pinned or cause == 'TOOL_VERSION_DIFFERS')
    database = _object(evidence['vulnerability_db'], _DATABASE)
    version = database['version']
    _check(version is None or (isinstance(version, str) and _VERSION.fullmatch(version) is not None))
    _check(isinstance(database['source'], str) and database['source'] in _SOURCES)
    _check((database['source'] == 'RUNNING_TOOL') is (version is not None))
    for moment in (database['updated_at'], database['downloaded_at']):
        if moment is not None:
            _instant(moment)
    _check(database['digest'] is None or (isinstance(database['digest'], str) and database['digest'] != ''))


def _checks(value, environment):
    """KI-33 §6, check 1, for the ``checks`` of one gates block: each with the four keys of CL-09 §9.2,
    a non-empty name and a known result, no check twice and, in DEV, the three of CL-09 §6.1."""
    found = []
    for item in _list(value):
        check = _object(item, _CHECK)
        _check(isinstance(check['check'], str) and check['check'] != '' and isinstance(check['detail'], str)
               and isinstance(check['permission'], str))
        _check(isinstance(check['result'], str) and check['result'] in _CHECK_RESULTS)
        found.append((check['check'], check['result']))
    names = [name for name, _ in found]
    _check(len(set(names)) == len(names))
    if environment is Environment.DEV:
        _check(set(DEV_CHECKS) <= set(names))
    return tuple(found)


def _gates_passed(checks):
    """CL-09 §6.2: no check gives null; any FAILED gives false; else any NOT_CONCLUDED gives null."""
    results = {result for _, result in checks}
    if not results:
        return None
    if 'FAILED' in results:
        return False
    return None if 'NOT_CONCLUDED' in results else True


def _plan_block(value, environment):
    block = _object(value, _PLAN)
    _check(block['environment'] == environment.value)
    decisions = []
    for item in _list(block['decisions']):
        decision = _object(item, _DECISION)
        _check(decision['environment'] == environment.value)
        reasons = tuple(_enum(reason, BlockReason) for reason in _list(decision['reasons']))
        decisions.append((_ref(decision['release']), _enum(decision['status'], Eligibility), reasons))
    winner = None
    if block['release'] is not None:
        winner = _ref(_object(block['release'], _RELEASE)['ref'])
    units = []
    for item in _list(block['units']):
        entry = _object(item, {'decision', 'unit'})
        decision = _object(entry['decision'], _DECISION)
        _check(decision['environment'] == environment.value)
        units.append((_parse(entry['unit'], UnitId.parse),
                      tuple(_enum(reason, BlockReason) for reason in _list(decision['reasons']))))
    status = _enum(block['status'], PlanStatus)
    _check((status is PlanStatus.EXECUTABLE) == (winner is not None))
    _check(type(block['resume']) is bool)
    return {'status': status, 'now': _instant(block['now']), 'decisions': tuple(decisions), 'winner': winner,
            'units': tuple(units), 'op_id': block['op_id'], 'requested': block['requested'],
            'resume': block['resume']}


def _reconciliation_block(value):
    """(mode, operation, groups, wrote): ``wrote`` says whether a unit lists a repaired or an
    unconfirmed write, rule 2 of CL-09 §8.4."""
    block = _object(value, _RECONCILIATION)
    groups = []
    wrote = False
    for item in _list(block['operations']):
        operation = _object(item, _OPERATION)
        op_id = None if operation['op_id'] is None else _parse(operation['op_id'], OperationId.parse)
        units = []
        for unit in _list(operation['units']):
            unit = _object(unit, _RECONCILED)
            writes = _list(unit['repaired']) + _list(unit['unconfirmed'])
            _check(all(isinstance(write, str) for write in writes))
            wrote = wrote or bool(writes)
            units.append((_parse(unit['unit'], UnitId.parse), _enum(unit['classification'], ReconcileClass)))
        groups.append((op_id, tuple(units)))
    return block['mode'], block['operation'], tuple(groups), wrote


def _execution_block(value):
    block = _object(value, _EXECUTION)
    attempt = _enum(block['attempt'], Attempt)
    units = tuple((_parse(_object(unit, _EXECUTED)['unit'], UnitId.parse), _enum(unit['outcome'], UnitOutcome))
                  for unit in _list(block['units']))
    cause = None if block['cause'] is None else _enum(block['cause'], EndCause)
    return attempt, units, cause


def _plan_exit(plan, gates):
    """CL-09 §8.2, ``plan`` column. The checks run only after an EXECUTABLE plan (CL-09 §6.2), so a
    plan of another status that carries them has no exit code (KI-33 §6, check 2)."""
    if plan['status'] is PlanStatus.EXECUTABLE:
        return {True: 0, False: 1, None: 3}.get(gates)
    if gates != 'NOT_RUN':
        return None
    return 0 if plan['status'] is PlanStatus.NOTHING_TO_DO else 1


def _execution_exit(attempt, cause, outcomes):
    """CL-09 §8.3, the whole table: (Attempt, EndCause or None, unit outcomes) to the exit code."""
    if attempt is Attempt.CONCLUDED and cause is None:
        if outcomes <= {UnitOutcome.PROMOTED}:
            return 0
        return 3 if outcomes & {UnitOutcome.UNRESOLVED, UnitOutcome.NOT_STARTED} else 1
    if attempt is Attempt.ENDED and cause is not None:
        return 3
    return 70


def _write_exit(report):
    """KI-33 §6, check 2, for a promote or repair that ran the checks, whatever their ``passed``: the
    exit code, its ``outcome`` (bound in ``_report``) and the ``error`` are what CL-09 gives to that
    ``passed`` and to the rest of the report. A report without checks is outside SL-05."""
    if report.gates == 'NOT_RUN':
        return True
    if report.command == 'reconcile':
        if report.gates is True:
            return _repaired_exit(report)
        # CL-09 §6.2: the CLI refuses the repair before reconcile_operation, 1 with false, 3 with null.
        return report.error_kind == 'GATES' and report.exit_code == (1 if report.gates is False else 3)
    if report.plan is None or report.plan['status'] is not PlanStatus.EXECUTABLE:
        return False  # the promote runs the checks only after an EXECUTABLE plan (CL-09 §6.2)
    if report.exit_code != 70 and report.error_kind is not None:
        return False  # CL-09 §7.4, §9.2: after the checks, only the exception of §8.5 fills ``error``
    attempt, units, cause = report.execution if report.execution is not None else (None, (), None)
    if report.gates is None:
        # CL-09 §8.3 with gates null: ENDED(INVALID_CONTEXT) before any port, exit 3 (N2).
        return report.exit_code == 3 and attempt is Attempt.ENDED and cause is EndCause.INVALID_CONTEXT
    outcomes = {outcome for _, outcome in units}
    if report.gates is True:
        return _passed_exit(report, attempt, cause, outcomes)
    if outcomes & _EXECUTED_OUTCOMES or cause is EndCause.INVALID_CONTEXT:
        return False  # with false no unit runs, and INVALID_CONTEXT comes only with null
    if report.exit_code == 70:
        return report.error_kind == 'DEFECT'  # CL-09 §8.5: another exception, with the blocks computed
    if report.execution is None:
        return False
    return report.exit_code == _execution_exit(attempt, cause, outcomes)


def _passed_exit(report, attempt, cause, outcomes):
    """Check 2 for a promote with ``passed`` true: the units run, so any row of the CL-09 §8.3 table
    may hold, and another exception gives 70 with DEFECT (§8.5). INVALID_CONTEXT comes only with null."""
    if cause is EndCause.INVALID_CONTEXT:
        return False
    if report.exit_code == 70 or report.execution is None:
        return report.exit_code == 70 and report.error_kind == 'DEFECT'
    return _execution_exit(attempt, cause, outcomes) == report.exit_code


def _repaired_exit(report):
    """Check 2 for a repair with ``passed`` true, which ran reconcile_operation: another exception
    gives 70 with DEFECT (CL-09 §8.5), a ValueError out of the use case 3 with RECONCILE (§7.4), and
    a reconciliation the code of §8.4, rule 2 first, then rules 1, 3 and 4, with no ``error``."""
    if report.exit_code == 70 or report.reconciliation is None:
        return (report.exit_code, report.error_kind) in ((70, 'DEFECT'), (3, 'RECONCILE'))
    mode, operation, groups, wrote = report.reconciliation
    return (report.error_kind is None and mode == 'repair' and operation == report.operation
            and report.exit_code == (3 if wrote else _inspect_exit(groups)))


def _inspect_exit(groups):
    """CL-09 §8.4 in inspect mode: rule 1, then rule 3, then rule 4."""
    classes = {cls for _, units in groups for _, cls in units}
    if classes & _INSPECT_THREE:
        return 3
    return 1 if ReconcileClass.FAILED in classes else 0


def _not_concluded(report):
    """The class of a plan or inspect report whose use case gave no result (§4.2)."""
    if report.exit_code == 2:
        return ReadClass.UNAVAILABLE if report.error_kind == 'PREFLIGHT' else ReadClass.INDETERMINATE
    if report.exit_code == 3 and report.error_kind == 'PLAN' and report.error_type in _ERROR_CLASSES:
        return ReadClass(_ERROR_CLASSES[report.error_type])
    return ReadClass.INDETERMINATE


def _utc(moment):
    return moment.astimezone(timezone.utc)


def _disclosed(value):
    """A text as the report may carry it (§11.1): itself, or, if it has a shape of
    ``credential_shape``, its SHA-256 in place of the value. Any other value is unchanged."""
    if credential_shape(value):
        return 'withheld:sha256:' + hashlib.sha256(value.encode('utf-8')).hexdigest()
    return value


class _Classifier:
    def __init__(self, contract, observation):
        self.contract = contract
        self.obs = observation
        self.env = observation.environment
        self.findings = []
        self.known = []
        self.catalog = []
        self.plan_status = None
        self.gates = 'NOT_RUN'
        self.coherent = observation.coherent
        self.winner = None
        self.plan_now = None

    # -- findings -----------------------------------------------------------------------
    def add(self, signal, outcome, subject, detail=(), severity=None, deadline=None):
        """Every finding enters here, its subject and text details through ``_disclosed``."""
        spec = self.contract.signal(signal)
        self.findings.append(Finding(signal, outcome, _disclosed(subject), severity or spec.severity,
                                     deadline or spec.ack_deadline,
                                     tuple((key, _disclosed(value)) for key, value in detail)))

    def failed(self, reading, status, conflict='SH-03'):
        """A reading that did not conclude: SH-04, or the integrity signal for CONFLICT."""
        if status is ReadClass.CONFLICT:
            self.add(conflict, Outcome.FAILURE, reading, (('reading', status.value),))
        else:
            self.add('SH-04', Outcome.INCONCLUSIVE, reading, (('reading', status.value),))

    def composite(self, signal, subject, detail=(), like=None):
        """§6: FAILURE under coherent observation, INCONCLUSIVE until confirmation otherwise."""
        if self.coherent:
            spec = self.contract.signal(like or signal)
            self.add(signal, Outcome.FAILURE, subject, detail, spec.severity, spec.ack_deadline)
        else:
            self.add(signal, Outcome.INCONCLUSIVE, subject, tuple(detail) + (('observation', 'not-coherent'),),
                     self.contract.signal('SH-04').severity, Deadline.COHERENT_CONFIRMATION)

    def remember(self, reason, subject):
        """SL-03: a decision, visible with its owner and motive, never an alert by date (R-5)."""
        state = self.contract.known_state(reason)
        self.known.append(KnownFinding(reason, _disclosed(subject), state.owner, state.motive))
        self.add('SL-03', Outcome.KNOWN, subject, (('reason', reason.value),))

    # -- readings -----------------------------------------------------------------------
    def report(self, read):
        """(report, None) or (None, class) for one CLI report reading."""
        if read.status is not ReadClass.CONCLUDED:
            return None, read.status
        try:
            return _report(read.value, self.env), None
        except _Malformed:
            return None, ReadClass.INDETERMINATE

    def invocation(self, invocation):
        """(report, None) or (None, class) for one CLI invocation: its report, bound to the invocation and
        to this destination (KI-33 §6, checks 3 to 5)."""
        report, status = self.report(invocation.report)
        if report is not None and not (
                report.config_sha256 == self.obs.config_sha256
                and report.op_id == invocation.op_id and report.exit_code == invocation.exit_code
                and (report.gates == 'NOT_RUN' or report.preflight == 'MATCH')):
            report, status = None, ReadClass.INDETERMINATE
        return report, status

    def gate_findings(self, label, report, step):
        """SL-05 (KI-33 §6) from the gates of one report that passed checks 1 to 5: one FAILURE per
        FAILED check, the check as subject, if no consumed write comes after the report (check 6). A
        NOT_CONCLUDED check is listed as a reading that did not conclude; it never fails by itself."""
        if report.gates == 'NOT_RUN':
            return
        if any(write.step > step for write in self.obs.writes.values()):
            self.add('SH-04', Outcome.INCONCLUSIVE, f'{label}:gates',
                     (('reading', ReadClass.INDETERMINATE.value), ('gates', 'superseded')))
            return
        for check, result in report.checks:
            if result == 'FAILED':
                self.add('SL-05', Outcome.FAILURE, check, (('report', label),))
            elif result == 'NOT_CONCLUDED':
                self.failed(f'{label}:gates:{check}', ReadClass.INDETERMINATE)
        if report.gates is None and all(result != 'NOT_CONCLUDED' for _, result in report.checks):
            self.failed(f'{label}:gates', ReadClass.INDETERMINATE)

    def inside(self, report):
        return self.obs.started_at <= report.started_at and report.finished_at <= self.obs.finished_at

    def run(self):
        writes = self.writes()
        if self.coherent and any(item is None or (item.started_at <= self.obs.finished_at
                                                  and self.obs.started_at <= item.finished_at)
                                 for item in writes):
            self.coherent = False
        self.plan()
        self.inspect()
        if self.obs.catalog is None:
            self.not_available()
        else:
            self.catalog_reading(self.obs.catalog)
            self.eligible_age(self.obs.catalog)
        self.actions(self.obs.actions)
        self.fixed()
        return self.result()

    def writes(self):
        found = []
        for op_id in sorted(self.obs.writes, key=str):
            invocation = self.obs.writes[op_id]
            report, status = self.invocation(invocation)
            if report is not None and (report.op_id != op_id or not (
                    report.command == 'promote' or (report.command == 'reconcile' and report.mode == 'repair'))):
                report, status = None, ReadClass.INDETERMINATE
            if report is not None and not _write_exit(report):
                report, status = None, ReadClass.INDETERMINATE
            if report is None:
                self.failed(f'write-report:{op_id}', status)
                found.append(None)
                continue
            found.append(report)
            if report.exit_code in (3, 70):
                self.add('SA-01', Outcome.FAILURE, str(op_id), (('exit_code', report.exit_code),))
            if report.command == 'promote' and report.execution is not None:
                for unit, outcome in report.execution[1]:
                    if outcome in (UnitOutcome.REFUSED, UnitOutcome.FAILED):
                        self.add('SL-04', Outcome.FAILURE, f'{op_id}/{unit}', (('outcome', outcome.value),))
            self.gate_findings(f'write-report:{op_id}', report, invocation.step)
        return found

    def plan(self):
        report, status = self.invocation(self.obs.plan)
        # The health plan is the default plan: no --release and no --resume (CL-09 §7.1, §7.3).
        if report is not None and (report.command != 'plan' or report.release is not None
                                   or report.resume is not False or not self.inside(report)):
            report, status = None, ReadClass.INDETERMINATE
        if report is not None and report.plan is not None and (report.plan['requested'] is not None
                                                               or report.plan['resume'] is not False):
            report, status = None, ReadClass.INDETERMINATE
        if report is not None and report.plan is None:
            report, status = None, _not_concluded(report)
        if report is not None and _plan_exit(report.plan, report.gates) != report.exit_code:
            report, status = None, ReadClass.INDETERMINATE
        if report is not None and report.gates != 'NOT_RUN' and report.error_kind is not None:
            report, status = None, ReadClass.INDETERMINATE  # check 2: a plan with checks has no ``error`` (CL-09 §7.4)
        if report is None:
            self.failed('plan', status)
            return
        plan = report.plan
        self.plan_status = plan['status'].value
        self.plan_now = plan['now']
        if plan['status'] is PlanStatus.EXECUTABLE:
            self.gates = {True: 'PASSED', False: 'FAILED', None: 'NOT_CONCLUDED'}[report.gates]
            self.gate_findings('plan', report, self.obs.plan.step)
            self.winner = plan['winner']
            for unit, reasons in plan['units']:
                for reason in KNOWN_REASONS:
                    if reason in reasons:
                        self.remember(reason, str(unit))
        elif plan['status'] is PlanStatus.BLOCKED:
            newest = {}
            for ref, _, reasons in plan['decisions']:
                kept = newest.get(ref.producer)
                if kept is None or kept[0].release_id.build < ref.release_id.build:
                    newest[ref.producer] = (ref, reasons)
            for ref, reasons in sorted(newest.values(), key=lambda item: str(item[0])):
                for reason in FACT_REASONS:
                    if reason not in reasons:
                        continue
                    subject = f'{ref}:{reason.value}'
                    if reason is BlockReason.STABLE_DIVERGED:
                        self.composite('SL-02', subject, (('reason', reason.value),), like='SC-01')
                    else:
                        self.add('SL-02', Outcome.FAILURE, subject, (('reason', reason.value),))
                for reason in KNOWN_REASONS:
                    if reason in reasons:
                        self.remember(reason, str(ref))
        elif plan['status'] is PlanStatus.AMBIGUOUS:
            self.add('SL-02', Outcome.FAILURE, 'AMBIGUOUS', (('status', 'AMBIGUOUS'),))
        elif plan['status'] is PlanStatus.DISABLED:
            self.remember(BlockReason.POLICY_DISABLED, self.env.value)

    def inspect(self):
        report, status = self.report(self.obs.inspect)
        if report is not None and (report.command != 'reconcile' or report.mode != 'inspect'
                                   or report.operation is not None or not self.inside(report)):
            report, status = None, ReadClass.INDETERMINATE
        if report is not None and report.reconciliation is None:
            report, status = None, _not_concluded(report)
        if report is not None:
            mode, operation, groups, _ = report.reconciliation
            if mode != 'inspect' or operation is not None or _inspect_exit(groups) != report.exit_code:
                report, status = None, ReadClass.INDETERMINATE
        if report is None:
            self.failed('inspect', status)
            return
        for op_id, units in report.reconciliation[2]:
            for unit, cls in units:
                subject = str(unit) if op_id is None else f'{op_id}/{unit}'
                detail = (('class', cls.value),)
                if cls in OPEN_CLASSES:
                    self.held(op_id, subject, detail, report.started_at)
                elif cls is ReconcileClass.V1_HOLD:
                    self.add('SH-02', Outcome.FAILURE, subject, detail)
                elif cls is ReconcileClass.CONFLICT:
                    self.composite('SH-03', subject, detail)
                elif cls is ReconcileClass.INDETERMINATE:
                    self.failed(f'inspect:{subject}', ReadClass.INDETERMINATE)

    def held(self, op_id, subject, detail, inspect_started):
        """SH-01 with the run status read before the inspect (§6)."""
        read = None if op_id is None else self.obs.actions.run_status.get(op_id)
        if read is None:
            self.add('SH-01', Outcome.FAILURE, subject, detail + (('run', 'not-read'),))
            return
        run = read.value if read.status is ReadClass.CONCLUDED else None
        if not isinstance(run, RunStatus) or run.op_id != op_id or run.status is None:
            self.failed(f'run-status:{op_id}', ReadClass.INDETERMINATE if read.status is ReadClass.CONCLUDED
                        else read.status)
            self.add('SH-01', Outcome.FAILURE, subject, detail + (('run', 'not-concluded'),))
        elif run.status == 'in_progress':
            self.add('SH-01', Outcome.IN_PROGRESS, subject, detail + (('run', run.status),))
        elif run.read_at <= inspect_started:
            self.add('SH-01', Outcome.FAILURE, subject, detail + (('run', run.status),))
        else:
            self.add('SH-01', Outcome.INCONCLUSIVE, subject, detail + (('run', run.status),
                                                                         ('order', 'run-read-after-inspect')),
                     self.contract.signal('SH-04').severity, self.contract.signal('SH-04').ack_deadline)

    def catalog_reading(self, catalog):
        histories = {}
        counts = {}
        for unit in catalog.units:
            read = catalog.histories.get(unit)
            if read is None:
                histories[unit] = ReadClass.INDETERMINATE
                self.failed(f'receipts:{unit}', ReadClass.INDETERMINATE)
                continue
            value = read.value
            if read.status is ReadClass.CONCLUDED and not (
                    isinstance(value, tuple) and all(isinstance(item, TerminalReceipt) and item.unit == unit
                                                     and item.environment is self.env for item in value)):
                read = Read.indeterminate()
            histories[unit] = read.value if read.status is ReadClass.CONCLUDED else read.status
            if read.status is not ReadClass.CONCLUDED:
                self.failed(f'receipts:{unit}', read.status)
        for unit in catalog.units:
            for artifact in unit.unit.members:
                cls = self.artifact(catalog, unit, artifact, histories[unit])
                self.catalog.append((artifact, cls))
                counts[cls] = counts.get(cls, 0) + 1
        self.add('SC-04', Outcome.VISIBLE, self.env.value, tuple(sorted(counts.items())))

    def artifact(self, catalog, unit, artifact, history):
        """The signals and the class of one artifact (§5.2, §6, SC-04).

        Each signal reads only what it compares, so a reading that did not conclude never hides
        a signal that does not depend on it: SC-03 reads the stable alone; SC-01 the state and
        the stable; SH-05 the state and the unit's receipts; SC-02 the state with the stable or
        with the receipts, either of which contradicts an absent state. Every reading that did
        not conclude is listed, and none becomes a failure by itself. The class follows §6: a
        failure prevails over an incomplete reading, which prevails over HELD, ABSENT_EXPECTED
        and COHERENT; those three need every reading of the artifact concluded.
        """
        state_read, stable_read = catalog.states.get(artifact), catalog.stable.get(artifact)
        failures, incomplete = [], []
        missing = [name for name, read in (('state', state_read), ('stable', stable_read)) if read is None]
        if missing:
            self.add('SC-04', Outcome.INCONCLUSIVE, artifact, (('reading', 'missing'), ('missing', '+'.join(missing))))
            incomplete.append('MISSING')
        if state_read is not None and state_read.status is ReadClass.CONCLUDED and not (
                state_read.value is None or (isinstance(state_read.value, ArtifactState)
                                             and state_read.value.environment is self.env
                                             and state_read.value.artifact == artifact)):
            state_read = Read.indeterminate()
        if stable_read is not None and stable_read.status is ReadClass.CONCLUDED and not (
                isinstance(stable_read.value, StableObservation) and stable_read.value.environment is self.env
                and stable_read.value.artifact == artifact):
            stable_read = Read.indeterminate()
        state_known = state_read is not None and state_read.status is ReadClass.CONCLUDED
        stable_known = stable_read is not None and stable_read.status is ReadClass.CONCLUDED
        if state_read is not None and not state_known:
            self.failed(f'state:{artifact}', state_read.status)
            (failures if state_read.status is ReadClass.CONFLICT else incomplete).append(state_read.status.value)
        if stable_read is not None and not stable_known:
            self.failed(f'stable:{artifact}', stable_read.status, conflict='SC-03')
            if stable_read.status is ReadClass.CONFLICT:
                failures.append('ARCHIVED')
            else:
                incomplete.append(stable_read.status.value)
        if isinstance(history, ReadClass):
            incomplete.append(history.value)
            promoted = None
        else:
            promoted = [receipt for receipt in history if receipt.status is TerminalStatus.PROMOTED]
        state = state_read.value if state_known else None
        stable = stable_read.value.digest if stable_known else None
        healthy = None
        if state_known and state is None:
            if (stable_known and stable is not None) or promoted:
                self.composite('SC-02', artifact, (
                    ('stable', stable is not None if stable_known else 'MISSING' if stable_read is None
                     else stable_read.status.value),
                    ('promoted_receipt', bool(promoted) if promoted is not None else history.value)))
                failures.append('ABSENT_CONTRADICTORY')
            healthy = 'ABSENT_EXPECTED'
        elif state_known and state.held:
            healthy = 'HELD'
        elif state_known:
            if stable_known and state.digest != stable:
                self.composite('SC-01', artifact)
                failures.append('DIVERGED')
            if promoted:
                try:
                    behind = state.current is None or any(state.current.precedes(item.release) for item in promoted)
                except ProducerOrderUndefined:
                    self.failed(f'order:{artifact}', ReadClass.INDETERMINATE)
                    incomplete.append('INDETERMINATE')
                    behind = False
                if behind:
                    newest = max(promoted, key=lambda item: item.release.release_id.build)
                    self.composite('SH-05', artifact, (('receipt_release', str(newest.release.release_id)),
                                                       ('state_release', None if state.current is None
                                                        else str(state.current.release_id))))
                    failures.append('REGRESSION')
            healthy = 'COHERENT'
        return (failures or incomplete or [healthy])[0]

    def eligible_age(self, catalog):
        """SL-01 (D-KI33-7 (b)): the age since the end of the soak, visible, never an alert (§8)."""
        if self.winner is None:
            return
        approval, policy = catalog.approval, catalog.policy
        for name, read, kind in (('approval', approval, Approval), ('policy', policy, PromotionPolicy)):
            if read is None:
                self.failed(name, ReadClass.INDETERMINATE)
                return
            if read.status is not ReadClass.CONCLUDED:
                self.failed(name, read.status)
                return
            if not isinstance(read.value, kind) or read.value.environment is not self.env:
                self.failed(name, ReadClass.INDETERMINATE)
                return
        if approval.value.release != self.winner or not policy.value.enabled:
            self.failed('approval', ReadClass.INDETERMINATE)
            return
        soak_end = approval.value.approved_at + policy.value.soak
        age = self.plan_now - soak_end
        if age < timedelta(0):
            self.failed('approval', ReadClass.INDETERMINATE)
            return
        self.add('SL-01', Outcome.VISIBLE, str(self.winner),
                 (('age_seconds', age // timedelta(seconds=1)), ('soak_end', _text_instant(soak_end))))

    def not_available(self):
        """D-KI33-5 (c): the catalog is not read, so these signals are [ND]."""
        for signal in ('SH-05', 'SC-01', 'SC-02', 'SC-03', 'SC-04'):
            self.add(signal, Outcome.NOT_AVAILABLE, self.env.value, (('catalog', 'not-read'),))
        if self.winner is not None:
            self.add('SL-01', Outcome.NOT_AVAILABLE, str(self.winner), (('catalog', 'not-read'),))

    def actions(self, actions):
        runs = listing_read(actions.runs)
        if runs.status is not ReadClass.CONCLUDED or not all(isinstance(item, WorkflowRun) for item in runs.value):
            self.failed('actions:runs', runs.status if runs.status is not ReadClass.CONCLUDED
                        else ReadClass.INDETERMINATE)
        else:
            for run in sorted(runs.value, key=lambda item: str(item.op_id)):
                if run.conclusion in STOPPED_CONCLUSIONS:
                    self.add('SA-05', Outcome.FAILURE, str(run.op_id), (('conclusion', run.conclusion),))
                if run.status is None:
                    self.failed(f'actions:run:{run.op_id}', ReadClass.INDETERMINATE)
                elif run.status == 'completed':
                    self.report_artifact(actions, run.op_id)
        workflows = listing_read(actions.workflows)
        if workflows.status is not ReadClass.CONCLUDED or not all(isinstance(item, WorkflowState)
                                                                  for item in workflows.value):
            self.failed('actions:workflows', workflows.status if workflows.status is not ReadClass.CONCLUDED
                        else ReadClass.INDETERMINATE)
            return
        for workflow in sorted(workflows.value, key=lambda item: item.path):
            if workflow.state in DISABLED_STATES:
                self.add('SA-04', Outcome.FAILURE, workflow.path, (('state', workflow.state),))
            elif workflow.state not in WORKFLOW_STATES:
                self.failed(f'actions:workflow:{workflow.path}', ReadClass.INDETERMINATE)

    def report_artifact(self, actions, op_id):
        """SA-02: a completed run whose report is not in the complete listing of its artifacts."""
        listing = actions.artifacts.get(op_id)
        read = Read.indeterminate() if listing is None else listing_read(listing)
        if read.status is ReadClass.CONCLUDED and not all(isinstance(item, ArtifactEntry) for item in read.value):
            read = Read.indeterminate()
        if read.status is not ReadClass.CONCLUDED:
            self.failed(f'actions:artifacts:{op_id}', read.status)
            return
        entries = [item for item in read.value if item.name == actions.report_artifact]
        if not entries:
            self.add('SA-02', Outcome.FAILURE, str(op_id), (('report', 'absent'),))
        elif all(item.expired for item in entries):
            self.add('SD-03', Outcome.NOT_APPLICABLE, str(op_id), (('report', 'expired'),))

    def fixed(self):
        self.add('SA-03', Outcome.NOT_APPLICABLE, self.env.value, (('schedule', 'none'),))
        self.add('SM-01', Outcome.EXTERNAL, self.env.value, (('observer', 'owner-review'),))
        for signal in ('SD-01', 'SD-02', 'SD-03'):
            self.add(signal, Outcome.NOT_APPLICABLE, self.env.value, (('input', 'not-adopted'),))

    def result(self):
        outcomes = {finding.outcome for finding in self.findings}
        if Outcome.FAILURE in outcomes:
            result = Result.FAILURE
        elif Outcome.INCONCLUSIVE in outcomes:
            result = Result.INCONCLUSIVE
        else:
            result = Result.HEALTHY
        day = _utc(self.obs.started_at).date()
        events = []
        seen = set()
        for finding in self.findings:
            if finding.outcome not in (Outcome.FAILURE, Outcome.INCONCLUSIVE):
                continue
            if finding.severity in (Severity.INFORMATIONAL, Severity.PENDING):
                continue
            ident = event_id(finding.signal, finding.subject, day, self.env)
            if ident in seen:
                continue
            seen.add(ident)
            spec = self.contract.signal(finding.signal)
            events.append(Event(ident, finding.signal, finding.outcome, finding.severity, finding.subject,
                                spec.owner, spec.destination, finding.deadline, self.env, day))
        return HealthReport(self.contract.sha256, self.env, self.obs.started_at, self.obs.finished_at,
                            self.obs.coherent, self.coherent, self.obs.catalog is not None, result,
                            self.plan_status, self.gates, tuple(self.catalog), tuple(self.findings),
                            tuple(events), tuple(self.known))


def _text_instant(moment):
    return _utc(moment).strftime('%Y-%m-%dT%H:%M:%S.%fZ')


def _document(report):
    def finding(item):
        return {'signal': item.signal, 'outcome': item.outcome.value, 'subject': item.subject,
                'severity': item.severity.value, 'deadline': item.deadline.value, 'detail': dict(item.detail)}

    def event(item):
        destination = None if item.destination is None else {'kind': item.destination.kind,
                                                             'repository': item.destination.repository}
        return {'event_id': item.event_id, 'signal': item.signal, 'outcome': item.outcome.value,
                'severity': item.severity.value, 'subject': item.subject, 'owner': item.owner,
                'destination': destination, 'deadline': item.deadline.value,
                'environment': None if item.environment is None else item.environment.value,
                'date': None if item.date is None else item.date.isoformat()}

    return {
        'record': 'health-report', 'schema_version': 1,
        'contract_sha256': report.contract_sha256, 'environment': report.environment.value,
        'reading': {'started_at': _text_instant(report.started_at), 'finished_at': _text_instant(report.finished_at),
                    'coherent_claimed': report.coherent_claimed, 'coherent': report.coherent,
                    'catalog_read': report.catalog_read},
        'result': report.result.value,
        'plan': {'status': report.plan_status, 'gates': report.gates},
        'catalog': [{'artifact': artifact, 'class': cls} for artifact, cls in report.catalog],
        'findings': [finding(item) for item in report.findings],
        'events': [event(item) for item in report.events],
        'known': [{'reason': item.reason.value, 'subject': item.subject, 'owner': item.owner,
                   'motive': item.motive} for item in report.known],
    }
