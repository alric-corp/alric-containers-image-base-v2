"""Health contract of the Factory V2 and its validation at load (KI-34 slice 1, OS-1).

The specification is docs/engineering/saude-operacional-ki-33.md at 1e018a93 (KI-33):
the contract shape is its §11.1, the signals its §5.2 table and the load rule its R-1
(§4.3). SL-05, the failed destination gate, is the row of the accepted amendment at
86fe0cf4 (§5.2 and §6): it reads the ``gates`` block of the plan and of a write report,
and it is a failure, never a known state, so ``known[]`` takes only the decision reasons
of SL-03. The owner's decisions for this slice (#49) are D-KI33-1 (b), the owner holds every
role; D-KI33-2 (a), a GitHub Issue of the V2 repository is the destination, with the ACK
read back as a label (delivery, read-back and ACK are OS-3, not here); D-KI33-3 (c), no
time threshold; and D-KI33-4 (a), the §5.1 severity scale.

``load_contract`` takes the contract bytes and returns a ``HealthContract`` or raises
``ContractRefused``, which carries every problem found and one SM-02 event. The event id
binds the contract SHA-256 and no date, so one contract version yields one refusal however
many readings try it (R-1). A refused contract yields no ``HealthContract``, and the
classification takes nothing else, so no reading can run on it.

Pure: no I/O, no clock, no environment.
"""
from dataclasses import dataclass
from datetime import date
from enum import StrEnum
import hashlib
import json
import re

from distroless_factory.adapters.json_records import (
    _dump, _reject_constant, _unique_object, _validate_strings,
)
from distroless_factory.lifecycle.model import BlockReason, Environment


class Severity(StrEnum):
    """The §5.1 scale (D-KI33-4 (a)); ``PENDING`` is the table's open ⟨D-KI33-4⟩."""

    CRITICAL = 'critical'            # stop writes to the destination
    HIGH = 'high'                    # before the next window
    MEDIUM = 'medium'                # in the review cycle
    INFORMATIONAL = 'informational'  # visible only, never an alert
    PENDING = 'pending'              # allowed only for an input signal whose input is not adopted


class Deadline(StrEnum):
    """When the alert must be acknowledged: the §5.2 "Prazo" column, as closed values.

    ``REVIEW_CYCLE`` is the §5.1 deadline of a ``medium`` signal whose table deadline is the
    open ⟨D-KI33-3⟩, which D-KI33-3 (c) leaves without hours. ``NO_TIME_THRESHOLD`` is the
    deadline of the time signals under D-KI33-3 (c): visible, never an alert. The classifier
    alone uses ``COHERENT_CONFIRMATION`` for a composite signal read outside the
    serialization (§6); a contract never declares it.
    """

    IMMEDIATE = 'immediate'
    BEFORE_NEXT_WRITE = 'before-next-write'
    BEFORE_NEXT_WINDOW = 'before-next-window'
    BEFORE_NEXT_SCHEDULE = 'before-next-schedule'
    BEFORE_NEXT_READING = 'before-next-reading'
    EACH_READING = 'each-reading'
    REVIEW_CYCLE = 'review-cycle'
    NONE_BY_DATE = 'none-by-date'
    INPUT_DEFINED = 'input-defined'
    NO_TIME_THRESHOLD = 'no-time-threshold'
    COHERENT_CONFIRMATION = 'coherent-confirmation'


class Source(StrEnum):
    """Where each signal is read (§5.2 "Origem", §9)."""

    WRITE_REPORT = 'cli-report:write'        # promote or repair report (A-5)
    GATES = 'cli-report:gates'               # gates block of the plan (A-4) and of a promote or repair (A-5)
    PLAN_REPORT = 'cli-report:plan'          # plan report (A-4)
    INSPECT_REPORT = 'cli-report:inspect'    # reconcile --mode inspect by hold discovery (A-4)
    CATALOG = 'ports:catalog'                # state, stable and receipts of every artifact (A-1 to A-3)
    ACTIONS_RUNS = 'actions:runs'            # runs of the write workflows (A-6, A-7)
    ACTIONS_ARTIFACTS = 'actions:artifacts'  # artifacts of one run (A-8)
    ACTIONS_WORKFLOWS = 'actions:workflows'  # workflow states (A-9)
    ANY_READING = 'any-reading'              # SH-04: any reading of §4.2
    READING_LOG = 'health:reading-log'       # SM-01: outside the job (D-KI33-8)
    CONTRACT = 'health:contract'             # SM-02: this load
    INPUT_KI17 = 'input:KI-17'
    INPUT_KI18 = 'input:KI-18'
    INPUT_KI41 = 'input:KI-41'


class Outcome(StrEnum):
    """What one signal says in one reading. Only FAILURE and INCONCLUSIVE are alerts."""

    FAILURE = 'FAILURE'
    INCONCLUSIVE = 'INCONCLUSIVE'
    KNOWN = 'KNOWN'                  # a decision with owner and reason (R-5)
    VISIBLE = 'VISIBLE'              # a time signal without threshold (D-KI33-3 (c))
    IN_PROGRESS = 'IN_PROGRESS'      # SH-01: the run of the hold is in progress
    NOT_APPLICABLE = 'NOT_APPLICABLE'
    NOT_AVAILABLE = 'NOT_AVAILABLE'  # [ND]: the alternative does not read the source (D-KI33-5 (c))
    EXTERNAL = 'EXTERNAL'            # SM-01: observed outside the reading (D-KI33-8 (a))


# Every signal of the §5.2 table and the single source the classifier reads it from.
SIGNALS = {
    'SA-01': Source.WRITE_REPORT, 'SA-02': Source.ACTIONS_ARTIFACTS, 'SA-03': Source.ACTIONS_RUNS,
    'SA-04': Source.ACTIONS_WORKFLOWS, 'SA-05': Source.ACTIONS_RUNS,
    'SH-01': Source.INSPECT_REPORT, 'SH-02': Source.INSPECT_REPORT, 'SH-03': Source.INSPECT_REPORT,
    'SH-04': Source.ANY_READING, 'SH-05': Source.CATALOG,
    'SC-01': Source.CATALOG, 'SC-02': Source.CATALOG, 'SC-03': Source.CATALOG, 'SC-04': Source.CATALOG,
    'SL-01': Source.PLAN_REPORT, 'SL-02': Source.PLAN_REPORT, 'SL-03': Source.PLAN_REPORT,
    'SL-04': Source.WRITE_REPORT, 'SL-05': Source.GATES,
    'SM-01': Source.READING_LOG, 'SM-02': Source.CONTRACT,
    'SD-01': Source.INPUT_KI17, 'SD-02': Source.INPUT_KI18, 'SD-03': Source.INPUT_KI41,
}
# The time signals of D-KI33-3; under (c) they stay visible and never alert.
TIME_SIGNALS = frozenset({'SA-03', 'SL-01', 'SM-01'})
# Input signals and the task whose result each consumes (§11.3).
INPUT_SIGNALS = {'SD-01': 'KI-17', 'SD-02': 'KI-18', 'SD-03': 'KI-41'}
# SL-03: plan states that are decisions (§5.2); each needs an owner and a motive (R-5).
KNOWN_REASONS = (BlockReason.POLICY_DISABLED, BlockReason.APPROVAL_MISSING,
                 BlockReason.QUARANTINED, BlockReason.OUTSIDE_POLICY_SCOPE)
# SM-02 when its own entry cannot be trusted: the §5.2 row (alta, antes da próxima leitura).
_REFUSAL_SEVERITY, _REFUSAL_DEADLINE = Severity.HIGH, Deadline.BEFORE_NEXT_READING
# The only destination kind decided (D-KI33-2 (a)).
DESTINATION_KINDS = frozenset({'github-issue'})
# Environments with signals; HOM and recovery have none yet (§5.2, N-07).
ENVIRONMENTS = frozenset({Environment.DEV})

_RECORD = 'health-contract'
_TOP = {'record', 'schema_version', 'owner', 'environments', 'signals', 'known', 'inputs', 'budget'}
_SIGNAL = {'id', 'source', 'criterion', 'severity', 'owner', 'destination', 'ack_deadline', 'action'}
_KNOWN = {'reason', 'owner', 'motive'}
# A nominal owner is one token of letters, digits and hyphens: no space, colon, slash, equals
# or underscore, so an ARN, a URL or a GitHub token never passes as a name. Not a GitHub rule.
_NAME = re.compile(r'[A-Za-z0-9][A-Za-z0-9-]{0,38}')
_REPOSITORY = re.compile(r'[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9._-]+')
# Shapes a contract string never holds (§11.1, last item). Each is documented: the ARN
# prefix ``arn:`` (IAM, ARN reference); access key ids ``AKIA`` and ``ASIA`` (IAM, unique ID
# prefixes); the ``X-Amz-`` query parameters of a signed request, such as X-Amz-Credential,
# X-Amz-Signature and X-Amz-Security-Token (IAM, signed requests); the GitHub token prefixes
# ``ghp_``, ``github_pat_``, ``gho_``, ``ghu_``, ``ghs_`` and ``ghr_`` (GitHub, token formats);
# and any URL. It refuses those shapes only; it is not a general secret detector.
_CREDENTIAL = re.compile(r'arn:|x-amz-|://|(?:AKIA|ASIA)[A-Z0-9]{16}|gh[pousr]_|github_pat_',
                         re.IGNORECASE)
# Closed values of the contract. A JSON value is one of them only if it is a string and a
# member: a list or an object is never a member, and testing one against a set would raise.
_SOURCES = frozenset(member.value for member in Source)
_SEVERITIES = frozenset(member.value for member in Severity)
_DEADLINES = frozenset(member.value for member in Deadline) - {Deadline.COHERENT_CONFIRMATION.value}
_ENVIRONMENTS = frozenset(member.value for member in Environment)
_KNOWN_VALUES = frozenset(member.value for member in KNOWN_REASONS)


def credential_shape(text) -> bool:
    """Whether ``text`` holds one of the shapes no contract or health report string may hold
    (§11.1): the documented prefixes above, and any URL. Shapes only, not a secret detector."""
    return isinstance(text, str) and _CREDENTIAL.search(text) is not None


def _member(value, allowed):
    return isinstance(value, str) and value in allowed


class ContractRefused(Exception):
    """The contract is invalid: no reading runs on it (R-1). ``event`` is the SM-02 refusal."""

    def __init__(self, problems, event):
        super().__init__('; '.join(problems))
        self.problems = tuple(problems)
        self.event = event


@dataclass(frozen=True)
class Destination:
    """Where alerts are delivered: a GitHub Issue of ``repository`` (D-KI33-2 (a))."""

    kind: str
    repository: str


@dataclass(frozen=True)
class SignalSpec:
    """One signal of the §5.2 table, as the contract declares it (§11.1)."""

    id: str
    source: Source
    criterion: str
    severity: Severity
    owner: str
    destination: Destination
    ack_deadline: Deadline
    action: str


@dataclass(frozen=True)
class KnownState:
    """A plan state that is a decision, with its owner and motive (R-5)."""

    reason: BlockReason
    owner: str
    motive: str


@dataclass(frozen=True)
class HealthContract:
    """A validated contract. Only ``load_contract`` builds one."""

    sha256: str
    owner: str
    environments: tuple[Environment, ...]
    signals: tuple[SignalSpec, ...]
    known: tuple[KnownState, ...]
    inputs: tuple[tuple[str, bool], ...]
    github_request_budget: int | None

    def signal(self, ident) -> SignalSpec:
        return next(spec for spec in self.signals if spec.id == ident)

    def known_state(self, reason) -> KnownState:
        return next(item for item in self.known if item.reason is reason)


@dataclass(frozen=True)
class Event:
    """One alert of one signal (§11.1): class, subject, owner and a stable id (R-4)."""

    event_id: str
    signal: str
    outcome: Outcome
    severity: Severity
    subject: str
    owner: str | None
    destination: Destination | None
    deadline: Deadline
    environment: Environment | None
    date: date | None


def event_id(signal, subject, day, environment=None) -> str:
    """The stable id of (signal, subject, date) in one environment (R-4).

    The same signal, subject, date and environment give the same id; a different date gives
    another. ``day`` is a calendar date, or ``None`` only where the subject is itself one
    version, as the contract digest of SM-02 (R-1).
    """
    _require(signal in SIGNALS, 'unknown signal')
    _require(isinstance(subject, str) and subject != '', 'the subject is non-empty text')
    _require(day is None or type(day) is date, 'the date is a datetime.date or None')
    _require(environment is None or isinstance(environment, Environment), 'unknown environment')
    payload = {'date': None if day is None else day.isoformat(),
               'environment': None if environment is None else environment.value,
               'signal': signal, 'subject': subject}
    return hashlib.sha256(_dump(payload)).hexdigest()


def _require(condition, message):
    if not condition:
        raise ValueError(message)


def load_contract(body) -> HealthContract:
    """Validate the contract bytes (R-1). Refusal is ``ContractRefused``, before any reading."""
    if not isinstance(body, bytes):
        raise TypeError('the contract arrives as bytes')
    digest = hashlib.sha256(body).hexdigest()
    loader = _Loader(digest)
    document = loader.decode(body)
    contract = loader.contract(document) if document is not None else None
    if loader.problems:
        raise ContractRefused(loader.problems, loader.refusal())
    return contract


class _Loader:
    def __init__(self, digest):
        self.digest = digest
        self.problems = []
        self.owner = None
        self.sm02 = None

    def problem(self, text):
        self.problems.append(text)

    def decode(self, body):
        try:
            text = body.decode('utf-8')
        except UnicodeDecodeError:
            self.problem('the contract is not UTF-8')
            return None
        if text.startswith('﻿'):
            self.problem('the contract starts with a byte order mark')
            return None
        try:
            value = _json(text)
        except ValueError as error:
            self.problem(f'the contract is not one JSON document ({type(error).__name__})')
            return None
        if type(value) is not dict:
            self.problem('the contract is not a JSON object')
            return None
        return value

    def contract(self, document):
        self.fields('contract', document, _TOP)
        if document.get('record') != _RECORD:
            self.problem(f'record must be {_RECORD!r}')
        if type(document.get('schema_version')) is not int or document.get('schema_version') != 1:
            self.problem('schema_version must be the integer 1')
        self.credentials(document)
        owner = self.name(document.get('owner'), 'contract owner')
        self.owner = owner
        environments = self.environments(document.get('environments'))
        inputs = self.inputs(document.get('inputs'))
        signals = self.signals(document.get('signals'), inputs)
        known = self.known(document.get('known'))
        budget = self.budget(document.get('budget'))
        if owner is not None:
            for ident in ('SM-01', 'SM-02'):
                spec = next((item for item in signals if item.id == ident), None)
                if spec is not None and spec.owner != owner:
                    self.problem(f'{ident}: the contract owner receives SM-01 and SM-02 (§11.1)')
        if self.problems:
            return None
        return HealthContract(self.digest, owner, environments, tuple(signals), tuple(known),
                              tuple(sorted(inputs.items())), budget)

    def fields(self, what, value, expected):
        missing, extra = sorted(expected - value.keys()), sorted(value.keys() - expected)
        if missing:
            self.problem(f'{what}: missing {", ".join(missing)}')
        if extra:
            self.problem(f'{what}: {len(extra)} unknown field(s)')

    def credentials(self, document):
        pending = [document]
        while pending:
            item = pending.pop()
            if isinstance(item, dict):
                pending.extend(item.keys())
                pending.extend(item.values())
            elif isinstance(item, list):
                pending.extend(item)
            elif credential_shape(item):
                self.problem('a contract string has the shape of an ARN, key, token or URL (§11.1)')
                return

    def name(self, value, what):
        if value is None or (isinstance(value, str) and value.strip() == ''):
            self.problem(f'{what}: no nominal owner (R-1)')
            return None
        if not isinstance(value, str) or _NAME.fullmatch(value) is None:
            self.problem(f'{what}: the owner is not one name of letters, digits and hyphens')
            return None
        return value

    def text(self, value, what):
        if not isinstance(value, str) or value.strip() == '':
            self.problem(f'{what} must be non-blank text')
            return None
        return value

    def environments(self, value):
        if type(value) is not list or not value:
            self.problem('environments must be a non-empty list')
            return ()
        found = []
        for item in value:
            if not _member(item, _ENVIRONMENTS):
                self.problem('environments: an unknown environment')
            elif Environment(item) not in ENVIRONMENTS:
                self.problem(f'environments: {item} has no signals yet (§5.2, N-07)')
            elif Environment(item) in found:
                self.problem(f'environments: {item} repeated')
            else:
                found.append(Environment(item))
        return tuple(found)

    def inputs(self, value):
        expected = set(INPUT_SIGNALS.values())
        if type(value) is not dict:
            self.problem('inputs must be an object')
            return {}
        self.fields('inputs', value, expected)
        adopted = {}
        for task in sorted(expected & value.keys()):
            item = value[task]
            if type(item) is not dict or item.keys() != {'adopted'} or type(item['adopted']) is not bool:
                self.problem(f'inputs: {task} must be {{"adopted": true|false}}')
                continue
            if item['adopted']:
                self.problem(f'inputs: {task} adopted, but this slice reads no input (§11.3)')
            adopted[task] = item['adopted']
        return adopted

    def signals(self, value, inputs):
        if type(value) is not list:
            self.problem('signals must be a list')
            return []
        found = []
        seen = set()
        for index, item in enumerate(value):
            if type(item) is not dict:
                self.problem(f'signals[{index}] must be an object')
                continue
            ident = item.get('id')
            if not _member(ident, SIGNALS):
                self.problem(f'signals[{index}]: an unknown signal id')
                continue
            if ident in seen:
                self.problem(f'{ident}: repeated')
                continue
            seen.add(ident)
            spec = self.signal(ident, item, inputs)
            if ident == 'SM-02':
                self.sm02 = spec
            if spec is not None:
                found.append(spec)
        for ident in sorted(SIGNALS.keys() - seen):
            self.problem(f'{ident}: the signal is missing; every §5.2 signal needs an owner (R-1)')
        order = list(SIGNALS)
        return sorted(found, key=lambda spec: order.index(spec.id))

    def signal(self, ident, item, inputs):
        start = len(self.problems)
        self.fields(ident, item, _SIGNAL)
        source = item.get('source')
        if not _member(source, _SOURCES):
            self.problem(f'{ident}: unknown source (R-1)')
        elif Source(source) is not SIGNALS[ident]:
            self.problem(f'{ident}: source {source} is not where the signal is read ({SIGNALS[ident]})')
        severity = item.get('severity')
        if not _member(severity, _SEVERITIES):
            self.problem(f'{ident}: unknown severity (R-1)')
        elif Severity(severity) is Severity.PENDING and (ident not in INPUT_SIGNALS
                                                          or inputs.get(INPUT_SIGNALS[ident]) is not False):
            self.problem(f'{ident}: a pending severity is allowed only for an input not adopted')
        owner = self.name(item.get('owner'), ident)
        destination = self.destination(ident, item.get('destination'))
        deadline = self.deadline(ident, item.get('ack_deadline'))
        criterion = self.text(item.get('criterion'), f'{ident} criterion')
        action = self.text(item.get('action'), f'{ident} action')
        if len(self.problems) > start:
            return None
        return SignalSpec(ident, Source(source), criterion, Severity(severity), owner, destination,
                          deadline, action)

    def destination(self, ident, value):
        if value is None:
            self.problem(f'{ident}: no destination (R-1)')
            return None
        if type(value) is not dict or value.keys() != {'kind', 'repository'}:
            self.problem(f'{ident}: the destination is {{"kind", "repository"}}')
            return None
        if not _member(value['kind'], DESTINATION_KINDS):
            self.problem(f'{ident}: unknown destination kind (D-KI33-2)')
            return None
        if not isinstance(value['repository'], str) or _REPOSITORY.fullmatch(value['repository']) is None:
            self.problem(f'{ident}: the destination repository must be owner/name')
            return None
        return Destination(value['kind'], value['repository'])

    def deadline(self, ident, value):
        if value is None or (isinstance(value, str) and value.strip() == ''):
            self.problem(f'{ident}: no deadline (R-1)')
            return None
        if not _member(value, _DEADLINES):
            self.problem(f'{ident}: unknown deadline (R-1)')
            return None
        deadline = Deadline(value)
        if (deadline is Deadline.NO_TIME_THRESHOLD) != (ident in TIME_SIGNALS):
            self.problem(f'{ident}: under D-KI33-3 (c), only and every time signal has no time threshold')
            return None
        if deadline is Deadline.INPUT_DEFINED and ident not in INPUT_SIGNALS:
            self.problem(f'{ident}: only an input signal takes the deadline of its input')
            return None
        return deadline

    def known(self, value):
        if type(value) is not list:
            self.problem('known must be a list')
            return []
        found = {}
        for index, item in enumerate(value):
            if type(item) is not dict:
                self.problem(f'known[{index}] must be an object')
                continue
            self.fields(f'known[{index}]', item, _KNOWN)
            reason = item.get('reason')
            if not _member(reason, _KNOWN_VALUES):
                self.problem(f'known[{index}]: not a decision reason of SL-03')
                continue
            if BlockReason(reason) in found:
                self.problem(f'known: {reason} repeated')
                continue
            owner = self.name(item.get('owner'), f'known {reason}')
            motive = self.text(item.get('motive'), f'known {reason} motive')
            found[BlockReason(reason)] = KnownState(BlockReason(reason), owner, motive)
        for reason in KNOWN_REASONS:
            if reason not in found:
                self.problem(f'known: {reason} needs an owner and a motive (R-5)')
        return [found[reason] for reason in KNOWN_REASONS if reason in found]

    def budget(self, value):
        if type(value) is not dict or value.keys() != {'github_requests'}:
            self.problem('budget must be {"github_requests": <positive integer or null>}')
            return None
        requests = value['github_requests']
        if requests is not None and (type(requests) is not int or requests <= 0):
            self.problem('budget.github_requests must be a positive integer or null')
            return None
        return requests

    def refusal(self):
        """The SM-02 event: to the contract owner, once per contract version (R-1)."""
        owner = self.owner if self.owner is not None else (self.sm02.owner if self.sm02 else None)
        return Event(event_id('SM-02', self.digest, None), 'SM-02', Outcome.FAILURE,
                     self.sm02.severity if self.sm02 else _REFUSAL_SEVERITY, self.digest, owner,
                     self.sm02.destination if self.sm02 else None,
                     self.sm02.ack_deadline if self.sm02 else _REFUSAL_DEADLINE, None, None)


def _json(text):
    try:
        value = json.loads(text, object_pairs_hook=_unique_object, parse_constant=_reject_constant)
    except RecursionError as error:
        raise ValueError('JSON nesting exceeds the decoder limit') from error
    _validate_strings(value)
    return value
