"""The ``verifier`` section of the operation report and its evidence barrier (CL-09 §9.8, §9.9).

The composition wraps the backend's ``ArtifactVerifier`` in ``VerifierCallLog``, which implements
the same port with the same signature. For each call it records the call's identity before
delegating (``sequence``, the environment and image received, and the invocation's ``op_id``).
Once the backend returns or raises an ``Exception``, and before anything reaches the use case,
it applies the barrier of §9.9, item 5, in the order C-2, C-3, C-7, C-4, C-1, C-5, C-6; the
first violation refuses the call. The call and gate checks (C-2, C-3, C-7, C-4) hold with any
channel; the evidence checks (C-1, C-5, C-6) only with one.

- Accepted: the call hands back the very tuple the backend returned (the same objects, in the
  same order) or re-raises the very exception it raised. With every call accepted, the use case
  behaves exactly as without the decorator.
- Refused: the call is recorded as ``DEFECT`` with no gates, the channel becomes ``REFUSED``, and
  ``VerifierEvidenceError`` is raised, chained to the backend's exception when there is one. Its
  message is only the rule's identifier. The use case never receives the refused call's gates.
- A ``BaseException`` that is not an ``Exception`` (Ctrl-C, ``SystemExit``) crosses unchanged:
  the channel is not read and nothing is converted (CL-09 §8.1).

``VerifierEvidenceError`` is neither ``PortError`` nor ``ValueError``, nor a subclass of either:
``execute_promotion`` catches only those two, so a refusal crosses it unconverted and the
command line ends with exit 70, DEFECT (§9.9, item 6).

Zero writes, and its mechanism: every ``verify`` of ``execute_promotion`` runs in its gates
phase, before the first hold, stable, receipt, event or state write, so a refusal at the first,
an intermediate or the last call ends the invocation before those writes. The guarantee holds
for that order of the use case. It does not cover effects of the backend itself during
``verify`` (the backend's own read-only duty, CL-14 §2.2), nor false but coherent evidence, nor
evidence appended to the channel after the last call (§9.9, item 6).

The evidence types are plain frozen records and do not validate themselves: the barrier does
(C-5), on whatever the channel returns. What the barrier accepts is copied field by field, and
the report renders those copies; the channel is never read again.

Pure: the standard library's pure modules, ``datetime`` and the lifecycle model; no I/O.
"""
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
import re

from distroless_factory.lifecycle.identity import OperationId
from distroless_factory.lifecycle.model import (
    DIGEST, Environment, Gate, GateResult, GateStatus, ImageCandidate,
)
from distroless_factory.lifecycle.ports import AccessDenied, Indeterminate, RecordConflict, RecordIntegrityError

# §9.8: version text, and instants in the form of §9.4.
VERSION_TEXT = re.compile(r'[A-Za-z0-9._+-]{1,64}')
INSTANT_TEXT = re.compile(r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}Z')
INSTANT_FORMAT = '%Y-%m-%dT%H:%M:%S.%fZ'


class Source(StrEnum):
    """Where an executed version came from (§9.8)."""

    RUNNING_TOOL = 'RUNNING_TOOL'
    NOT_DETERMINED = 'NOT_DETERMINED'


class Cause(StrEnum):
    """Why a call was ``Indeterminate`` (§9.8; CL-14 §2.3 and §4.2)."""

    INFRASTRUCTURE = 'INFRASTRUCTURE'
    TOOL_ABSENT = 'TOOL_ABSENT'
    TOOL_VERSION_DIFFERS = 'TOOL_VERSION_DIFFERS'
    DB_UNIDENTIFIED = 'DB_UNIDENTIFIED'
    OUTPUT_UNREADABLE = 'OUTPUT_UNREADABLE'


class Channel(StrEnum):
    """Where the evidence came from (§9.8)."""

    PROVIDED = 'PROVIDED'
    NOT_PROVIDED = 'NOT_PROVIDED'
    REFUSED = 'REFUSED'


class CallResult(StrEnum):
    """The result of one ``verify`` call (§9.8)."""

    PASSED = 'PASSED'
    FAILED = 'FAILED'
    INDETERMINATE = 'INDETERMINATE'
    ACCESS_DENIED = 'ACCESS_DENIED'
    STOPPED = 'STOPPED'
    DEFECT = 'DEFECT'


@dataclass(frozen=True)
class ToolEvidence:
    """``cosign`` or ``trivy``: the pinned version and the one read from the running tool."""

    source: Source
    pinned: str | None
    executed: str | None


@dataclass(frozen=True)
class DatabaseEvidence:
    """The vulnerability database: no pin, and nothing from configuration."""

    source: Source
    version: str | None
    updated_at: str | None
    downloaded_at: str | None
    digest: str | None


SCAN_SEVERITIES = ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN', 'OTHER')
SCAN_CLASSES = ('ANUNCIADA_INSTALAVEL', 'ANUNCIADA_NAO_INSTALAVEL', 'ANUNCIADA_SEM_PROVA', 'SEM_CORRECAO',
                'EXCECAO_VIGENTE')


@dataclass(frozen=True)
class ScanEvidence:
    """The scan section of one call (CL-14 §9.5, X-16): counts only, never a finding, a package or a text.

    ``severities`` and ``classes`` are ``(name, count)`` pairs in the order of ``SCAN_SEVERITIES`` and
    ``SCAN_CLASSES``, every name always present; ``secrets`` is the number of confirmed secrets.
    """

    severities: tuple[tuple[str, int], ...]
    classes: tuple[tuple[str, int], ...]
    secrets: int


@dataclass(frozen=True)
class VerificationEvidence:
    """The evidence of one call, with the identity of the call the backend received (§9.9, item 3).

    ``environment`` and ``image`` are checked by C-5 and never serialized: the call record
    already carries them.
    """

    environment: Environment
    image: ImageCandidate
    cause: Cause | None
    cosign: ToolEvidence
    trivy: ToolEvidence
    vulnerability_db: DatabaseEvidence
    scan: ScanEvidence | None = None    # null where the scan policy gave no counts or no verdict (§9.5)


class VerifierEvidenceError(Exception):
    """The barrier refused a call; the message is only the rule's identifier (§9.9, item 6)."""

    def __init__(self, rule: str) -> None:
        super().__init__(rule)
        self.rule = rule


# --- the checks of the barrier (§9.9, item 5) ------------------------------------------------------

def _version(value):
    return value is None or (type(value) is str and VERSION_TEXT.fullmatch(value) is not None)


def _instant(value):
    """None, or a valid calendar instant in exactly the form of §9.4 (6 digits, UTC ``Z``)."""
    if value is None:
        return True
    if type(value) is not str or INSTANT_TEXT.fullmatch(value) is None:
        return False
    try:
        datetime.strptime(value, INSTANT_FORMAT)
    except ValueError:
        return False
    return True


def _digest(value):
    return value is None or (type(value) is str and DIGEST.fullmatch(value) is not None)


def _tool_formed(tool):
    return (type(tool) is ToolEvidence and type(tool.source) is Source
            and _version(tool.pinned) and _version(tool.executed))


def _database_formed(database):
    return (type(database) is DatabaseEvidence and type(database.source) is Source
            and _version(database.version) and _instant(database.updated_at)
            and _instant(database.downloaded_at) and _digest(database.digest))


def _counts_formed(pairs, names):
    return (type(pairs) is tuple and len(pairs) == len(names)
            and all(type(pair) is tuple and len(pair) == 2 and pair[0] == name and type(pair[1]) is int
                    and pair[1] >= 0 for pair, name in zip(pairs, names)))


def scan_formed(scan):
    return scan is None or (type(scan) is ScanEvidence and _counts_formed(scan.severities, SCAN_SEVERITIES)
                            and _counts_formed(scan.classes, SCAN_CLASSES)
                            and type(scan.secrets) is int and scan.secrets >= 0)


def _formed(evidence):
    """C-5, the closed form and valid values (§9.8)."""
    return (type(evidence) is VerificationEvidence and type(evidence.environment) is Environment
            and type(evidence.image) is ImageCandidate
            and (evidence.cause is None or type(evidence.cause) is Cause)
            and _tool_formed(evidence.cosign) and _tool_formed(evidence.trivy)
            and _database_formed(evidence.vulnerability_db) and scan_formed(evidence.scan))


def _same_call(evidence, environment, image):
    """C-5, the identity: the evidence names the environment and the whole image of the call."""
    return evidence.environment is environment and evidence.image == image


def _at_pin(tool):
    return tool.source is Source.RUNNING_TOOL and tool.executed is not None and tool.executed == tool.pinned


def _coherent(evidence, result, statuses):
    """C-6 (a) to (e): the evidence agrees with the call's result; ``statuses`` is {} on an exception."""
    cosign, trivy, database = evidence.cosign, evidence.trivy, evidence.vulnerability_db
    # (a) TRUST PASSED, with any SCAN, needs cosign read and at its pin
    if statuses.get(Gate.TRUST) is GateStatus.PASSED and not _at_pin(cosign):
        return False
    # (b) SCAN PASSED needs trivy read and at its pin, and the database identified: its version and its
    # updated_at read (D-5 of CL-14, brought into C-6 (b) by the amendment of #75; line 7 of §11.5)
    if statuses.get(Gate.SCAN) is GateStatus.PASSED and not (
            _at_pin(trivy) and database.source is Source.RUNNING_TOOL and database.version is not None
            and database.updated_at is not None):
        return False
    # (c) a cause if, and only if, the call was Indeterminate
    if (evidence.cause is not None) != (result is CallResult.INDETERMINATE):
        return False
    # (d) the tools: NOT_DETERMINED nulls only ``executed``; the known pin is kept
    for tool in (cosign, trivy):
        if tool.source is Source.NOT_DETERMINED:
            if tool.executed is not None:
                return False
            continue
        if tool.executed is None:
            return False
        if tool.pinned is None:
            return False
        if tool.executed != tool.pinned and not (
                result is CallResult.INDETERMINATE and evidence.cause is Cause.TOOL_VERSION_DIFFERS):
            return False
    # (f) scan counts only where the scan policy concluded: a call with no SCAN gate has none
    if evidence.scan is not None and Gate.SCAN not in statuses:
        return False
    # (e) the database: NOT_DETERMINED exactly when no version was read; read metadata stays
    if database.source is Source.NOT_DETERMINED:
        if database.version is not None:
            return False
    elif database.version is None:
        return False
    return True


def _covered(found):
    """C-7, exact coverage: a tuple of exactly one TRUST and one SCAN ``GateResult``, in any order."""
    return (type(found) is tuple and len(found) == 2 and all(type(item) is GateResult for item in found)
            and {item.gate for item in found} == {Gate.TRUST, Gate.SCAN})


def _bound(found, image):
    """C-4: each result repeats the artifact and the digest of the image received (CL-14 §2.2, item 2)."""
    return all(item.artifact == image.artifact and item.digest == image.digest for item in found)


def _derived(found):
    """§9.8, the result of a tuple that passed C-7 and C-4."""
    return CallResult.FAILED if any(item.status is GateStatus.FAILED for item in found) else CallResult.PASSED


def _raised(error):
    """§9.8, the result of a call that raised."""
    if isinstance(error, Indeterminate):
        return CallResult.INDETERMINATE
    if isinstance(error, AccessDenied):
        return CallResult.ACCESS_DENIED
    if isinstance(error, (RecordConflict, RecordIntegrityError)):
        return CallResult.STOPPED
    return CallResult.DEFECT


def _copy(evidence):
    """A copy built field by field from evidence C-5 accepted: what the report renders and C-1 compares."""
    image, cosign, trivy, database = evidence.image, evidence.cosign, evidence.trivy, evidence.vulnerability_db
    return VerificationEvidence(
        evidence.environment, ImageCandidate(image.artifact, image.digest, image.build_tag), evidence.cause,
        ToolEvidence(cosign.source, cosign.pinned, cosign.executed),
        ToolEvidence(trivy.source, trivy.pinned, trivy.executed),
        DatabaseEvidence(database.source, database.version, database.updated_at, database.downloaded_at,
                         database.digest),
        None if evidence.scan is None else ScanEvidence(
            tuple((name, count) for name, count in evidence.scan.severities),
            tuple((name, count) for name, count in evidence.scan.classes), evidence.scan.secrets))


# --- the decorator ------------------------------------------------------------------------------

class _Call:
    """One call: its identity, recorded before delegating, then what the use case received."""

    def __init__(self, sequence, environment, image):
        self.sequence, self.environment, self.image = sequence, environment, image
        self.result = None          # None while the backend runs, or after a BaseException
        self.gates = ()
        self.evidence = None        # the accepted copy, with a channel


class VerifierCallLog:
    """``ArtifactVerifier`` around the backend's, with the barrier of §9.9 before every delivery."""

    def __init__(self, backend, *, environment: Environment, op_id: OperationId, evidence=None) -> None:
        if not callable(getattr(backend, 'verify', None)):
            raise TypeError(f'the verifier backend has no verify: {backend!r}')
        if type(environment) is not Environment:
            raise TypeError(f'environment must be an Environment, got {environment!r}')
        if type(op_id) is not OperationId:
            raise TypeError(f'op_id must be an OperationId, got {op_id!r}')
        if evidence is not None and not callable(evidence):
            raise TypeError(f'the evidence channel must be callable or None, got {evidence!r}')
        self._backend, self._environment, self._op_id, self._evidence = backend, environment, op_id, evidence
        self._plan = None           # (op_id, images) of the plan the command line delivered
        self._calls = []
        self._accepted = []         # the copies of the evidence accepted, in call order
        self._refused = False

    @property
    def channel(self) -> Channel:
        if self._refused:
            return Channel.REFUSED
        return Channel.NOT_PROVIDED if self._evidence is None else Channel.PROVIDED

    def deliver_plan(self, plan) -> None:
        """The plan the command line is about to execute, the same object it reports (§9.9, item 4)."""
        self._plan = (plan.op_id, tuple(plan.release.images))

    def verify(self, environment, producer, image):
        call = _Call(len(self._calls) + 1, environment, image)
        self._calls.append(call)
        returned = raised = None
        try:
            returned = self._backend.verify(environment, producer, image)
        except Exception as error:   # noqa: BLE001 -- checked by the barrier, then re-raised as it is
            raised = error
        rule, read_error = self._barrier(call, returned, raised)
        if rule is not None:
            call.result, call.gates, call.evidence = CallResult.DEFECT, (), None
            self._refused = True
            raise VerifierEvidenceError(rule) from (raised if raised is not None else read_error)
        if raised is not None:
            call.result = _raised(raised)
            raise raised
        call.result, call.gates = _derived(returned), returned
        return returned

    def _barrier(self, call, returned, raised):
        """(rule, error of the channel read) of the first violation, or (None, None)."""
        plan = self._plan
        # C-2: the environment received is the invocation's, and so is the op_id of the plan delivered
        if call.environment is not self._environment or (plan is not None and plan[0] != self._op_id):
            return 'C-2', None
        # C-3: a plan was delivered, and the whole image received is one of its release's images
        if plan is None or type(call.image) is not ImageCandidate or call.image not in plan[1]:
            return 'C-3', None
        if raised is None:
            # C-7: exact coverage, before any result is given to the call
            if not _covered(returned):
                return 'C-7', None
            # C-4: every result bound to the image received
            if not _bound(returned, call.image):
                return 'C-4', None
        if self._evidence is None:
            return None, None
        # C-1: the channel read concludes, gives exactly k items, and the first k - 1 are unchanged
        try:
            read = self._evidence()
        except Exception as error:   # noqa: BLE001 -- a channel that cannot be read refuses the call
            return 'C-1', error
        k = call.sequence
        if type(read) is not tuple or len(read) != k:
            return 'C-1', None
        if len(self._accepted) != k - 1 or not all(
                _formed(item) and item == kept for item, kept in zip(read[:k - 1], self._accepted)):
            return 'C-1', None
        evidence = read[k - 1]
        # C-5: closed form, valid values, and the identity of the call
        if not _formed(evidence):
            return 'C-5', None
        if not _same_call(evidence, call.environment, call.image):
            return 'C-5', None
        # C-6: coherent with the result derived from the gates, or given by the exception
        if raised is None:
            statuses, result = {item.gate: item.status for item in returned}, _derived(returned)
        else:
            statuses, result = {}, _raised(raised)
        if not _coherent(evidence, result, statuses):
            return 'C-6', None
        call.evidence = _copy(evidence)
        self._accepted.append(call.evidence)
        return None, None

    # --- the report (§9.8) ----------------------------------------------------------------------

    def report(self) -> dict:
        """The ``verifier`` block, from the state the barrier recorded; the channel is not read."""
        channel = self.channel
        return {'calls': [self._call_document(call, channel) for call in self._calls if call.result is not None],
                'channel': channel.value}

    def _call_document(self, call, channel):
        image = call.image
        evidence = call.evidence if channel is Channel.PROVIDED else None
        return {
            'environment': self._environment.value,
            'evidence': None if evidence is None else _evidence_document(evidence),
            'gates': [{'detail': item.detail if item.status is GateStatus.FAILED else None,
                       'gate': item.gate.value, 'status': item.status.value} for item in call.gates],
            'image': ({'artifact': image.artifact, 'build_tag': str(image.build_tag), 'digest': image.digest}
                      if type(image) is ImageCandidate else None),
            'op_id': str(self._op_id),
            'result': call.result.value,
            'sequence': call.sequence,
        }


def _tool_document(tool):
    return {'executed': tool.executed, 'pinned': tool.pinned, 'source': tool.source.value}


def _evidence_document(evidence):
    database = evidence.vulnerability_db
    return {'cause': None if evidence.cause is None else evidence.cause.value,
            'cosign': _tool_document(evidence.cosign), 'trivy': _tool_document(evidence.trivy),
            'vulnerability_db': {'digest': database.digest, 'downloaded_at': database.downloaded_at,
                                 'source': database.source.value, 'updated_at': database.updated_at,
                                 'version': database.version},
            'scan': None if evidence.scan is None else {
                'classes': dict(evidence.scan.classes), 'secrets': evidence.scan.secrets,
                'severities': dict(evidence.scan.severities)}}
