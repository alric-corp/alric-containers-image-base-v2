"""Shared lifecycle records: releases, policies, unit state, operations and outcomes.

Owned by the integrator (docs/engineering/acordo-de-trabalho.md). Requirements come
from ADR-0011 and its annex A.1-A.5 (V1 at 87e59b4), adopted for V2. This module holds
shapes, vocabularies and their invariants only; eligibility, selection and transition
decisions belong to ``distroless_factory.lifecycle.rules`` (CO-02).

Four kinds of state never mix:

- eligibility of a release for an environment: ``Eligibility`` and ``BlockReason``;
- progress of an operation still running: ``OperationPhase``, never terminal;
- safety: ``Hold`` and ``Watermark`` inside the recorded ``ArtifactState``;
- the authoritative outcome: one ``TerminalReceipt`` per unit and operation,
  ``PROMOTED`` or ``FAILED``. ``DerivedEvidence`` and the V1 aggregate never decide
  a v2 outcome.

Pure: no I/O, no environment, no clock.
"""
from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import StrEnum
import re

from distroless_factory.catalog.units import catalog_artifacts, validate_selection
from distroless_factory.lifecycle.identity import (
    BuildTag, OperationAction, OperationId, ProducerIdentity, ReleaseRef, UnitId,
)

DIGEST = re.compile(r'sha256:[0-9a-f]{64}')
SOURCE_SHA = re.compile(r'[0-9a-f]{40}')
MAXIMUM_SOAK = timedelta(hours=8760)
_ARTIFACTS = frozenset(catalog_artifacts())


def _check(condition, message):
    if not condition:
        raise ValueError(message)


def _instance(value, kind, what):
    _check(isinstance(value, kind), f'{what} must be a {kind.__name__}, got {value!r}')


def _optional(value, kind, what):
    if value is not None:
        _instance(value, kind, what)


def _artifact(value, what):
    _check(isinstance(value, str) and value in _ARTIFACTS, f'{what} is not a catalog artifact: {value!r}')


def _digest(value, what):
    _check(isinstance(value, str) and DIGEST.fullmatch(value) is not None,
           f'{what} must be a sha256 digest, got {value!r}')


def _moment(value, what):
    _check(isinstance(value, datetime) and value.utcoffset() is not None,
           f'{what} must be a timezone-aware datetime, got {value!r}')


def _text(value, what):
    _check(isinstance(value, str) and value.strip() != '', f'{what} must be non-blank text')


def _units(value, what):
    """A tuple of distinct canonical units in canonical order."""
    _check(isinstance(value, tuple) and all(isinstance(unit, UnitId) for unit in value),
           f'{what} must be a tuple of UnitId')
    positions = [unit.position for unit in value]
    _check(positions == sorted(set(positions)), f'{what} must be distinct and in canonical order')


def _member_digests(value, members, what):
    """(artifact, digest) pairs covering exactly ``members``, in that order."""
    _check(isinstance(value, tuple) and all(isinstance(pair, tuple) and len(pair) == 2 for pair in value)
           and tuple(artifact for artifact, _ in value) == tuple(members),
           f'{what} must pair every member {tuple(members)} with a digest, in order')
    for artifact, digest in value:
        _digest(digest, f'{what} {artifact}')


class Environment(StrEnum):
    """Promotion destinations, each behind its own global lock (ADR-0011 D-LEASE)."""

    DEV = 'DEV'
    HOM = 'HOM'

    @property
    def minimum_soak(self) -> timedelta:
        """Policy floor: HOM never soaks less than six hours (V1, preserved)."""
        return timedelta(hours=6) if self is Environment.HOM else timedelta(0)


@dataclass(frozen=True)
class ImageCandidate:
    """The image a release offers for one artifact; its index digest is what is signed."""

    artifact: str
    digest: str
    build_tag: BuildTag

    def __post_init__(self):
        _artifact(self.artifact, 'image')
        _digest(self.digest, f'{self.artifact} digest')
        _instance(self.build_tag, BuildTag, f'{self.artifact} build tag')


@dataclass(frozen=True)
class Release:
    """Immutable content of one build: complete units, one image per member artifact."""

    ref: ReleaseRef
    source_sha: str
    images: tuple[ImageCandidate, ...]

    def __post_init__(self):
        _instance(self.ref, ReleaseRef, 'release ref')
        _check(isinstance(self.source_sha, str) and SOURCE_SHA.fullmatch(self.source_sha) is not None,
               f'source revision must be a full Git SHA, got {self.source_sha!r}')
        _check(isinstance(self.images, tuple) and all(isinstance(image, ImageCandidate) for image in self.images),
               'release images must be a tuple of ImageCandidate')
        selection = validate_selection([image.artifact for image in self.images])
        _check(tuple(image.artifact for image in self.images) == selection.artifacts,
               'release images must follow canonical artifact order')
        for image in self.images:
            _check(image.build_tag.release_id == self.ref.release_id,
                   f'{image.artifact}: build tag {image.build_tag} does not bind {self.ref.release_id}')

    @property
    def units(self) -> tuple[UnitId, ...]:
        selection = validate_selection([image.artifact for image in self.images])
        return tuple(UnitId.of(unit) for unit in selection.units)

    def image(self, artifact) -> ImageCandidate:
        for image in self.images:
            if image.artifact == artifact:
                return image
        raise KeyError(artifact)


@dataclass(frozen=True)
class Approval:
    """A release admitted to an environment's soak, which counts from ``approved_at``.

    DEV: the candidate passed DEV validation with complete consumer results. HOM: the
    release is DEV stable and its DEV read-back confirmed every member.
    """

    release: ReleaseRef
    environment: Environment
    approved_at: datetime

    def __post_init__(self):
        _instance(self.release, ReleaseRef, 'approved release')
        _instance(self.environment, Environment, 'approval environment')
        _moment(self.approved_at, 'approved_at')


@dataclass(frozen=True)
class PromotionPolicy:
    """Versioned promotion policy of one environment. Its scope names whole units only."""

    environment: Environment
    enabled: bool
    units: tuple[UnitId, ...]
    soak: timedelta

    def __post_init__(self):
        _instance(self.environment, Environment, 'policy environment')
        _check(type(self.enabled) is bool, f'policy enabled must be a bool, got {self.enabled!r}')
        _units(self.units, 'policy units')
        _check(isinstance(self.soak, timedelta)
               and self.environment.minimum_soak <= self.soak <= MAXIMUM_SOAK,
               f'{self.environment} soak must be between {self.environment.minimum_soak} '
               f'and {MAXIMUM_SOAK}, got {self.soak!r}')


class HoldCause(StrEnum):
    """Why an artifact is held. A held unit is never promoted automatically."""

    WRITE_IN_PROGRESS = 'WRITE_IN_PROGRESS'
    INCOMPLETE_OPERATION = 'INCOMPLETE_OPERATION'
    POST_RECOVERY = 'POST_RECOVERY'


@dataclass(frozen=True)
class Hold:
    """A durable pause on one artifact.

    ``pending`` is the release being written when the hold was placed; ``operation``
    the v2 operation that placed it (``None`` for holds recorded by V1).
    """

    cause: HoldCause
    detail: str
    pending: ReleaseRef | None = None
    operation: OperationId | None = None

    def __post_init__(self):
        _instance(self.cause, HoldCause, 'hold cause')
        _text(self.detail, 'hold detail')
        _optional(self.pending, ReleaseRef, 'pending release')
        _optional(self.operation, OperationId, 'hold operation')


@dataclass(frozen=True)
class Watermark:
    """Newest release ever written to an artifact's stable tag; it only moves forward (INV5)."""

    release: ReleaseRef

    def __post_init__(self):
        _instance(self.release, ReleaseRef, 'watermark release')

    def admits(self, candidate) -> bool:
        """Whether writing ``candidate`` keeps stable from moving backwards."""
        return not candidate.precedes(self.release)

    def advanced_to(self, written):
        """The watermark after ``written`` reached stable."""
        return Watermark(written) if self.release.precedes(written) else self


@dataclass(frozen=True)
class ArtifactState:
    """Recorded stable state of one artifact in one environment (V1 ``state/<artifact>.json``).

    ``current`` and ``digest`` name what stable should hold; both are empty before
    the first promotion.
    """

    environment: Environment
    artifact: str
    current: ReleaseRef | None = None
    digest: str | None = None
    watermark: Watermark | None = None
    hold: Hold | None = None

    def __post_init__(self):
        _instance(self.environment, Environment, 'state environment')
        _artifact(self.artifact, 'state')
        _check((self.current is None) == (self.digest is None),
               f'{self.artifact}: current release and digest are set together')
        _optional(self.current, ReleaseRef, 'current release')
        if self.digest is not None:
            _digest(self.digest, f'{self.artifact} digest')
        _optional(self.watermark, Watermark, 'watermark')
        _optional(self.hold, Hold, 'hold')

    @property
    def held(self) -> bool:
        return self.hold is not None


@dataclass(frozen=True)
class StableObservation:
    """What the registry's ``stable`` tag points to; ``digest`` None means confirmed absent."""

    environment: Environment
    artifact: str
    digest: str | None

    def __post_init__(self):
        _instance(self.environment, Environment, 'observation environment')
        _artifact(self.artifact, 'observation')
        if self.digest is not None:
            _digest(self.digest, f'{self.artifact} stable digest')


@dataclass(frozen=True)
class UnitObservation:
    """Recorded and observed state of every member of one unit, in member order."""

    unit: UnitId
    environment: Environment
    states: tuple[ArtifactState, ...]
    stable: tuple[StableObservation, ...]

    def __post_init__(self):
        _instance(self.unit, UnitId, 'observed unit')
        _instance(self.environment, Environment, 'observation environment')
        members = self.unit.unit.members
        for name, records, kind in (('states', self.states, ArtifactState),
                                    ('stable', self.stable, StableObservation)):
            _check(isinstance(records, tuple) and all(isinstance(record, kind) for record in records)
                   and tuple(record.artifact for record in records) == members
                   and all(record.environment is self.environment for record in records),
                   f'{self.unit}: {name} must cover {members} in {self.environment}, in order')

    @property
    def held(self) -> bool:
        return any(state.held for state in self.states)


@dataclass(frozen=True)
class Operation:
    """One promotion or recovery of one release in one environment, under one operation id."""

    op_id: OperationId
    environment: Environment
    release: ReleaseRef
    units: tuple[UnitId, ...]
    reason: str = ''

    def __post_init__(self):
        _instance(self.op_id, OperationId, 'operation id')
        _instance(self.environment, Environment, 'operation environment')
        _instance(self.release, ReleaseRef, 'operation release')
        _units(self.units, 'operation units')
        _check(self.units != (), 'an operation covers at least one unit')
        _check(isinstance(self.reason, str), 'operation reason must be text')
        if self.op_id.action is OperationAction.RECOVER:
            _text(self.reason, 'recovery reason')

    @property
    def action(self) -> OperationAction:
        return self.op_id.action


class OperationPhase(StrEnum):
    """Steps of one unit inside an operation, in this order (ADR-0011 A.3). None is terminal.

    GATES: trust, scan and quarantine of every image, before any write (INV3).
    COPY: HOM only; images copied by digest with their referrers.
    HOLDS: (1) a hold persisted for every member.
    REGISTRY_WRITE: (2) stable written; no compare-and-swap.
    READ_BACK: (3) stable digest read back for every member.
    RECEIPT: (4) the terminal receipt persisted, create-once.
    EVIDENCE: (5) derived events and the new artifact states.
    """

    GATES = 'GATES'
    COPY = 'COPY'
    HOLDS = 'HOLDS'
    REGISTRY_WRITE = 'REGISTRY_WRITE'
    READ_BACK = 'READ_BACK'
    RECEIPT = 'RECEIPT'
    EVIDENCE = 'EVIDENCE'


# A FAILED receipt can only record a failure before the receipt itself: a failure
# writing the receipt leaves no outcome, and one after it leaves the receipt true.
FAILABLE_PHASES = (OperationPhase.GATES, OperationPhase.COPY, OperationPhase.HOLDS,
                   OperationPhase.REGISTRY_WRITE, OperationPhase.READ_BACK)


class TerminalStatus(StrEnum):
    """The only two terminal outcomes. WAITING, SKIPPED and phases are never terminal."""

    PROMOTED = 'PROMOTED'
    FAILED = 'FAILED'


class EvidenceKind(StrEnum):
    """Audit events derived from an operation; they never decide its outcome (A.3 T1.2)."""

    STARTED = 'STARTED'
    COMPLETED = 'COMPLETED'
    FAILED = 'FAILED'


@dataclass(frozen=True)
class TerminalReceipt:
    """The single authoritative outcome of one unit in one v2 operation (ADR-0011 D-TERMINAL).

    Create-once per (environment, unit, operation): an identical rewrite is an
    idempotent retry of the same attempt and a different one is refused. ``PROMOTED``
    carries the read-back digest of every member; ``FAILED`` names the phase that
    failed and why.
    """

    unit: UnitId
    op_id: OperationId
    environment: Environment
    release: ReleaseRef
    status: TerminalStatus
    completed_at: datetime
    digests: tuple[tuple[str, str], ...] = ()
    failed_phase: OperationPhase | None = None
    detail: str = ''

    def __post_init__(self):
        _instance(self.unit, UnitId, 'receipt unit')
        _instance(self.op_id, OperationId, 'receipt operation')
        _instance(self.environment, Environment, 'receipt environment')
        _instance(self.release, ReleaseRef, 'receipt release')
        _instance(self.status, TerminalStatus, 'receipt status')
        _moment(self.completed_at, 'completed_at')
        if self.status is TerminalStatus.PROMOTED:
            _member_digests(self.digests, self.unit.unit.members, 'read-back digests')
            _check(self.failed_phase is None and self.detail == '',
                   'a PROMOTED receipt carries no failure')
        else:
            _check(self.digests == (), 'a FAILED receipt carries no read-back digests')
            _check(self.failed_phase in FAILABLE_PHASES,
                   f'a FAILED receipt names a phase before RECEIPT, got {self.failed_phase!r}')
            _text(self.detail, 'failure detail')

    @property
    def evidence(self) -> EvidenceKind:
        """The derived event consistent with this receipt."""
        return EvidenceKind.COMPLETED if self.status is TerminalStatus.PROMOTED else EvidenceKind.FAILED


@dataclass(frozen=True)
class DerivedEvidence:
    """One audit event of one unit in one operation, written after its receipt."""

    kind: EvidenceKind
    unit: UnitId
    op_id: OperationId
    environment: Environment
    release: ReleaseRef
    recorded_at: datetime

    def __post_init__(self):
        _instance(self.kind, EvidenceKind, 'evidence kind')
        _instance(self.unit, UnitId, 'evidence unit')
        _instance(self.op_id, OperationId, 'evidence operation')
        _instance(self.environment, Environment, 'evidence environment')
        _instance(self.release, ReleaseRef, 'evidence release')
        _moment(self.recorded_at, 'recorded_at')

    def agrees_with(self, receipt) -> bool:
        """Whether this event describes ``receipt``; only agreeing evidence is ever used."""
        same = (self.unit, self.op_id, self.environment, self.release) == (
            receipt.unit, receipt.op_id, receipt.environment, receipt.release)
        return same and self.kind in (EvidenceKind.STARTED, receipt.evidence)


@dataclass(frozen=True)
class V1PromotionReceipt:
    """Historical V1 HOM aggregate (``promoted/<rid>.json``): authoritative for V1 recovery only.

    It is never rewritten, and v2 receipts never stand in for it (A.3 T1.4).
    """

    release: ReleaseRef
    manifest_digest: str
    digests: tuple[tuple[str, str], ...]

    def __post_init__(self):
        _instance(self.release, ReleaseRef, 'promoted release')
        _digest(self.manifest_digest, 'manifest digest')
        _check(isinstance(self.digests, tuple)
               and all(isinstance(pair, tuple) and len(pair) == 2 for pair in self.digests),
               'promoted digests must be a tuple of (artifact, digest) pairs')
        artifacts = validate_selection([artifact for artifact, _ in self.digests]).artifacts
        _member_digests(self.digests, artifacts, 'promoted digests')


class Gate(StrEnum):
    """Checks every image passes before any write (INV3)."""

    TRUST = 'TRUST'
    SCAN = 'SCAN'


class GateStatus(StrEnum):
    PASSED = 'PASSED'
    FAILED = 'FAILED'


@dataclass(frozen=True)
class GateResult:
    """Outcome of one gate on one exact image digest."""

    gate: Gate
    artifact: str
    digest: str
    status: GateStatus
    detail: str = ''

    def __post_init__(self):
        _instance(self.gate, Gate, 'gate')
        _artifact(self.artifact, 'gate result')
        _digest(self.digest, f'{self.artifact} digest')
        _instance(self.status, GateStatus, 'gate status')
        if self.status is GateStatus.FAILED:
            _text(self.detail, 'gate failure detail')


class Eligibility(StrEnum):
    """Where one release stands for one environment. Never a terminal outcome.

    ELIGIBLE: may be selected now. WAITING: admitted, soak not elapsed. CURRENT:
    stable already holds this release; nothing to do. NOT_SELECTED: eligible, but a
    newer eligible release of the same producer wins. BLOCKED: see the reasons.
    """

    ELIGIBLE = 'ELIGIBLE'
    WAITING = 'WAITING'
    CURRENT = 'CURRENT'
    NOT_SELECTED = 'NOT_SELECTED'
    BLOCKED = 'BLOCKED'


class BlockReason(StrEnum):
    """Why a release cannot be selected. Values are part of the JSON contract."""

    POLICY_DISABLED = 'POLICY_DISABLED'
    PRODUCER_NOT_ACCEPTED = 'PRODUCER_NOT_ACCEPTED'
    PRODUCER_ORDER_UNDEFINED = 'PRODUCER_ORDER_UNDEFINED'
    NOT_REQUESTED = 'NOT_REQUESTED'
    OUTSIDE_POLICY_SCOPE = 'OUTSIDE_POLICY_SCOPE'
    APPROVAL_MISSING = 'APPROVAL_MISSING'
    QUARANTINED = 'QUARANTINED'
    UNIT_HELD = 'UNIT_HELD'
    WATERMARK_AHEAD = 'WATERMARK_AHEAD'
    STABLE_DIVERGED = 'STABLE_DIVERGED'


@dataclass(frozen=True)
class EligibilityDecision:
    """Eligibility of one release for one environment, with every blocking reason."""

    release: ReleaseRef
    environment: Environment
    status: Eligibility
    reasons: tuple[BlockReason, ...] = ()
    ready_at: datetime | None = None

    def __post_init__(self):
        _instance(self.release, ReleaseRef, 'decision release')
        _instance(self.environment, Environment, 'decision environment')
        _instance(self.status, Eligibility, 'eligibility')
        _check(isinstance(self.reasons, tuple) and all(isinstance(reason, BlockReason) for reason in self.reasons),
               'reasons must be a tuple of BlockReason')
        order = list(BlockReason)
        _check([order.index(reason) for reason in self.reasons]
               == sorted({order.index(reason) for reason in self.reasons}),
               'reasons must be distinct and in BlockReason order')
        _check((self.status is Eligibility.BLOCKED) == bool(self.reasons),
               'only a BLOCKED decision has reasons, and it has at least one')
        _check((self.status is Eligibility.WAITING) == (self.ready_at is not None),
               'only a WAITING decision has ready_at, and it always has one')
        if self.ready_at is not None:
            _moment(self.ready_at, 'ready_at')
