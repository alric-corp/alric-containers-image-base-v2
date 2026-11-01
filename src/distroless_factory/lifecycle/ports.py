"""Infrastructure contracts of the lifecycle: what a use case may ask of records,
registry, verification, time and policy.

Owned by the integrator (docs/engineering/acordo-de-trabalho.md). ``typing.Protocol``
only: adapters (S3, ECR, signature and scan tools, policy files) live outside the
domain and arrive later, each with its own contract tests. Physical key layouts are
an adapter concern; ports speak in typed identities.

Every call ends in exactly one of four ways, and callers must tell them apart:

- it returns a confirmed result; ``None`` from a read means *confirmed absent*;
- it raises ``AccessDenied``, which is never evidence of absence;
- it raises ``RecordConflict`` or ``RecordIntegrityError``: stop, never work around;
- it raises ``Indeterminate``: the outcome is unknown. Re-read before deciding, and
  never count it as success, failure or absence.

There is no transaction across records and registry. A unit moves through
``OperationPhase`` in order, and a failure part-way leaves holds that only an explicit
operation clears (ADR-0011 A.3). Mutable state has no compare-and-swap and is safe
only under the global destination lock; leases and fencing stay OPEN (A.4).
"""
from datetime import datetime
from enum import StrEnum
from typing import Protocol, runtime_checkable

from distroless_factory.lifecycle.identity import (
    OperationId, ProducerIdentity, ReleaseId, ReleaseRef, UnitId,
)
from distroless_factory.lifecycle.model import (
    Approval, ArtifactState, DerivedEvidence, Environment, GateResult, ImageCandidate,
    PromotionPolicy, Release, StableObservation, TerminalReceipt, V1PromotionReceipt,
)


class PortError(Exception):
    """Base of the errors a port may raise."""


class AccessDenied(PortError):
    """The caller may not read or write the object. Never means absent."""


class RecordConflict(PortError):
    """A create-once key already holds different content."""


class RecordIntegrityError(PortError):
    """A record exists but cannot be trusted: unreadable, wrong schema or inconsistent."""


class Indeterminate(PortError):
    """The outcome is unknown: timeout, lost response, incomplete listing or ambiguous tag."""


class CreateOutcome(StrEnum):
    """Confirmed result of a create-once write."""

    CREATED = 'CREATED'
    ALREADY_PRESENT = 'ALREADY_PRESENT'


@runtime_checkable
class ReleaseRecords(Protocol):
    """Immutable build and approval records, read-only for the lifecycle.

    V1 keeps them under ``releases/*`` and ``promoted/*`` with server-side create-once.
    """

    def release_ids(self, producer: ProducerIdentity) -> tuple[ReleaseId, ...]:
        """Every release id of ``producer``. A listing is complete or raises ``Indeterminate``."""
        ...

    def release(self, ref: ReleaseRef) -> Release | None:
        """The release content, or ``None`` when confirmed absent."""
        ...

    def approval(self, ref: ReleaseRef, environment: Environment) -> Approval | None:
        """The admission of ``ref`` to ``environment``'s soak, or ``None`` when confirmed absent."""
        ...

    def v1_promotion(self, ref: ReleaseRef) -> V1PromotionReceipt | None:
        """The historical V1 HOM aggregate of ``ref``, or ``None`` when confirmed absent."""
        ...


@runtime_checkable
class UnitStates(Protocol):
    """Mutable per-artifact state (V1 ``state/<artifact>.json``): current release, hold, watermark.

    No compare-and-swap: the last writer wins. Callers write only inside the global
    destination lock, and write holds before any registry write.
    """

    def read(self, environment: Environment, artifact: str) -> ArtifactState | None:
        """The recorded state, or ``None`` when no state was ever recorded."""
        ...

    def write(self, state: ArtifactState) -> None:
        """Replace the recorded state. Returns only once the write is confirmed."""
        ...


@runtime_checkable
class TerminalReceipts(Protocol):
    """Create-once terminal receipts and derived evidence of v2 operations (A.3).

    The receipt is the only arbiter of an operation's outcome for a unit. Writing an
    identical receipt again is an idempotent retry of the same attempt; a different
    one raises ``RecordConflict``.
    """

    def create(self, receipt: TerminalReceipt) -> CreateOutcome:
        """Persist ``receipt`` once per (environment, unit, operation)."""
        ...

    def read(self, environment: Environment, unit: UnitId, op_id: OperationId) -> TerminalReceipt | None:
        """The receipt of one unit in one operation, or ``None`` when confirmed absent."""
        ...

    def history(self, environment: Environment, unit: UnitId) -> tuple[TerminalReceipt, ...]:
        """Every receipt of ``unit`` in ``environment``, complete or ``Indeterminate``."""
        ...

    def record(self, evidence: DerivedEvidence) -> CreateOutcome:
        """Persist one derived event, create-once, after its receipt."""
        ...

    def evidence(self, environment: Environment, unit: UnitId,
                 op_id: OperationId) -> tuple[DerivedEvidence, ...]:
        """Every derived event stored for (environment, unit, op_id), of every kind (G2).

        Complete or ``Indeterminate``: at most one event per kind, in ``EvidenceKind``
        order, and an empty tuple is confirmed absence. Producer, release and kind never
        filter the read. A record that cannot be read or represented, one that does not
        bind the key it is stored under, or a second record for one key raises
        ``RecordIntegrityError``. Events never decide an outcome.
        """
        ...


@runtime_checkable
class ImageRegistry(Protocol):
    """Registry operations on exact digests. ``stable`` writes are not fenceable (A.4)."""

    def read_stable(self, environment: Environment, artifact: str) -> StableObservation:
        """Where ``stable`` points now in the repository of ``artifact`` in ``environment``.

        ``digest`` is the single image the tag designates; ``None`` only when the registry
        confirms that no image of that repository carries the tag. An answer that names
        more than one image for the tag, or that cannot be interpreted, raises
        ``Indeterminate``; a missing or unreachable repository is never absence.
        """
        ...

    def copy_image(self, image: ImageCandidate, source: Environment, target: Environment) -> None:
        """Copy the index, platform manifests and referrers by digest, never rebuilding.

        Idempotent: copying an image already present in ``target`` is a no-op.
        """
        ...

    def write_stable(self, environment: Environment, image: ImageCandidate) -> None:
        """Point ``stable`` at ``image.digest`` using its original index manifest.

        The original manifest is the exact bytes stored under ``image.digest`` in the
        repository of ``image.artifact`` in ``environment``: read by digest, never by tag,
        never rebuilt or re-serialized, and proven by their SHA-256 before any write.
        Bytes that do not prove the digest, a repository that does not hold the complete
        index, or a ``stable`` that cannot move there raise ``RecordIntegrityError``; a
        proof that fails sends no write.

        No compare-and-swap. Idempotent when stable already points there. Success is
        established only by a later ``read_stable``, never by this call returning.
        """
        ...


@runtime_checkable
class ArtifactVerifier(Protocol):
    """Trust and scan gates on exact digests, run before any write."""

    def verify(self, environment: Environment, producer: ProducerIdentity,
               image: ImageCandidate) -> tuple[GateResult, ...]:
        """One result per gate for ``image`` as stored in ``environment``.

        A check that cannot conclude raises ``Indeterminate``; it is never a pass.
        """
        ...


@runtime_checkable
class Clock(Protocol):
    """The only time source of the lifecycle; rules receive ``now`` as a value."""

    def now(self) -> datetime:
        """The current time, timezone-aware."""
        ...


@runtime_checkable
class PolicyProvider(Protocol):
    """Versioned policies reviewed in the repository."""

    def promotion(self, environment: Environment) -> PromotionPolicy:
        """The promotion policy of ``environment``."""
        ...

    def accepted_producers(self) -> tuple[ProducerIdentity, ...]:
        """Producers whose releases may be promoted, V1 historical and V2 alike."""
        ...

    def quarantined(self) -> frozenset[str]:
        """Image digests that must never be promoted."""
        ...
