"""Approval of a release by policy (owner decisions D20 and D51; #219).

A release is approved by policy, in an environment that has a policy here, only when every fact
below holds for that exact release and for the digest of each of its members:

- PLAN: the promotion plan blocks the release for one reason alone, the missing approval. Any
  other reason (a hold, a quarantined digest, a diverged stable, a unit outside the promotion
  policy, a producer that is not accepted, a watermark ahead) refuses the approval;
- DESTINATION: the checks of the destination passed. The caller runs them (they are not a port)
  and adds this refusal itself; ``decide`` never sees them;
- IDENTITY: the evidence names this release, its source commit and the build run of its record;
- TRUST and SCAN: exactly one result of each gate per member, bound to the member and its digest,
  both PASSED (the results come from the same ``ArtifactVerifier`` the promotion uses);
- COVERAGE: one statement per unit; where a route gate claims the unit, its decision passed for
  exactly the members of the unit. A unit no route gate claims needs no statement of its own
  (owner answer P3 (a) of D51); SCAN never stands for a coverage that is required;
- CONSUMER_SMOKE: one summary per unit, of this release, PASSED on exactly the platforms of the
  policy, each having consumed the digests of the record.

``decide`` is pure: no port, no clock, no file. It collects every refusal instead of stopping at
the first, and it never approves on the absence of a fact. What it does not cover: whether the
evidence it receives is true (the caller binds it to the runs it came from), and whether a unit
has a route gate (the evidence says so; the producer of the evidence derives it from the gates of
its checkout). An environment without a policy here is never approved by policy: HOM has none in
this module, and its approval is not changed by it.
"""
from dataclasses import dataclass
from enum import StrEnum

from distroless_factory.catalog.units import canonical_units
from distroless_factory.lifecycle.identity import ReleaseId, UnitId
from distroless_factory.lifecycle.model import (
    BlockReason, Environment, Gate, GateResult, GateStatus, Release,
)

PASSED = 'PASSED'
NOT_EVALUATED = 'not evaluated'


class ApprovalGate(StrEnum):
    """The facts an approval by policy requires. Values are part of the JSON report."""

    POLICY = 'POLICY'
    PLAN = 'PLAN'
    DESTINATION = 'DESTINATION'
    IDENTITY = 'IDENTITY'
    TRUST = 'TRUST'
    SCAN = 'SCAN'
    COVERAGE = 'COVERAGE'
    CONSUMER_SMOKE = 'CONSUMER_SMOKE'


@dataclass(frozen=True)
class ApprovalPolicy:
    """The versioned approval policy of one environment."""

    policy_id: str
    environment: Environment
    smoke_platforms: tuple[str, ...]


# The policies in force. Changing one is a reviewed change of this file, and the identifier
# recorded with every approval names the policy and the revision of the package that applied it.
_POLICIES = (
    ApprovalPolicy('approval-DEV-1', Environment.DEV, ('linux/amd64', 'linux/arm64')),
)


def policy_for(environment: Environment) -> ApprovalPolicy | None:
    """The approval policy of ``environment``, or None when it has none."""
    if not isinstance(environment, Environment):
        raise TypeError(f'environment must be an Environment, got {environment!r}')
    for policy in _POLICIES:
        if policy.environment is environment:
            return policy
    return None


@dataclass(frozen=True)
class CoverageEvidence:
    """What the build run of the release says about the coverage of one unit."""

    unit: UnitId
    required: bool                 # a route gate claims the members of the unit
    gate: str | None               # that gate, None when no gate claims the unit
    result: str | None             # PASSED when every decision of the gate passed; else what was found
    members: tuple[str, ...]       # the members the decisions name


@dataclass(frozen=True)
class SmokeEvidence:
    """The summary of one consumer smoke run of one unit."""

    unit: UnitId
    release_id: ReleaseId
    result: str
    platforms: tuple[tuple[str, str], ...]     # (platform, result)
    digests: tuple[tuple[str, str], ...]       # (member, index digest consumed)


@dataclass(frozen=True)
class ApprovalEvidence:
    """The evidence gathered for one release, outside the verifier and the plan."""

    release_id: ReleaseId
    source_sha: str
    source_run: str
    source_attempt: str
    coverage: tuple[CoverageEvidence, ...]
    smoke: tuple[SmokeEvidence, ...]


@dataclass(frozen=True)
class Refusal:
    gate: ApprovalGate
    detail: str


@dataclass(frozen=True)
class ApprovalDecision:
    """The decision and every reason against it; ``approved`` is true only with no refusal."""

    environment: Environment
    policy_id: str | None
    refusals: tuple[Refusal, ...]

    @property
    def approved(self) -> bool:
        return self.policy_id is not None and not self.refusals


def _members(unit: UnitId) -> tuple[str, ...]:
    for known in canonical_units():
        if known.unit_id == str(unit):
            return tuple(known.members)
    raise ValueError(f'{unit} is not a unit of the catalog')


def decide(environment: Environment, release: Release, source_run: str, source_attempt: str,
           block_reasons: tuple[BlockReason, ...], gate_results: tuple[GateResult, ...] | None,
           evidence: ApprovalEvidence) -> ApprovalDecision:
    """Whether ``release`` is approved by the policy of ``environment``; every refusal is listed.

    ``gate_results`` is None while the verifier has not run: TRUST and SCAN are then refused as
    not evaluated, so a decision taken before the verifier never approves.
    """
    if not isinstance(environment, Environment):
        raise TypeError(f'environment must be an Environment, got {environment!r}')
    if not isinstance(release, Release):
        raise TypeError(f'release must be a Release, got {release!r}')
    if not isinstance(evidence, ApprovalEvidence):
        raise TypeError(f'evidence must be an ApprovalEvidence, got {evidence!r}')
    if not isinstance(block_reasons, tuple) or not all(isinstance(item, BlockReason) for item in block_reasons):
        raise TypeError('block_reasons must be a tuple of BlockReason')
    if gate_results is not None and (not isinstance(gate_results, tuple)
                                     or not all(isinstance(item, GateResult) for item in gate_results)):
        raise TypeError('gate_results must be None or a tuple of GateResult')
    policy = policy_for(environment)
    if policy is None:
        return ApprovalDecision(environment, None, (
            Refusal(ApprovalGate.POLICY, f'{environment.value} has no approval policy'),))
    refusals = []

    def refuse(gate, detail):
        refusals.append(Refusal(gate, detail))

    # PLAN: the missing approval is the only thing between the release and its promotion.
    if block_reasons != (BlockReason.APPROVAL_MISSING,):
        others = [reason.value for reason in block_reasons if reason is not BlockReason.APPROVAL_MISSING]
        if others:
            refuse(ApprovalGate.PLAN, 'the plan blocks the release for ' + ', '.join(others))
        else:
            refuse(ApprovalGate.PLAN, 'the plan does not show the release waiting for an approval')

    # IDENTITY: the evidence is of this release, this source and this build run.
    if evidence.release_id != release.ref.release_id:
        refuse(ApprovalGate.IDENTITY, f'the evidence is of release {evidence.release_id}, not {release.ref.release_id}')
    if evidence.source_sha != release.source_sha:
        refuse(ApprovalGate.IDENTITY, 'the evidence names another source commit')
    if (evidence.source_run, evidence.source_attempt) != (source_run, source_attempt):
        refuse(ApprovalGate.IDENTITY, 'the evidence names another build run or attempt')

    # TRUST and SCAN: exactly one result of each per member, bound to its digest, PASSED.
    images = {image.artifact: image.digest for image in release.images}
    for gate, label in ((Gate.TRUST, ApprovalGate.TRUST), (Gate.SCAN, ApprovalGate.SCAN)):
        if gate_results is None:
            refuse(label, NOT_EVALUATED)
            continue
        found = [result for result in gate_results if result.gate is gate]
        for artifact, digest in images.items():
            mine = [result for result in found if result.artifact == artifact]
            if len(mine) != 1:
                refuse(label, f'{artifact}: {len(mine)} result(s), exactly one is needed')
            elif mine[0].digest != digest:
                refuse(label, f'{artifact}: the result is of another digest')
            elif mine[0].status is not GateStatus.PASSED:
                refuse(label, f'{artifact}: {mine[0].status.value}')
        strangers = sorted({result.artifact for result in found if result.artifact not in images})
        if strangers:
            refuse(label, 'results of artifacts outside the release: ' + ', '.join(strangers))

    units = release.units
    # COVERAGE: one statement per unit; a required one passed for exactly the members of the unit.
    for unit in units:
        mine = [item for item in evidence.coverage if item.unit == unit]
        if len(mine) != 1:
            refuse(ApprovalGate.COVERAGE, f'{unit}: {len(mine)} statement(s), exactly one is needed')
            continue
        statement = mine[0]
        if type(statement.required) is not bool:
            refuse(ApprovalGate.COVERAGE, f'{unit}: the statement does not say whether coverage is required')
        elif statement.required:
            if statement.result != PASSED:
                refuse(ApprovalGate.COVERAGE, f'{unit}: the gate {statement.gate} gave {statement.result}')
            if tuple(sorted(statement.members)) != tuple(sorted(_members(unit))):
                refuse(ApprovalGate.COVERAGE, f'{unit}: the decision is not of exactly the members of the unit')
        elif statement.gate is not None or statement.result is not None:
            refuse(ApprovalGate.COVERAGE, f'{unit}: a statement that requires nothing names a gate or a result')
    strangers = sorted({str(item.unit) for item in evidence.coverage if item.unit not in units})
    if strangers:
        refuse(ApprovalGate.COVERAGE, 'statements of units outside the release: ' + ', '.join(strangers))

    # CONSUMER_SMOKE: one summary per unit, of this release, PASSED on the platforms of the policy,
    # each over the digests of the record.
    for unit in units:
        mine = [item for item in evidence.smoke if item.unit == unit]
        if len(mine) != 1:
            refuse(ApprovalGate.CONSUMER_SMOKE, f'{unit}: {len(mine)} summary(ies), exactly one is needed')
            continue
        summary = mine[0]
        if summary.release_id != release.ref.release_id:
            refuse(ApprovalGate.CONSUMER_SMOKE, f'{unit}: the summary is of release {summary.release_id}')
        if summary.result != PASSED:
            refuse(ApprovalGate.CONSUMER_SMOKE, f'{unit}: the summary is {summary.result}')
        platforms = dict(summary.platforms)
        if len(platforms) != len(summary.platforms) or sorted(platforms) != sorted(policy.smoke_platforms):
            refuse(ApprovalGate.CONSUMER_SMOKE,
                   f'{unit}: the platforms are {sorted(name for name, _ in summary.platforms)}, '
                   f'not {sorted(policy.smoke_platforms)}')
        for platform, result in summary.platforms:
            if result != PASSED:
                refuse(ApprovalGate.CONSUMER_SMOKE, f'{unit}: {platform} is {result}')
        expected = tuple(sorted((member, images[member]) for member in _members(unit)))
        if tuple(sorted(summary.digests)) != expected:
            refuse(ApprovalGate.CONSUMER_SMOKE, f'{unit}: the digests consumed are not the ones of the record')
    strangers = sorted({str(item.unit) for item in evidence.smoke if item.unit not in units})
    if strangers:
        refuse(ApprovalGate.CONSUMER_SMOKE, 'summaries of units outside the release: ' + ', '.join(strangers))

    return ApprovalDecision(environment, policy.policy_id, tuple(refusals))
