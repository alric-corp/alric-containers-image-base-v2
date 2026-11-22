"""Approval of a release by policy (owner decisions D20 and D51; #219 for DEV, #233 for HOM).

A release is approved by policy, in an environment that has a policy here, only when every fact
below holds for that exact release and for the digest of each of its members:

- PLAN: the promotion plan blocks the release for one reason alone, the missing approval. Any
  other reason (a hold, a quarantined digest, a diverged stable, a unit outside the promotion
  policy, a producer that is not accepted, a watermark ahead) refuses the approval. Where the
  approval comes before the copy (HOM), the destination has no record of the release yet and its
  plan cannot be read for it: the caller gives the reasons the promotion policy of the destination
  already gives without any state of the destination (``precopy_block_reasons``): the policy
  disabled, the producer not accepted, a unit outside its scope, a quarantined digest;
- DESTINATION: the checks of the destination passed. The caller runs them (they are not a port)
  and adds this refusal itself; ``decide`` never sees them;
- IDENTITY: the evidence names this release, its source commit and the build run of its record;
- DEV_PROMOTION, only where the policy asks for it (HOM): this release was approved by policy and
  promoted in DEV with the digests of the record. Two facts, both needed. The approval record the
  caller read in DEV for this release was written by one of the DEV policies this policy accepts
  (``policy:<id>@<revision>``). And the evidence carries the proof of the promotion, which is what
  an independent reading of the DEV promotion found: the reading is of DEV, of this release and
  source commit and of a promotion operation; its run concluded ``success`` and it ended complete,
  coherent and with exit 0; it found the DEV approval bound to the release; every unit of the
  release was PROMOTED with its effects CONFIRMED; and for every member the digest of the DEV record
  and the digest of the DEV ``stable`` are the digest of the record, with no hold. The approval of
  DEV alone is never enough, and neither is a promotion of part of the release;
- TRUST and SCAN: exactly one result of each gate per member, bound to the member and its digest,
  both PASSED (the results come from the same ``ArtifactVerifier`` the promotion uses);
- COVERAGE: one statement per unit; where a route gate claims the unit, its decision passed for
  exactly the members of the unit. A unit no route gate claims needs no statement of its own
  (owner answer P3 (a) of D51); SCAN never stands for a coverage that is required;
- CONSUMER_SMOKE: one summary per unit, of this release, PASSED on exactly the platforms of the
  policy, each having consumed the digests of the record.

``decide`` is pure: no port, no clock, no file. It collects every refusal instead of stopping at
the first, and it never approves on the absence of a fact. The rule is one for every environment:
what differs is the policy (its identifier, its platforms and the DEV policies whose approval it
asks for). Nothing of the DEV approval is inherited by HOM: TRUST, SCAN, COVERAGE and
CONSUMER_SMOKE are judged again, against the same record, which is the original one of DEV (the
approval of HOM comes before the copy, so HOM has no record of the release yet).

What it does not cover: whether the evidence it receives is true (the caller binds it to the runs
it came from); whether a unit has a route gate (the evidence says so; the producer of the evidence
derives it from the gates of its checkout); for the proof of the DEV promotion, anything that
changed in DEV after the reading (a later hold, another release made stable): the proof is what was
read then, not the state of DEV now; and, before the copy, the reasons that need the state of the
destination (a hold, a watermark ahead, a diverged stable), which the promotion judges. An
environment without a policy here is never approved by policy.
"""
from dataclasses import dataclass
from enum import StrEnum
import re

from distroless_factory.catalog.units import canonical_units
from distroless_factory.lifecycle.identity import (
    OperationAction, OperationId, ProducerIdentity, ReleaseId, UnitId,
)
from distroless_factory.lifecycle.model import (
    BlockReason, Environment, Gate, GateResult, GateStatus, PromotionPolicy, Release,
)

PASSED = 'PASSED'
NOT_EVALUATED = 'not evaluated'
PROMOTED, CONFIRMED, SUCCESS = 'PROMOTED', 'CONFIRMED', 'success'
# The approver of an approval by policy: the policy and the 40 hex revision of the package that
# applied it. Any other text (a login and its id, another prefix, a short revision) is not one.
_POLICY_APPROVER = re.compile(r'policy:([A-Za-z0-9][A-Za-z0-9-]{0,62})@([0-9a-f]{40})')


class ApprovalGate(StrEnum):
    """The facts an approval by policy requires. Values are part of the JSON report."""

    POLICY = 'POLICY'
    PLAN = 'PLAN'
    DESTINATION = 'DESTINATION'
    IDENTITY = 'IDENTITY'
    DEV_PROMOTION = 'DEV_PROMOTION'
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
    # The DEV policies whose approval this policy asks for, with the proof that the release was
    # promoted in DEV. Empty: the policy asks for neither (the release is approved where it is built).
    dev_policies: tuple[str, ...] = ()

    @property
    def dev_promotion(self) -> bool:
        """Whether the release must be proven approved by policy and promoted in DEV."""
        return bool(self.dev_policies)


# The policies in force. Changing one is a reviewed change of this file, and the identifier
# recorded with every approval names the policy and the revision of the package that applied it.
# HOM (D51, #233): the same rule and the same gates as DEV, judged again, plus the approval by
# policy and the promotion of DEV. The policy of this table enables nothing: the promotion policy of
# the environment (policies/promotion/<ENV>.json) still has to be enabled and to cover the release.
_POLICIES = (
    ApprovalPolicy('approval-DEV-1', Environment.DEV, ('linux/amd64', 'linux/arm64')),
    ApprovalPolicy('approval-HOM-1', Environment.HOM, ('linux/amd64', 'linux/arm64'),
                   dev_policies=('approval-DEV-1',)),
)


def policy_for(environment: Environment) -> ApprovalPolicy | None:
    """The approval policy of ``environment``, or None when it has none."""
    if not isinstance(environment, Environment):
        raise TypeError(f'environment must be an Environment, got {environment!r}')
    for policy in _POLICIES:
        if policy.environment is environment:
            return policy
    return None


def policy_approver(policy_id: str, revision: str) -> str:
    """The approver an approval by policy records: ``policy:<policy id>@<revision of the package>``.

    The revision is the 40 hex one of a pinned build. A reader of an approval record tells the act
    of a policy from any other approver by this exact form (``parse_policy_approver``).
    """
    approver = f'policy:{policy_id}@{revision}'
    if parse_policy_approver(approver) != (policy_id, revision):
        raise ValueError(f'{approver!r} is not the approver of an approval by policy')
    return approver


def parse_policy_approver(approver) -> tuple[str, str] | None:
    """(policy id, revision) of an approver written by a policy, or None for any other approver."""
    found = _POLICY_APPROVER.fullmatch(approver) if isinstance(approver, str) else None
    return None if found is None else (found[1], found[2])


def precopy_block_reasons(promotion: PromotionPolicy, release: Release,
                          producers: tuple[ProducerIdentity, ...],
                          quarantined: frozenset[str]) -> tuple[BlockReason, ...]:
    """What blocks ``release`` in the destination of ``promotion`` before it is copied there.

    The reasons the rules give a release that has no approval, from the promotion policy alone, in
    ``BlockReason`` order: the policy disabled, the producer not accepted, a unit outside the scope
    of the policy, the missing approval, a quarantined digest. They are the ones ``rules.evaluate``
    gives over a destination with no state, and a test holds the two together. The reasons that
    need the state of the destination (a hold, a watermark ahead, a diverged stable) are not here:
    the promotion judges them, on the state it reads.
    """
    if not isinstance(promotion, PromotionPolicy):
        raise TypeError(f'promotion must be a PromotionPolicy, got {promotion!r}')
    if not isinstance(release, Release):
        raise TypeError(f'release must be a Release, got {release!r}')
    if not isinstance(producers, tuple) or not all(isinstance(item, ProducerIdentity) for item in producers):
        raise TypeError('producers must be a tuple of ProducerIdentity')
    if not isinstance(quarantined, frozenset) or not all(isinstance(item, str) for item in quarantined):
        raise TypeError('quarantined must be a frozenset of digests')
    reasons = {BlockReason.APPROVAL_MISSING}
    if not promotion.enabled:
        reasons.add(BlockReason.POLICY_DISABLED)
    if release.ref.producer not in producers:
        reasons.add(BlockReason.PRODUCER_NOT_ACCEPTED)
    if not set(release.units) <= set(promotion.units):
        reasons.add(BlockReason.OUTSIDE_POLICY_SCOPE)
    if any(image.digest in quarantined for image in release.images):
        reasons.add(BlockReason.QUARANTINED)
    return tuple(reason for reason in BlockReason if reason in reasons)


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
class DevMemberEvidence:
    """What the reading of the DEV promotion found for one member."""

    member: str
    candidate: str | None          # the digest of the member in the DEV record of the release
    stable: str | None             # the digest the DEV ``stable`` of the member pointed to
    hold: str | None               # the cause of the hold on the DEV state; None when it was not held


@dataclass(frozen=True)
class DevUnitEvidence:
    """What the reading of the DEV promotion found for one unit."""

    unit: UnitId
    outcome: str                   # PROMOTED when the DEV operation promoted the unit
    effects: str                   # CONFIRMED when every effect of that promotion was read back
    members: tuple[DevMemberEvidence, ...]


@dataclass(frozen=True)
class DevPromotionEvidence:
    """The proof that a release was approved and promoted in DEV: one independent reading of it."""

    environment: Environment       # the environment that was read
    release_id: ReleaseId
    source_sha: str
    operation: OperationId         # the DEV operation the reading observed
    run: str                       # the run and the attempt of the reading itself
    attempt: str
    conclusion: str                # how that run concluded
    exit_code: int                 # the exit of the reading: 0 only when complete and coherent
    complete: bool                 # every read of the reading concluded
    coherent: bool                 # every check of the reading matched
    approval_binds_release: bool   # the DEV approval read binds this release
    units: tuple[DevUnitEvidence, ...]


@dataclass(frozen=True)
class ApprovalEvidence:
    """The evidence gathered for one release, outside the verifier and the plan."""

    release_id: ReleaseId
    source_sha: str
    source_run: str
    source_attempt: str
    coverage: tuple[CoverageEvidence, ...]
    smoke: tuple[SmokeEvidence, ...]
    dev_promotion: DevPromotionEvidence | None = None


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
           evidence: ApprovalEvidence, *, origin_approver: str | None = None) -> ApprovalDecision:
    """Whether ``release`` is approved by the policy of ``environment``; every refusal is listed.

    ``gate_results`` is None while the verifier has not run: TRUST and SCAN are then refused as
    not evaluated, so a decision taken before the verifier never approves. ``origin_approver`` is
    the approver of the approval record the caller read in DEV for this release, None when there
    is none; only a policy that asks for the DEV promotion judges it.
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
    if evidence.dev_promotion is not None and not isinstance(evidence.dev_promotion, DevPromotionEvidence):
        raise TypeError('the proof of the DEV promotion must be None or a DevPromotionEvidence')
    if origin_approver is not None and not isinstance(origin_approver, str):
        raise TypeError('origin_approver must be None or the approver text of the DEV approval')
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

    images = {image.artifact: image.digest for image in release.images}
    # DEV_PROMOTION: where the policy asks for it, the release was approved by policy and promoted
    # in DEV with the digests of the record; where it does not, a proof is not part of the evidence.
    proof = evidence.dev_promotion
    if not policy.dev_promotion:
        if proof is not None:
            refuse(ApprovalGate.DEV_PROMOTION, 'the policy asks for no proof of a DEV promotion and one was given')
    else:
        written_by = parse_policy_approver(origin_approver)
        if origin_approver is None:
            refuse(ApprovalGate.DEV_PROMOTION, 'the release has no approval in DEV')
        elif written_by is None or written_by[0] not in policy.dev_policies:
            refuse(ApprovalGate.DEV_PROMOTION, 'the approval of DEV was not written by a policy this policy accepts')
        if proof is None:
            refuse(ApprovalGate.DEV_PROMOTION, 'no proof that the release was promoted in DEV')
        else:
            for detail in _dev_promotion(release, images, proof):
                refuse(ApprovalGate.DEV_PROMOTION, detail)

    # TRUST and SCAN: exactly one result of each per member, bound to its digest, PASSED.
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


def _dev_promotion(release, images, proof):
    """Every reason why ``proof`` does not show ``release`` approved and promoted in DEV; none when it does."""
    if proof.environment is not Environment.DEV:
        yield f'the proof is of {getattr(proof.environment, "value", proof.environment)}, not of DEV'
    if proof.release_id != release.ref.release_id:
        yield f'the proof is of release {proof.release_id}, not {release.ref.release_id}'
    if proof.source_sha != release.source_sha:
        yield 'the proof names another source commit'
    if not isinstance(proof.operation, OperationId) or proof.operation.action is not OperationAction.PROMOTE:
        yield 'the proof is not of a promotion operation'
    # The reading itself: its run concluded with success, and it ended complete, coherent and with 0.
    if proof.conclusion != SUCCESS:
        yield f'the run of the DEV reading concluded {proof.conclusion}'
    if type(proof.exit_code) is not int or proof.exit_code != 0:
        yield f'the DEV reading ended with exit {proof.exit_code}'
    if proof.complete is not True:
        yield 'the DEV reading is not complete'
    if proof.coherent is not True:
        yield 'the DEV reading is not coherent'
    # The approval of DEV, which alone is never enough, and then the promotion of the whole release.
    if proof.approval_binds_release is not True:
        yield 'the DEV reading does not show the DEV approval bound to the release'
    units = release.units
    for unit in units:
        mine = [item for item in proof.units if item.unit == unit]
        if len(mine) != 1:
            yield f'{unit}: {len(mine)} entry(ies) in the proof, exactly one is needed'
            continue
        found = mine[0]
        if found.outcome != PROMOTED:
            yield f'{unit}: the DEV operation ended {found.outcome}, not {PROMOTED}'
        if found.effects != CONFIRMED:
            yield f'{unit}: the effects of the DEV promotion are {found.effects}, not {CONFIRMED}'
        if sorted(item.member for item in found.members) != sorted(_members(unit)):
            yield f'{unit}: the proof is not of exactly the members of the unit'
            continue
        for item in found.members:
            if item.candidate != images[item.member]:
                yield f'{item.member}: the digest promoted in DEV is not the one of the record'
            if item.stable != images[item.member]:
                yield f'{item.member}: the DEV stable is not the digest of the record'
            if item.hold is not None:
                yield f'{item.member}: held in DEV when read ({item.hold})'
    strangers = sorted({str(item.unit) for item in proof.units if item.unit not in units})
    if strangers:
        yield 'units outside the release: ' + ', '.join(strangers)
