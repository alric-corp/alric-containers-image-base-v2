"""The pure rule of the approval by policy (D20, D51; #219 and #233): ``approval_policy.decide``.

Each test starts from the facts that approve and changes one. The refusal that decided is asserted
by its gate and its text, never only by "not approved": a counter-proof that passed for another
reason would hide a dead rule.

The rule is one for DEV and for HOM. The classes of DEV come first and are the ones of #219. The
ones of HOM (#233, part B) follow: the policy of HOM asks, besides every gate of DEV judged again,
for the approval by policy and the promotion of DEV.
"""
from dataclasses import replace
from datetime import timedelta
import unittest
from unittest import mock

from distroless_factory.lifecycle import approval_policy as policy
from distroless_factory.lifecycle import rules
from distroless_factory.lifecycle.approval_policy import (
    ApprovalEvidence, ApprovalGate, CoverageEvidence, DevMemberEvidence, DevPromotionEvidence, DevUnitEvidence,
    SmokeEvidence, decide, parse_policy_approver, policy_approver, policy_for, precopy_block_reasons,
)
from distroless_factory.lifecycle.identity import OperationId, ReleaseId, UnitId
from distroless_factory.lifecycle.model import (
    ArtifactState, BlockReason, Environment, Gate, GateResult, GateStatus, PromotionPolicy, StableObservation,
    UnitObservation,
)
from tests.unit.lifecycle.usecase_fakes import DEV, GO, HOM, NOW, OTHER, PRODUCER, PY, digest, release

WAITING = (BlockReason.APPROVAL_MISSING,)
PLATFORMS = (('linux/amd64', 'PASSED'), ('linux/arm64', 'PASSED'))
ROUTE = UnitId('dotnet10')
REVISION = 'c' * 40
DEV_APPROVER = f'policy:approval-DEV-1@{REVISION}'
DEV_OPERATION = OperationId.parse('op-promote-r200-a1')


def gates(candidate, **failed):
    """One TRUST and one SCAN per member, PASSED unless ``failed`` names (artifact, gate)."""
    def one(image, gate):
        status = failed.get(f'{image.artifact}:{gate.value}', GateStatus.PASSED)
        return GateResult(gate, image.artifact, image.digest, status,
                          '' if status is GateStatus.PASSED else 'the gate did not accept the image')
    return tuple(one(image, gate) for image in candidate.images for gate in Gate)


def smoke(candidate, unit, **changes):
    members = tuple((name, candidate.image(name).digest) for name in unit.unit.members)
    return replace(SmokeEvidence(unit, candidate.ref.release_id, 'PASSED', PLATFORMS, members), **changes)


def evidence(candidate, coverage=None, smokes=None, **changes):
    coverage = tuple(CoverageEvidence(unit, False, None, None, ()) for unit in candidate.units) \
        if coverage is None else coverage
    smokes = tuple(smoke(candidate, unit) for unit in candidate.units) if smokes is None else smokes
    return replace(ApprovalEvidence(candidate.ref.release_id, candidate.source_sha, '100', '1', coverage, smokes),
                   **changes)


def judge(candidate, *, environment=DEV, reasons=WAITING, results='default', given=None, run='100', attempt='1'):
    results = gates(candidate) if results == 'default' else results
    return decide(environment, candidate, run, attempt, reasons, results,
                  evidence(candidate) if given is None else given)


def refusals(decision):
    return [(item.gate, item.detail) for item in decision.refusals]


def proof(candidate, units=None, **changes):
    """What a complete and coherent reading of the DEV promotion of ``candidate`` found."""
    found = tuple(DevUnitEvidence(unit, 'PROMOTED', 'CONFIRMED', tuple(
        DevMemberEvidence(name, candidate.image(name).digest, candidate.image(name).digest, None)
        for name in unit.unit.members)) for unit in candidate.units) if units is None else units
    return replace(DevPromotionEvidence(DEV, candidate.ref.release_id, candidate.source_sha, DEV_OPERATION, '300', '1',
                                        'success', 0, True, True, True, found), **changes)


def member(subject, unit, name, **changes):
    """The units of the proof of the release ``subject`` with one member of ``unit`` changed."""
    return tuple(replace(entry, members=tuple(replace(item, **changes) if item.member == name else item
                                              for item in entry.members)) if entry.unit == unit else entry
                 for entry in proof(subject).units)


def judge_hom(candidate, *, reasons=WAITING, results='default', given=None, approver=DEV_APPROVER, **changes):
    """``decide`` for HOM over the facts that approve: every gate of DEV, the approval and the promotion of DEV."""
    given = evidence(candidate, dev_promotion=proof(candidate, **changes)) if given is None else given
    return decide(HOM, candidate, '100', '1', reasons, gates(candidate) if results == 'default' else results, given,
                  origin_approver=approver)


class PolicyTableTests(unittest.TestCase):
    def test_dev_and_hom_each_have_a_policy_of_their_own(self):
        # Until #233, part B, HOM had no policy here and this test said so.
        self.assertEqual(policy_for(DEV).policy_id, 'approval-DEV-1')
        self.assertEqual(policy_for(DEV).smoke_platforms, ('linux/amd64', 'linux/arm64'))
        self.assertEqual(policy_for(HOM).policy_id, 'approval-HOM-1')
        self.assertEqual(policy_for(HOM).smoke_platforms, ('linux/amd64', 'linux/arm64'))
        self.assertEqual([item.environment for item in policy._POLICIES], [Environment.DEV, Environment.HOM])
        self.assertEqual(len({item.policy_id for item in policy._POLICIES}), 2)

    def test_only_the_policy_of_hom_asks_for_the_approval_and_the_promotion_of_dev(self):
        self.assertEqual((policy_for(DEV).dev_policies, policy_for(DEV).dev_promotion), ((), False))
        self.assertEqual((policy_for(HOM).dev_policies, policy_for(HOM).dev_promotion), (('approval-DEV-1',), True))
        # The DEV policy HOM accepts is the one of this table, not a text of its own.
        self.assertEqual(policy_for(HOM).dev_policies, (policy_for(DEV).policy_id,))

    def test_text_is_not_an_environment(self):
        for value in ('DEV', None, 1):
            with self.subTest(value=value), self.assertRaises(TypeError):
                policy_for(value)


class ApprovedTests(unittest.TestCase):
    def test_every_fact_holds_for_one_unit_and_for_two(self):
        for units in ((GO,), (GO, PY)):
            with self.subTest(units=units):
                decision = judge(release(units=units))
                self.assertEqual((decision.approved, decision.policy_id, decision.refusals),
                                 (True, 'approval-DEV-1', ()))

    def test_a_route_unit_is_approved_with_its_gate_passed_for_its_members(self):
        candidate = release(units=(ROUTE,))
        coverage = (CoverageEvidence(ROUTE, True, 'dotnet_gate', 'PASSED', ('dotnet10-dev', 'dotnet10')),)
        self.assertTrue(judge(candidate, given=evidence(candidate, coverage=coverage)).approved)


class EnvironmentIsolationTests(unittest.TestCase):
    """The facts that approve in DEV never approve in HOM, and an environment without policy is never approved."""

    def test_hom_is_refused_with_every_fact_of_an_approval(self):
        # Every fact of an approval of DEV, and nothing of the approval or of the promotion of DEV:
        # until #233, part B, the refusal was "HOM has no approval policy".
        candidate = release(units=(GO,))
        self.assertTrue(judge(candidate).approved)
        decision = judge(candidate, environment=HOM)
        self.assertEqual((decision.approved, decision.policy_id), (False, 'approval-HOM-1'))
        self.assertEqual(refusals(decision), [
            (ApprovalGate.DEV_PROMOTION, 'the release has no approval in DEV'),
            (ApprovalGate.DEV_PROMOTION, 'no proof that the release was promoted in DEV')])

    def test_a_decision_without_policy_is_never_approved_even_with_no_refusal(self):
        self.assertFalse(policy.ApprovalDecision(HOM, None, ()).approved)

    def test_an_environment_taken_out_of_the_table_is_refused_with_every_fact(self):
        candidate = release(units=(GO,))
        only_dev = tuple(item for item in policy._POLICIES if item.environment is DEV)
        with mock.patch.object(policy, '_POLICIES', only_dev):
            decision = judge_hom(candidate)
        self.assertEqual((decision.approved, decision.policy_id), (False, None))
        self.assertEqual(refusals(decision), [(ApprovalGate.POLICY, 'HOM has no approval policy')])

    def test_dev_takes_no_proof_of_a_dev_promotion_and_does_not_judge_an_origin_approver(self):
        candidate = release(units=(GO,))
        given = evidence(candidate, dev_promotion=proof(candidate))
        self.assertEqual(refusals(judge(candidate, given=given)), [
            (ApprovalGate.DEV_PROMOTION, 'the policy asks for no proof of a DEV promotion and one was given')])
        for approver in (None, DEV_APPROVER, 'owner-login:1'):
            with self.subTest(approver=approver):
                decision = decide(DEV, candidate, '100', '1', WAITING, gates(candidate), evidence(candidate),
                                  origin_approver=approver)
                self.assertEqual((decision.approved, decision.policy_id), (True, 'approval-DEV-1'))


class PlanTests(unittest.TestCase):
    def test_any_other_block_reason_refuses_and_is_named(self):
        candidate = release(units=(GO,))
        for other in BlockReason:
            if other is BlockReason.APPROVAL_MISSING:
                continue
            for reasons in ((other,), (BlockReason.APPROVAL_MISSING, other)):
                with self.subTest(reasons=reasons):
                    decision = judge(candidate, reasons=reasons)
                    self.assertEqual(refusals(decision),
                                     [(ApprovalGate.PLAN, f'the plan blocks the release for {other.value}')])

    def test_a_release_that_is_not_waiting_for_an_approval_is_refused(self):
        decision = judge(release(units=(GO,)), reasons=())
        self.assertEqual(refusals(decision),
                         [(ApprovalGate.PLAN, 'the plan does not show the release waiting for an approval')])


class IdentityTests(unittest.TestCase):
    def test_evidence_of_another_release_source_or_run_is_refused(self):
        candidate = release(units=(GO,))
        cases = {
            'release': (dict(release_id=ReleaseId.parse('r101-a1')), 'the evidence is of release r101-a1, not r100-a1'),
            'source': (dict(source_sha='b' * 40), 'the evidence names another source commit'),
            'run': (dict(source_run='101'), 'the evidence names another build run or attempt'),
            'attempt': (dict(source_attempt='2'), 'the evidence names another build run or attempt'),
        }
        for name, (changes, text) in cases.items():
            with self.subTest(case=name):
                decision = judge(candidate, given=evidence(candidate, **changes))
                self.assertEqual(refusals(decision), [(ApprovalGate.IDENTITY, text)])

    def test_the_run_of_the_record_decides_not_the_one_of_the_evidence(self):
        candidate = release(units=(GO,))
        decision = judge(candidate, run='999')
        self.assertEqual(refusals(decision),
                         [(ApprovalGate.IDENTITY, 'the evidence names another build run or attempt')])


class VerifierTests(unittest.TestCase):
    def test_a_failed_gate_of_one_member_refuses_and_names_the_member(self):
        candidate = release(units=(GO,))
        for gate, label in ((Gate.TRUST, ApprovalGate.TRUST), (Gate.SCAN, ApprovalGate.SCAN)):
            for image in candidate.images:
                with self.subTest(gate=gate, member=image.artifact):
                    results = gates(candidate, **{f'{image.artifact}:{gate.value}': GateStatus.FAILED})
                    self.assertEqual(refusals(judge(candidate, results=results)), [(label, f'{image.artifact}: FAILED')])

    def test_results_not_run_missing_doubled_or_of_another_digest_refuse(self):
        candidate = release(units=(GO,))
        first = candidate.images[0]
        good = gates(candidate)
        trust = next(item for item in good if item.gate is Gate.TRUST and item.artifact == first.artifact)
        cases = {
            'not run': (None, [(ApprovalGate.TRUST, 'not evaluated'), (ApprovalGate.SCAN, 'not evaluated')]),
            'missing': (tuple(item for item in good if item is not trust),
                        [(ApprovalGate.TRUST, f'{first.artifact}: 0 result(s), exactly one is needed')]),
            'doubled': (good + (trust,), [(ApprovalGate.TRUST, f'{first.artifact}: 2 result(s), exactly one is needed')]),
            'other digest': (tuple(replace(item, digest=digest(7)) if item is trust else item for item in good),
                             [(ApprovalGate.TRUST, f'{first.artifact}: the result is of another digest')]),
            'stranger': (good + (GateResult(Gate.SCAN, 'python3-14', digest(8), GateStatus.PASSED),),
                         [(ApprovalGate.SCAN, 'results of artifacts outside the release: python3-14')]),
        }
        for name, (results, expected) in cases.items():
            with self.subTest(case=name):
                self.assertEqual(refusals(judge(candidate, results=results)), expected)


class CoverageTests(unittest.TestCase):
    def setUp(self):
        self.candidate = release(units=(ROUTE,))
        self.passed = CoverageEvidence(ROUTE, True, 'dotnet_gate', 'PASSED', ('dotnet10', 'dotnet10-dev'))

    def refused(self, *coverage):
        return refusals(judge(self.candidate, given=evidence(self.candidate, coverage=coverage)))

    def test_a_required_coverage_that_did_not_pass_refuses_whatever_the_scan_says(self):
        for result in ('INCONCLUSIVE', 'REJECT', 'INDETERMINATE', 'MISSING', None, 'passed'):
            with self.subTest(result=result):
                self.assertEqual(self.refused(replace(self.passed, result=result)),
                                 [(ApprovalGate.COVERAGE, f'dotnet10: the gate dotnet_gate gave {result}')])

    def test_a_decision_of_other_members_refuses(self):
        for members in (('dotnet10',), ('dotnet10', 'dotnet10-dev', 'go1-26'), ()):
            with self.subTest(members=members):
                self.assertEqual(self.refused(replace(self.passed, members=members)), [
                    (ApprovalGate.COVERAGE, 'dotnet10: the decision is not of exactly the members of the unit')])

    def test_no_statement_two_statements_and_a_stranger_refuse(self):
        self.assertEqual(self.refused(), [(ApprovalGate.COVERAGE, 'dotnet10: 0 statement(s), exactly one is needed')])
        self.assertEqual(self.refused(self.passed, self.passed),
                         [(ApprovalGate.COVERAGE, 'dotnet10: 2 statement(s), exactly one is needed')])
        self.assertEqual(self.refused(self.passed, CoverageEvidence(GO, False, None, None, ())),
                         [(ApprovalGate.COVERAGE, 'statements of units outside the release: go1-26')])

    def test_a_statement_that_requires_nothing_names_no_gate_and_no_result(self):
        for changes in (dict(gate='dotnet_gate'), dict(result='PASSED')):
            with self.subTest(changes=changes):
                statement = replace(CoverageEvidence(ROUTE, False, None, None, ()), **changes)
                self.assertEqual(self.refused(statement), [
                    (ApprovalGate.COVERAGE, 'dotnet10: a statement that requires nothing names a gate or a result')])

    def test_required_must_be_a_boolean(self):
        self.assertEqual(self.refused(replace(self.passed, required='yes')), [
            (ApprovalGate.COVERAGE, 'dotnet10: the statement does not say whether coverage is required')])


class SmokeTests(unittest.TestCase):
    def setUp(self):
        self.candidate = release(units=(GO,))

    def refused(self, *smokes):
        return refusals(judge(self.candidate, given=evidence(self.candidate, smokes=smokes)))

    def test_one_platform_that_did_not_pass_refuses_and_is_named(self):
        for platform in ('linux/amd64', 'linux/arm64'):
            for result in ('FAILED', 'MISSING'):
                with self.subTest(platform=platform, result=result):
                    platforms = tuple((name, result if name == platform else 'PASSED') for name, _ in PLATFORMS)
                    self.assertEqual(self.refused(smoke(self.candidate, GO, platforms=platforms)),
                                     [(ApprovalGate.CONSUMER_SMOKE, f'go1-26: {platform} is {result}')])

    def test_the_platforms_must_be_exactly_the_ones_of_the_policy(self):
        cases = {'one missing': PLATFORMS[:1], 'one more': PLATFORMS + (('linux/riscv64', 'PASSED'),),
                 'repeated': PLATFORMS + PLATFORMS[:1], 'none': ()}
        for name, platforms in cases.items():
            with self.subTest(case=name):
                found = self.refused(smoke(self.candidate, GO, platforms=platforms))
                self.assertEqual(len(found), 1)
                self.assertEqual(found[0][0], ApprovalGate.CONSUMER_SMOKE)
                self.assertIn("not ['linux/amd64', 'linux/arm64']", found[0][1])

    def test_a_summary_that_is_not_passed_or_is_of_another_release_refuses(self):
        self.assertEqual(self.refused(smoke(self.candidate, GO, result='FAILED')),
                         [(ApprovalGate.CONSUMER_SMOKE, 'go1-26: the summary is FAILED')])
        self.assertEqual(self.refused(smoke(self.candidate, GO, release_id=ReleaseId.parse('r99-a1'))),
                         [(ApprovalGate.CONSUMER_SMOKE, 'go1-26: the summary is of release r99-a1')])

    def test_digests_that_are_not_the_ones_of_the_record_refuse(self):
        good = dict(smoke(self.candidate, GO).digests)
        cases = {
            'another digest': {**good, 'go1-26': digest(5)},
            'a member missing': {'go1-26': good['go1-26']},
            'a member more': {**good, 'python3-14': digest(6)},
            'none': {},
        }
        for name, digests in cases.items():
            with self.subTest(case=name):
                self.assertEqual(self.refused(smoke(self.candidate, GO, digests=tuple(digests.items()))), [
                    (ApprovalGate.CONSUMER_SMOKE, 'go1-26: the digests consumed are not the ones of the record')])

    def test_no_summary_two_summaries_and_a_stranger_refuse(self):
        one = smoke(self.candidate, GO)
        self.assertEqual(self.refused(), [(ApprovalGate.CONSUMER_SMOKE, 'go1-26: 0 summary(ies), exactly one is needed')])
        self.assertEqual(self.refused(one, one),
                         [(ApprovalGate.CONSUMER_SMOKE, 'go1-26: 2 summary(ies), exactly one is needed')])
        other = release(units=(PY,))
        self.assertEqual(self.refused(one, replace(smoke(other, PY), release_id=self.candidate.ref.release_id)),
                         [(ApprovalGate.CONSUMER_SMOKE, 'summaries of units outside the release: python3-14')])

    def test_each_unit_of_a_release_of_two_needs_its_own_summary(self):
        both = release(units=(GO, PY))
        decision = judge(both, given=evidence(both, smokes=(smoke(both, GO),)))
        self.assertEqual(refusals(decision),
                         [(ApprovalGate.CONSUMER_SMOKE, 'python3-14: 0 summary(ies), exactly one is needed')])


class GateNamesTests(unittest.TestCase):
    def test_the_gates_are_these_and_decide_never_refuses_for_the_destination(self):
        self.assertEqual([gate.value for gate in ApprovalGate],
                         ['POLICY', 'PLAN', 'DESTINATION', 'IDENTITY', 'DEV_PROMOTION', 'TRUST', 'SCAN', 'COVERAGE',
                          'CONSUMER_SMOKE'])
        candidate = release(units=(GO,))
        worst = decide(DEV, candidate, '9', '9', (BlockReason.UNIT_HELD,), (), evidence(candidate, coverage=(), smokes=()))
        self.assertNotIn(ApprovalGate.DESTINATION, [item.gate for item in worst.refusals])


class EveryRefusalIsListedTests(unittest.TestCase):
    def test_the_refusals_of_different_gates_come_together_in_gate_order(self):
        candidate = release(units=(GO,))
        results = gates(candidate, **{'go1-26:SCAN': GateStatus.FAILED})
        given = evidence(candidate, coverage=(), smokes=(), source_sha='b' * 40)
        decision = decide(DEV, candidate, '100', '1', (BlockReason.UNIT_HELD,), results, given)
        self.assertFalse(decision.approved)
        self.assertEqual([item.gate for item in decision.refusals],
                         [ApprovalGate.PLAN, ApprovalGate.IDENTITY, ApprovalGate.SCAN, ApprovalGate.COVERAGE,
                          ApprovalGate.CONSUMER_SMOKE])


class InputTypeTests(unittest.TestCase):
    def test_wrong_types_are_type_errors_not_refusals(self):
        candidate = release(units=(GO,))
        good = dict(environment=DEV, release=candidate, source_run='100', source_attempt='1', block_reasons=WAITING,
                    gate_results=gates(candidate), evidence=evidence(candidate))
        for key, value in (('environment', 'DEV'), ('release', None), ('block_reasons', ['APPROVAL_MISSING']),
                           ('block_reasons', ('APPROVAL_MISSING',)), ('gate_results', list(gates(candidate))),
                           ('gate_results', ('TRUST',)), ('evidence', {})):
            with self.subTest(key=key, value=value), self.assertRaises(TypeError):
                decide(**{**good, key: value})

    def test_a_proof_or_an_origin_approver_of_another_type_is_a_type_error(self):
        candidate = release(units=(GO,))
        good = dict(environment=HOM, release=candidate, source_run='100', source_attempt='1', block_reasons=WAITING,
                    gate_results=gates(candidate), evidence=evidence(candidate, dev_promotion=proof(candidate)),
                    origin_approver=DEV_APPROVER)
        self.assertTrue(decide(**good).approved)
        for key, value in (('evidence', evidence(candidate, dev_promotion={'release': 'r100-a1'})),
                           ('evidence', evidence(candidate, dev_promotion=True)), ('origin_approver', 1),
                           ('origin_approver', b'policy:approval-DEV-1@' + b'c' * 40)):
            with self.subTest(key=key, value=value), self.assertRaises(TypeError):
                decide(**{**good, key: value})


# --- HOM (#233, part B) ---------------------------------------------------------------------------

class ApproverFormTests(unittest.TestCase):
    """``policy:<policy id>@<40 hex revision>``: the one form of the approver of an approval by policy."""

    def test_the_approver_is_built_and_read_back(self):
        for policy_id in ('approval-DEV-1', 'approval-HOM-1'):
            with self.subTest(policy_id=policy_id):
                approver = policy_approver(policy_id, REVISION)
                self.assertEqual(approver, f'policy:{policy_id}@{REVISION}')
                self.assertEqual(parse_policy_approver(approver), (policy_id, REVISION))

    def test_any_other_text_is_not_the_approver_of_a_policy(self):
        good = f'policy:approval-HOM-1@{REVISION}'
        for text in ('owner-login:1', 'policy:approval-HOM-1', f'policy:approval-HOM-1@{REVISION[:39]}',
                     f'policy:approval-HOM-1@{REVISION}c', f'policy:approval-HOM-1@{"C" * 40}', f'policy:@{REVISION}',
                     f'Policy:approval-HOM-1@{REVISION}', ' ' + good, good + '\n', good + ' ', f'x{good}',
                     f'policy:approval HOM@{REVISION}', f'policy:-approval@{REVISION}', '', None, 1,
                     good.encode()):
            with self.subTest(text=text):
                self.assertIsNone(parse_policy_approver(text))

    def test_an_approver_is_never_built_from_a_revision_or_an_identifier_that_is_not_one(self):
        for policy_id, revision in (('approval-HOM-1', 'c' * 39), ('approval-HOM-1', 'unavailable'),
                                    ('approval-HOM-1', 'C' * 40), ('', REVISION), ('approval HOM', REVISION),
                                    ('approval-HOM-1@x', REVISION)):
            with self.subTest(policy_id=policy_id, revision=revision), self.assertRaises(ValueError):
                policy_approver(policy_id, revision)


class PrecopyBlockReasonsTests(unittest.TestCase):
    """What the promotion policy of the destination says of a release it has not received yet."""

    def setUp(self):
        self.candidate = release(units=(GO, PY))
        self.enabled = PromotionPolicy(HOM, True, (GO, PY), timedelta(0))

    def reasons(self, promotion=None, *, candidate=None, producers=(PRODUCER,), quarantined=frozenset()):
        return precopy_block_reasons(self.enabled if promotion is None else promotion,
                                     self.candidate if candidate is None else candidate, producers, quarantined)

    def test_an_enabled_policy_that_covers_the_release_leaves_only_the_missing_approval(self):
        self.assertEqual(self.reasons(), (BlockReason.APPROVAL_MISSING,))

    def test_a_disabled_policy_blocks_and_is_named(self):
        self.assertEqual(self.reasons(replace(self.enabled, enabled=False)),
                         (BlockReason.POLICY_DISABLED, BlockReason.APPROVAL_MISSING))
        # The policy of HOM as it is published today: disabled and with no unit.
        self.assertEqual(self.reasons(PromotionPolicy(HOM, False, (), timedelta(0))),
                         (BlockReason.POLICY_DISABLED, BlockReason.OUTSIDE_POLICY_SCOPE,
                          BlockReason.APPROVAL_MISSING))

    def test_a_unit_outside_the_scope_a_quarantined_digest_and_a_producer_not_accepted_block(self):
        cases = {
            'scope': (dict(promotion=replace(self.enabled, units=(GO,))), BlockReason.OUTSIDE_POLICY_SCOPE),
            'quarantine': (dict(quarantined=frozenset({self.candidate.images[-1].digest})), BlockReason.QUARANTINED),
            'producer': (dict(producers=(OTHER,)), BlockReason.PRODUCER_NOT_ACCEPTED),
            'no producer': (dict(producers=()), BlockReason.PRODUCER_NOT_ACCEPTED),
        }
        for name, (changes, reason) in cases.items():
            with self.subTest(case=name):
                found = self.reasons(**changes)
                self.assertEqual(set(found), {reason, BlockReason.APPROVAL_MISSING})
                self.assertEqual(found, tuple(item for item in BlockReason if item in found))

    def test_a_quarantined_digest_of_another_release_does_not_block(self):
        self.assertEqual(self.reasons(quarantined=frozenset({digest(999_999)})), (BlockReason.APPROVAL_MISSING,))

    def test_the_reasons_are_the_ones_the_rules_give_over_a_destination_with_no_state(self):
        # The helper repeats four conditions of rules.evaluate. This holds the two together: over a
        # destination where no artifact has a state or a stable, the rules give exactly these.
        def empty(candidate):
            return tuple(UnitObservation(unit, HOM, tuple(ArtifactState(HOM, name) for name in unit.unit.members),
                                         tuple(StableObservation(HOM, name, None) for name in unit.unit.members))
                         for unit in candidate.units)

        one, both = release(units=(GO,)), self.candidate
        quarantine = frozenset({both.images[0].digest})
        for candidate in (one, both):
            for enabled in (True, False):
                for units in ((GO, PY), (GO,), (PY,), ()):
                    if enabled and not units:
                        continue
                    for producers in ((PRODUCER,), (OTHER,), (PRODUCER, OTHER)):
                        for quarantined in (frozenset(), quarantine):
                            promotion = PromotionPolicy(HOM, enabled, units, timedelta(0))
                            with self.subTest(units=candidate.units, enabled=enabled, scope=units,
                                              producers=producers, quarantined=bool(quarantined)):
                                expected = rules.evaluate(candidate, None, empty(candidate), promotion, producers,
                                                          quarantined, NOW, requested=candidate.ref)
                                self.assertEqual(precopy_block_reasons(promotion, candidate, producers, quarantined),
                                                 expected.reasons)

    def test_wrong_types_are_type_errors(self):
        good = dict(promotion=self.enabled, release=self.candidate, producers=(PRODUCER,), quarantined=frozenset())
        for key, value in (('promotion', None), ('promotion', 'HOM'), ('release', None), ('producers', [PRODUCER]),
                           ('producers', ('factory/v1',)), ('quarantined', set()), ('quarantined', frozenset({1}))):
            with self.subTest(key=key, value=value), self.assertRaises(TypeError):
                precopy_block_reasons(**{**good, key: value})


class HomApprovedTests(unittest.TestCase):
    def test_every_fact_holds_for_one_unit_and_for_two(self):
        for units in ((GO,), (GO, PY)):
            with self.subTest(units=units):
                decision = judge_hom(release(units=units))
                self.assertEqual((decision.approved, decision.policy_id, decision.refusals),
                                 (True, 'approval-HOM-1', ()))

    def test_a_route_unit_is_approved_with_its_gate_passed_and_its_promotion_proven(self):
        candidate = release(units=(ROUTE,))
        coverage = (CoverageEvidence(ROUTE, True, 'dotnet_gate', 'PASSED', ('dotnet10-dev', 'dotnet10')),)
        given = evidence(candidate, coverage=coverage, dev_promotion=proof(candidate))
        self.assertTrue(judge_hom(candidate, given=given).approved)

    def test_another_promotion_operation_of_dev_that_proves_the_same_facts_is_accepted(self):
        # The rule does not know which operation promoted the release, and needs not: what it asks is
        # that a promotion of this release, with these digests, was read complete and coherent.
        candidate = release(units=(GO,))
        self.assertTrue(judge_hom(candidate, operation=OperationId.parse('op-promote-r999-a3')).approved)


class HomJudgesEveryGateAgainTests(unittest.TestCase):
    """Nothing of the approval of DEV is inherited: a perfect proof of DEV does not stand for a gate."""

    def setUp(self):
        self.candidate = release(units=(GO,))

    def test_trust_or_scan_failed_on_one_member_refuses_whatever_dev_proved(self):
        for gate, label in ((Gate.TRUST, ApprovalGate.TRUST), (Gate.SCAN, ApprovalGate.SCAN)):
            for image in self.candidate.images:
                with self.subTest(gate=gate, member=image.artifact):
                    results = gates(self.candidate, **{f'{image.artifact}:{gate.value}': GateStatus.FAILED})
                    self.assertEqual(refusals(judge_hom(self.candidate, results=results)),
                                     [(label, f'{image.artifact}: FAILED')])

    def test_the_verifier_not_run_or_a_result_of_another_digest_refuses(self):
        self.assertEqual(refusals(judge_hom(self.candidate, results=None)),
                         [(ApprovalGate.TRUST, 'not evaluated'), (ApprovalGate.SCAN, 'not evaluated')])
        first = self.candidate.images[0]
        results = tuple(replace(item, digest=digest(7)) if (item.gate, item.artifact) == (Gate.SCAN, first.artifact)
                        else item for item in gates(self.candidate))
        self.assertEqual(refusals(judge_hom(self.candidate, results=results)),
                         [(ApprovalGate.SCAN, f'{first.artifact}: the result is of another digest')])

    def test_a_required_coverage_that_did_not_pass_refuses(self):
        candidate = release(units=(ROUTE,))
        coverage = (CoverageEvidence(ROUTE, True, 'dotnet_gate', 'INCONCLUSIVE', ('dotnet10', 'dotnet10-dev')),)
        given = evidence(candidate, coverage=coverage, dev_promotion=proof(candidate))
        self.assertEqual(refusals(judge_hom(candidate, given=given)),
                         [(ApprovalGate.COVERAGE, 'dotnet10: the gate dotnet_gate gave INCONCLUSIVE')])

    def test_a_smoke_that_failed_or_consumed_another_digest_refuses(self):
        failed = tuple((name, 'FAILED' if name == 'linux/arm64' else 'PASSED') for name, _ in PLATFORMS)
        other = tuple((name, digest(5) if name == 'go1-26' else value)
                      for name, value in smoke(self.candidate, GO).digests)
        for name, changes, text in (('platform', dict(platforms=failed), 'go1-26: linux/arm64 is FAILED'),
                                    ('digest', dict(digests=other),
                                     'go1-26: the digests consumed are not the ones of the record'),
                                    ('release', dict(release_id=ReleaseId.parse('r99-a1')),
                                     'go1-26: the summary is of release r99-a1')):
            with self.subTest(case=name):
                given = evidence(self.candidate, smokes=(smoke(self.candidate, GO, **changes),),
                                 dev_promotion=proof(self.candidate))
                self.assertEqual(refusals(judge_hom(self.candidate, given=given)),
                                 [(ApprovalGate.CONSUMER_SMOKE, text)])

    def test_the_identity_of_the_evidence_is_judged_against_the_record(self):
        given = evidence(self.candidate, dev_promotion=proof(self.candidate), source_run='101')
        self.assertEqual(refusals(judge_hom(self.candidate, given=given)),
                         [(ApprovalGate.IDENTITY, 'the evidence names another build run or attempt')])

    def test_whatever_blocks_the_release_besides_the_missing_approval_refuses(self):
        for other in BlockReason:
            if other is BlockReason.APPROVAL_MISSING:
                continue
            reasons = tuple(item for item in BlockReason if item in (other, BlockReason.APPROVAL_MISSING))
            with self.subTest(reasons=reasons):
                self.assertEqual(refusals(judge_hom(self.candidate, reasons=reasons)),
                                 [(ApprovalGate.PLAN, f'the plan blocks the release for {other.value}')])
        self.assertEqual(refusals(judge_hom(self.candidate, reasons=())),
                         [(ApprovalGate.PLAN, 'the plan does not show the release waiting for an approval')])


class DevApprovalTests(unittest.TestCase):
    """The approval of DEV: read in DEV by the caller, written by a policy HOM accepts, and never enough alone."""

    def setUp(self):
        self.candidate = release(units=(GO,))

    def test_a_release_without_approval_in_dev_is_refused_even_with_its_promotion_proven(self):
        self.assertEqual(refusals(judge_hom(self.candidate, approver=None)),
                         [(ApprovalGate.DEV_PROMOTION, 'the release has no approval in DEV')])

    def test_an_approval_of_dev_that_no_accepted_policy_wrote_is_refused(self):
        for approver in ('owner-login:1', f'policy:approval-HOM-1@{REVISION}', f'policy:approval-DEV-2@{REVISION}',
                         f'policy:approval-DEV-1@{REVISION[:39]}', 'policy:approval-DEV-1', 'approval-DEV-1',
                         f'policy:approval-DEV-1@{REVISION} ', ''):
            with self.subTest(approver=approver):
                self.assertEqual(refusals(judge_hom(self.candidate, approver=approver)), [(
                    ApprovalGate.DEV_PROMOTION, 'the approval of DEV was not written by a policy this policy accepts')])

    def test_the_accepted_policies_are_the_ones_of_the_policy_of_hom_and_no_other(self):
        table = tuple(replace(item, dev_policies=('approval-DEV-2',)) if item.environment is HOM else item
                      for item in policy._POLICIES)
        with mock.patch.object(policy, '_POLICIES', table):
            self.assertFalse(judge_hom(self.candidate).approved)
            self.assertTrue(judge_hom(self.candidate, approver=f'policy:approval-DEV-2@{REVISION}').approved)

    def test_the_approval_of_dev_alone_is_never_enough(self):
        decision = judge_hom(self.candidate, given=evidence(self.candidate))
        self.assertEqual(refusals(decision),
                         [(ApprovalGate.DEV_PROMOTION, 'no proof that the release was promoted in DEV')])
        # Approved in DEV and read as such, and the promotion did not happen: the unit was refused.
        units = tuple(replace(entry, outcome='REFUSED', effects='NONE') for entry in proof(self.candidate).units)
        self.assertEqual(refusals(judge_hom(self.candidate, units=units)), [
            (ApprovalGate.DEV_PROMOTION, 'go1-26: the DEV operation ended REFUSED, not PROMOTED'),
            (ApprovalGate.DEV_PROMOTION, 'go1-26: the effects of the DEV promotion are NONE, not CONFIRMED')])


class DevPromotionProofTests(unittest.TestCase):
    """The proof of the promotion of DEV: each fact of the reading, one refusal each."""

    def setUp(self):
        self.candidate = release(units=(GO,))
        self.first, self.second = (image.artifact for image in self.candidate.images)

    def refused(self, **changes):
        decision = judge_hom(self.candidate, **changes)
        self.assertFalse(decision.approved)
        self.assertEqual({item.gate for item in decision.refusals}, {ApprovalGate.DEV_PROMOTION})
        return [item.detail for item in decision.refusals]

    def test_a_proof_of_another_environment_release_or_source_is_refused(self):
        self.assertEqual(self.refused(environment=HOM), ['the proof is of HOM, not of DEV'])
        self.assertEqual(self.refused(release_id=ReleaseId.parse('r101-a1')),
                         ['the proof is of release r101-a1, not r100-a1'])
        self.assertEqual(self.refused(source_sha='b' * 40), ['the proof names another source commit'])

    def test_a_proof_that_is_not_of_a_promotion_operation_is_refused(self):
        for operation in (OperationId.parse('op-recover-r200-a1'), 'op-promote-r200-a1', None):
            with self.subTest(operation=operation):
                self.assertEqual(self.refused(operation=operation), ['the proof is not of a promotion operation'])

    def test_a_reading_whose_run_did_not_conclude_with_success_is_refused(self):
        for conclusion in ('failure', 'cancelled', 'timed_out', 'SUCCESS', None):
            with self.subTest(conclusion=conclusion):
                self.assertEqual(self.refused(conclusion=conclusion),
                                 [f'the run of the DEV reading concluded {conclusion}'])

    def test_a_reading_that_did_not_end_with_zero_complete_and_coherent_is_refused(self):
        for exit_code in (1, 2, -1, None, '0', False, 0.0):
            with self.subTest(exit_code=exit_code):
                self.assertEqual(self.refused(exit_code=exit_code), [f'the DEV reading ended with exit {exit_code}'])
        for value in (False, None, 1, 'true'):
            with self.subTest(value=value):
                self.assertEqual(self.refused(complete=value), ['the DEV reading is not complete'])
                self.assertEqual(self.refused(coherent=value), ['the DEV reading is not coherent'])

    def test_a_reading_that_did_not_find_the_approval_bound_to_the_release_is_refused(self):
        for value in (False, None, 1):
            with self.subTest(value=value):
                self.assertEqual(self.refused(approval_binds_release=value),
                                 ['the DEV reading does not show the DEV approval bound to the release'])

    def test_each_unit_of_the_release_needs_exactly_one_entry(self):
        one = proof(self.candidate).units
        self.assertEqual(self.refused(units=()), ['go1-26: 0 entry(ies) in the proof, exactly one is needed'])
        self.assertEqual(self.refused(units=one + one), ['go1-26: 2 entry(ies) in the proof, exactly one is needed'])
        other = release(units=(PY,))
        self.assertEqual(self.refused(units=one + proof(other).units), ['units outside the release: python3-14'])

    def test_a_promotion_of_part_of_the_release_is_refused(self):
        both = release(units=(GO, PY))
        partial = tuple(entry for entry in proof(both).units if entry.unit == GO)
        self.assertEqual(refusals(judge_hom(both, units=partial)), [
            (ApprovalGate.DEV_PROMOTION, 'python3-14: 0 entry(ies) in the proof, exactly one is needed')])
        failed = tuple(replace(entry, outcome='FAILED', effects='UNCONFIRMED') if entry.unit == PY else entry
                       for entry in proof(both).units)
        self.assertEqual(refusals(judge_hom(both, units=failed)), [
            (ApprovalGate.DEV_PROMOTION, 'python3-14: the DEV operation ended FAILED, not PROMOTED'),
            (ApprovalGate.DEV_PROMOTION,
             'python3-14: the effects of the DEV promotion are UNCONFIRMED, not CONFIRMED')])

    def test_a_release_whose_promotion_took_two_operations_is_not_proven_by_the_reading_of_the_second(self):
        # The first operation of DEV promoted go1-26 and failed python3-14; the second promoted python3-14
        # and found go1-26 already current, which it reports REFUSED with no effect of its own. The reading
        # of the second shows the right digests in stable for both, and still does not prove the promotion
        # of go1-26: for a unit the operation did not promote, the reading checks the state against what the
        # operation had observed, not against the release, and gives only the hash of the reason.
        # The rule refuses; accepting more than one reading is a decision that was not taken here.
        both = release(units=(GO, PY))
        second = tuple(replace(entry, outcome='REFUSED', effects='NONE') if entry.unit == GO else entry
                       for entry in proof(both).units)
        self.assertEqual(refusals(judge_hom(both, units=second)), [
            (ApprovalGate.DEV_PROMOTION, 'go1-26: the DEV operation ended REFUSED, not PROMOTED'),
            (ApprovalGate.DEV_PROMOTION, 'go1-26: the effects of the DEV promotion are NONE, not CONFIRMED')])

    def test_a_unit_that_was_not_promoted_or_whose_effects_were_not_confirmed_is_refused(self):
        entry = proof(self.candidate).units[0]
        for outcome in ('REFUSED', 'FAILED', 'promoted', None):
            with self.subTest(outcome=outcome):
                self.assertEqual(self.refused(units=(replace(entry, outcome=outcome),)),
                                 [f'go1-26: the DEV operation ended {outcome}, not PROMOTED'])
        for effects in ('UNCONFIRMED', 'NONE', None):
            with self.subTest(effects=effects):
                self.assertEqual(self.refused(units=(replace(entry, effects=effects),)),
                                 [f'go1-26: the effects of the DEV promotion are {effects}, not CONFIRMED'])

    def test_the_members_must_be_exactly_the_ones_of_the_unit(self):
        entry = proof(self.candidate).units[0]
        stranger = DevMemberEvidence('python3-14', digest(1), digest(1), None)
        for name, members in (('one missing', entry.members[:1]), ('one more', entry.members + (stranger,)),
                              ('repeated', entry.members + entry.members[:1]), ('none', ()),
                              ('another', (entry.members[0], stranger))):
            with self.subTest(case=name):
                self.assertEqual(self.refused(units=(replace(entry, members=members),)),
                                 ['go1-26: the proof is not of exactly the members of the unit'])

    def test_a_digest_promoted_in_dev_that_is_not_the_one_of_the_record_is_refused(self):
        other = digest(424242)
        self.assertEqual(self.refused(units=member(self.candidate, GO, self.first, candidate=other)),
                         [f'{self.first}: the digest promoted in DEV is not the one of the record'])
        self.assertEqual(self.refused(units=member(self.candidate, GO, self.second, candidate=None)),
                         [f'{self.second}: the digest promoted in DEV is not the one of the record'])

    def test_a_dev_stable_that_is_not_the_digest_of_the_record_is_refused(self):
        for value in (digest(424242), None, self.candidate.image(self.second).digest):
            with self.subTest(value=value):
                self.assertEqual(self.refused(units=member(self.candidate, GO, self.first, stable=value)),
                                 [f'{self.first}: the DEV stable is not the digest of the record'])

    def test_digests_exchanged_between_the_members_are_refused_for_both(self):
        entry = proof(self.candidate).units[0]
        one, two = entry.members
        exchanged = (replace(one, candidate=two.candidate, stable=two.stable),
                     replace(two, candidate=one.candidate, stable=one.stable))
        self.assertEqual(self.refused(units=(replace(entry, members=exchanged),)), [
            f'{self.first}: the digest promoted in DEV is not the one of the record',
            f'{self.first}: the DEV stable is not the digest of the record',
            f'{self.second}: the digest promoted in DEV is not the one of the record',
            f'{self.second}: the DEV stable is not the digest of the record'])

    def test_a_member_held_in_dev_when_read_is_refused(self):
        self.assertEqual(self.refused(units=member(self.candidate, GO, self.second, hold='INCOMPLETE_OPERATION')),
                         [f'{self.second}: held in DEV when read (INCOMPLETE_OPERATION)'])

    def test_every_refusal_of_the_proof_is_listed_and_the_other_gates_keep_their_order(self):
        units = member(self.candidate, GO, self.first, stable=None)
        results = gates(self.candidate, **{f'{self.first}:SCAN': GateStatus.FAILED})
        decision = judge_hom(self.candidate, reasons=(BlockReason.POLICY_DISABLED, BlockReason.APPROVAL_MISSING),
                             results=results, approver='owner-login:1', environment=HOM, conclusion='failure',
                             exit_code=1, complete=False, coherent=None, approval_binds_release=False, units=units)
        self.assertEqual(refusals(decision), [
            (ApprovalGate.PLAN, 'the plan blocks the release for POLICY_DISABLED'),
            (ApprovalGate.DEV_PROMOTION, 'the approval of DEV was not written by a policy this policy accepts'),
            (ApprovalGate.DEV_PROMOTION, 'the proof is of HOM, not of DEV'),
            (ApprovalGate.DEV_PROMOTION, 'the run of the DEV reading concluded failure'),
            (ApprovalGate.DEV_PROMOTION, 'the DEV reading ended with exit 1'),
            (ApprovalGate.DEV_PROMOTION, 'the DEV reading is not complete'),
            (ApprovalGate.DEV_PROMOTION, 'the DEV reading is not coherent'),
            (ApprovalGate.DEV_PROMOTION, 'the DEV reading does not show the DEV approval bound to the release'),
            (ApprovalGate.DEV_PROMOTION, f'{self.first}: the DEV stable is not the digest of the record'),
            (ApprovalGate.SCAN, f'{self.first}: FAILED')])


if __name__ == '__main__':
    unittest.main()
