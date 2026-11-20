"""The pure rule of the approval by policy (D20, D51; #219): ``approval_policy.decide``.

Each test starts from the facts that approve and changes one. The refusal that decided is asserted
by its gate and its text, never only by "not approved": a counter-proof that passed for another
reason would hide a dead rule.
"""
from dataclasses import replace
import unittest

from distroless_factory.lifecycle import approval_policy as policy
from distroless_factory.lifecycle.approval_policy import (
    ApprovalEvidence, ApprovalGate, CoverageEvidence, SmokeEvidence, decide, policy_for,
)
from distroless_factory.lifecycle.identity import ReleaseId, UnitId
from distroless_factory.lifecycle.model import BlockReason, Environment, Gate, GateResult, GateStatus
from tests.unit.lifecycle.usecase_fakes import DEV, GO, HOM, PY, digest, release

WAITING = (BlockReason.APPROVAL_MISSING,)
PLATFORMS = (('linux/amd64', 'PASSED'), ('linux/arm64', 'PASSED'))
ROUTE = UnitId('dotnet10')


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


class PolicyTableTests(unittest.TestCase):
    def test_dev_has_a_policy_and_hom_has_none(self):
        self.assertEqual(policy_for(DEV).policy_id, 'approval-DEV-1')
        self.assertEqual(policy_for(DEV).smoke_platforms, ('linux/amd64', 'linux/arm64'))
        self.assertIsNone(policy_for(HOM))
        self.assertEqual([item.environment for item in policy._POLICIES], [Environment.DEV])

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
    """HOM is never approved by this rule, whatever the facts say."""

    def test_hom_is_refused_with_every_fact_of_an_approval(self):
        candidate = release(units=(GO,))
        decision = judge(candidate, environment=HOM)
        self.assertEqual((decision.approved, decision.policy_id), (False, None))
        self.assertEqual(refusals(decision), [(ApprovalGate.POLICY, 'HOM has no approval policy')])

    def test_a_decision_without_policy_is_never_approved_even_with_no_refusal(self):
        self.assertFalse(policy.ApprovalDecision(HOM, None, ()).approved)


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
                         ['POLICY', 'PLAN', 'DESTINATION', 'IDENTITY', 'TRUST', 'SCAN', 'COVERAGE', 'CONSUMER_SMOKE'])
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


if __name__ == '__main__':
    unittest.main()
