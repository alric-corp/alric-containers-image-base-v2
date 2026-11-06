"""Q-1 and Q-2 of CL-14 §6 with P-1 = A: the real verifier inside the lifecycle use cases.

The use-case fakes of ``tests/unit/lifecycle/usecase_fakes`` keep every port but the
verifier, which is ``ToolsArtifactVerifier`` over scripted tools. With P-1 = A the verifier
never consults the quarantine: a quarantined digest whose TRUST and SCAN are confirmed gets
``PASSED``, and the plan and the lock refuse its unit (CL-08 §7.4). The ``PlanRecovery``
obligation of the same decision belongs to KI-29; nothing here contradicts it, since this
verifier relaxes no block. Q-3 does not apply: there is no quarantine read in the verifier.
"""
from dataclasses import replace
import unittest

from distroless_factory.adapters.verifier import ToolTimedOut
from distroless_factory.lifecycle.model import BlockReason, GateStatus
from distroless_factory.lifecycle.usecases import (
    EndCause, Knowledge, PlanStatus, UnitOutcome, execute_promotion, plan_promotion,
)
from tests.unit.adapters.verifier_doubles import Index, ScriptedTools, digest, verifier
from tests.unit.lifecycle.usecase_fakes import DEV, GO, HOM, OP, PY, World, context, release

PY_MEMBERS, GO_MEMBERS = PY.unit.members, GO.unit.members


class QuarantineCase(unittest.TestCase):
    def setUp(self):
        self.world = World()
        self.r100 = self.world.publish(release(100), environments=(DEV, HOM))
        self.verifier, self.tools = verifier()[:2]
        self.world.ports = replace(self.world.ports, verifier=self.verifier)

    def plan(self, environment=DEV):
        return plan_promotion(self.world.ports, environment, OP)

    def execute(self, plan):
        return execute_promotion(self.world.ports, plan, context(op_id=plan.op_id))

    def writes_on(self, names):
        return [call for call in self.world.writes()
                if any(getattr(argument, 'artifact', None) in names for argument in call[1:])]

    def gate_status(self, artifact):
        return {result.status for record in self.verifier.records() if record.artifact == artifact
                for result in record.results}


class Q1QuarantinedDigestTests(QuarantineCase):
    def test_q1_a_quarantined_digest_passes_the_gates_and_is_still_never_promoted(self):
        quarantined = self.r100.image('python3-14').digest
        self.world.quarantine = frozenset({quarantined})
        plan = self.plan()
        self.assertEqual(dict(plan.units)[PY].reasons, (BlockReason.QUARANTINED,))
        report = self.execute(plan)
        # P-1 = A: the verifier reports what TRUST and SCAN concluded, not the quarantine.
        self.assertEqual(self.gate_status('python3-14'), {GateStatus.PASSED})
        self.assertEqual(report.unit(PY).outcome, UnitOutcome.REFUSED)
        self.assertEqual(report.unit(PY).effects, Knowledge.NONE)
        self.assertEqual(self.writes_on(PY_MEMBERS), [])
        self.assertEqual(report.promoted, (GO,))
        self.assertTrue(self.world.written('go1-26'))

    def test_q1_with_every_unit_quarantined_the_plan_blocks_without_calling_the_verifier(self):
        self.world.quarantine = frozenset(image.digest for image in self.r100.images)
        plan = self.plan()
        self.assertEqual(plan.status, PlanStatus.BLOCKED)
        with self.assertRaises(ValueError):
            self.execute(plan)
        self.assertEqual(self.verifier.records(), ())
        self.assertEqual(self.tools.calls, [])
        self.assertEqual(self.world.writes(), [])

    def test_q1_in_hom_a_quarantined_member_blocks_the_whole_release_before_the_verifier(self):
        self.world.quarantine = frozenset({self.r100.image('python3-14').digest})
        plan = self.plan(HOM)
        self.assertEqual(plan.status, PlanStatus.BLOCKED)
        self.assertIn(BlockReason.QUARANTINED, plan.decisions[0].reasons)
        self.assertEqual(self.tools.calls, [])

    def test_q1_a_quarantine_added_after_the_plan_is_caught_under_the_lock(self):
        plan = self.plan()
        self.assertEqual(plan.status, PlanStatus.EXECUTABLE)
        self.world.quarantine = frozenset({self.r100.image('go1-26').digest})
        report = self.execute(plan)
        self.assertEqual(report.cause, EndCause.STALE_PLAN)
        self.assertEqual(self.world.writes(), [])
        self.assertEqual(self.verifier.records(), ())

    def test_q1_the_verifier_never_reads_the_quarantine(self):
        self.world.quarantine = frozenset({self.r100.image('python3-14').digest})
        self.execute(self.plan())
        # Two reads: the plan and the replan under the lock; none from the verifier.
        self.assertEqual(self.world.names().count('PolicyProvider.quarantined'), 2)


class Q2IndexDigestOnlyTests(QuarantineCase):
    def test_q2_a_platform_manifest_or_referrer_digest_in_quarantine_blocks_nothing(self):
        # Digests of platform manifests and referrers are never candidates: only the index digest counts.
        self.world.quarantine = frozenset({digest(0xABCDEF), digest(0xFEDCBA)})
        plan = self.plan()
        self.assertEqual(plan.status, PlanStatus.EXECUTABLE)
        report = self.execute(plan)
        self.assertEqual(report.promoted, (GO, PY))
        self.assertEqual({record.artifact for record in self.verifier.records()},
                         {image.artifact for image in self.r100.images})
        self.assertTrue(all(record.results and {result.status for result in record.results} == {GateStatus.PASSED}
                            for record in self.verifier.records()))


class ToolFailureInsideTheUseCaseTests(QuarantineCase):
    def test_an_indeterminate_verifier_ends_the_attempt_with_no_unit_started(self):
        # CL-05 §5.2: Indeterminate in verify leaves every unit NOT_STARTED and ends the attempt.
        self.verifier, self.tools = verifier(tools=ScriptedTools({('trivy', 'version'): ToolTimedOut('trivy')}))[:2]
        self.world.ports = replace(self.world.ports, verifier=self.verifier)
        report = self.execute(self.plan())
        self.assertEqual(report.cause, EndCause.PORT_ERROR)
        self.assertIn('Indeterminate', report.detail)
        self.assertEqual(self.world.writes(), [])
        self.assertEqual({unit.outcome for unit in report.units}, {UnitOutcome.NOT_STARTED})

    def test_confirmed_absence_refuses_the_unit_without_a_receipt(self):
        self.verifier, self.tools = verifier(index=Index(absent=True))[:2]
        self.world.ports = replace(self.world.ports, verifier=self.verifier)
        report = self.execute(self.plan())
        self.assertEqual({unit.outcome for unit in report.units}, {UnitOutcome.REFUSED})
        self.assertEqual(self.world.writes(), [])
        gate_reasons = [reason for unit in report.units for reason in unit.reasons
                        if reason.startswith(('TRUST', 'SCAN'))]
        self.assertEqual(len(gate_reasons), 2 * len(self.r100.images))
        self.assertTrue(all('absent' in reason for reason in gate_reasons))


if __name__ == '__main__':
    unittest.main()
