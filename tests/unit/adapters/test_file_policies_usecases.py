"""Battery U of CL-08 §11.8: the use cases over ``FilePolicies`` behave as over the fake.

Each row builds two identical ``usecase_fakes.World``: one keeps the fake ``Policies``, the
other replaces it with ``FilePolicies(MemoryPolicySource(documents_for(world)))``. Both
must give the same ``Plan`` or ``ExecutionReport``, the same receipts, events, states and
stable tags, and the same port calls once the fake's own ``PolicyProvider.*`` entries are
removed. The use cases consult the policies only in the plan, which also runs as the
replan under the lock (CL-08 §11.8). In-memory ports prove nothing about S3 or ECR.
"""
from dataclasses import replace
from datetime import timedelta
import unittest

from distroless_factory.adapters.file_policies import POLICY_FILES, FilePolicies
from distroless_factory.lifecycle.model import BlockReason, Eligibility, Environment, Gate, PromotionPolicy
from distroless_factory.lifecycle.usecases import (
    Attempt, EndCause, PlanStatus, UnitOutcome, execute_promotion, plan_promotion,
)
from tests.unit.adapters.policy_sources import MemoryPolicySource, documents_for
from tests.unit.lifecycle.usecase_fakes import DEV, GO, HOM, OP, OTHER, PY, World, context, release

POLICY_CALLS = 'PolicyProvider.'


class Twin:
    """Two identical worlds; ``file`` reads its policies from V2 policy files."""

    def __init__(self, arrange, environments=(DEV,)):
        self.fake, self.file = World(), World()
        self.release = {}
        for world in (self.fake, self.file):
            self.release[id(world)] = world.publish(release(100), environments=environments)
            arrange(world, self.release[id(world)])
        self.source = MemoryPolicySource(documents_for(self.file))
        self.policies = FilePolicies(self.source)
        self.calls_at_construction = list(self.file.calls)
        self.ports = {id(self.fake): self.fake.ports,
                      id(self.file): replace(self.file.ports, policies=self.policies)}

    def run(self, action):
        """``action(ports)`` in both worlds; the two results."""
        return action(self.ports[id(self.fake)]), action(self.ports[id(self.file)])


def plan(environment=DEV):
    return lambda ports: plan_promotion(ports, environment, OP)


def plan_and_execute(ports):
    planned = plan_promotion(ports, DEV, OP)
    return execute_promotion(ports, planned, context(op_id=planned.op_id))


class BatteryUTests(unittest.TestCase):
    def twin(self, arrange=lambda world, candidate: None, environments=(DEV,)):
        twin = Twin(arrange, environments)
        fake, file = twin.fake, twin.file
        # documents_for is faithful: the snapshot holds exactly the fake's policies
        for environment in Environment:
            self.assertEqual(twin.policies.promotion(environment), fake.policy[environment])
        self.assertEqual(twin.policies.accepted_producers(), fake.producers)
        self.assertEqual(twin.policies.quarantined(), fake.quarantine)
        self.assertEqual(twin.calls_at_construction, [])
        self.assertEqual(twin.source.reads, list(POLICY_FILES))
        return twin

    def same(self, twin, action):
        """Run ``action`` in both worlds and check that nothing observable differs."""
        fake_result, file_result = twin.run(action)
        fake, file = twin.fake, twin.file
        self.assertEqual(file_result, fake_result)
        self.assertEqual((file.receipts, file.events, file.states, file.stable),
                         (fake.receipts, fake.events, fake.states, fake.stable))
        self.assertEqual(file.calls, [call for call in fake.calls if not call[0].startswith(POLICY_CALLS)])
        self.assertFalse(any(call[0].startswith(POLICY_CALLS) for call in file.calls))
        self.assertTrue(any(call[0].startswith(POLICY_CALLS) for call in fake.calls))
        self.assertEqual(twin.source.reads, list(POLICY_FILES))     # never read again (U09)
        return file_result

    def test_u01_default_world_plans_an_executable_promotion(self):
        result = self.same(self.twin(), plan())
        self.assertEqual(result.status, PlanStatus.EXECUTABLE)
        self.assertEqual(result.operation.units, (GO, PY))

    def test_u02_disabled_dev_reads_no_release_record(self):
        def arrange(world, candidate):
            world.policy[DEV] = PromotionPolicy(DEV, False, (GO, PY), timedelta(0))
        twin = self.twin(arrange)
        result = self.same(twin, plan())
        self.assertEqual(result.status, PlanStatus.DISABLED)
        for world in (twin.fake, twin.file):
            self.assertFalse(any(name.startswith('ReleaseRecords.') for name in world.names()))

    def test_u03_dev_scope_without_python_blocks_the_whole_release(self):
        def arrange(world, candidate):
            world.policy[DEV] = PromotionPolicy(DEV, True, (GO,), timedelta(0))
        result = self.same(self.twin(arrange), plan())
        self.assertEqual(result.status, PlanStatus.BLOCKED)
        self.assertEqual(result.decisions[0].reasons, (BlockReason.OUTSIDE_POLICY_SCOPE,))

    def test_u04_quarantined_python_is_local_in_dev(self):
        def arrange(world, candidate):
            world.quarantine = frozenset({candidate.image('python3-14').digest})
        result = self.same(self.twin(arrange), plan())
        self.assertEqual(result.status, PlanStatus.EXECUTABLE)
        units = dict(result.units)
        self.assertEqual(units[GO].status, Eligibility.ELIGIBLE)
        self.assertEqual((units[PY].status, units[PY].reasons), (Eligibility.BLOCKED, (BlockReason.QUARANTINED,)))

    def test_u05_only_another_producer_accepted(self):
        def arrange(world, candidate):
            world.producers = (OTHER,)
        result = self.same(self.twin(arrange), plan())
        self.assertEqual(result.status, PlanStatus.NOTHING_TO_DO)

    def test_u06_hom_soak_6_is_eligible_and_soak_8_waits(self):
        def soak(hours):
            def arrange(world, candidate):
                world.policy[HOM] = PromotionPolicy(HOM, True, (GO, PY), timedelta(hours=hours))
            return arrange
        result = self.same(self.twin(soak(6), (DEV, HOM)), plan(HOM))
        self.assertEqual((result.status, result.decisions[0].status), (PlanStatus.EXECUTABLE, Eligibility.ELIGIBLE))
        twin = self.twin(soak(8), (DEV, HOM))
        result = self.same(twin, plan(HOM))
        self.assertEqual((result.status, result.decisions[0].status), (PlanStatus.NOTHING_TO_DO, Eligibility.WAITING))
        approved = twin.file.approvals[twin.release[id(twin.file)].ref, HOM].approved_at
        self.assertEqual(result.decisions[0].ready_at, approved + timedelta(hours=8))

    def test_u07_successful_dev_execution(self):
        report = self.same(self.twin(), plan_and_execute)
        self.assertEqual((report.attempt, report.cause, report.promoted), (Attempt.CONCLUDED, None, (GO, PY)))

    def test_u08_trust_refused_on_python(self):
        def arrange(world, candidate):
            world.gate_failures['python3-14', Gate.TRUST] = 'Signature not trusted.'
        report = self.same(self.twin(arrange), plan_and_execute)
        self.assertEqual((report.unit(GO).outcome, report.unit(PY).outcome),
                         (UnitOutcome.PROMOTED, UnitOutcome.REFUSED))

    def test_u09_the_source_is_read_four_times_before_the_plan(self):
        twin = self.twin()
        self.assertEqual(twin.source.reads, list(POLICY_FILES))
        self.assertEqual(twin.calls_at_construction, [])        # no port call happened before the reads ended
        report = self.same(twin, plan_and_execute)
        self.assertEqual(len(twin.source.reads), 4)
        self.assertIsNot(report.cause, EndCause.STALE_PLAN)
        self.assertIsNotNone(report.replan)
        self.assertEqual(report.replan.units, report.plan.units)

    def test_u10_quarantined_go_blocks_the_whole_release_in_hom(self):
        def arrange(world, candidate):
            world.quarantine = frozenset({candidate.image('go1-26').digest})
        result = self.same(self.twin(arrange, (DEV, HOM)), plan(HOM))
        self.assertEqual(result.status, PlanStatus.BLOCKED)
        self.assertEqual(result.decisions[0].status, Eligibility.BLOCKED)
        self.assertIn(BlockReason.QUARANTINED, result.decisions[0].reasons)
        self.assertIsNone(result.operation)


if __name__ == '__main__':
    unittest.main()
