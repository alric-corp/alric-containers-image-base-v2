"""Use-case tests of the first CL-05B increment, one per I1 scenario of CL-05A §10.

Each test arranges in-memory ports, injects port errors per call and checks the
call log, the effects left in the fakes and the report. A scenario id in a test
name is a claim this test checks its behavior; fakes prove nothing about S3 or ECR.
"""
from dataclasses import replace
from datetime import timedelta
import unittest

from distroless_factory.lifecycle import rules
from distroless_factory.lifecycle.identity import OperationId, UnitId
from distroless_factory.lifecycle.model import (
    ArtifactState, BlockReason, DerivedEvidence, Eligibility, EvidenceKind, Gate, Hold, HoldCause, Operation,
    OperationPhase, PromotionPolicy, StableObservation, TerminalStatus, UnitObservation, Watermark,
)
from distroless_factory.lifecycle.ports import (
    AccessDenied, ArtifactVerifier, Clock, ImageRegistry, Indeterminate, PolicyProvider,
    RecordIntegrityError, ReleaseRecords, TerminalReceipts, UnitStates,
)
from distroless_factory.lifecycle.usecases import (
    READ_BACK_ATTEMPTS, Attempt, EndCause, EvidenceVerdict, Knowledge, PlanStatus, ReconcileClass,
    ReconcileMode, UnitOutcome, execute_promotion, plan_promotion, reconcile_operation,
)
from tests.unit.lifecycle.usecase_fakes import (
    DEV, GO, HOM, NOW, OP, OTHER, PY, World, context, digest, release,
)

GO_MEMBERS, PY_MEMBERS = GO.unit.members, PY.unit.members
OP2 = OperationId.parse('op-promote-r201-a1')
REPAIRER = context(op_id=OperationId.parse('op-promote-r300-a1'))
DEFAULT = object()



class UseCaseCase(unittest.TestCase):
    def setUp(self):
        self.reset()

    def reset(self, *, publish=True):
        self.world = World()
        self.r100 = self.world.publish(release(100)) if publish else None

    def plan(self, environment=DEV, op_id=OP, **options):
        return plan_promotion(self.world.ports, environment, op_id, **options)

    def execute(self, plan=None, executor=DEFAULT):
        plan = self.plan() if plan is None else plan
        return execute_promotion(self.world.ports, plan, context(op_id=plan.op_id)
                                 if executor is DEFAULT else executor)

    def reconcile(self, op_id=OP, mode=ReconcileMode.INSPECT, executor=None):
        if mode is ReconcileMode.REPAIR and executor is None:
            executor = REPAIRER
        return reconcile_operation(self.world.ports, DEV, op_id=op_id, mode=mode, context=executor)

    def writes_on(self, names, mark=0):
        return [call for call in self.world.writes()[mark:] if self.artifact_of(call) in names]

    @staticmethod
    def artifact_of(call):
        method, *args = call
        if method == 'ImageRegistry.write_stable':
            return args[1].artifact
        if method == 'UnitStates.write':
            return args[0].artifact
        if method in ('TerminalReceipts.create', 'TerminalReceipts.record'):
            return args[0].unit.unit.members[0]
        return None

    def held_by(self, names, cause, op_id=OP, pending=None):
        pending = self.r100.ref if pending is None else pending
        for name in names:
            state = self.world.state(name)
            with self.subTest(artifact=name):
                self.assertTrue(state.held)
                self.assertEqual((state.hold.cause, state.hold.operation, state.hold.pending),
                                 (cause, op_id, pending))

    def seed_holds(self, unit, candidate=None, op_id=OP):
        """Holds exactly as the rules propose them, as an interrupted run leaves them."""
        candidate = self.r100 if candidate is None else candidate
        operation = Operation(op_id, DEV, candidate.ref, candidate.units)
        observation = UnitObservation(unit, DEV, tuple(self.world.state(name) or ArtifactState(DEV, name)
                                                       for name in unit.unit.members),
                                      tuple(self.world.ports.registry.read_stable(DEV, name)
                                            for name in unit.unit.members))
        for state in rules.holds_for(operation, observation, release=candidate):
            self.world.states[DEV, state.artifact] = state
        return operation


class PlanPromotionTests(UseCaseCase):
    def test_lc_01_older_eligible_release_wins_while_newer_one_soaks(self):
        self.world.policy[DEV] = PromotionPolicy(DEV, True, (GO, PY), timedelta(hours=4))
        newer = self.world.publish(release(101), age=timedelta(hours=1))
        plan = self.plan()
        self.assertEqual(plan.status, PlanStatus.EXECUTABLE)
        self.assertEqual(plan.release, self.r100)
        self.assertEqual({item.release: item.status for item in plan.decisions},
                         {self.r100.ref: Eligibility.ELIGIBLE, newer.ref: Eligibility.WAITING})
        self.assertEqual(self.world.writes(), [])

    def test_lc_06_already_promoted_release_is_an_idempotent_skip(self):
        older = self.world.publish(release(99))
        self.world.current(self.r100)
        plan = self.plan()
        self.assertEqual(plan.status, PlanStatus.NOTHING_TO_DO)
        self.assertIsNone(plan.operation)
        statuses = {item.release: (item.status, item.reasons) for item in plan.decisions}
        self.assertEqual(statuses[self.r100.ref], (Eligibility.CURRENT, ()))
        self.assertEqual(statuses[older.ref], (Eligibility.BLOCKED, (BlockReason.WATERMARK_AHEAD,)))
        self.assertEqual(self.world.writes(), [])

    def test_lc_08_policy_never_promotes_an_unlisted_framework(self):
        self.world.policy[DEV] = PromotionPolicy(DEV, True, (PY,), DEV.minimum_soak)
        python_only = self.world.publish(release(101, units=(PY,)))
        plan = self.plan()
        self.assertEqual(plan.status, PlanStatus.EXECUTABLE)
        self.assertEqual(plan.operation.units, (PY,))
        blocked = next(item for item in plan.decisions if item.release == self.r100.ref)
        self.assertEqual(blocked.reasons, (BlockReason.OUTSIDE_POLICY_SCOPE,))
        report = self.execute(plan)
        self.assertEqual(report.promoted, (PY,))
        self.assertEqual(self.writes_on(GO_MEMBERS), [])
        self.assertEqual(self.world.stable[DEV, 'python3-14'], python_only.image('python3-14').digest)

    def test_lc_20_access_denied_is_never_read_as_no_approval(self):
        self.world.fail('ReleaseRecords.approval', AccessDenied('Approval store denied.'))
        with self.assertRaises(AccessDenied):
            self.plan()
        self.reset()
        self.world.fail('ReleaseRecords.release_ids', AccessDenied('Listing denied.'))
        with self.assertRaises(AccessDenied):
            self.plan()
        self.assertEqual(self.world.writes(), [])

    def test_lc_24_missing_dev_approval_blocks_before_any_copy(self):
        self.reset(publish=False)
        self.r100 = self.world.publish(release(100), approved=False)
        plan = self.plan()
        self.assertEqual(plan.status, PlanStatus.BLOCKED)
        self.assertEqual(plan.decisions[0].reasons, (BlockReason.APPROVAL_MISSING,))
        with self.assertRaises(ValueError):
            self.execute(plan)
        self.assertNotIn('ImageRegistry.copy_image', self.world.names())
        self.assertEqual(self.world.writes(), [])

    def test_lc_27_quarantined_digest_never_reaches_a_write(self):
        self.world.quarantine = frozenset({self.r100.image('python3-14').digest})
        self.world.publish(self.r100, environments=(DEV, HOM))
        hom = self.plan(HOM)
        self.assertEqual(hom.status, PlanStatus.BLOCKED)
        self.assertIn(BlockReason.QUARANTINED, hom.decisions[0].reasons)
        plan = self.plan()
        self.assertEqual(dict(plan.units)[PY].reasons, (BlockReason.QUARANTINED,))
        report = self.execute(plan)
        self.assertEqual(report.unit(PY).outcome, UnitOutcome.REFUSED)
        self.assertEqual(report.unit(PY).effects, Knowledge.NONE)
        self.assertEqual(self.writes_on(PY_MEMBERS), [])
        self.assertEqual(report.promoted, (GO,))

    def test_lc_28_corrupted_record_stops_selection_without_a_partial_plan(self):
        self.world.fail('UnitStates.read', RecordIntegrityError('Unreadable state.'),
                        when=lambda environment, name: name == 'python3-14')
        with self.assertRaises(RecordIntegrityError):
            self.plan()
        self.reset()
        self.world.releases[release(101).ref] = None
        with self.assertRaises(ValueError):
            self.plan()
        self.assertEqual(self.world.writes(), [])

    def test_lc_30_explicit_rerun_of_a_completed_promotion_is_refused_without_copy(self):
        self.world.current(self.r100)
        plan = self.plan(requested=self.r100.ref)
        self.assertEqual(plan.status, PlanStatus.NOTHING_TO_DO)
        self.assertEqual(plan.decisions[0].status, Eligibility.CURRENT)
        with self.assertRaises(ValueError):
            self.execute(plan)
        self.assertEqual(self.world.writes(), [])

    def test_lc_31_stable_changed_outside_the_factory_blocks_before_holds(self):
        older = self.world.publish(release(99))
        self.world.current(older)
        self.world.stable[DEV, 'go1-26'] = digest(999_999)
        plan = self.plan()
        self.assertEqual(dict(plan.units)[GO].reasons, (BlockReason.STABLE_DIVERGED,))
        report = self.execute(plan)
        self.assertEqual(report.unit(GO).outcome, UnitOutcome.REFUSED)
        self.assertEqual(self.writes_on(GO_MEMBERS), [])
        self.assertEqual(report.promoted, (PY,))
        # D-BOOT: stable content without any recorded state is never adopted silently.
        self.reset(publish=False)
        go_only = self.world.publish(release(100, units=(GO,)))
        for name in GO_MEMBERS:
            self.world.stable[DEV, name] = go_only.image(name).digest
        plan = self.plan()
        self.assertEqual(plan.status, PlanStatus.BLOCKED)
        self.assertEqual(plan.decisions[0].reasons, (BlockReason.STABLE_DIVERGED,))
        self.assertEqual(self.world.writes(), [])

    def test_lc_41_resume_requires_an_explicit_manual_release(self):
        self.reset(publish=False)
        go_only = self.world.publish(release(101, units=(GO,)))
        for name in GO_MEMBERS:
            self.world.states[DEV, name] = ArtifactState(DEV, name, hold=Hold(HoldCause.POST_RECOVERY, 'Paused.'))
        self.assertEqual(self.plan().decisions[0].reasons, (BlockReason.UNIT_HELD,))
        with self.assertRaises(ValueError):
            self.plan(resume=True)
        with self.assertRaises(ValueError):
            self.plan(requested=go_only.ref, resume='yes')
        self.assertEqual(self.plan(requested=go_only.ref, resume=True).status, PlanStatus.EXECUTABLE)
        self.assertEqual(self.world.writes(), [])

    def test_lc_42_disabled_policy_exits_without_reading_any_record(self):
        for environment in (DEV, HOM):
            with self.subTest(environment=environment):
                self.reset()
                self.world.policy[environment] = PromotionPolicy(environment, False, (GO, PY),
                                                                 environment.minimum_soak)
                plan = self.plan(environment)
                self.assertEqual(plan.status, PlanStatus.DISABLED)
                self.assertEqual(self.world.names(), ['Clock.now', 'PolicyProvider.promotion'])

    def test_lc_45_local_hold_isolates_its_unit_in_dev_and_blocks_hom(self):
        self.world.publish(self.r100, environments=(DEV, HOM))
        for environment in (DEV, HOM):
            self.world.states[environment, 'python3-14'] = ArtifactState(
                environment, 'python3-14', hold=Hold(HoldCause.POST_RECOVERY, 'Operator pause.'))
        plan = self.plan()
        self.assertEqual(plan.status, PlanStatus.EXECUTABLE)
        self.assertEqual(plan.operation.units, (GO, PY))
        self.assertEqual({unit: item.status for unit, item in plan.units},
                         {GO: Eligibility.ELIGIBLE, PY: Eligibility.BLOCKED})
        self.assertEqual(self.plan(HOM).status, PlanStatus.BLOCKED)
        report = self.execute(plan)
        self.assertEqual(report.promoted, (GO,))
        self.assertEqual(self.world.state('python3-14').hold.cause, HoldCause.POST_RECOVERY)
        self.assertEqual(self.writes_on(PY_MEMBERS), [])

    def test_lc_46_newer_watermark_isolates_its_unit_in_dev_and_blocks_hom(self):
        self.world.publish(self.r100, environments=(DEV, HOM))
        for environment in (DEV, HOM):
            self.world.states[environment, 'python3-14'] = ArtifactState(
                environment, 'python3-14', watermark=Watermark(release(105).ref))
        plan = self.plan()
        self.assertEqual(plan.status, PlanStatus.EXECUTABLE)
        self.assertEqual(dict(plan.units)[PY].reasons, (BlockReason.WATERMARK_AHEAD,))
        hom = self.plan(HOM)
        self.assertEqual((hom.status, hom.decisions[0].reasons), (PlanStatus.BLOCKED, (BlockReason.WATERMARK_AHEAD,)))
        self.assertEqual(self.execute(plan).promoted, (GO,))
        self.assertEqual(self.writes_on(PY_MEMBERS), [])

    def test_lc_47_one_unit_policy_never_splits_a_multi_unit_release(self):
        self.world.publish(self.r100, environments=(DEV, HOM))
        for environment in (DEV, HOM):
            with self.subTest(environment=environment):
                self.world.policy[environment] = PromotionPolicy(environment, True, (GO,),
                                                                 environment.minimum_soak)
                plan = self.plan(environment)
                self.assertEqual(plan.status, PlanStatus.BLOCKED)
                self.assertIsNone(plan.operation)
                self.assertEqual(plan.decisions[0].reasons, (BlockReason.OUTSIDE_POLICY_SCOPE,))
        self.assertEqual(self.world.writes(), [])

    def test_lc_49_missing_evidence_or_unit_never_yields_a_subset_operation(self):
        self.world.fail('ImageRegistry.read_stable', Indeterminate('Registry timeout.'),
                        when=lambda environment, name: name == 'python3-14')
        with self.assertRaises(Indeterminate):
            self.plan()
        self.reset()
        self.world.policy[DEV] = PromotionPolicy(DEV, True, (GO,), DEV.minimum_soak)
        self.assertEqual(self.plan().status, PlanStatus.BLOCKED)
        # A complete unit subset is a valid release of its own, never a cut of another one.
        self.reset(publish=False)
        go_only = self.world.publish(release(100, units=(GO,)))
        plan = self.plan()
        self.assertEqual((plan.status, plan.operation.units), (PlanStatus.EXECUTABLE, go_only.units))
        self.assertEqual(self.world.writes(), [])

    def test_lc_28_receipt_history_that_cannot_be_read_or_trusted_stops_planning(self):
        # CL-05A §3: the plan reads and validates the receipt history the rules will use.
        failed = rules.receipt_for_failure(Operation(OP2, DEV, self.r100.ref, self.r100.units), self.r100, GO,
                                           OperationPhase.READ_BACK, 'Read-back diverged.', NOW)
        java = release(98, units=(UnitId('java21'),))
        foreign = rules.receipt_for_failure(Operation(OP2, DEV, java.ref, java.units), java, java.units[0],
                                            OperationPhase.READ_BACK, 'Lost.', NOW)
        broken = (
            ('indeterminate', lambda world: world.fail('TerminalReceipts.history', Indeterminate('Listing timeout.')),
             Indeterminate),
            ('access denied', lambda world: world.fail('TerminalReceipts.history', AccessDenied('Listing denied.')),
             AccessDenied),
            ('another unit', lambda world: world.misfiled.append((DEV, GO, foreign)), ValueError),
            ('not a receipt', lambda world: world.misfiled.append((DEV, GO, 'receipt.json')), ValueError),
            ('contradictory', lambda world: (world.receipts.__setitem__((DEV, GO, OP2), failed),
                                             world.history_extra.append(replace(failed, detail='Other.'))),
             ValueError),
        )
        for name, arrange, error in broken:
            with self.subTest(history=name):
                self.reset()
                arrange(self.world)
                with self.assertRaises(error):
                    self.plan()
                self.assertEqual(self.world.writes(), [])
        # A readable history is carried by the plan, and the rules use it at execution.
        self.reset()
        self.world.receipts[DEV, GO, OP2] = failed
        plan = self.plan()
        self.assertEqual(plan.history, (failed,))
        self.assertIn('FAILED earlier for this release and environment (D-FAILED baseline).',
                      self.execute(plan).unit(GO).reasons)
        # Under the lock, an unreadable history ends the attempt before any gate.
        self.reset()
        plan = self.plan()
        self.world.fail('TerminalReceipts.history', Indeterminate('Listing timeout.'))
        report = self.execute(plan)
        self.assertEqual((report.attempt, report.cause), (Attempt.ENDED, EndCause.PORT_ERROR))
        self.assertNotIn('ArtifactVerifier.verify', self.world.names())
        self.assertEqual(self.world.writes(), [])

    def test_g01_02_replanning_reproduces_the_selection_without_effects(self):
        first, second = self.plan(), self.plan()
        self.assertEqual(first, second)
        self.assertEqual(self.world.writes(), [])
        self.assertNotIn('ArtifactVerifier.verify', self.world.names())
        report = self.execute(first)
        self.assertEqual(report.attempt, Attempt.CONCLUDED)
        self.assertEqual((report.replan.release, report.replan.operation, report.replan.units),
                         (first.release, first.operation, first.units))
        self.assertEqual(set(report.replan.decisions), set(first.decisions))

    def test_n1_winners_of_two_producers_are_ambiguous_and_never_executed(self):
        self.world.producers = (self.r100.ref.producer, OTHER)
        other = self.world.publish(release(100, producer=OTHER))
        plan = self.plan()
        self.assertEqual(plan.status, PlanStatus.AMBIGUOUS)
        self.assertEqual({item.release for item in plan.winners}, {self.r100.ref, other.ref})
        self.assertIsNone(plan.operation)
        mark = len(self.world.calls)
        with self.assertRaises(ValueError):
            self.execute(plan)
        self.assertEqual(self.world.calls[mark:], [])
        self.assertEqual(self.world.writes(), [])
        chosen = self.plan(requested=other.ref)
        self.assertEqual((chosen.status, chosen.release), (PlanStatus.EXECUTABLE, other))


class ExecutePromotionTests(UseCaseCase):
    def test_lc_10_second_tag_failure_holds_the_pair_without_success(self):
        older = self.world.publish(release(99))
        self.world.current(older)
        self.world.fail('ImageRegistry.write_stable', Indeterminate('Second tag unknown.'),
                        when=lambda environment, image: image.artifact == 'go1-26-dev')
        report = self.execute()
        go = report.unit(GO)
        self.assertEqual((go.outcome, go.phase), (UnitOutcome.FAILED, OperationPhase.REGISTRY_WRITE))
        self.assertEqual(go.receipt.status, TerminalStatus.FAILED)
        self.held_by(GO_MEMBERS, HoldCause.INCOMPLETE_OPERATION)
        self.assertNotIn(TerminalStatus.PROMOTED, {item.status for item in self.world.receipts.values()})
        self.assertEqual((report.attempt, report.cause), (Attempt.ENDED, EndCause.PORT_ERROR))
        self.assertEqual(report.unit(PY).outcome, UnitOutcome.NOT_STARTED)
        self.assertEqual(self.writes_on(PY_MEMBERS), [])

    def test_lc_11_every_hold_is_durable_before_the_first_stable_write(self):
        report = self.execute()
        self.assertEqual(report.promoted, (GO, PY))
        names = self.world.names()
        for unit in (GO, PY):
            with self.subTest(unit=unit):
                calls = self.writes_on(unit.unit.members)
                holds = [index for index, call in enumerate(calls)
                         if call[0] == 'UnitStates.write' and call[1].held]
                stable = [index for index, call in enumerate(calls) if call[0] == 'ImageRegistry.write_stable']
                self.assertEqual(len(holds), len(unit.unit.members))
                self.assertLess(max(holds), min(stable))
                for call in calls[:len(holds)]:
                    self.assertEqual((call[1].hold.cause, call[1].hold.operation, call[1].hold.pending),
                                     (HoldCause.WRITE_IN_PROGRESS, OP, self.r100.ref))
        self.assertLess(max(i for i, name in enumerate(names) if name == 'ArtifactVerifier.verify'),
                        names.index('UnitStates.write'))

    def test_lc_12_final_read_back_mismatch_never_marks_promoted(self):
        older = self.world.publish(release(99))
        self.world.current(older)
        self.world.lost_writes = {'go1-26-dev'}
        report = self.execute()
        go = report.unit(GO)
        self.assertEqual((go.outcome, go.phase), (UnitOutcome.FAILED, OperationPhase.READ_BACK))
        self.assertNotIn((DEV, GO, OP), {key for key, item in self.world.receipts.items()
                                         if item.status is TerminalStatus.PROMOTED})
        self.held_by(GO_MEMBERS, HoldCause.INCOMPLETE_OPERATION)
        self.assertEqual((report.attempt, report.promoted), (Attempt.CONCLUDED, (PY,)))

    def test_lc_18_delayed_scan_or_failed_trust_never_writes_stable(self):
        self.world.fail('ArtifactVerifier.verify', Indeterminate('Scan still running.'),
                        when=lambda environment, producer, image: image.artifact == 'python3-14')
        report = self.execute()
        self.assertEqual((report.attempt, report.cause), (Attempt.ENDED, EndCause.PORT_ERROR))
        self.assertEqual({item.outcome for item in report.units}, {UnitOutcome.NOT_STARTED})
        self.assertEqual(self.world.writes(), [])
        self.reset()
        self.world.gate_failures['go1-26-dev', Gate.TRUST] = 'Signature not trusted.'
        report = self.execute()
        self.assertEqual(report.unit(GO).outcome, UnitOutcome.REFUSED)
        self.assertIn('TRUST go1-26-dev: Signature not trusted.', report.unit(GO).reasons)
        self.assertEqual(self.writes_on(GO_MEMBERS), [])
        self.assertEqual(report.promoted, (PY,))

    def test_lc_29_failed_gate_is_never_reported_as_promotion(self):
        self.world.gate_failures['python3-14', Gate.SCAN] = 'Critical CVE.'
        report = self.execute()
        self.assertEqual(report.promoted, (GO,))
        python = report.unit(PY)
        self.assertEqual((python.outcome, python.effects, python.receipt), (UnitOutcome.REFUSED, Knowledge.NONE, None))
        self.assertNotIn((DEV, PY, OP), self.world.receipts)

    def test_lc_32_persistent_ambiguous_read_back_keeps_every_member_held(self):
        world = self.world
        world.fail('ImageRegistry.read_stable', Indeterminate('Tag points to two images.'),
                   when=lambda environment, name: name == 'go1-26-dev' and world.written(name),
                   times=READ_BACK_ATTEMPTS)
        report = self.execute()
        go = report.unit(GO)
        self.assertEqual((go.outcome, go.phase, go.effects), (UnitOutcome.UNRESOLVED, OperationPhase.READ_BACK,
                                                              Knowledge.UNKNOWN))
        self.assertIn('stable:go1-26-dev', go.unknown)
        after = world.names()[world.names().index('ImageRegistry.write_stable'):]
        self.assertEqual(after.count('ImageRegistry.read_stable'), 1 + READ_BACK_ATTEMPTS)
        self.assertEqual(after.count('ImageRegistry.write_stable'), 2)
        self.assertNotIn('TerminalReceipts.create', world.names())
        self.held_by(GO_MEMBERS, HoldCause.WRITE_IN_PROGRESS)
        self.assertEqual(report.unit(PY).outcome, UnitOutcome.NOT_STARTED)
        # Bounded rereads only read: one that resolves continues without rewriting.
        self.reset()
        world = self.world
        world.fail('ImageRegistry.read_stable', Indeterminate('Transient.'),
                   when=lambda environment, name: name == 'go1-26-dev' and world.written(name),
                   times=READ_BACK_ATTEMPTS - 1)
        self.assertEqual(self.execute().promoted, (GO, PY))
        self.assertEqual(world.names().count('ImageRegistry.write_stable'), 4)

    def test_lc_34_metadata_failure_after_the_tag_writes_holds_the_pair_again(self):
        self.world.fail('TerminalReceipts.record', Indeterminate('Event store timeout.'))
        report = self.execute()
        go = report.unit(GO)
        self.assertEqual((go.outcome, go.phase), (UnitOutcome.UNRESOLVED, OperationPhase.EVIDENCE))
        self.assertEqual(self.world.receipts[DEV, GO, OP].status, TerminalStatus.PROMOTED)
        self.held_by(GO_MEMBERS, HoldCause.INCOMPLETE_OPERATION)
        self.assertFalse(any(call[0] == 'UnitStates.write' and not call[1].held for call in self.world.writes()))
        self.assertEqual(report.unit(PY).outcome, UnitOutcome.NOT_STARTED)
        self.reset()
        self.world.fail('UnitStates.write', AccessDenied('State write denied.'),
                        when=lambda state: state.artifact == 'go1-26-dev' and not state.held)
        report = self.execute()
        self.assertEqual(report.unit(GO).outcome, UnitOutcome.UNRESOLVED)
        self.assertEqual(self.world.receipts[DEV, GO, OP].status, TerminalStatus.PROMOTED)
        self.held_by(GO_MEMBERS, HoldCause.INCOMPLETE_OPERATION)
        self.assertFalse(report.aggregate_ready)

    def test_lc_35_read_back_errors_are_never_read_as_no_stable(self):
        world = self.world
        world.fail('ImageRegistry.read_stable', AccessDenied('Registry denied.'),
                   when=lambda environment, name: name == 'go1-26-dev' and world.written(name))
        report = self.execute()
        go = report.unit(GO)
        self.assertEqual((go.outcome, go.receipt), (UnitOutcome.UNRESOLVED, None))
        self.assertNotIn('TerminalReceipts.create', world.names())
        after = world.names()[world.names().index('ImageRegistry.write_stable'):]
        self.assertEqual(after.count('ImageRegistry.read_stable'), 2)
        self.held_by(GO_MEMBERS, HoldCause.WRITE_IN_PROGRESS)

    def test_lc_48_one_unit_write_failure_never_poisons_the_other_unit(self):
        older = self.world.publish(release(99))
        self.world.current(older)
        self.world.fail('ImageRegistry.write_stable', AccessDenied('Python tag denied.'),
                        when=lambda environment, image: image.artifact == 'python3-14')
        report = self.execute()
        self.assertEqual(report.unit(GO).outcome, UnitOutcome.PROMOTED)
        self.assertEqual((report.unit(PY).outcome, report.unit(PY).phase),
                         (UnitOutcome.FAILED, OperationPhase.REGISTRY_WRITE))
        self.assertFalse(report.aggregate_ready)
        self.assertTrue(all(not self.world.state(name).held for name in GO_MEMBERS))
        held = self.world.state('python3-14')
        # A later release still reaches Go, and the failed Python hold is preserved.
        newer = self.world.publish(release(101))
        plan = self.plan(op_id=OP2)
        self.assertEqual((plan.release, dict(plan.units)[PY].reasons), (newer, (BlockReason.UNIT_HELD,)))
        later = self.execute(plan)
        self.assertEqual(later.promoted, (GO,))
        self.assertEqual(self.world.state('python3-14'), held)
        self.assertEqual((held.hold.pending, held.hold.operation), (self.r100.ref, OP))

    def test_a2_05_unconfirmed_second_hold_never_advances_to_the_registry(self):
        for persisted in (False, True):
            with self.subTest(persisted=persisted):
                self.reset()
                self.world.fail('UnitStates.write', Indeterminate('Hold write unknown.'), after=persisted,
                                when=lambda state: state.artifact == 'go1-26-dev' and state.held)
                report = self.execute()
                go = report.unit(GO)
                self.assertEqual((go.outcome, go.phase, go.receipt), (UnitOutcome.UNRESOLVED, OperationPhase.HOLDS,
                                                                      None))
                self.assertEqual((go.confirmed, go.unknown), (('hold:go1-26',), ('hold:go1-26-dev',)))
                self.assertNotIn('ImageRegistry.write_stable', self.world.names())
                self.assertNotIn('TerminalReceipts.create', self.world.names())
                self.assertTrue(self.world.state('go1-26').held)
                # An unconfirmed hold may have been persisted; the report never claims it was not.
                self.assertEqual(self.world.state('go1-26-dev') is not None, persisted)
                self.assertEqual(report.unit(PY).outcome, UnitOutcome.NOT_STARTED)

    def test_a2_06_failure_after_the_first_registry_write(self):
        older = self.world.publish(release(99))
        self.world.current(older)
        self.world.fail('ImageRegistry.write_stable', AccessDenied('Second write denied.'),
                        when=lambda environment, image: image.artifact == 'go1-26-dev')
        report = self.execute()
        self.assertEqual(report.unit(GO).receipt.failed_phase, OperationPhase.REGISTRY_WRITE)
        self.held_by(GO_MEMBERS, HoldCause.INCOMPLETE_OPERATION)
        self.assertFalse(report.aggregate_ready)
        # The write took effect although it raised: read-back, not the call, decides.
        self.reset()
        self.world.fail('ImageRegistry.write_stable', AccessDenied('Response lost.'), after=True,
                        when=lambda environment, image: image.artifact == 'go1-26-dev')
        report = self.execute()
        go = report.unit(GO)
        self.assertEqual((go.outcome, go.receipt.status), (UnitOutcome.PROMOTED, TerminalStatus.PROMOTED))
        self.held_by(GO_MEMBERS, HoldCause.WRITE_IN_PROGRESS)
        self.assertNotIn('TerminalReceipts.record', self.world.names())
        self.assertEqual((report.attempt, report.unit(PY).outcome), (Attempt.ENDED, UnitOutcome.NOT_STARTED))
        self.assertFalse(report.aggregate_ready)

    def test_a2_07_confirmed_absence_in_read_back_fails_without_promotion(self):
        self.world.lost_writes = {'go1-26-dev'}
        report = self.execute()
        go = report.unit(GO)
        self.assertEqual((go.outcome, go.phase), (UnitOutcome.FAILED, OperationPhase.READ_BACK))
        self.assertIn('go1-26-dev=None', go.receipt.detail)
        self.held_by(GO_MEMBERS, HoldCause.INCOMPLETE_OPERATION)
        self.assertEqual(report.promoted, (PY,))

    def test_a2_11_local_failure_is_isolated_and_units_run_one_after_another(self):
        self.world.gate_failures['go1-26', Gate.SCAN] = 'Critical CVE.'
        report = self.execute()
        self.assertEqual((report.unit(GO).outcome, report.promoted), (UnitOutcome.REFUSED, (PY,)))
        self.reset()
        self.assertEqual(self.execute().promoted, (GO, PY))
        writes = self.world.writes()
        last_go = max(index for index, call in enumerate(writes) if self.artifact_of(call) in GO_MEMBERS)
        first_py = min(index for index, call in enumerate(writes) if self.artifact_of(call) in PY_MEMBERS)
        self.assertLess(last_go, first_py)

    def test_a2_13_global_failure_refuses_every_unit_local_failure_only_its_own(self):
        report = self.execute(executor=context(passed=False))
        self.assertEqual({item.outcome for item in report.units}, {UnitOutcome.REFUSED})
        self.assertTrue(all('Global gates failed (A2-13).' in item.reasons for item in report.units))
        self.assertEqual(self.world.names().count('ArtifactVerifier.verify'), len(self.r100.images))
        self.assertEqual(self.world.writes(), [])
        self.assertEqual(report.attempt, Attempt.CONCLUDED)
        self.reset()
        self.world.gate_failures['python3-14', Gate.TRUST] = 'Unknown signer.'
        self.assertEqual(self.execute().promoted, (GO,))

    def test_a2_17_aggregate_needs_every_unit_proven_in_the_same_run(self):
        self.assertTrue(self.execute().aggregate_ready)
        self.reset()
        self.world.gate_failures['python3-14', Gate.SCAN] = 'Critical CVE.'
        self.assertFalse(self.execute().aggregate_ready)
        self.reset()
        self.world.lost_writes = {'python3-14'}
        report = self.execute()
        self.assertEqual((report.promoted, report.aggregate_ready), ((GO,), False))
        self.assertEqual(self.world.names().count('TerminalReceipts.create'), 2)

    def test_n2_invalid_executor_context_ends_before_any_port_call(self):
        plan = self.plan()
        invalid = (None, context(HOM), context(op_id=OP2), context(passed=None), context(passed='true'),
                   context(passed=1))
        for executor in invalid:
            with self.subTest(executor=executor):
                mark = len(self.world.calls)
                report = self.execute(plan, executor)
                self.assertEqual((report.attempt, report.cause), (Attempt.ENDED, EndCause.INVALID_CONTEXT))
                self.assertEqual({(item.outcome, item.effects) for item in report.units},
                                 {(UnitOutcome.NOT_STARTED, Knowledge.NONE)})
                self.assertEqual(self.world.calls[mark:], [])

    def test_n3_stale_plan_is_refused_under_the_lock_without_effect(self):
        changes = (
            ('new candidate', lambda world: world.publish(release(101))),
            ('approval removed', lambda world: world.approvals.pop((self.r100.ref, DEV))),
            ('quarantine', lambda world: setattr(world, 'quarantine',
                                                 frozenset({self.r100.image('python3-14').digest}))),
            ('watermark', lambda world: world.states.__setitem__(
                (DEV, 'python3-14'), ArtifactState(DEV, 'python3-14', watermark=Watermark(release(105).ref)))),
        )
        for name, change in changes:
            with self.subTest(change=name):
                self.reset()
                plan = self.plan()
                change(self.world)
                mark = len(self.world.calls)
                report = self.execute(plan)
                self.assertEqual((report.attempt, report.cause), (Attempt.ENDED, EndCause.STALE_PLAN))
                self.assertNotEqual(report.detail, '')
                self.assertNotIn('ArtifactVerifier.verify', self.world.names()[mark:])
                self.assertEqual(self.world.writes(), [])

    def test_n4_used_op_id_is_refused_and_never_resumes_the_promotion(self):
        plan = self.plan()
        self.seed_holds(GO)
        report = self.execute(plan)
        self.assertEqual((report.attempt, report.cause), (Attempt.ENDED, EndCause.OPERATION_INCOMPLETE))
        self.assertEqual(self.world.writes(), [])
        self.assertNotIn('ArtifactVerifier.verify', self.world.names())
        self.assertEqual(self.reconcile()[0].unit(GO).classification, ReconcileClass.INCOMPLETE)
        # Another frozen identity under the same op_id: holds of another release.
        self.reset()
        plan = self.plan()
        self.seed_holds(GO, release(99))
        self.assertEqual(self.execute(plan).cause, EndCause.OPERATION_REUSED)
        # Or a receipt of the op_id on a unit outside the release.
        self.reset()
        plan = self.plan()
        java = release(98, units=(UnitId('java21'),))
        operation = Operation(OP, DEV, java.ref, java.units)
        receipt = rules.receipt_for_failure(operation, java, java.units[0], OperationPhase.READ_BACK, 'Lost.', NOW)
        self.world.receipts[DEV, java.units[0], OP] = receipt
        self.assertEqual(self.execute(plan).cause, EndCause.OPERATION_REUSED)
        self.assertEqual(self.world.writes(), [])

    def test_conservative_hold_error_ends_the_attempt_and_keeps_the_confirmed_receipt(self):
        # LC-12 path: a confirmed divergent read-back is a local failure only once its protection is confirmed.
        reports = []
        for persisted in (False, True):
            with self.subTest(persisted=persisted):
                self.reset()
                self.world.lost_writes = {'go1-26-dev'}
                error = AccessDenied('Hold denied.') if not persisted else Indeterminate('Response lost.')
                self.world.fail('UnitStates.write', error, after=persisted, when=lambda state: (
                    state.artifact == 'go1-26' and state.held and state.hold.cause is HoldCause.INCOMPLETE_OPERATION))
                report = self.execute()
                go = report.unit(GO)
                self.assertEqual((go.outcome, go.phase), (UnitOutcome.FAILED, OperationPhase.READ_BACK))
                self.assertEqual(go.receipt, self.world.receipts[DEV, GO, OP])
                self.assertEqual((report.attempt, report.cause), (Attempt.ENDED, EndCause.PORT_ERROR))
                self.assertIn(f'{type(error).__name__}: {error}', go.reasons)
                self.assertIn('conservative-hold:go1-26', go.unknown)
                self.assertIn('conservative-hold:go1-26-dev', go.confirmed)
                self.assertEqual(go.effects, Knowledge.UNKNOWN)
                self.assertEqual(report.unit(PY).outcome, UnitOutcome.NOT_STARTED)
                self.assertEqual(self.writes_on(PY_MEMBERS), [])
                self.assertFalse(report.aggregate_ready)
                creates = [call for call in self.world.calls if call[0] == 'TerminalReceipts.create']
                self.assertEqual(len(creates), 1)
                protections = [call[1].artifact for call in self.world.writes() if call[0] == 'UnitStates.write'
                               and call[1].held and call[1].hold.cause is HoldCause.INCOMPLETE_OPERATION]
                self.assertEqual(protections, list(GO_MEMBERS))
                self.assertEqual(self.world.state('go1-26').hold.cause,
                                 HoldCause.INCOMPLETE_OPERATION if persisted else HoldCause.WRITE_IN_PROGRESS)
                reports.append((go.outcome, go.confirmed, go.unknown, go.holds))
        # The report is the same whether or not the unconfirmed hold was persisted.
        self.assertEqual(reports[0], reports[1])

    def test_n4_op_id_bound_in_another_environment_is_refused_before_dev_writes(self):
        hom = Operation(OP, HOM, self.r100.ref, self.r100.units)
        receipt = rules.receipt_for_failure(hom, self.r100, GO, OperationPhase.READ_BACK, 'HOM read-back diverged.', NOW)
        bindings = (
            ('HOM hold', lambda world: world.states.__setitem__((HOM, 'go1-26'), ArtifactState(
                HOM, 'go1-26', hold=Hold(HoldCause.WRITE_IN_PROGRESS, 'Stable write in progress.',
                                         self.r100.ref, OP))), EndCause.OPERATION_REUSED),
            ('HOM receipt', lambda world: world.receipts.__setitem__((HOM, GO, OP), receipt),
             EndCause.OPERATION_REUSED),
            ('HOM state unreadable', lambda world: world.fail('UnitStates.read', AccessDenied('HOM denied.'),
                                                             when=lambda environment, name: environment is HOM),
             EndCause.PORT_ERROR),
            ('HOM receipt unknown', lambda world: world.fail('TerminalReceipts.read', Indeterminate('HOM timeout.'),
                                                             when=lambda environment, unit, op_id: environment is HOM),
             EndCause.PORT_ERROR),
        )
        for name, arrange, cause in bindings:
            with self.subTest(binding=name):
                self.reset()
                plan = self.plan()
                arrange(self.world)
                report = self.execute(plan)
                self.assertEqual((report.attempt, report.cause), (Attempt.ENDED, cause))
                self.assertNotIn('ArtifactVerifier.verify', self.world.names())
                self.assertEqual(self.world.writes(), [])

    def test_execution_refuses_hom_and_plans_that_are_not_executable(self):
        self.world.publish(self.r100, environments=(DEV, HOM))
        hom = self.plan(HOM)
        self.assertEqual(hom.status, PlanStatus.EXECUTABLE)
        mark = len(self.world.calls)
        with self.assertRaises(ValueError):
            self.execute(hom, context(HOM))
        self.assertEqual(self.world.calls[mark:], [])

    def test_successful_promotion_orders_every_effect_of_each_unit(self):
        report = self.execute()
        self.assertEqual((report.attempt, report.promoted, report.aggregate_ready), (Attempt.CONCLUDED, (GO, PY), True))
        for unit in (GO, PY):
            with self.subTest(unit=unit):
                start = next(index for index, call in enumerate(self.world.calls)
                             if call[0] == 'UnitStates.write' and call[1].artifact in unit.unit.members)
                kinds = [call[0].split('.')[1] for call in self.world.calls[start:]
                         if self.artifact_of(call) in unit.unit.members
                         or (call[0] == 'ImageRegistry.read_stable' and call[2] in unit.unit.members)]
                self.assertEqual(kinds, ['write'] * len(unit.unit.members) + ['write_stable'] * len(unit.unit.members)
                                 + ['read_stable'] * len(unit.unit.members) + ['create', 'record']
                                 + ['write'] * len(unit.unit.members))
                receipt = self.world.receipts[DEV, unit, OP]
                self.assertEqual(receipt.digests, tuple((name, self.r100.image(name).digest)
                                                        for name in unit.unit.members))
                for name in unit.unit.members:
                    state = self.world.state(name)
                    self.assertEqual((state.current, state.held, state.watermark), (self.r100.ref, False,
                                                                                    Watermark(self.r100.ref)))

    def test_fakes_implement_the_cl04_protocols(self):
        ports = self.world.ports
        for port, kind in ((ports.releases, ReleaseRecords), (ports.states, UnitStates),
                           (ports.receipts, TerminalReceipts), (ports.registry, ImageRegistry),
                           (ports.verifier, ArtifactVerifier), (ports.clock, Clock), (ports.policies, PolicyProvider)):
            self.assertIsInstance(port, kind)


class ReconcileOperationTests(UseCaseCase):
    def test_lc_33_interruption_after_one_member_leaves_holds_and_no_pass(self):
        self.seed_holds(GO)
        self.world.stable[DEV, 'go1-26'] = self.r100.image('go1-26').digest
        for mode in ReconcileMode:
            with self.subTest(mode=mode):
                result = self.reconcile(mode=mode)[0]
                self.assertEqual(result.unit(GO).classification, ReconcileClass.INCOMPLETE)
                self.assertEqual(result.unit(PY).classification, ReconcileClass.NOT_STARTED)
                self.assertEqual(self.world.writes(), [])
                self.assertNotIn('TerminalReceipts.create', self.world.names())
        discovered = self.reconcile(op_id=None)
        self.assertEqual([item.op_id for item in discovered], [OP])

    def test_a2_08_unknown_receipt_persistence_keeps_holds_until_reconciled(self):
        world = self.world
        world.fail('TerminalReceipts.create', Indeterminate('Response lost.'), after=True)
        world.fail('TerminalReceipts.read', Indeterminate('Store unavailable.'),
                   when=lambda *args: 'TerminalReceipts.create' in world.names())
        report = self.execute()
        go = report.unit(GO)
        self.assertEqual((go.outcome, go.phase, go.receipt), (UnitOutcome.UNRESOLVED, OperationPhase.RECEIPT, None))
        self.assertIn('receipt', go.unknown)
        self.assertFalse(report.aggregate_ready)
        self.held_by(GO_MEMBERS, HoldCause.WRITE_IN_PROGRESS)
        self.assertEqual(self.reconcile()[0].unit(GO).classification, ReconcileClass.PROMOTED_INCOMPLETE)
        mark = len(world.writes())
        repaired = self.reconcile(mode=ReconcileMode.REPAIR)[0].unit(GO)
        # G2.2A: REPAIR writes only the deterministic event of the persisted receipt; the holds stay.
        event = DerivedEvidence(EvidenceKind.COMPLETED, GO, OP, DEV, self.r100.ref,
                                world.receipts[DEV, GO, OP].completed_at)
        self.assertEqual((repaired.classification, repaired.repaired),
                         (ReconcileClass.PROMOTED_INCOMPLETE, ('event',)))
        self.assertEqual(world.writes()[mark:], [('TerminalReceipts.record', event)])
        self.held_by(GO_MEMBERS, HoldCause.WRITE_IN_PROGRESS)
        # Not persisted: the authority is missing and reconciliation never creates it.
        self.reset()
        world = self.world
        world.fail('TerminalReceipts.create', Indeterminate('Timeout.'))
        world.fail('TerminalReceipts.read', Indeterminate('Store unavailable.'),
                   when=lambda *args: 'TerminalReceipts.create' in world.names())
        self.execute()
        mark = len(world.writes())
        result = self.reconcile(mode=ReconcileMode.REPAIR)[0].unit(GO)
        self.assertEqual(result.classification, ReconcileClass.INCOMPLETE)
        self.assertEqual(world.writes()[mark:], [])
        self.assertEqual(world.names().count('TerminalReceipts.create'), 1)
        self.held_by(GO_MEMBERS, HoldCause.WRITE_IN_PROGRESS)

    def test_a2_09_internal_retry_rewrites_only_identical_bytes(self):
        self.world.fail('TerminalReceipts.create', Indeterminate('Timeout before persisting.'))
        report = self.execute()
        creates = [call[1] for call in self.world.calls if call[0] == 'TerminalReceipts.create']
        self.assertEqual(len(creates), 2)
        self.assertEqual(creates[0], creates[1])
        self.assertEqual(report.unit(GO).outcome, UnitOutcome.PROMOTED)
        self.assertEqual(self.world.receipts[DEV, GO, OP], creates[0])
        mark = len(self.world.writes())
        event = DerivedEvidence(EvidenceKind.COMPLETED, GO, OP, DEV, self.r100.ref, creates[0].completed_at)
        # G2.2A: the first REPAIR writes the missing event once, and the holds stay in that call.
        repaired = self.reconcile(mode=ReconcileMode.REPAIR)[0].unit(GO)
        self.assertEqual((repaired.classification, repaired.repaired), (ReconcileClass.PROMOTED_INCOMPLETE, ('event',)))
        self.held_by(GO_MEMBERS, HoldCause.WRITE_IN_PROGRESS)
        # G2.2B: the second reads the event again and writes only the final states; the third writes nothing.
        for classification, written in ((ReconcileClass.COMPLETE, tuple(f'state:{name}' for name in GO_MEMBERS)),
                                        (ReconcileClass.COMPLETE, ())):
            repaired = self.reconcile(mode=ReconcileMode.REPAIR)[0].unit(GO)
            self.assertEqual((repaired.classification, repaired.repaired), (classification, written))
        self.assertEqual([call[0] for call in self.world.writes()[mark:]],
                         ['TerminalReceipts.record', 'UnitStates.write', 'UnitStates.write'])
        self.assertEqual(self.world.writes()[mark], ('TerminalReceipts.record', event))
        self.assertEqual(self.world.events, {(DEV, GO, OP, EvidenceKind.COMPLETED): event})
        for name in GO_MEMBERS:
            state = self.world.state(name)
            self.assertEqual((state.current, state.held), (self.r100.ref, False))

    def test_a2_20_failed_terminal_is_never_reopened(self):
        operation = Operation(OP, DEV, self.r100.ref, self.r100.units)
        failed = rules.receipt_for_failure(operation, self.r100, GO, OperationPhase.REGISTRY_WRITE,
                                           'Second tag failed.', NOW)
        self.world.receipts[DEV, GO, OP] = failed
        observation = UnitObservation(GO, DEV, tuple(ArtifactState(DEV, name) for name in GO_MEMBERS),
                                      tuple(self.world.ports.registry.read_stable(DEV, name) for name in GO_MEMBERS))
        for state in rules.states_after_failure(operation, observation, failed.detail, release=self.r100):
            self.world.states[DEV, state.artifact] = state
        plan = self.plan()
        self.assertEqual(self.execute(plan).cause, EndCause.OPERATION_INCOMPLETE)
        self.assertNotIn('TerminalReceipts.create', self.world.names())
        self.assertEqual(self.reconcile()[0].unit(GO).classification, ReconcileClass.FAILED)
        # Repair re-holds only a member whose hold vanished, and never writes PROMOTED.
        del self.world.states[DEV, 'go1-26-dev']
        repaired = self.reconcile(mode=ReconcileMode.REPAIR)[0].unit(GO)
        self.assertEqual((repaired.classification, repaired.repaired), (ReconcileClass.FAILED, ('hold:go1-26-dev',)))
        self.assertEqual(self.world.receipts[DEV, GO, OP], failed)
        # A rerun is a new op_id: it does not reopen FAILED (D-FAILED baseline).
        for name in GO_MEMBERS:
            del self.world.states[DEV, name]
        report = self.execute(self.plan(op_id=OP2))
        self.assertEqual(report.unit(GO).outcome, UnitOutcome.REFUSED)
        self.assertIn('FAILED earlier for this release and environment (D-FAILED baseline).', report.unit(GO).reasons)
        self.assertNotIn((DEV, GO, OP2), self.world.receipts)
        self.assertEqual(report.promoted, (PY,))
        # A history that contradicts the canonical receipt stops the reconciliation.
        read_back = tuple(StableObservation(DEV, name, self.r100.image(name).digest) for name in GO_MEMBERS)
        self.world.history_extra.append(rules.receipt_from_read_back(operation, self.r100, GO, read_back, NOW))
        self.assertEqual(self.reconcile()[0].unit(GO).classification, ReconcileClass.CONFLICT)

    def test_promoted_unverified_never_claims_complete_without_the_event(self):
        self.execute()
        self.world.events.clear()  # G2.1: receipt and final states remain, the derived event does not
        mark = len(self.world.writes())
        # INSPECT: since G2.2A, REPAIR writes the missing event (test_g2_event_repair.py).
        result = self.reconcile()[0]
        self.assertEqual({(item.classification, item.evidence) for item in result.units},
                         {(ReconcileClass.PROMOTED_UNVERIFIED, EvidenceVerdict.ABSENT)})
        self.assertEqual(self.world.writes()[mark:], [])
        self.assertEqual(self.world.events, {})
        self.assertTrue(all('G2' in item.detail for item in result.units))
        self.assertEqual(self.reconcile(op_id=None), ())

    def test_repair_never_releases_holds_without_current_stable_proof(self):
        self.world.fail('TerminalReceipts.record', Indeterminate('Event store timeout.'))
        self.execute()
        self.world.stable[DEV, 'go1-26-dev'] = digest(999_999)
        mark = len(self.world.writes())
        for mode in ReconcileMode:
            with self.subTest(mode=mode):
                result = self.reconcile(mode=mode)[0].unit(GO)
                self.assertEqual(result.classification, ReconcileClass.PROMOTED_INCOMPLETE)
                self.assertIn('cannot conclude', result.detail)
        self.world.stable[DEV, 'go1-26-dev'] = self.r100.image('go1-26-dev').digest
        self.world.states[DEV, 'go1-26-dev'] = ArtifactState(
            DEV, 'go1-26-dev', hold=Hold(HoldCause.POST_RECOVERY, 'Operator pause.'))
        self.assertIn('another operation', self.reconcile(mode=ReconcileMode.REPAIR)[0].unit(GO).detail)
        self.assertEqual(self.world.writes()[mark:], [])
        self.held_by(('go1-26',), HoldCause.INCOMPLETE_OPERATION)

    def test_promoted_receipt_that_no_longer_matches_is_never_concluded(self):
        self.execute()
        self.world.stable[DEV, 'python3-14'] = digest(999_999)
        result = self.reconcile(mode=ReconcileMode.REPAIR)[0]
        self.assertEqual(result.unit(PY).classification, ReconcileClass.CONFLICT)
        # G2.1: the untouched unit has its consistent derived event.
        self.assertEqual(result.unit(GO).classification, ReconcileClass.COMPLETE)

    def test_repair_keeps_own_holds_without_g2_even_with_receipt_and_stable_confirmed(self):
        self.world.fail('TerminalReceipts.record', Indeterminate('Event store timeout.'))
        self.execute()
        before = {name: self.world.state(name) for name in GO_MEMBERS}
        mark = len(self.world.calls)
        for mode, written in ((ReconcileMode.INSPECT, ()), (ReconcileMode.REPAIR, ('event',))):
            with self.subTest(mode=mode):
                result = self.reconcile(mode=mode)[0].unit(GO)
                self.assertEqual((result.classification, result.repaired),
                                 (ReconcileClass.PROMOTED_INCOMPLETE, written))
                self.assertIn('G2', result.detail)
        names = [call[0] for call in self.world.calls[mark:]]
        self.assertNotIn('UnitStates.write', names)
        # G2.2A: the only write is the deterministic event of the PROMOTED receipt.
        event = DerivedEvidence(EvidenceKind.COMPLETED, GO, OP, DEV, self.r100.ref,
                                self.world.receipts[DEV, GO, OP].completed_at)
        self.assertEqual([call for call in self.world.calls[mark:] if call[0] == 'TerminalReceipts.record'],
                         [('TerminalReceipts.record', event)])
        self.assertEqual({name: self.world.state(name) for name in GO_MEMBERS}, before)

    def test_contradictory_event_under_another_key_is_neither_excluded_nor_used_to_release(self):
        self.world.fail('TerminalReceipts.record', Indeterminate('Event store timeout.'))
        self.execute()
        self.world.events[DEV, GO, OP, EvidenceKind.FAILED] = DerivedEvidence(
            EvidenceKind.FAILED, GO, OP, DEV, self.r100.ref, NOW)
        mark = len(self.world.calls)
        result = self.reconcile(mode=ReconcileMode.REPAIR)[0].unit(GO)
        # G2.1 reads it: a FAILED event contradicts the PROMOTED receipt.
        self.assertEqual((result.classification, result.evidence),
                         (ReconcileClass.CONFLICT, EvidenceVerdict.CONTRADICTORY))
        self.assertEqual([call for call in self.world.calls[mark:]
                          if call[0] in ('UnitStates.write', 'TerminalReceipts.record')], [])
        self.held_by(GO_MEMBERS, HoldCause.INCOMPLETE_OPERATION)

    def test_normal_execution_still_finalizes_its_own_states(self):
        report = self.execute()
        self.assertEqual((report.attempt, report.promoted, report.aggregate_ready), (Attempt.CONCLUDED, (GO, PY), True))
        for name in (*GO_MEMBERS, *PY_MEMBERS):
            state = self.world.state(name)
            self.assertEqual((state.current, state.held), (self.r100.ref, False))
        self.assertEqual({key[3] for key in self.world.events}, {EvidenceKind.COMPLETED})

    def test_failed_repair_never_replays_an_old_hold_over_a_newer_state(self):
        operation = Operation(OP, DEV, self.r100.ref, self.r100.units)
        failed = rules.receipt_for_failure(operation, self.r100, GO, OperationPhase.READ_BACK, 'Diverged.', NOW)
        self.world.receipts[DEV, GO, OP] = failed
        newer = self.world.publish(release(101))
        self.world.current(newer, units=(GO,))
        mark = len(self.world.writes())
        result = self.reconcile(mode=ReconcileMode.REPAIR)[0].unit(GO)
        self.assertEqual((result.classification, result.repaired), (ReconcileClass.FAILED, ()))
        self.assertIn('moved past', result.detail)
        self.assertEqual(self.world.writes()[mark:], [])
        self.assertTrue(all(self.world.state(name).current == newer.ref for name in GO_MEMBERS))

    def test_failed_repair_reports_a_conservative_hold_it_could_not_confirm(self):
        operation = Operation(OP, DEV, self.r100.ref, self.r100.units)
        self.world.receipts[DEV, GO, OP] = rules.receipt_for_failure(
            operation, self.r100, GO, OperationPhase.READ_BACK, 'Diverged.', NOW)
        self.world.fail('UnitStates.write', Indeterminate('Hold write unknown.'),
                        when=lambda state: state.artifact == 'go1-26')
        result = self.reconcile(mode=ReconcileMode.REPAIR)[0].unit(GO)
        self.assertEqual((result.classification, result.repaired, result.unconfirmed),
                         (ReconcileClass.FAILED, ('hold:go1-26-dev',), ('hold:go1-26',)))
        self.assertIn('Indeterminate: Hold write unknown.', result.detail)

    def test_unreadable_reconciliation_facts_are_never_absence_or_success(self):
        self.world.fail('TerminalReceipts.record', Indeterminate('Event store timeout.'))
        self.execute()
        faults = (
            ('receipt', 'TerminalReceipts.read', lambda environment, unit, op_id: unit == GO),
            ('stable', 'ImageRegistry.read_stable', lambda environment, name: name == 'go1-26-dev'),
            ('history', 'TerminalReceipts.history', lambda environment, unit: unit == GO),
        )
        for name, method, when in faults:
            with self.subTest(read=name):
                self.world.fail(method, Indeterminate('No answer.'), when=when)
                mark = len(self.world.writes())
                result = self.reconcile(mode=ReconcileMode.REPAIR)[0].unit(GO)
                self.assertEqual(result.classification, ReconcileClass.INDETERMINATE)
                self.assertEqual(self.world.writes()[mark:], [])
        self.held_by(GO_MEMBERS, HoldCause.INCOMPLETE_OPERATION)

    def test_repair_requires_the_executor_context_and_dev(self):
        with self.assertRaises(ValueError):
            reconcile_operation(self.world.ports, DEV, op_id=OP, mode=ReconcileMode.REPAIR, context=None)
        with self.assertRaises(ValueError):
            reconcile_operation(self.world.ports, HOM, op_id=OP)
        self.assertEqual(self.world.calls, [])


if __name__ == '__main__':
    unittest.main()
