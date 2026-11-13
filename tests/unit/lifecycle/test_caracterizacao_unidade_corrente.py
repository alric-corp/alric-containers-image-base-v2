"""#121: comportamento vigente, conforme pedido 6844357092 e adendo 6845469172.

Os ports são os fakes existentes de CL-05B. Estas observações não decidem a
política de NOTHING_TO_DO nem comprovam exclusão de escritores, S3 ou ECR.
"""
from dataclasses import asdict, is_dataclass, replace
import hashlib
import json
import unittest

from distroless_factory.lifecycle.identity import OperationId
from distroless_factory.lifecycle.model import (
    BlockReason, Eligibility, Hold, HoldCause, OperationPhase, TerminalStatus,
)
from distroless_factory.lifecycle.usecases import (
    Attempt, Knowledge, PlanStatus, UnitOutcome, execute_promotion, plan_promotion,
)
from tests.unit.lifecycle.usecase_fakes import DEV, GO, OP, PY, World, context, digest, release

OP2 = OperationId.parse('op-promote-r201-a1')


def arranged(current=(GO,)):
    world = World()
    candidate = world.publish(release(100))
    world.current(candidate, units=current)
    return world, candidate


def world_hashes(world):
    """Hash separado de cada store, incluindo as chaves e o conteúdo dos registros."""
    hashes = {}
    for name in ('states', 'stable', 'receipts', 'events'):
        rows = [[list(map(str, key)), asdict(value) if is_dataclass(value) else value]
                for key, value in sorted(getattr(world, name).items(), key=lambda item: tuple(map(str, item[0])))]
        document = json.dumps(rows, sort_keys=True, default=str, separators=(',', ':'))
        hashes[name] = hashlib.sha256(document.encode('utf-8')).hexdigest()
    return hashes


def write_trace(world, mark=0):
    """Projeta os argumentos reais de TODOS os ports de escrita, incluindo ambiente."""
    result = []
    for method, *args in world.writes()[mark:]:
        if method == 'UnitStates.write':
            result.append((method, args[0].environment, args[0].artifact))
        elif method == 'ImageRegistry.write_stable':
            result.append((method, args[0], args[1].artifact))
        elif method == 'ImageRegistry.copy_image':
            result.append((method, args[1], args[2], args[0].artifact))
        elif method in ('TerminalReceipts.create', 'TerminalReceipts.record'):
            result.append((method, args[0].environment, args[0].unit, args[0].op_id))
        else:
            raise AssertionError(f'Port de escrita sem projeção: {method}')
    return result


def expected_writes(unit, op_id=OP):
    runtime, dev = unit.unit.members
    return [('UnitStates.write', DEV, runtime), ('UnitStates.write', DEV, dev),
            ('ImageRegistry.write_stable', DEV, runtime), ('ImageRegistry.write_stable', DEV, dev),
            ('TerminalReceipts.create', DEV, unit, op_id), ('TerminalReceipts.record', DEV, unit, op_id),
            ('UnitStates.write', DEV, runtime), ('UnitStates.write', DEV, dev)]


class CurrentUnitCharacterizationTests(unittest.TestCase):
    def assert_mixed_execution(self, world, candidate, plan, report, current, promoted):
        self.assertEqual((plan.status, plan.release, plan.op_id), (PlanStatus.EXECUTABLE, candidate, OP))
        decisions = dict(plan.units)
        self.assertEqual((decisions[current].status, decisions[promoted].status),
                         (Eligibility.CURRENT, Eligibility.ELIGIBLE))
        self.assertEqual((report.attempt, report.cause, report.promoted), (Attempt.CONCLUDED, None, (promoted,)))
        refused = report.unit(current)
        self.assertEqual((refused.outcome, refused.phase, refused.reasons, refused.effects, refused.receipt),
                         (UnitOutcome.REFUSED, OperationPhase.GATES, ('CURRENT',), Knowledge.NONE, None))
        self.assertEqual((refused.confirmed, refused.unknown, refused.holds), ((), (), ()))
        accepted = report.unit(promoted)
        self.assertEqual((accepted.outcome, accepted.reasons, accepted.effects),
                         (UnitOutcome.PROMOTED, (), Knowledge.CONFIRMED))
        self.assertEqual(set(world.receipts), {(DEV, promoted, OP)})
        self.assertEqual(world.receipts[DEV, promoted, OP], accepted.receipt)
        self.assertEqual((accepted.receipt.status, accepted.receipt.release), (TerminalStatus.PROMOTED, candidate.ref))
        self.assertEqual([(event.environment, event.unit, event.op_id) for event in world.events.values()],
                         [(DEV, promoted, OP)])
        self.assertEqual(write_trace(world), expected_writes(promoted))
        for name in promoted.unit.members:
            state = world.state(name)
            self.assertEqual((state.environment, state.current, state.digest, state.held),
                             (DEV, candidate.ref, candidate.image(name).digest, False))

    def test_go_current_then_new_operation_on_same_release_has_nothing_to_do(self):
        # caracteriza o comportamento atual; a política é do Owner (#121)
        world, candidate = arranged()
        protected = [(world.state(name), world.stable[DEV, name]) for name in GO.unit.members]
        initial = world_hashes(world)
        first = plan_promotion(world.ports, DEV, OP)
        self.assertEqual((world_hashes(world), world.writes()), (initial, []))
        report = execute_promotion(world.ports, first, context())
        self.assert_mixed_execution(world, candidate, first, report, GO, PY)
        self.assertEqual([(world.state(name), world.stable[DEV, name]) for name in GO.unit.members], protected)

        # 6b mantém a mesma World e os efeitos de 6a; só muda o op_id.
        after_first = world_hashes(world)
        mark = len(world.writes())
        second = plan_promotion(world.ports, DEV, OP2)
        self.assertEqual((second.status, second.op_id, second.requested, second.units),
                         (PlanStatus.NOTHING_TO_DO, OP2, None, ()))
        self.assertEqual([(item.release, item.status, item.reasons) for item in second.decisions],
                         [(candidate.ref, Eligibility.CURRENT, ())])
        self.assertEqual(world_hashes(world), after_first)
        with self.assertRaisesRegex(ValueError, r'^Only an EXECUTABLE plan can be executed\.$'):
            execute_promotion(world.ports, second, context(op_id=OP2))
        self.assertEqual((write_trace(world, mark), world_hashes(world)), ([], after_first))
        self.assertEqual(set(world.receipts), {(DEV, PY, OP)})

    def test_python_current_symmetrically_promotes_only_go(self):
        # caracteriza o comportamento atual; a política é do Owner (#121)
        world, candidate = arranged(current=(PY,))
        protected = [(world.state(name), world.stable[DEV, name]) for name in PY.unit.members]
        initial = world_hashes(world)
        plan = plan_promotion(world.ports, DEV, OP)
        self.assertEqual((world_hashes(world), world.writes()), (initial, []))
        report = execute_promotion(world.ports, plan, context())
        self.assert_mixed_execution(world, candidate, plan, report, PY, GO)
        self.assertEqual([(world.state(name), world.stable[DEV, name]) for name in PY.unit.members], protected)

    def test_all_current_without_requested_has_no_executable_plan_or_writes(self):
        # caracteriza o comportamento atual; a política é do Owner (#121)
        world, candidate = arranged(current=(GO, PY))
        initial = world_hashes(world)
        plan = plan_promotion(world.ports, DEV, OP)
        self.assertEqual((plan.status, plan.requested, plan.units), (PlanStatus.NOTHING_TO_DO, None, ()))
        self.assertEqual([(item.release, item.status) for item in plan.decisions],
                         [(candidate.ref, Eligibility.CURRENT)])
        self.assertEqual((world.writes(), world_hashes(world)), ([], initial))

    def assert_current_content_blocked(self, edge, reason):
        world, candidate = arranged()
        edge(world)
        protected = [(world.state(name), world.stable[DEV, name]) for name in GO.unit.members]
        initial = world_hashes(world)
        plan = plan_promotion(world.ports, DEV, OP)
        self.assertEqual((plan.status, dict(plan.units)[GO].status, dict(plan.units)[GO].reasons),
                         (PlanStatus.EXECUTABLE, Eligibility.BLOCKED, (reason,)))
        self.assertEqual((world_hashes(world), world.writes()), (initial, []))
        report = execute_promotion(world.ports, plan, context())
        refused = report.unit(GO)
        self.assertEqual((report.attempt, report.promoted, refused.outcome, refused.reasons, refused.effects),
                         (Attempt.CONCLUDED, (PY,), UnitOutcome.REFUSED, (f'BLOCKED {reason.value}',), Knowledge.NONE))
        self.assertIsNone(refused.receipt)
        self.assertEqual(set(world.receipts), {(DEV, PY, OP)})
        self.assertEqual(write_trace(world), expected_writes(PY))
        self.assertEqual([(world.state(name), world.stable[DEV, name]) for name in GO.unit.members], protected)

    def test_current_content_with_a_hold_is_blocked_instead_of_current(self):
        # caracteriza o comportamento atual; a política é do Owner (#121)
        def held(world):
            name = GO.unit.members[0]
            world.states[DEV, name] = replace(world.state(name), hold=Hold(HoldCause.POST_RECOVERY, 'Paused.'))
        self.assert_current_content_blocked(held, BlockReason.UNIT_HELD)

    def test_current_content_with_divergent_stable_is_blocked_instead_of_current(self):
        # caracteriza o comportamento atual; a política é do Owner (#121)
        def diverged(world):
            world.stable[DEV, GO.unit.members[0]] = digest(999_999)
        self.assert_current_content_blocked(diverged, BlockReason.STABLE_DIVERGED)
