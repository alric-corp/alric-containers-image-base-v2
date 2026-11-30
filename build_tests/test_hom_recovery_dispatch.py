"""Contract of the separately authorized recovery writer and its fresh destination reader."""
from dataclasses import replace
from datetime import timedelta
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'pipeline/hom'))
from recovery_dispatch import WORKFLOW, check_release_policy, check_window, read_back, writer_terminated
from distroless_factory.lifecycle.hom_promotion import PromotionHold
from distroless_factory.lifecycle.identity import OperationId
from distroless_factory.lifecycle.model import Environment, Operation
from tests.unit.lifecycle.usecase_fakes import GO, NOW, release


class WindowTests(unittest.TestCase):
    def setUp(self):
        target = release(units=(GO,))
        self.op = Operation(OperationId.parse('op-recover-r700-a1'), Environment.HOM, target.ref,
                            target.units, 'restore approved release')
        self.source = OperationId.parse('op-promote-r301-a1')
        self.env = dict(GITHUB_ACTOR='operator', GITHUB_TRIGGERING_ACTOR='operator',
                        GITHUB_REPOSITORY_ID='15', GITHUB_RUN_ID='700')
        self.window = dict(window='ki28', workflow=WORKFLOW, unit=str(target.units[0]),
                           release=str(target.ref.release_id), reason=self.op.reason, source_op=str(self.source),
                           executor='operator', starts_at=NOW.isoformat(),
                           ends_at=(NOW + timedelta(hours=1)).isoformat())

    def test_a_quarantined_member_refuses_the_whole_recovery(self):
        target = release(units=(GO,))
        policies = Mock()
        policies.promotion.return_value.units = target.units
        policies.promotion.return_value.enabled = True
        policies.quarantined.return_value = frozenset()
        check_release_policy(target, policies)
        for image in target.images:
            policies.quarantined.return_value = frozenset([image.digest])
            with self.assertRaisesRegex(PromotionHold, 'quarantined'):
                check_release_policy(target, policies)

    def test_window_is_half_open_and_binds_target_reason_actor_and_source(self):
        check = lambda w, env, now: check_window(w, 'ki28', self.op, self.source, now, env)
        self.assertTrue(check(self.window, self.env, NOW))
        for key in ('source_op', 'release', 'unit', 'workflow', 'reason', 'executor', 'window'):
            with self.subTest(key=key), self.assertRaises(PromotionHold):
                check(dict(self.window, **{key: 'other'}), self.env, NOW)
        for clock in (NOW - timedelta(seconds=1), NOW + timedelta(hours=1)):
            with self.assertRaises(PromotionHold):
                check(self.window, self.env, clock)
        for key in ('GITHUB_ACTOR', 'GITHUB_TRIGGERING_ACTOR', 'GITHUB_RUN_ID'):
            with self.assertRaises(PromotionHold):
                check(self.window, dict(self.env, **{key: 'other'}), NOW)

    def test_takeover_needs_pinned_quiescence_and_exact_completed_attempt(self):
        get = Mock()
        verify = lambda w: writer_terminated('r700-a1', w, self.op.op_id, self.env, get)
        self.assertFalse(verify(self.window))
        get.assert_not_called()
        proof = dict(operation=str(self.op.op_id), execution='r700-a1', revision='a' * 40,
                     writer_quiescent=True, evidence_sha256='b' * 64)
        window = dict(self.window, reconcile=proof)
        run = dict(id=700, run_attempt=1, repository={'id': 15}, head_repository={'id': 15}, path=WORKFLOW,
                   head_branch='develop', event='workflow_dispatch', status='completed', head_sha=proof['revision'])
        get.return_value = json.dumps(run)
        self.assertTrue(verify(window))
        for field in ('id', 'run_attempt', 'path', 'head_branch', 'event', 'status', 'head_sha'):
            get.return_value = json.dumps(dict(run, **{field: 'wrong'}))
            with self.subTest(field=field):
                self.assertFalse(verify(window))


class ReadBackTests(unittest.TestCase):
    def test_second_reader_requires_the_post_recovery_pause_and_identical_members(self):
        # Reuse the two-account storage model and the real runtime's four promotions.
        from build_tests import test_promote_hom as fixtures
        scenario = fixtures.ComposedPromotionTests()
        self.addCleanup(scenario.doCleanups)
        scenario.setUp()
        _, (target, source), _, _ = scenario.promote_series()
        endpoint = scenario.endpoints[1]
        op = Operation(OperationId.parse('op-recover-r700-a1'), Environment.HOM, target.ref,
                       target.units, 'restore approved release')
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            scenario.runtime.recover(writer=endpoint, reader=endpoint, operation=op, release=target,
                                     original_op=source, clock=scenario.opts['clock'], foundation={},
                                     root=root / 'write', authorize=lambda *_: True, execution='r700-a1')
            report = read_back(endpoint, op, source, target, root / 'read', {})
            self.assertEqual(report['images'], {image.artifact: image.digest for image in target.images})
            self.assertEqual(set(report['receipts']), {str(unit) for unit in target.units})
            wrong = Operation(op.op_id, op.environment, op.release, op.units, 'different reason')
            with self.assertRaisesRegex(PromotionHold, 'reason or baseline differs'):
                read_back(endpoint, wrong, source, target, root / 'again', {})
            state = endpoint.view.states.read(Environment.HOM, target.images[0].artifact)
            endpoint.view.states.write(replace(state, watermark=None))
            with self.assertRaisesRegex(PromotionHold, 'state differs'):
                read_back(endpoint, op, source, target, root / 'lost-watermark', {})
