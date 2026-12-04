"""Contract of the recovery planner, authorized writer and independent reader."""
from copy import deepcopy
from dataclasses import replace
from datetime import timedelta
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'pipeline/hom'))
from recovery_dispatch import (
    PLAN_READS, WORKFLOW, check_release_policy, check_window, plan_read_back, read_back, writer_terminated,
)
from health_collect_guard import Guard, WriteRefused
from retention import RetentionLedger
from storage import Journal, canonical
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
            historical = RetentionLedger(endpoint.transport).load().target(str(source))
            member, manifests = next(iter(historical.manifests.items()))
            non_index = next(digest for digest in manifests if digest != historical.indexes[member])
            with self.assertRaisesRegex(PromotionHold, 'closure contains a quarantined digest'):
                read_back(endpoint, op, source, target, root / 'quarantine', {}, quarantined=frozenset({non_index}))
            wrong = Operation(op.op_id, op.environment, op.release, op.units, 'different reason')
            with self.assertRaisesRegex(PromotionHold, 'reason or baseline differs'):
                read_back(endpoint, wrong, source, target, root / 'again', {})
            state = endpoint.view.states.read(Environment.HOM, target.images[0].artifact)
            endpoint.view.states.write(replace(state, watermark=None))
            with self.assertRaisesRegex(PromotionHold, 'state differs'):
                read_back(endpoint, op, source, target, root / 'lost-watermark', {})


class PlanRecoveryTests(unittest.TestCase):
    def setUp(self):
        from build_tests import test_promote_hom as fixtures

        self.scenario = fixtures.ComposedPromotionTests()
        self.addCleanup(self.scenario.doCleanups)
        self.scenario.setUp()
        self.retired, self.previous, _, self.stable = self.scenario.promote_series()
        self.reader = self.scenario.endpoints[1]
        self.policies = self.scenario.opts['policies']
        self.foundation = self.scenario.opts['foundation']
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.ledger = RetentionLedger(self.reader.transport)
        self.journal = Journal(self.reader.s3, self.reader.transport, bucket=self.reader.config.records.bucket,
                               account=self.reader.config.account)

    def operation(self, target, run=700, reason='restore approved release'):
        identity = OperationId.parse(f'op-recover-r{run}-a1')
        return Operation(identity, Environment.HOM, target.ref, target.units, reason)

    def plan(self, pair, label='first', *, run=700, reason='restore approved release', foundation=None, policies=None):
        release, source = pair
        return plan_read_back(self.reader, self.operation(release, run, reason), source, release,
                              self.root / label, foundation if foundation is not None else self.foundation,
                              policies if policies is not None else self.policies)

    def test_plan_uses_real_retained_receipts_and_never_writes(self):
        before = deepcopy(self.reader.transport.bucket.versions)
        manifests = deepcopy(self.reader.ecr.manifests)
        with patch.object(self.reader.s3, 'put_object', wraps=self.reader.s3.put_object) as write_lock:
            report = self.plan(self.previous)
            write_lock.assert_not_called()
        self.assertEqual(self.reader.transport.bucket.versions, before)
        self.assertEqual(self.reader.ecr.manifests, manifests)
        self.assertEqual(report['result'], 'VALID')
        plan = report['plan']
        target, source = self.previous
        self.assertEqual(plan['historical']['digests'], {image.artifact: image.digest for image in target.images})
        self.assertEqual(plan['source_op'], str(source))
        self.assertEqual(len(plan['historical']['receipts']), len(target.units))
        self.assertEqual(plan['release_sha256'], self.reader.records.original(target.ref).sha256)
        self.assertEqual({item['release'] for item in plan['stable_before'].values()},
                         {str(self.stable[0].ref.release_id)})
        self.assertEqual({(item['artifact'], item['gate'], item['status']) for item in plan['gates']},
                         {(image.artifact, gate, 'PASSED') for image in target.images for gate in ('TRUST', 'SCAN')})
        self.assertEqual(report['plan_sha256'], hashlib.sha256(canonical(plan)).hexdigest())

    def test_new_operation_and_separate_window_preserve_the_binding_but_new_reason_does_not(self):
        proof = self.plan(self.previous)
        execution = {**self.foundation, 'recovery_execution': {'window': 'later', 'plan_sha256': proof['plan_sha256']}}
        repeated = self.plan(self.previous, 'later', run=710, foundation=execution)
        self.assertNotEqual(proof['operation'], repeated['operation'])
        self.assertEqual(proof['plan_sha256'], repeated['plan_sha256'])
        self.assertNotEqual(proof['plan_sha256'], self.plan(self.previous, 'reason', reason='changed')['plan_sha256'])

    def test_refuses_current_retired_quarantined_or_unverified_target(self):
        with self.assertRaisesRegex(PromotionHold, 'distinct'):
            self.plan(self.stable)
        with self.assertRaisesRegex(PromotionHold, 'retention window'):
            self.plan(self.retired)
        target = self.ledger.load().target(str(self.previous[1]))
        non_index = next(value for member, manifests in target.manifests.items()
                         for value in manifests if value != target.indexes[member])
        policies = Mock(provenance=self.policies.provenance)
        policies.quarantined.return_value = frozenset({non_index})
        with self.assertRaisesRegex(PromotionHold, 'closure contains a quarantined digest'):
            self.plan(self.previous, 'quarantine', policies=policies)
        self.reader.gates.side_effect = PromotionHold('TRUST/SCAN inconclusive')
        with self.assertRaisesRegex(PromotionHold, 'TRUST/SCAN'):
            self.plan(self.previous, 'gate')
        self.assertFalse(self.ledger.load().pending())

    def test_in_flight_writer_or_lock_change_prevents_a_valid_plan(self):
        with self.journal.exclusive(), self.assertRaisesRegex(PromotionHold, 'lock is held'):
            self.plan(self.previous)

        def competing_writer(*_):
            with self.journal.exclusive():
                pass

        self.reader.gates.side_effect = competing_writer
        with self.assertRaisesRegex(PromotionHold, 'ledger or lock changed'):
            self.plan(self.previous, 'concurrent')
        self.assertEqual(self.journal._lock()[0]['state'], 'idle')

    def test_revalidation_happens_under_lock_before_any_recovery_intent(self):
        runtime = self.scenario.runtime
        target, source = self.previous
        op = self.operation(target, run=710)
        proof = self.plan(self.previous)
        before = deepcopy(self.reader.transport.bucket.versions)

        def compare(expected):
            def check(snapshot, layout):
                self.assertEqual(self.journal._lock()[0]['recovery'], str(op.op_id))
                plan = runtime.plan_recovery(self.reader, snapshot, op, target, source, layout,
                                             self.foundation, self.policies)
                runtime.require(hashlib.sha256(canonical(plan)).hexdigest() == expected, 'reviewed plan changed')
                return plan
            return check

        options = dict(writer=self.reader, reader=self.reader, operation=op, release=target, original_op=source,
                       clock=self.scenario.opts['clock'], foundation=self.foundation,
                       authorize=lambda *_: True, execution='r710-a1')
        with self.assertRaisesRegex(PromotionHold, 'reviewed plan changed'):
            runtime.recover(**options, root=self.root / 'refused', check_plan=compare('0' * 64))
        state = self.reader.view.states.read(Environment.HOM, target.images[0].artifact)
        self.reader.view.states.write(replace(state, watermark=None))
        with self.assertRaisesRegex(PromotionHold, 'reviewed plan changed'):
            runtime.recover(**options, root=self.root / 'changed-state', check_plan=compare(proof['plan_sha256']))
        self.assertEqual(self.reader.transport.bucket.versions, before)
        self.reader.view.states.write(state)
        runtime.recover(**options, root=self.root / 'executed', check_plan=compare(proof['plan_sha256']))
        result = read_back(self.reader, op, source, target, self.root / 'confirmed', self.foundation)
        self.assertEqual(result['result'], 'RECOVERED')

    def test_plan_sdk_guard_refuses_s3_and_ecr_writes(self):
        guard = Guard(PLAN_READS)
        for service, operation in (('s3', 'PutObject'), ('s3', 'DeleteObject'), ('ecr', 'PutImage')):
            model = Mock()
            model.service_model.service_name = service
            model.name = operation
            with self.subTest(operation=operation), self.assertRaises(WriteRefused):
                guard.check(model)


class RecoveryWorkflowTests(unittest.TestCase):
    def test_plan_and_writer_paths_are_mutually_exclusive_and_keep_the_independent_reader(self):
        from tests.contracts.test_promote_dev_workflow import load

        raw = (ROOT / WORKFLOW).read_text()
        document = load(raw)
        self.assertEqual(raw, (ROOT / 'pipeline/hom/recover-hom.yml').read_text())
        self.assertEqual(document['on']['workflow_dispatch']['inputs']['plan_only']['default'], False)
        recover_job = document['jobs']['recover']
        plan, = [step for step in recover_job['steps'] if step.get('id') == 'plan']
        writer, = [step for step in recover_job['steps'] if step.get('id') == 'recover']
        receipt, = [step for step in recover_job['steps']
                    if step.get('with', {}).get('name', '').startswith('factory-v2-hom-recovery-plan-r')]
        self.assertEqual((plan['if'], plan['run']), ('${{ inputs.plan_only }}', 'python3 -I pipeline/hom/hosted.py plan-recovery'))
        entrypoint = ROOT / 'pipeline/hom/hosted.py'
        compile(entrypoint.read_bytes(), str(entrypoint), 'exec')
        self.assertEqual(writer['if'], '${{ !inputs.plan_only }}')
        self.assertIn('${{ !cancelled() && steps.plan.outcome', receipt['if'])
        self.assertIn('&& !inputs.plan_only', document['jobs']['read-back']['if'])
        self.assertEqual(document['jobs']['read-back']['needs'], 'recover')
