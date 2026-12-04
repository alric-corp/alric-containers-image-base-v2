"""Contract of the recovery planner, authorized writer and independent reader."""
from contextlib import redirect_stdout
from copy import deepcopy
from dataclasses import replace
from datetime import timedelta
import hashlib
from io import StringIO
import json
import os
from pathlib import Path
from subprocess import CompletedProcess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'pipeline/hom'))
import hosted
import recovery_dispatch
from recovery_dispatch import (
    PLAN_READS, WORKFLOW, check_release_policy, check_window, plan_read_back, read_back, writer_terminated,
)
from health_collect_guard import Guard, WriteRefused
from retention import RetentionLedger
from storage import Journal, canonical
from distroless_factory import _build_info
from distroless_factory.adapters.release_codec import encode_release
from distroless_factory.lifecycle.hom_promotion import PromotionHold
from distroless_factory.lifecycle.identity import OperationId, ProducerIdentity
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

    def test_the_plan_loads_the_diary_with_the_s3_client_and_the_foundation(self):
        # #318: the diary of the R3 profile needs the S3 client of the endpoint (head_object) and the foundation's profile
        built, loads = [], []
        init, load_for = RetentionLedger.__init__, RetentionLedger.load_for

        def spy_init(ledger, transport, **kwargs):
            built.append(kwargs.get('s3'))
            init(ledger, transport, **kwargs)

        def spy_load_for(ledger, foundation):
            loads.append(foundation)
            return load_for(ledger, foundation)
        with patch.object(RetentionLedger, '__init__', spy_init), patch.object(RetentionLedger, 'load_for', spy_load_for):
            self.plan(self.previous)
        self.assertTrue(built)
        self.assertNotIn(None, built)
        self.assertEqual(loads, [self.foundation, self.foundation])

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


class PlanReadsTests(unittest.TestCase):
    def test_a_matured_r3_diary_loads_with_the_plan_reads_only(self):
        # #318: once the R3 diary holds records_mature, loading it reads each version's head (HeadObject). The plan loads
        # it through the endpoint ledger, so every S3 call of that load has to be one the plan guard admits.
        from datetime import timedelta
        from build_tests import test_hom_retirement_maturity as maturity
        from retention import R3_PROFILE
        scenario = maturity.RetirementMaturityTests('test_90_days_from_retirement_exact_versions_only_and_retry_after_expiry')
        self.addCleanup(scenario.doCleanups)
        scenario.setUp()
        scenario.bucket.now += timedelta(days=90)
        scenario.reconcile()
        scenario.reader.s3.reset_mock()
        snapshot = scenario.reader.load_for({'retention_profile': R3_PROFILE})
        self.assertTrue(snapshot.matured)
        operations = {''.join(part.title() for part in call[0].split('_')) for call in scenario.reader.s3.method_calls}
        self.assertIn('HeadObject', operations)
        self.assertLessEqual(operations, PLAN_READS['s3'])
        self.assertNotIn('GetObjectTagging', PLAN_READS['s3'])     # the executor's reconciliation, never the plan's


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


def protected_environment():
    revision = 'a' * 40
    return dict(GITHUB_ACTIONS='true', GITHUB_EVENT_NAME='workflow_dispatch', GITHUB_REPOSITORY=recovery_dispatch.REPO,
                GITHUB_REF='refs/heads/develop', GITHUB_REF_PROTECTED='true',
                GITHUB_WORKFLOW_REF=f'{recovery_dispatch.REPO}/{WORKFLOW}@refs/heads/develop',
                GITHUB_SHA=revision, DISPATCH_SHA=revision, GITHUB_RUN_ID='700', GITHUB_RUN_ATTEMPT='1')


class RecoveryCommandTests(unittest.TestCase):
    def test_dispatch_compares_the_recomputed_plan_to_the_pinned_hash(self):
        target = release(units=(GO,), producer=ProducerIdentity(recovery_dispatch.REPO, 100, 10))
        grant = dict(window='ki28', workflow=WORKFLOW, release=str(target.ref.release_id), unit=str(GO),
                     source_op='op-promote-r301-a1', reason='restore approved release', executor='operator',
                     starts_at=NOW.isoformat(), ends_at=(NOW + timedelta(minutes=20)).isoformat())
        hom = SimpleNamespace(environment=Environment.HOM, clock='system', account='222222222222',
                              role_arn='arn:aws:iam::222222222222:role/operator', authorized_window='ki28',
                              records=SimpleNamespace(bucket='test', base_prefix=''))
        env = dict(protected_environment(), GITHUB_REPOSITORY_ID='100', GITHUB_REPOSITORY_OWNER_ID='10',
                   GITHUB_ACTOR='operator', GITHUB_TRIGGERING_ACTOR='operator',
                   FACTORY_V2_HOM_ACCOUNT=hom.account, FACTORY_V2_HOM_OPERATOR_ROLE_ARN=hom.role_arn,
                   FACTORY_V2_HOM_RECORDS_BUCKET=hom.records.bucket)
        original = encode_release(target, dict(source_run='100', source_attempt='1', build_evidence='build',
                                               scan_evidence='scan', signature='sign'))
        endpoint = Mock()
        endpoint.records.original.return_value = SimpleNamespace(body=original)
        policies = Mock()
        policies.accepted_producers.return_value = (target.ref.producer,)
        policies.promotion.return_value = SimpleNamespace(enabled=True, units=target.units)
        policies.quarantined.return_value = frozenset()
        plan = {'stable_before': {}, 'release': str(target.ref.release_id)}
        expected = hashlib.sha256(canonical(plan)).hexdigest()
        clock = SimpleNamespace(now=lambda: NOW)

        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            pin = root / 'pipeline/hom/foundation.sha256'
            pin.parent.mkdir(parents=True)
            foundation = root / 'foundation.json'
            args = SimpleNamespace(mode='recover', operation='op-recover-r700-a1', window='ki28',
                                   release=grant['release'], source_op=grant['source_op'], reason=grant['reason'],
                                   foundation=foundation, config=root / 'factory.toml')

            def bind_plan(value):
                raw = canonical({'recovery_execution': dict(grant, plan_sha256=value)})
                foundation.write_bytes(raw)
                pin.write_text(hashlib.sha256(raw).hexdigest() + '\n')

            def revalidate(**params):
                self.assertEqual(params['check_plan'](Mock(), root), plan)

            loaded = SimpleNamespace(environments=(hom,))
            with (patch.object(recovery_dispatch, 'ROOT', root),
                  patch.object(_build_info, 'REVISION', env['GITHUB_SHA']),
                  patch.object(recovery_dispatch.composition, 'load_configuration', return_value=(loaded, None)),
                  patch.object(recovery_dispatch.composition, 'VERIFIER_LAYOUT_DIRECTORY', root),
                  patch.object(recovery_dispatch, 'FilePolicies', return_value=policies),
                  patch.object(recovery_dispatch, 'Endpoint', return_value=endpoint),
                  patch.object(recovery_dispatch, 'SystemClock', return_value=clock),
                  patch.object(recovery_dispatch, 'foundation_preflight'),
                  patch.object(recovery_dispatch, 'plan_recovery', return_value=plan),
                  patch.object(recovery_dispatch, 'recover', side_effect=revalidate) as writer):
                bind_plan('')
                with self.assertRaisesRegex(PromotionHold, 'reviewed HOM recovery plan is required'):
                    recovery_dispatch.dispatch(args, env)
                writer.assert_not_called()

                bind_plan('0' * 64)
                with self.assertRaisesRegex(PromotionHold, 'reviewed HOM recovery plan changed'):
                    recovery_dispatch.dispatch(args, env)
                bind_plan(expected)
                self.assertEqual(recovery_dispatch.dispatch(args, env),
                                 {'result': 'RECORDED', 'operation': args.operation})

    def test_plan_command_installs_the_read_guard_before_dispatch(self):
        argv = ['recovery_dispatch.py', 'plan-recovery', '--operation', 'op-recover-r700-a1',
                '--source-op', 'op-promote-r301-a1', '--reason', 'restore approved release',
                '--release', 'r100-a1', '--window', 'ki28', '--config', 'config', '--foundation', 'foundation']
        install = Mock()

        def dispatch(args, _env):
            install.assert_called_once_with(PLAN_READS)
            self.assertEqual(args.mode, 'plan-recovery')
            return {'result': 'VALID'}

        with (patch.object(sys, 'argv', argv), patch('health_collect_guard.install', install),
              patch.object(recovery_dispatch, 'dispatch', side_effect=dispatch), redirect_stdout(StringIO()) as output):
            self.assertEqual(recovery_dispatch.main(), 0)
        self.assertEqual(json.loads(output.getvalue()), {'result': 'VALID'})


class HostedRecoveryPlanTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        foundation = json.dumps(dict(window='ki28', repository_prefix='image-base-',
                                     policy_deny_sids={'HOM': []}))
        self.env = dict(protected_environment(), DISPATCH_WINDOW='ki28', RELEASE='r100-a1',
                        SOURCE_OP='op-promote-r301-a1', RECOVERY_REASON='restore approved release',
                        RUNNER_TEMP=folder.name, FACTORY_V2_HOM_FOUNDATION=foundation,
                        FACTORY_V2_HOM_ACCOUNT='222222222222',
                        FACTORY_V2_HOM_OPERATOR_ROLE_ARN='arn:aws:iam::222222222222:role/operator',
                        FACTORY_V2_HOM_RECORDS_BUCKET='test')
        files = {
            'pipeline/hom/foundation.sha256': hashlib.sha256(foundation.encode()).hexdigest(),
            'policies/promotion/HOM.json': '{"enabled":true}',
            '.github/workflows/promote-dev.yml': (ROOT / '.github/workflows/promote-dev.yml').read_text(),
        }
        for name, content in files.items():
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content)
        self.enterContext(patch.object(hosted, 'ROOT', self.root))
        (self.root / 'factory-v2').mkdir()  # Created by the CLI install step on the runner.
        self.receipt = self.root / 'factory-v2/hom-reports/recovery-plan.json'

    def run_hosted(self, env, invoke):
        with (patch.dict(os.environ, env, clear=True),
              patch.object(hosted.subprocess, 'check_output', side_effect=[env['GITHUB_SHA'], '']),
              patch.object(hosted.subprocess, 'run', invoke), redirect_stdout(StringIO())):
            hosted.main('plan-recovery')

    def test_plan_rejects_a_retry_or_resume_before_preparing_credentials(self):
        for change in ({'GITHUB_RUN_ATTEMPT': '2'}, {'RECOVERY_OPERATION': 'op-recover-r600-a1'}):
            with self.subTest(change=change):
                invoke = Mock()
                with self.assertRaisesRegex(SystemExit, 'requires a fresh attempt'):
                    self.run_hosted(dict(self.env, **change), invoke)
                invoke.assert_not_called()

    def test_only_a_valid_plan_or_an_explicit_refusal_has_an_uploadable_receipt(self):
        for code, result, error, receipt in ((0, 'VALID', None, True),
                                             (2, 'REFUSED', 'plan refused', True),
                                             (2, 'VALID', 'sanitized promotion outcome', False),
                                             (1, 'REFUSED', 'sanitized promotion outcome', False)):
            with self.subTest(code=code, result=result):
                def invoke(args, **_kwargs):
                    if len(args) > 3 and str(args[2]).endswith('/recovery_dispatch.py'):
                        self.assertEqual(args[3], 'plan-recovery')
                        return CompletedProcess(args, code, stdout=json.dumps({'result': result}))
                    return CompletedProcess(args, 0)

                if error is None:
                    self.run_hosted(self.env, invoke)
                else:
                    with self.assertRaisesRegex(SystemExit, error):
                        self.run_hosted(self.env, invoke)
                self.assertEqual(self.receipt.exists(), receipt)
                if receipt:
                    evidence = json.loads(self.receipt.read_bytes())
                    self.assertEqual((evidence['result'], evidence['operation']), (result, 'op-recover-r700-a1'))
                    self.assertEqual(evidence['revision'], self.env['GITHUB_SHA'])
                    self.receipt.unlink()
                    self.receipt.parent.rmdir()
