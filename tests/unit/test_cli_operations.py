"""CL-09 §7 to §9: the operational commands over injected compositions on the use-case fakes.

Each invalid use of §7.2, each row of §8.2 to §8.5, the report fixtures of §11.2 byte for
byte, one JSON document on standard output, the summary on standard error, the defect
with exit 70 and its traceback, and no port call of the command line beyond the use
cases' own and ``accepted_producers`` once with ``--release``. The fakes model the port
contracts only; nothing here proves S3, ECR, STS or the verifier.
"""
from dataclasses import replace
import hashlib
import io
import json
from contextlib import redirect_stderr, redirect_stdout
import unittest
from unittest import mock

from distroless_factory import cli
from distroless_factory.adapters.destination import check_records_bucket
from distroless_factory.adapters.receipt_codec import encode_receipt
from distroless_factory.adapters.s3_receipts import ResponseLost
from distroless_factory.cli import main, reconciliation_code
from distroless_factory.composition import ConfigurationError
from distroless_factory.lifecycle.identity import OperationId
from distroless_factory.lifecycle.model import (
    ArtifactState, Gate, Hold, HoldCause, OperationPhase, PromotionPolicy, TerminalReceipt, TerminalStatus,
)
from distroless_factory.lifecycle.ports import AccessDenied, Indeterminate
from distroless_factory.lifecycle.usecases import (
    Attempt, EndCause, ExecutionReport, OperationReconciliation, ReconcileClass, ReconcileMode,
    UnitOutcome, UnitReconciliation, UnitReport, execute_promotion, plan_promotion, reconcile_operation,
)
from tests.unit.adapters.test_destination import Scripted
from tests.unit.composition_fakes import (
    COSIGN_ABSENT, DEV_CONFIGURATION, FAILED_CHECKS, FIXTURES, NOT_CONCLUDED_CHECKS, PASSED_CHECKS, REGISTRY_PASSED,
    ROOT, EvidenceVerifier, configuration_error, preflight_refused, refusing, stand_in, wall_clock,
)
from tests.unit.lifecycle.usecase_fakes import (
    DEV, GO, NOW, OP, OTHER, PRODUCER, PY, World, context, release,
)

CONFIG = 'tests/fixtures/config/dev.toml'
WINDOW = 'dev-2026102401'
SELF = 'op-promote-r201-a1'
CL10_POLICY = (ROOT / 'infra' / 'dev' / 'tests' / 'expected' / 'records-bucket-policy.json').read_text()
KEYS = {'command', 'configuration', 'environment', 'error', 'execution', 'exit_code', 'gates', 'op_id', 'outcome',
        'plan', 'preflight', 'provenance', 'reconciliation', 'record', 'schema_version', 'verifier', 'window'}


def plan_args(*extra):
    return ['plan', '--config', CONFIG, '--env', 'DEV', '--op-id', str(OP), *extra]


def promote_args(*extra):
    return ['promote', '--config', CONFIG, '--env', 'DEV', '--op-id', str(OP), '--window', WINDOW, *extra]


def reconcile_args(*extra):
    return ['reconcile', '--config', CONFIG, '--env', 'DEV', '--op-id', SELF, *extra]


def run(argv, compose):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(argv, compose=compose, wall_clock=wall_clock())
    return code, out.getvalue(), err.getvalue()


def document(stdout):
    """The single JSON document of standard output; anything around it fails."""
    report, end = json.JSONDecoder().raw_decode(stdout)
    if stdout[end:] != '\n':
        raise AssertionError(f'standard output holds more than one JSON document: {stdout[end:]!r}')
    return report


def published(world=None, **kwargs):
    world = world or World()
    world.publish(release(**kwargs))
    return world


def lost_versioning():
    lost = ResponseLost('versioning_status: GetBucketVersioning: ReadTimeoutError')
    return check_records_bucket(Scripted(versioning=lost, document=CL10_POLICY),
                                DEV_CONFIGURATION.records.policy_deny_sids) + (REGISTRY_PASSED,)


def port_error_world():
    world = published()
    world.fail('ImageRegistry.read_stable', Indeterminate('read-back did not conclude'),
               when=lambda environment, artifact: world.written(artifact), times=3)
    return world


def event_lost_world():
    world = published()
    world.fail('TerminalReceipts.record', Indeterminate('the event write did not conclude'))
    run(promote_args(), stand_in(world.ports))
    return world


def with_evidence(world, **kwargs):
    """A stand-in whose verifier is an EvidenceVerifier over the world's, with its channel."""
    backend = EvidenceVerifier(world.ports.verifier, **kwargs)
    return stand_in(replace(world.ports, verifier=backend), verifier_evidence=backend.channel)


# The scenarios of the §11.2 fixtures: (argv, compose, expected exit code).
def scenarios():
    gate_world = published()
    gate_world.gate_failures[('python3-14', Gate.TRUST)] = 'TRUST python3-14: TRUST refused.'
    after_port_error = port_error_world()
    run(promote_args(), stand_in(after_port_error.ports))
    defect_world = published()
    defect_world.fail('UnitStates.read', TypeError('a port answered outside its type'))
    unknown_key = (FIXTURES.parent / 'config' / 'dev.toml').read_text().replace(
        'account = "712107929769"', 'owner = "someone"\naccount = "712107929769"')
    mixed_world = published()
    mixed_world.gate_failures[('python3-14', Gate.SCAN)] = 'SCAN python3-14: critical finding.'
    indeterminate_world = published()
    indeterminate_world.fail('ArtifactVerifier.verify', Indeterminate('cosign is not available'),
                             when=lambda environment, producer, image: image.artifact == 'go1-26-dev')
    return {
        'plan-executable.json': (plan_args(), stand_in(published().ports), 0),
        'plan-blocked.json': (plan_args('--release', 'r999-a1'), stand_in(published().ports), 1),
        'promote-concluded.json': (promote_args(), stand_in(published().ports), 0),
        'promote-local-failure.json': (promote_args(), stand_in(gate_world.ports), 1),
        'promote-gates-failed.json': (promote_args(), stand_in(published().ports, checks=FAILED_CHECKS), 1),
        'promote-gates-not-concluded.json': (promote_args(), stand_in(published().ports, checks=lost_versioning), 3),
        'promote-port-error.json': (promote_args(), stand_in(port_error_world().ports), 3),
        'reconcile-inspect.json': (reconcile_args(), stand_in(after_port_error.ports), 3),
        'reconcile-repair-wrote.json': (reconcile_args('--mode', 'repair', '--window', WINDOW, '--operation', str(OP)),
                                        stand_in(event_lost_world().ports), 3),
        'preflight-mismatch.json': (plan_args(), refusing(preflight_refused()), 2),
        'configuration-error.json': (plan_args(), refusing(configuration_error(unknown_key)), 2),
        'defect.json': (plan_args(), stand_in(defect_world.ports), 70),
        'promote-verifier-evidence.json': (promote_args(), with_evidence(mixed_world), 1),
        'promote-verifier-indeterminate.json': (promote_args(), with_evidence(indeterminate_world), 3),
        'promote-verifier-refused.json': (promote_args(), with_evidence(
            published(), evidence={2: lambda item: replace(item, cosign=COSIGN_ABSENT)}), 70),
    }


class FixtureTests(unittest.TestCase):
    def test_the_fifteen_fixtures_byte_for_byte(self):
        found = scenarios()
        self.assertEqual(sorted(found), sorted(path.name for path in FIXTURES.glob('*.json')))
        for name, (argv, compose, expected) in found.items():
            with self.subTest(fixture=name):
                code, stdout, _ = run(argv, compose)
                self.assertEqual(code, expected)
                self.assertEqual(stdout.encode('utf-8'), (FIXTURES / name).read_bytes())

    def test_the_same_scenario_twice_gives_the_same_bytes(self):
        first, second = scenarios(), scenarios()
        for name in first:
            with self.subTest(fixture=name):
                self.assertEqual(run(*first[name][:2])[1], run(*second[name][:2])[1])


class UsageTests(unittest.TestCase):
    """§7.2: exit 2, nothing on standard output, and compose never called."""

    INVALID = (
        ['plan', '--env', 'DEV', '--op-id', str(OP)],
        ['plan', '--config', CONFIG, '--op-id', str(OP)],
        ['plan', '--config', CONFIG, '--env', 'DEV'],
        ['plan', '--config', '', '--env', 'DEV', '--op-id', str(OP)],
        plan_args()[:4] + ['PROD', '--op-id', str(OP)],
        ['promote', '--config', CONFIG, '--env', 'HOM', '--op-id', str(OP), '--window', WINDOW],
        ['reconcile', '--config', CONFIG, '--env', 'HOM', '--op-id', SELF],
        ['plan', '--config', CONFIG, '--env', 'DEV', '--op-id', 'op-x'],
        ['plan', '--config', CONFIG, '--env', 'DEV', '--op-id', 'op-recover-r200-a1'],
        ['plan', '--config', CONFIG, '--env', 'DEV', '--op-id', 'op-promote-r0-a1'],
        plan_args('--release', 'r0-a1'),
        plan_args('--release', 'factory@r100-a1'),
        plan_args('--release', 'factory/v1@100'),
        plan_args('--release', 'factory/v1@r100-a1@r1-a1'),
        plan_args('--resume'),
        promote_args('--resume'),
        ['promote', '--config', CONFIG, '--env', 'DEV', '--op-id', str(OP)],
        plan_args('--window', 'X'),
        plan_args('--window', 'ab'),
        reconcile_args('--mode', 'repair'),
        reconcile_args('--mode', 'fix'),
        reconcile_args('--operation', SELF),
        reconcile_args('--operation', 'op-recover-r1-a1'),
        reconcile_args('--release', 'r100-a1'),
        plan_args('--mode', 'inspect'),
        promote_args('--format', 'json'),
        plan_args('--operation', str(OP)),
    )

    def test_each_invalid_use(self):
        compose = stand_in(World().ports)
        for argv in self.INVALID:
            out, err = io.StringIO(), io.StringIO()
            with self.subTest(argv=argv), redirect_stdout(out), redirect_stderr(err), \
                    self.assertRaises(SystemExit) as caught:
                main(argv, compose=compose, wall_clock=wall_clock())
            self.assertEqual(caught.exception.code, 2)
            self.assertEqual(out.getvalue(), '')
            self.assertIn('usage:', err.getvalue())
        self.assertEqual(compose.invocations, [])

    def test_valid_forms_reach_compose_with_the_parsed_invocation(self):
        compose = stand_in(published().ports)
        for argv in (plan_args('--release', 'factory/v1@r100-a1', '--resume', '--window', WINDOW),
                     reconcile_args('--operation', str(OP)), reconcile_args('--mode', 'repair', '--window', WINDOW)):
            run(argv, compose)
        first, inspect, repair = compose.invocations
        self.assertEqual((first.release, first.resume, first.window, first.mode), ('factory/v1@r100-a1', True,
                                                                                   WINDOW, None))
        self.assertEqual((inspect.mode, inspect.operation, inspect.op_id), (ReconcileMode.INSPECT, OP,
                                                                            OperationId.parse(SELF)))
        self.assertEqual((repair.mode, repair.window), (ReconcileMode.REPAIR, WINDOW))


class PlanCodeTests(unittest.TestCase):
    """§8.2 for plan and promote before any execution."""

    def code(self, argv, world, **kwargs):
        compose = stand_in(world.ports, **kwargs)
        code, stdout, _ = run(argv, compose)
        return code, document(stdout), compose

    def test_executable_with_each_gate_outcome(self):
        for checks, expected in ((PASSED_CHECKS, 0), (FAILED_CHECKS, 1), (NOT_CONCLUDED_CHECKS, 3), ((), 3)):
            with self.subTest(checks=len(checks), expected=expected):
                code, report, compose = self.code(plan_args(), published(), checks=checks)
                self.assertEqual((code, report['plan']['status'], compose.destination_calls), (expected, 'EXECUTABLE', 1))
                self.assertEqual(report['execution'], None)

    def worlds(self):
        current = published()
        current.current(release())
        disabled = published()
        disabled.policy[DEV] = PromotionPolicy(DEV, False, (GO, PY), DEV.minimum_soak)
        ambiguous = published()
        ambiguous.producers = (PRODUCER, OTHER)
        ambiguous.publish(release(producer=OTHER))
        blocked = World()
        blocked.publish(release(), approved=False)
        return {'NOTHING_TO_DO': (current, 0), 'BLOCKED': (blocked, 1), 'DISABLED': (disabled, 1),
                'AMBIGUOUS': (ambiguous, 1)}

    def test_statuses_without_execution(self):
        for name in ('plan', 'promote'):
            for status, (world, expected) in self.worlds().items():
                argv = plan_args() if name == 'plan' else promote_args()
                with self.subTest(command=name, status=status):
                    code, report, compose = self.code(argv, world)
                    self.assertEqual((code, report['plan']['status']), (expected, status))
                    self.assertEqual((compose.destination_calls, report['gates'], report['execution']), (0, None, None))
                    self.assertNotIn('ImageRegistry.write_stable', world.names())

    def test_an_interrupted_plan_is_no_plan(self):
        for error in (Indeterminate('listing incomplete'), AccessDenied('no'), ValueError('bad record')):
            for argv in (plan_args(), promote_args()):
                world = published()
                world.fail('ReleaseRecords.release_ids', error)
                with self.subTest(error=repr(error), command=argv[0]):
                    code, report, compose = self.code(argv, world)
                    self.assertEqual((code, report['error']['kind'], report['error']['type']),
                                     (3, 'PLAN', type(error).__name__))
                    self.assertEqual((report['plan'], compose.destination_calls), (None, 0))


def report(attempt, cause, outcomes):
    plan = plan_promotion(published().ports, DEV, OP)
    return ExecutionReport(attempt, cause, '', plan, None, tuple(
        UnitReport(unit, outcome) for unit, outcome in zip((GO, PY), outcomes)), False)


class PromoteCodeTests(unittest.TestCase):
    """§8.3, every row; arranged worlds where the use case produces the row, else a reported value."""

    def promote(self, world, **kwargs):
        code, stdout, err = run(promote_args(), stand_in(world.ports, **kwargs))
        return code, document(stdout), err

    def test_arranged_rows(self):
        lost = published()
        lost.lost_writes = {'python3-14'}
        incomplete = published()
        incomplete.states[DEV, 'go1-26'] = ArtifactState(DEV, 'go1-26', hold=Hold(
            HoldCause.WRITE_IN_PROGRESS, 'interrupted', release().ref, OP))
        reused = published()
        reused.receipts[DEV, GO, OP] = TerminalReceipt(GO, OP, DEV, release(run=90).ref, TerminalStatus.FAILED, NOW,
                                                      failed_phase=OperationPhase.READ_BACK, detail='earlier')
        gate = published()
        gate.gate_failures[('go1-26', Gate.SCAN)] = 'SCAN go1-26: critical finding.'
        rows = (('all PROMOTED', published(), {}, 0, 'CONCLUDED', None),
                ('REFUSED by a gate', gate, {}, 1, 'CONCLUDED', None),
                ('FAILED read-back', lost, {}, 1, 'CONCLUDED', None),
                ('REFUSED by the global gates', published(), {'checks': FAILED_CHECKS}, 1, 'CONCLUDED', None),
                ('INVALID_CONTEXT', published(), {'checks': NOT_CONCLUDED_CHECKS}, 3, 'ENDED', 'INVALID_CONTEXT'),
                ('OPERATION_INCOMPLETE', incomplete, {}, 3, 'ENDED', 'OPERATION_INCOMPLETE'),
                ('OPERATION_REUSED', reused, {}, 3, 'ENDED', 'OPERATION_REUSED'),
                ('PORT_ERROR', port_error_world(), {}, 3, 'ENDED', 'PORT_ERROR'))
        for name, world, kwargs, expected, attempt, cause in rows:
            with self.subTest(row=name):
                code, found, _ = self.promote(world, **kwargs)
                self.assertEqual((code, found['execution']['attempt'], found['execution']['cause']),
                                 (expected, attempt, cause))
                self.assertEqual(found['outcome'], cli.OUTCOMES[expected])

    def test_reported_rows(self):
        P, F, R, N, U = (UnitOutcome.PROMOTED, UnitOutcome.FAILED, UnitOutcome.REFUSED, UnitOutcome.NOT_STARTED,
                         UnitOutcome.UNRESOLVED)
        rows = ((Attempt.CONCLUDED, None, (P, U), 3), (Attempt.CONCLUDED, None, (N, P), 3),
                (Attempt.CONCLUDED, None, (F, R), 1), (Attempt.ENDED, EndCause.STALE_PLAN, (N, N), 3),
                (Attempt.ENDED, EndCause.INVALID_RECORD, (U, N), 3), (Attempt.ENDED, EndCause.PORT_ERROR, (P, P), 3))
        for attempt, cause, outcomes, expected in rows:
            with self.subTest(attempt=attempt, cause=cause, outcomes=outcomes), \
                    mock.patch.object(cli, 'execute_promotion', return_value=report(attempt, cause, outcomes)):
                self.assertEqual(self.promote(published())[0], expected)

    def test_incoherent_reports_are_defects_with_a_traceback(self):
        for attempt, cause in ((Attempt.CONCLUDED, EndCause.PORT_ERROR), (Attempt.ENDED, None)):
            with self.subTest(attempt=attempt, cause=cause), mock.patch.object(
                    cli, 'execute_promotion', return_value=report(attempt, cause, (UnitOutcome.PROMOTED,) * 2)):
                code, found, err = self.promote(published())
                self.assertEqual((code, found['error']['kind'], found['error']['type']), (70, 'DEFECT', 'RuntimeError'))
                self.assertIsNotNone(found['execution'])
                self.assertIn('Traceback (most recent call last)', err)

    def test_the_executed_plan_is_the_reported_plan_with_the_gates_aggregate(self):
        world = published()
        seen = []

        def spy(ports, plan, context_given):
            seen.append((plan, context_given))
            return execute_promotion(ports, plan, context_given)
        with mock.patch.object(cli, 'execute_promotion', side_effect=spy):
            code, found, _ = self.promote(world, checks=FAILED_CHECKS)
        plan, given = seen[0]
        self.assertEqual(found['plan'], cli._plan(plan))
        self.assertEqual((given.environment, given.op_id, given.global_gates_passed), (DEV, OP, False))
        self.assertEqual(code, 1)


class ReconcileCodeTests(unittest.TestCase):
    """§8.4 and the gates of the repair (§6.2)."""

    def test_the_rules_in_order_over_every_class_and_mode(self):
        for classification in ReconcileClass:
            for repaired, unconfirmed in (((), ()), (('event',), ()), ((), ('hold:go1-26',))):
                for mode in ReconcileMode:
                    unit = UnitReconciliation(GO, classification, 'd', repaired, unconfirmed)
                    operations = (OperationReconciliation(OP, release().ref, (unit,)),)
                    if classification.value in ('PROMOTED_UNVERIFIED', 'PROMOTED_INCOMPLETE', 'INCOMPLETE',
                                                'INDETERMINATE', 'CONFLICT', 'V1_HOLD'):
                        expected = 3
                    elif mode is ReconcileMode.REPAIR and (repaired or unconfirmed):
                        expected = 3
                    elif classification is ReconcileClass.FAILED:
                        expected = 1
                    else:
                        expected = 0
                    with self.subTest(classification=classification, mode=mode, writes=bool(repaired or unconfirmed)):
                        self.assertEqual(reconciliation_code(mode, operations), expected)
        self.assertEqual(reconciliation_code(ReconcileMode.INSPECT, ()), 0)

    def test_flows(self):
        failed = published()
        failed.lost_writes = {'python3-14'}
        run(promote_args(), stand_in(failed.ports))
        done = published()
        run(promote_args(), stand_in(done.ports))
        rows = (('inspect after D-01', done, reconcile_args(), 0), ('inspect FAILED', failed, reconcile_args(), 1),
                ('repair with nothing to write', done, reconcile_args('--mode', 'repair', '--window', WINDOW), 0),
                ('repair writes the event', event_lost_world(),
                 reconcile_args('--mode', 'repair', '--window', WINDOW), 3),
                ('nothing found', World(), reconcile_args(), 0))
        for name, world, argv, expected in rows:
            with self.subTest(row=name):
                compose = stand_in(world.ports)
                code, stdout, _ = run(argv, compose)
                found = document(stdout)
                self.assertEqual(code, expected, found['reconciliation'])
                self.assertEqual(compose.destination_calls, 1 if 'repair' in argv else 0)
                self.assertEqual(found['gates'] is None, 'repair' not in argv)

    def test_a_repair_refused_by_the_gates_never_reconciles(self):
        for checks, expected in ((FAILED_CHECKS, 1), (NOT_CONCLUDED_CHECKS, 3), ((), 3)):
            world = event_lost_world()
            before = len(world.calls)
            with self.subTest(expected=expected), mock.patch.object(cli, 'reconcile_operation') as reconcile:
                code, stdout, _ = run(reconcile_args('--mode', 'repair', '--window', WINDOW),
                                      stand_in(world.ports, checks=checks))
            found = document(stdout)
            self.assertEqual((code, found['error']['kind'], found['error']['type']), (expected, 'GATES', None))
            reconcile.assert_not_called()
            self.assertEqual(len(world.calls), before)

    def test_a_propagated_value_error_does_not_conclude(self):
        with mock.patch.object(cli, 'reconcile_operation', side_effect=ValueError('broken read contract')):
            code, stdout, _ = run(reconcile_args(), stand_in(World().ports))
        self.assertEqual((code, document(stdout)['error']['kind']), (3, 'RECONCILE'))

    def test_the_repair_context_is_the_invocation_op_id_with_true(self):
        world = event_lost_world()
        with mock.patch.object(cli, 'reconcile_operation', wraps=reconcile_operation) as reconcile:
            run(reconcile_args('--mode', 'repair', '--window', WINDOW, '--operation', str(OP)), stand_in(world.ports))
        kwargs = reconcile.call_args.kwargs
        self.assertEqual((kwargs['op_id'], kwargs['mode'], kwargs['context']),
                         (OP, ReconcileMode.REPAIR, context(op_id=OperationId.parse(SELF))))


class InvalidInvocationTests(unittest.TestCase):
    """§8.5: exit 2 with a report, and the defect with exit 70."""

    def test_release_resolution(self):
        def two():
            world = published()
            world.producers = (PRODUCER, OTHER)
            return world
        rows = ((published, 'r100-a1', 1, 'EXECUTABLE'), (published, 'factory/v1@r100-a1', 1, 'EXECUTABLE'),
                (published, 'factory/v1@r999-a1', 1, 'BLOCKED'), (two, 'r100-a1', 1, None),
                (two, 'factory/v2@r100-a1', 1, 'BLOCKED'), (published, 'factory/v9@r100-a1', 1, None),
                (World, 'r100-a1', 1, 'BLOCKED'))
        for build, text, calls, status in rows:
            world = build()
            with self.subTest(release=text, producers=len(world.producers)):
                code, stdout, _ = run(plan_args('--release', text), stand_in(world.ports))
                found = document(stdout)
                self.assertEqual(world.names().count('PolicyProvider.accepted_producers'), calls + (status is not None))
                if status is None:
                    self.assertEqual((code, found['error']['kind'], found['plan']), (2, 'RELEASE', None))
                    self.assertNotIn('ReleaseRecords.release_ids', world.names())
                else:
                    self.assertEqual(found['plan']['status'], status)
                    self.assertEqual(found['plan']['requested']['release_id'], text.rpartition('@')[2])

    def test_configuration_and_preflight_refusals(self):
        error = configuration_error('schema_version = 2\n')
        code, stdout, _ = run(plan_args(), refusing(error))
        found = document(stdout)
        self.assertEqual((code, found['error'], found['configuration'], found['provenance']['config_sha256']),
                         (2, {'kind': 'CONFIGURATION', 'type': 'ConfigurationError', 'detail': error.detail},
                          None, error.config_sha256))
        code, stdout, _ = run(plan_args(), refusing(preflight_refused()))
        found = document(stdout)
        self.assertEqual((code, found['error']['kind'], found['preflight']['result']), (2, 'PREFLIGHT', 'MISMATCH'))
        self.assertEqual(found['provenance']['operator'], 'github-r200-a1')
        self.assertEqual(len(found['provenance']['policies']), 4)

    def test_a_configuration_error_after_the_composition_keeps_what_was_learned(self):
        def refusing_checks():
            raise ConfigurationError('configuration: the registry backend contributes no registry-repositories '
                                     'check in DEV')
        code, stdout, _ = run(plan_args(), stand_in(published().ports, checks=refusing_checks))
        found = document(stdout)
        self.assertEqual((code, found['error']['kind']), (2, 'CONFIGURATION'))
        self.assertEqual(found['preflight']['result'], 'MATCH')
        self.assertEqual(found['plan']['status'], 'EXECUTABLE')

    def test_defects(self):
        for error in (TypeError('a port answered outside its type'), RuntimeError('boom'), KeyError('k')):
            world = published()
            world.fail('UnitStates.read', error)
            with self.subTest(error=repr(error)):
                code, stdout, err = run(plan_args(), stand_in(world.ports))
                found = document(stdout)
                self.assertEqual((code, found['outcome'], found['error']['kind'], found['error']['type']),
                                 (70, 'DEFECT', 'DEFECT', type(error).__name__))
                self.assertIn('Traceback (most recent call last)', err)
                self.assertIsNotNone(found['configuration'])
        code, stdout, err = run(plan_args(), refusing(RuntimeError('compose broke')))
        self.assertEqual((code, document(stdout)['configuration']), (70, None))

    def test_a_report_that_cannot_be_serialized(self):
        with mock.patch.object(cli, '_plan', return_value={'now': float('nan')}):
            code, stdout, err = run(plan_args(), stand_in(published().ports))
        found = document(stdout)
        self.assertEqual((code, found['error']['kind'], found['plan']), (70, 'DEFECT', None))
        with mock.patch.object(cli._Run, 'document', side_effect=ValueError('never')):
            code, stdout, err = run(plan_args(), stand_in(published().ports))
        self.assertEqual((code, stdout), (70, ''))
        self.assertIn('Traceback', err)

    def test_an_interruption_is_not_captured(self):
        def interrupted(invocation):
            raise KeyboardInterrupt
        with redirect_stdout(io.StringIO()) as out, redirect_stderr(io.StringIO()), \
                self.assertRaises(KeyboardInterrupt):
            main(plan_args(), compose=interrupted, wall_clock=wall_clock())
        self.assertEqual(out.getvalue(), '')


class ReportTests(unittest.TestCase):
    """§9: the keys, the serialization of the types, the summary and one document."""

    def test_every_top_level_and_provenance_key_always_exists(self):
        for argv, compose in ((plan_args(), stand_in(published().ports)), (plan_args(), refusing(
                configuration_error('schema_version = 2\n'))), (reconcile_args(), stand_in(World().ports))):
            with self.subTest(argv=argv[0], compose=compose.__qualname__):
                found = document(run(argv, compose)[1])
                self.assertEqual(set(found), KEYS)
                self.assertEqual(set(found['provenance']), {'arguments', 'caller_arn', 'config_sha256', 'executor',
                                                            'finished_at', 'operator', 'policies', 'started_at'})
                self.assertEqual(set(found['provenance']['arguments']), {
                    'command', 'config', 'environment', 'mode', 'op_id', 'operation', 'release', 'resume', 'window'})
                self.assertEqual((found['record'], found['schema_version']), ('operation-report', 2))
                # CL-17 §6: executor.revision is the build-info revision (None on a dev build),
                # read from the one source, never a fabricated SHA.
                self.assertEqual(found['provenance']['executor'], {'package': 'distroless-factory',
                                                                   'revision': cli.REVISION,
                                                                   'version': cli.__version__})
                self.assertEqual((found['provenance']['started_at'], found['provenance']['finished_at']),
                                 ('2026-10-19T12:00:00.000000Z', '2026-10-19T12:00:01.500000Z'))

    def test_record_sha256_is_the_sha256_of_the_canonical_receipt(self):
        world = published()
        found = document(run(promote_args(), stand_in(world.ports))[1])
        receipts = [unit['receipt'] for unit in found['execution']['units']]
        stored = {str(key[1]): value for key, value in world.receipts.items()}
        for item in receipts:
            self.assertEqual(item['record_sha256'], hashlib.sha256(encode_receipt(stored[item['unit']])).hexdigest())
        self.assertEqual(found['execution']['promoted'], ['go1-26', 'python3-14'])

    def test_lists_ordered_by_the_command_line(self):
        world = published()
        world.producers = (OTHER, PRODUCER)
        world.publish(release(run=99, producer=OTHER))
        world.publish(release(run=101))
        world.receipts[DEV, GO, OperationId.parse('op-promote-r150-a2')] = TerminalReceipt(
            GO, OperationId.parse('op-promote-r150-a2'), DEV, release().ref, TerminalStatus.PROMOTED, NOW,
            digests=tuple((image.artifact, image.digest) for image in release().images[:2]))
        found = document(run(plan_args('--release', 'factory/v1@r101-a1'), stand_in(world.ports))[1])
        keys = [(item['release']['producer']['repository'], item['release']['release_id'])
                for item in found['plan']['decisions']]
        self.assertEqual(keys, sorted(keys, key=lambda key: (key[0], int(key[1][1:].split('-')[0]))))
        self.assertEqual(keys[0][0], 'factory/v1')

    def test_decisions_and_history_are_sorted_whatever_the_order_received(self):
        # §9.6: the order of select and of the history listing is presentation only; the CLI
        # sorts both, so a plan handed over in reverse order serializes the same.
        world = published()
        world.producers = (OTHER, PRODUCER)
        world.publish(release(run=99, producer=OTHER))
        world.publish(release(run=101))
        for op_id in ('op-promote-r150-a2', 'op-promote-r150-a1', 'op-promote-r9-a1'):
            operation = OperationId.parse(op_id)
            for unit in (PY, GO):
                world.receipts[DEV, unit, operation] = TerminalReceipt(
                    unit, operation, DEV, release().ref, TerminalStatus.FAILED, NOW,
                    failed_phase=OperationPhase.READ_BACK, detail='earlier')
        world.current(release())
        plan = plan_promotion(world.ports, DEV, OP, requested=release(run=101).ref)
        self.assertGreater(len(plan.history), 1)
        shuffled = replace(plan, decisions=tuple(reversed(plan.decisions)), history=tuple(reversed(plan.history)))
        self.assertEqual(cli._plan(shuffled), cli._plan(plan))
        found = cli._plan(shuffled)
        self.assertEqual([(item['release']['producer']['repository'], item['release']['release_id'])
                          for item in found['decisions']],
                         [('factory/v1', 'r100-a1'), ('factory/v1', 'r101-a1'), ('factory/v2', 'r99-a1')])
        self.assertEqual([(item['unit'], item['op_id']) for item in found['history']],
                         [(unit, op_id) for unit in ('go1-26', 'python3-14')
                          for op_id in ('op-promote-r9-a1', 'op-promote-r150-a1', 'op-promote-r150-a2')])

    def test_the_summary_goes_to_standard_error(self):
        code, stdout, err = run(promote_args(), stand_in(published().ports, checks=FAILED_CHECKS))
        self.assertEqual(err.splitlines()[0], f'promote DEV {OP}: DECLINED (exit 1)')
        self.assertTrue(err.splitlines()[1].startswith('attempt CONCLUDED: refused '))
        self.assertNotIn('promote DEV', stdout)


class PortCallTests(unittest.TestCase):
    """§7.4: the command line calls no port beyond the use cases, and accepted_producers once with --release."""

    def test_plan_promote_and_reconcile_call_exactly_what_the_use_cases_call(self):
        direct, through = published(), published()
        plan = plan_promotion(direct.ports, DEV, OP)
        execute_promotion(direct.ports, plan, context())
        reconcile_operation(direct.ports, DEV, mode=ReconcileMode.REPAIR, context=context(op_id=OperationId.parse(SELF)))
        run(promote_args(), stand_in(through.ports))
        run(reconcile_args('--mode', 'repair', '--window', WINDOW), stand_in(through.ports))
        self.assertEqual(through.calls, direct.calls)

    def test_with_release_one_more_call_of_accepted_producers(self):
        direct, through = published(), published()
        plan_promotion(direct.ports, DEV, OP, requested=release().ref)
        run(plan_args('--release', 'r100-a1'), stand_in(through.ports))
        self.assertEqual(through.calls[0], ('PolicyProvider.accepted_producers',))
        self.assertEqual(through.calls[1:], direct.calls)

    def test_inspect_writes_nothing(self):
        world = port_error_world()
        run(promote_args(), stand_in(world.ports))
        states, receipts, events = dict(world.states), dict(world.receipts), dict(world.events)
        before = len(world.writes())
        run(reconcile_args(), stand_in(world.ports))
        self.assertEqual((len(world.writes()), world.states, world.receipts, world.events),
                         (before, states, receipts, events))


if __name__ == '__main__':
    unittest.main()
