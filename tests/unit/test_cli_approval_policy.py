"""``distroless-factory approve-by-policy`` over the lifecycle fakes (D20, D51; #219 and #233).

The command writes one thing, the approval record, and only after the plan, the destination gates,
the verifier and the evidence document all agree for the exact release. Every negative below asserts
the reason that decided it and that no approval was written. No network, no AWS, no file but the
evidence document in a temporary directory.

The classes of DEV come first and are the ones of #219. The ones of HOM (#233, part B) follow. In
HOM the command composes two environments, and the tests give each a world of its own, with records
bound to the environment as the S3 adapter binds them: the origin (DEV) has the release and its
approval, and the destination (HOM) has nothing of the release. A read or a write in the wrong
environment fails there, instead of passing on a shared fake.
"""
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import replace
import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from distroless_factory import cli
from distroless_factory.adapters.release_codec import ApprovalRecord, ReleaseRecord
from distroless_factory.composition import CallerIdentity, PolicyDigest, Preflight, PreflightResult, parse_configuration
from distroless_factory.lifecycle.model import (
    Approval, Environment, Gate, GateResult, GateStatus, Hold, HoldCause, PromotionPolicy,
)
from distroless_factory.lifecycle.ports import CreateOutcome, Indeterminate, PortError
from tests.unit.composition_fakes import (
    CALLER_ARN, DEV_CONFIGURATION, FAILED_CHECKS, NOT_CONCLUDED_CHECKS, POLICIES, ROOT, configuration_error,
    preflight_refused, refusing, stand_in, wall_clock,
)
from tests.unit.lifecycle.usecase_fakes import DEV, GO, HOM, NOW, OP, PY, Releases, World, digest, release

CONFIG = 'tests/fixtures/config/dev.toml'
REVISION = 'c' * 40
APPROVER = f'policy:approval-DEV-1@{REVISION}'
APPROVED_AT = '2026-10-19T11:59:00Z'
READ_BACK_AT = '2026-10-19T11:59:00.000000Z'   # as the reports write an instant
PROVENANCE = {'source_run': '100', 'source_attempt': '1', 'build_evidence': 'build-ref', 'scan_evidence': 'scan-ref',
              'signature': 'signature-ref'}
PLATFORMS = {'linux/amd64': 'PASSED', 'linux/arm64': 'PASSED'}
REPORT_KEYS = {'command', 'decision', 'destination_gates', 'environment', 'error', 'evidence', 'exit_code', 'op_id',
               'outcome', 'plan', 'policy', 'provenance', 'record', 'refusals', 'release', 'schema_version',
               'verifier', 'write'}


class Records(Releases):
    """The release records of the world, with the three methods the approval uses of the adapter."""

    def release_record(self, ref):
        return self.world.call('ReleaseRecords.release_record', ref, effect=lambda: (
            None if ref not in self.world.releases else ReleaseRecord(self.world.releases[ref], dict(PROVENANCE))))

    def approval_record(self, ref, environment):
        return self.world.call('ReleaseRecords.approval_record', ref, environment,
                               effect=lambda: self.world.records.get((ref, environment)))

    def create_approval(self, approval, approver):
        def effect():
            self.world.records[approval.release, approval.environment] = ApprovalRecord(approval, approver)
            self.world.approvals[approval.release, approval.environment] = approval
            return CreateOutcome.CREATED
        return self.world.call('ReleaseRecords.create_approval', approval, approver, effect=effect)


def world_with(candidate):
    world = World()
    world.records = {}
    world.ports = replace(world.ports, releases=Records(world))
    world.publish(candidate, approved=False)
    return world


def evidence_document(candidate, **changes):
    document = {
        'record': 'approval-evidence', 'schema_version': 1, 'release': str(candidate.ref.release_id),
        'source_sha': candidate.source_sha, 'source_run': '100', 'source_attempt': '1',
        'coverage': [{'unit': str(unit), 'required': False, 'gate': None, 'result': None, 'members': []}
                     for unit in candidate.units],
        'smoke': [{'unit': str(unit), 'release': str(candidate.ref.release_id), 'result': 'PASSED',
                   'platforms': dict(PLATFORMS), 'run': '300', 'attempt': '1',
                   'digests': {name: candidate.image(name).digest for name in unit.unit.members}}
                  for unit in candidate.units],
        'sources': {'build_run': '100'},
    }
    document.update(changes)
    return document


class Case(unittest.TestCase):
    def setUp(self):
        holder = tempfile.TemporaryDirectory()
        self.addCleanup(holder.cleanup)
        self.directory = Path(holder.name)
        patcher = mock.patch.object(cli, 'REVISION', REVISION)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.candidate = release(units=(GO,))
        self.world = world_with(self.candidate)

    def run_cli(self, document=None, *, compose=None, raw=None, env='DEV', release_text='r100-a1', world=None,
                extra=()):
        world = self.world if world is None else world
        path = self.directory / 'evidence.json'
        path.write_bytes(raw if raw is not None else json.dumps(
            evidence_document(self.candidate) if document is None else document).encode())
        self.compose = stand_in(world.ports) if compose is None else compose
        argv = ['approve-by-policy', '--config', CONFIG, '--env', env, '--op-id', str(OP), '--release', release_text,
                '--approved-at', APPROVED_AT, '--evidence', str(path), *extra]
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = cli.main(argv, compose=self.compose, wall_clock=wall_clock())
        report, end = json.JSONDecoder().raw_decode(out.getvalue())
        self.assertEqual(out.getvalue()[end:], '\n')
        return code, report, err.getvalue()

    def creations(self, world=None):
        world = self.world if world is None else world
        return [call for call in world.calls if call[0] == 'ReleaseRecords.create_approval']

    def assert_nothing_written(self, world=None):
        world = self.world if world is None else world
        self.assertEqual(self.creations(world), [])
        self.assertEqual(world.records, {})
        self.assertEqual(world.writes(), [])

    def refusals(self, report):
        return [(item['gate'], item['detail']) for item in report['refusals']]


class ApprovedTests(Case):
    def test_every_gate_passed_writes_one_approval_bound_to_the_policy_and_reads_it_back(self):
        code, report, err = self.run_cli()
        self.assertEqual((code, report['decision'], report['outcome'], report['refusals']), (0, 'APPROVED', 'DONE', []))
        self.assertEqual(set(report), REPORT_KEYS)
        created = self.creations()
        self.assertEqual(len(created), 1)
        approval, approver = created[0][1], created[0][2]
        self.assertEqual((approval.release, approval.environment, approver), (self.candidate.ref, DEV, APPROVER))
        self.assertEqual(report['write'], {
            'outcome': 'CREATED', 'read_back': {'approver': APPROVER, 'approved_at': READ_BACK_AT},
            'detail': f'approval of r100-a1 by {APPROVER} registered (CREATED) and read back'})
        self.assertEqual(report['policy'], {'id': 'approval-DEV-1', 'smoke_platforms': ['linux/amd64', 'linux/arm64']})
        self.assertEqual(report['release']['digests'],
                         {image.artifact: image.digest for image in self.candidate.images})
        self.assertEqual(report['plan'], {'status': 'BLOCKED', 'release_status': 'BLOCKED',
                                          'reasons': ['APPROVAL_MISSING']})
        self.assertEqual(sorted((item['artifact'], item['gate'], item['status']) for item in report['verifier']),
                         sorted((image.artifact, gate.value, 'PASSED') for image in self.candidate.images for gate in Gate))
        self.assertEqual(report['destination_gates']['passed'], True)
        self.assertIn('APPROVED DONE (exit 0)', err)
        # The only write of the command is the approval: no state, tag, receipt or event.
        self.assertEqual(self.world.writes(), [])
        self.assertEqual(list(self.world.records), [(self.candidate.ref, DEV)])

    def test_the_order_is_record_existing_approval_plan_verifier_write_read_back(self):
        self.run_cli()
        names = [name for name in self.world.names() if name.startswith(('ReleaseRecords.release_record',
                 'ReleaseRecords.approval_record', 'ReleaseRecords.create_approval', 'ArtifactVerifier.verify',
                 'Clock.now'))]
        self.assertEqual(names, ['ReleaseRecords.release_record', 'ReleaseRecords.approval_record', 'Clock.now',
                                 'ArtifactVerifier.verify', 'ArtifactVerifier.verify',
                                 'ReleaseRecords.create_approval', 'ReleaseRecords.approval_record'])

    def test_a_release_of_two_units_is_approved_whole_with_the_evidence_of_both(self):
        both = release(units=(GO, PY))
        world = world_with(both)
        provenance = {key: value for key, value in PROVENANCE.items() if key != 'signature'}
        provenance['signatures'] = {'go1-26': 'sig-go', 'python3-14': None}
        with mock.patch.dict(PROVENANCE, provenance, clear=True):
            self.candidate = both
            code, report, _ = self.run_cli(world=world)
        self.assertEqual((code, report['decision'], report['release']['units']), (0, 'APPROVED', ['go1-26', 'python3-14']))
        self.assertEqual(len(self.creations(world)), 1)

    def test_the_plan_of_the_next_command_finds_the_release_approved(self):
        self.run_cli()
        self.assertEqual(self.world.approvals[self.candidate.ref, DEV],
                         Approval(self.candidate.ref, DEV, NOW.replace(hour=11, minute=59)))


class GateRefusalTests(Case):
    def test_scan_or_trust_failed_on_one_member_writes_nothing(self):
        for gate in Gate:
            for image in self.candidate.images:
                with self.subTest(gate=gate, member=image.artifact):
                    world = world_with(self.candidate)
                    world.gate_failures[image.artifact, gate] = 'the gate did not accept the image'
                    code, report, _ = self.run_cli(world=world)
                    self.assertEqual((code, report['decision']), (1, 'REFUSED'))
                    self.assertEqual(self.refusals(report), [(gate.value, f'{image.artifact}: FAILED')])
                    self.assert_nothing_written(world)

    def test_a_result_the_barrier_of_the_verifier_refuses_is_not_concluded_and_writes_nothing(self):
        # C-4 of CL-09 §9.9: a result that is not bound to the image asked. The log refuses the call.
        class Unbound:
            def verify(self, environment, producer, image):
                return tuple(GateResult(gate, image.artifact, digest(31337), GateStatus.PASSED) for gate in Gate)

        ports = replace(self.world.ports, verifier=Unbound())
        code, report, _ = self.run_cli(compose=stand_in(ports))
        self.assertEqual((code, report['decision'], report['error']['kind']), (3, None, 'VERIFIER'))
        self.assertIn('the barrier of the verifier refused the call: C-4', report['error']['detail'])
        self.assert_nothing_written()

    def test_a_verifier_that_does_not_conclude_is_not_concluded_and_writes_nothing(self):
        self.world.fail('ArtifactVerifier.verify', Indeterminate('cosign timed out'))
        code, report, _ = self.run_cli()
        self.assertEqual((code, report['decision'], report['outcome']), (3, None, 'NOT_CONCLUDED'))
        self.assertIn('Indeterminate: cosign timed out', report['error']['detail'])
        self.assert_nothing_written()

    def test_coverage_required_and_not_passed_refuses_before_the_verifier(self):
        route = release(units=(GO,))
        for result in ('INCONCLUSIVE', 'REJECT', None):
            with self.subTest(result=result):
                world = world_with(route)
                document = evidence_document(route, coverage=[
                    {'unit': 'go1-26', 'required': True, 'gate': 'route_gate', 'result': result,
                     'members': ['go1-26', 'go1-26-dev']}])
                code, report, _ = self.run_cli(document, world=world)
                self.assertEqual((code, report['decision']), (1, 'REFUSED'))
                self.assertIn(('COVERAGE', f'go1-26: the gate route_gate gave {result}'), self.refusals(report))
                self.assertNotIn('ArtifactVerifier.verify', world.names())
                self.assertIsNone(report['verifier'])
                self.assert_nothing_written(world)

    def test_one_smoke_platform_failed_or_missing_refuses(self):
        cases = {'failed': ({'linux/amd64': 'PASSED', 'linux/arm64': 'FAILED'}, 'go1-26: linux/arm64 is FAILED'),
                 'missing': ({'linux/amd64': 'PASSED'}, "go1-26: the platforms are ['linux/amd64'], not "
                                                        "['linux/amd64', 'linux/arm64']")}
        for name, (platforms, text) in cases.items():
            with self.subTest(case=name):
                world = world_with(self.candidate)
                document = evidence_document(self.candidate)
                document['smoke'][0]['platforms'] = platforms
                code, report, _ = self.run_cli(document, world=world)
                self.assertEqual((code, report['decision']), (1, 'REFUSED'))
                self.assertIn(('CONSUMER_SMOKE', text), self.refusals(report))
                self.assert_nothing_written(world)

    def test_evidence_of_another_release_digest_source_or_run_refuses(self):
        other = digest(424242)

        def smoke_release(document):
            document['smoke'][0]['release'] = 'r99-a1'

        def smoke_digest(document):
            document['smoke'][0]['digests']['go1-26'] = other

        cases = {
            'evidence release': (lambda d: d.update(release='r99-a1'), 'IDENTITY',
                                 'the evidence is of release r99-a1, not r100-a1'),
            'source commit': (lambda d: d.update(source_sha='b' * 40), 'IDENTITY',
                              'the evidence names another source commit'),
            'build run': (lambda d: d.update(source_run='99'), 'IDENTITY',
                          'the evidence names another build run or attempt'),
            'smoke release': (smoke_release, 'CONSUMER_SMOKE', 'go1-26: the summary is of release r99-a1'),
            'smoke digest': (smoke_digest, 'CONSUMER_SMOKE',
                             'go1-26: the digests consumed are not the ones of the record'),
        }
        for name, (change, gate, text) in cases.items():
            with self.subTest(case=name):
                world = world_with(self.candidate)
                document = evidence_document(self.candidate)
                change(document)
                code, report, _ = self.run_cli(document, world=world)
                self.assertEqual((code, report['decision']), (1, 'REFUSED'))
                self.assertIn((gate, text), self.refusals(report))
                self.assertNotIn('ArtifactVerifier.verify', world.names())
                self.assert_nothing_written(world)

    def test_evidence_absent_for_a_unit_refuses(self):
        for key, gate, text in (('coverage', 'COVERAGE', 'go1-26: 0 statement(s), exactly one is needed'),
                                ('smoke', 'CONSUMER_SMOKE', 'go1-26: 0 summary(ies), exactly one is needed')):
            with self.subTest(key=key):
                world = world_with(self.candidate)
                code, report, _ = self.run_cli(evidence_document(self.candidate, **{key: []}), world=world)
                self.assertEqual((code, report['decision']), (1, 'REFUSED'))
                self.assertIn((gate, text), self.refusals(report))
                self.assertNotIn('ArtifactVerifier.verify', world.names())
                self.assert_nothing_written(world)


class PlanAndDestinationTests(Case):
    def test_a_hold_a_quarantine_or_a_unit_outside_the_policy_refuses_before_the_verifier(self):
        def held(world):
            world.current(release(run=90, units=(GO,)))
            key = DEV, self.candidate.images[0].artifact
            world.states[key] = replace(world.states[key], hold=Hold(
                HoldCause.INCOMPLETE_OPERATION, 'a promotion stopped here', self.candidate.ref, OP))

        def quarantined(world):
            world.quarantine = frozenset({self.candidate.images[0].digest})

        def outside(world):
            world.policy[DEV] = PromotionPolicy(DEV, True, (PY,), DEV.minimum_soak)

        for name, arrange, reason in (('hold', held, 'UNIT_HELD'), ('quarantine', quarantined, 'QUARANTINED'),
                                      ('scope', outside, 'OUTSIDE_POLICY_SCOPE')):
            with self.subTest(case=name):
                world = world_with(self.candidate)
                arrange(world)
                code, report, _ = self.run_cli(world=world)
                self.assertEqual((code, report['decision']), (1, 'REFUSED'))
                self.assertIn(('PLAN', f'the plan blocks the release for {reason}'), self.refusals(report))
                self.assertIn(reason, report['plan']['reasons'])
                self.assertNotIn('ArtifactVerifier.verify', world.names())
                self.assert_nothing_written(world)

    def test_a_disabled_promotion_policy_refuses(self):
        self.world.policy[DEV] = PromotionPolicy(DEV, False, (GO, PY), DEV.minimum_soak)
        code, report, _ = self.run_cli()
        self.assertEqual((code, report['decision'], report['plan']['status']), (1, 'REFUSED', 'DISABLED'))
        self.assertIn(('PLAN', 'the plan does not show the release waiting for an approval'), self.refusals(report))
        self.assert_nothing_written()

    def test_destination_gates_failed_decline_and_not_concluded_do_not_conclude(self):
        for checks, code, decision, kind, text in (
                (FAILED_CHECKS, 1, 'REFUSED', 'REFUSED', 'the gates of the destination did not pass'),
                (NOT_CONCLUDED_CHECKS, 3, None, 'GATES', 'the gates of the destination did not conclude')):
            with self.subTest(code=code):
                world = world_with(self.candidate)
                found, report, _ = self.run_cli(world=world, compose=stand_in(world.ports, checks=checks))
                self.assertEqual((found, report['decision'], report['error']['kind']), (code, decision, kind))
                self.assertEqual(self.refusals(report), [('TRUST', 'not evaluated'), ('SCAN', 'not evaluated'),
                                                         ('DESTINATION', text)])
                self.assertIs(report['destination_gates']['passed'], False if code == 1 else None)
                self.assertNotIn('ArtifactVerifier.verify', world.names())
                self.assert_nothing_written(world)


class BeforeVerifierTests(Case):
    """``--before-verifier``: the first invocation of the workflow, which never verifies and never writes."""

    def test_it_reports_the_digests_and_stops_ready_without_verifier_or_write(self):
        code, report, err = self.run_cli(extra=('--before-verifier',))
        self.assertEqual((code, report['decision'], report['error'], report['verifier'], report['write']),
                         (0, 'READY_FOR_VERIFIER', None, None, None))
        self.assertEqual(report['release']['digests'], {image.artifact: image.digest for image in self.candidate.images})
        self.assertEqual(self.refusals(report), [('TRUST', 'not evaluated'), ('SCAN', 'not evaluated')])
        self.assertNotIn('ArtifactVerifier.verify', self.world.names())
        self.assert_nothing_written()
        self.assertIn('READY_FOR_VERIFIER DONE (exit 0)', err)

    def test_what_refuses_without_the_verifier_refuses_here_too(self):
        self.world.quarantine = frozenset({self.candidate.images[0].digest})
        code, report, _ = self.run_cli(extra=('--before-verifier',))
        self.assertEqual((code, report['decision']), (1, 'REFUSED'))
        self.assertIn(('PLAN', 'the plan blocks the release for QUARANTINED'), self.refusals(report))
        self.assert_nothing_written()

    def test_an_existing_approval_is_reported_as_already_approved(self):
        self.assertEqual(self.run_cli()[0], 0)
        code, report, _ = self.run_cli(extra=('--before-verifier',))
        self.assertEqual((code, report['decision']), (0, 'ALREADY_APPROVED'))
        self.assertEqual(len(self.creations()), 1)

    def test_ready_is_never_an_approval_whatever_the_gates_would_say(self):
        for _ in range(2):
            self.run_cli(extra=('--before-verifier',))
        self.assertEqual(self.world.records, {})
        self.assertNotIn((self.candidate.ref, DEV), self.world.approvals)


class RepetitionAndConcurrencyTests(Case):
    def test_a_second_run_writes_nothing_and_says_already_approved(self):
        self.assertEqual(self.run_cli()[0], 0)
        calls = len(self.world.calls)
        code, report, _ = self.run_cli()
        self.assertEqual((code, report['decision'], report['error']), (0, 'ALREADY_APPROVED', None))
        self.assertEqual(report['write']['read_back'], {'approver': APPROVER, 'approved_at': READ_BACK_AT})
        self.assertEqual(len(self.creations()), 1)
        later = [call[0] for call in self.world.calls[calls:]]
        self.assertNotIn('ArtifactVerifier.verify', later)
        self.assertNotIn('ReleaseRecords.create_approval', later)

    def test_an_approval_another_writer_made_is_kept_and_reported(self):
        owner = ApprovalRecord(Approval(self.candidate.ref, DEV, NOW), 'owner-login:1')
        self.world.records[self.candidate.ref, DEV] = owner
        code, report, _ = self.run_cli()
        self.assertEqual((code, report['decision']), (0, 'ALREADY_APPROVED'))
        self.assertEqual(report['write']['read_back']['approver'], 'owner-login:1')
        self.assertEqual(self.creations(), [])
        self.assertEqual(self.world.records[self.candidate.ref, DEV], owner)

    def test_a_concurrent_writer_that_wins_the_create_once_leaves_no_partial_approval(self):
        class Conflict(PortError):
            pass

        self.world.fail('ReleaseRecords.create_approval', Conflict('another approval of this release exists'))
        code, report, _ = self.run_cli()
        self.assertEqual((code, report['decision'], report['outcome']), (3, None, 'NOT_CONCLUDED'))
        self.assertIn('Conflict: another approval of this release exists', report['error']['detail'])
        self.assertEqual(self.world.records, {})

    def test_a_read_back_that_finds_no_record_or_another_record_is_not_concluded(self):
        # The create answered CREATED, and the record read back is absent, of another approver or of
        # another instant: the command does not say APPROVED on the word of the write alone.
        written = Approval(self.candidate.ref, DEV, NOW.replace(hour=11, minute=59))
        cases = {'absent': None, 'another approver': ApprovalRecord(written, 'owner-login:1'),
                 'another instant': ApprovalRecord(Approval(self.candidate.ref, DEV, NOW), APPROVER)}
        for name, answer in cases.items():
            with self.subTest(case=name):
                world = world_with(self.candidate)

                class ReadBack(Records):
                    def approval_record(self, ref, environment):
                        found = super().approval_record(ref, environment)
                        return found if found is None else answer

                world.ports = replace(world.ports, releases=ReadBack(world))
                code, report, _ = self.run_cli(world=world)
                self.assertEqual((code, report['decision'], report['error']['kind']), (3, None, 'READ_BACK'))
                self.assertEqual(report['write'], {'outcome': 'CREATED', 'detail': None, 'read_back': None})
                self.assertEqual(len(self.creations(world)), 1)

    def test_a_read_back_that_does_not_match_is_not_concluded_never_approved(self):
        def other(ref, environment):
            return len([call for call in self.world.calls if call[0] == 'ReleaseRecords.approval_record']) == 2
        self.world.fail('ReleaseRecords.approval_record', Indeterminate('the read-back did not conclude'), when=other)
        code, report, _ = self.run_cli()
        self.assertEqual((code, report['decision']), (3, None))
        self.assertEqual(report['write']['outcome'], 'CREATED')


class EnvironmentIsolationTests(Case):
    """An approval of DEV is of DEV alone: by the parser, by the rule and by the record."""

    def test_the_command_accepts_dev_and_hom_and_no_other_environment(self):
        # Until #233, part B, the parser refused HOM and this test said so ("invalid choice: 'HOM'").
        policy = cli.parser().writers['approve-by-policy']
        self.assertEqual(next(a for a in policy._actions if a.dest == 'env').choices, ('DEV', 'HOM'))
        compose = stand_in(self.world.ports)
        for environment in ('PROD', 'dev', 'hom', ''):
            err = io.StringIO()
            with self.subTest(environment=environment), redirect_stderr(err), redirect_stdout(io.StringIO()), \
                    self.assertRaises(SystemExit) as stopped:
                cli.main(['approve-by-policy', '--config', CONFIG, '--env', environment, '--op-id', str(OP),
                          '--release', 'r100-a1', '--approved-at', APPROVED_AT, '--evidence', 'unused.json'],
                         compose=compose)
            self.assertEqual(stopped.exception.code, 2)
            self.assertIn(f'invalid choice: {environment!r}', err.getvalue())
        self.assertEqual(compose.invocations, [])
        self.assert_nothing_written()

    def test_an_environment_without_policy_is_refused_before_any_composition(self):
        compose = stand_in(self.world.ports)
        with mock.patch.object(cli.approval_policy, '_POLICIES', ()):
            code, report, _ = self.run_cli(compose=compose)
        self.assertEqual((code, report['decision'], report['policy']), (1, 'REFUSED', None))
        self.assertEqual(self.refusals(report), [('POLICY', 'DEV has no approval policy')])
        self.assertEqual(compose.invocations, [])
        self.assert_nothing_written()

    def test_the_approval_written_is_of_dev_and_hom_stays_without_approval(self):
        self.run_cli()
        self.assertEqual([environment for _, environment in self.world.records], [DEV])
        self.assertNotIn((self.candidate.ref, HOM), self.world.approvals)
        self.assertEqual([invocation.environment for invocation in self.compose.invocations], [Environment.DEV])

    def test_the_owner_form_of_approve_no_longer_exists(self):
        # #219, slice 1b-2: the writer of an approval given by a person (approve, with --approver) is
        # retired. No command takes an approver: an approval of DEV is written by policy alone.
        parser = cli.parser()
        self.assertEqual(set(parser.writers), {'register-release', 'approve-by-policy'})
        self.assertNotIn('--approver', parser.writers['approve-by-policy'].format_help())
        compose = stand_in(self.world.ports)
        owner = ['approve', '--config', CONFIG, '--env', 'DEV', '--release', 'r100-a1', '--approver', 'owner:1',
                 '--approved-at', APPROVED_AT, '--member-digest', f'go1-26={digest(1)}']
        given = ['approve-by-policy', '--config', CONFIG, '--env', 'DEV', '--op-id', str(OP), '--release', 'r100-a1',
                 '--approved-at', APPROVED_AT, '--evidence', 'unused.json', '--approver', APPROVER]
        for argv, reason in ((owner, "invalid choice: 'approve'"), (given, 'unrecognized arguments: --approver')):
            err = io.StringIO()
            with self.subTest(command=argv[0]), redirect_stderr(err), redirect_stdout(io.StringIO()), \
                    self.assertRaises(SystemExit) as stopped:
                cli.main(argv, compose=compose, wall_clock=wall_clock())
            self.assertEqual(stopped.exception.code, 2)
            self.assertIn(reason, err.getvalue())
        self.assertEqual(compose.invocations, [])
        self.assert_nothing_written()


class InvocationTests(Case):
    def test_a_build_that_is_not_pinned_does_not_approve(self):
        for revision in (None, 'unavailable', 'c' * 39, 'C' * 40):
            with self.subTest(revision=revision), mock.patch.object(cli, 'REVISION', revision):
                compose = stand_in(self.world.ports)
                code, report, _ = self.run_cli(compose=compose)
                self.assertEqual((code, report['error']['kind'], report['decision']), (2, 'EXECUTOR', None))
                self.assertEqual(compose.invocations, [])
                self.assert_nothing_written()

    def test_an_evidence_document_of_another_shape_is_refused_before_any_composition(self):
        good = evidence_document(self.candidate)
        smoke_more = json.loads(json.dumps(good))
        smoke_more['smoke'][0]['note'] = 'x'
        coverage_text = json.loads(json.dumps(good))
        coverage_text['coverage'][0]['required'] = 'false'
        cases = {
            'not json': b'{',
            'a list': b'[]',
            'a key more': json.dumps({**good, 'approved': True}).encode(),
            'a key missing': json.dumps({k: v for k, v in good.items() if k != 'smoke'}).encode(),
            'schema 2': json.dumps({**good, 'schema_version': 2}).encode(),
            'schema as text': json.dumps({**good, 'schema_version': '1'}).encode(),
            'another record': json.dumps({**good, 'record': 'release'}).encode(),
            'a key twice': json.dumps(good).encode().replace(b'"release":', b'"release": "r1-a1", "release":', 1),
            'a smoke key more': json.dumps(smoke_more).encode(),
            'required as text': json.dumps(coverage_text).encode(),
            'release id': json.dumps({**good, 'release': 'latest'}).encode(),
            'too large': json.dumps({**good, 'sources': {'pad': 'x' * 400}}).encode() + b' ' * 262_144,
            'not utf-8': b'\xff\xfe',
        }
        for name, raw in cases.items():
            with self.subTest(case=name):
                compose = stand_in(self.world.ports)
                code, report, _ = self.run_cli(raw=raw, compose=compose)
                self.assertEqual((code, report['error']['kind'], report['decision']), (2, 'EVIDENCE', None))
                self.assertEqual(compose.invocations, [])
                self.assert_nothing_written()

    def test_a_missing_evidence_file_is_refused(self):
        argv = ['approve-by-policy', '--config', CONFIG, '--env', 'DEV', '--op-id', str(OP), '--release', 'r100-a1',
                '--approved-at', APPROVED_AT, '--evidence', str(self.directory / 'absent.json')]
        out = io.StringIO()
        with redirect_stdout(out), redirect_stderr(io.StringIO()):
            code = cli.main(argv, compose=stand_in(self.world.ports), wall_clock=wall_clock())
        self.assertEqual((code, json.loads(out.getvalue())['error']['kind']), (2, 'EVIDENCE'))

    def test_a_release_that_is_not_registered_is_an_invalid_invocation(self):
        code, report, _ = self.run_cli(release_text='r777-a1')
        self.assertEqual((code, report['error']['kind']), (2, 'RELEASE'))
        self.assertIn('no Release is registered', report['error']['detail'])
        self.assert_nothing_written()

    def test_a_configuration_or_preflight_refusal_is_an_invalid_invocation(self):
        for compose, kind in ((refusing(configuration_error('schema_version = 9\n')), 'CONFIGURATION'),
                              (refusing(preflight_refused()), 'PREFLIGHT')):
            with self.subTest(kind=kind):
                code, report, _ = self.run_cli(compose=compose)
                self.assertEqual((code, report['error']['kind'], report['decision']), (2, kind, None))
                self.assert_nothing_written()

    def test_a_configuration_that_is_not_the_one_of_a_write_is_refused_before_any_record_is_read(self):
        fixed = replace(DEV_CONFIGURATION, clock='fixed', fixed_now=NOW)
        prefixed = replace(DEV_CONFIGURATION, records=replace(DEV_CONFIGURATION.records, base_prefix='runs/x/'))
        for name, configuration in (('fixed clock', fixed), ('base prefix', prefixed)):
            with self.subTest(case=name):
                world = world_with(self.candidate)
                code, report, _ = self.run_cli(world=world, compose=stand_in(world.ports, configuration=configuration))
                self.assertEqual((code, report['error']['kind'], report['decision']), (2, 'CONFIGURATION', None))
                self.assertIn("clock 'system' and base_prefix ''", report['error']['detail'])
                self.assertEqual([name for name in world.names() if name.startswith('ReleaseRecords.')], [])
                self.assert_nothing_written(world)

    def test_a_reconcile_or_recovery_operation_id_is_refused_by_the_parser(self):
        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as stopped:
            cli.main(['approve-by-policy', '--config', CONFIG, '--env', 'DEV', '--op-id', 'op-reconcile-r1-a1',
                      '--release', 'r100-a1', '--approved-at', APPROVED_AT, '--evidence', 'x'])
        self.assertEqual(stopped.exception.code, 2)

    def test_a_defect_is_exit_70_and_writes_nothing(self):
        self.world.fail('ArtifactVerifier.verify', RuntimeError('unexpected'))
        with redirect_stderr(io.StringIO()):
            code, report, _ = self.run_cli()
        self.assertEqual((code, report['outcome'], report['error']['kind']), (70, 'DEFECT', 'DEFECT'))
        self.assert_nothing_written()


# --- HOM (#233, part B) ---------------------------------------------------------------------------

HOM_APPROVER = f'policy:approval-HOM-1@{REVISION}'
DEV_APPROVED_AT = NOW.replace(hour=10)
HOM_REPORT_KEYS = REPORT_KEYS | {'origin'}
HOM_CALLER = 'arn:aws:sts::{account}:assumed-role/{role}/github-r200-a1'


def hom_configuration():
    """The HOM section the composition tests use, parsed: the account and the region are the contract's."""
    from tests.unit.test_composition import HOM_SECTION
    return parse_configuration('schema_version = 1\n' + HOM_SECTION).environments[0]


class BoundRecords(Records):
    """The records of one environment, bound as ``S3ReleaseRecords`` binds them: another one is refused."""

    def __init__(self, world, environment):
        super().__init__(world)
        self.environment = environment

    def serves(self, environment):
        if environment is not self.environment:
            raise ValueError(f'this adapter serves {self.environment}, not {environment}')

    def approval(self, ref, environment):
        self.serves(environment)
        return super().approval(ref, environment)

    def approval_record(self, ref, environment):
        self.serves(environment)
        return super().approval_record(ref, environment)

    def create_approval(self, approval, approver):
        self.serves(approval.environment)
        return super().create_approval(approval, approver)


def side(environment, candidate=None, approver=None):
    """The world of one environment; with ``candidate``, its release, and with ``approver``, its approval."""
    world = World()
    world.records = {}
    world.ports = replace(world.ports, releases=BoundRecords(world, environment))
    if candidate is not None:
        world.publish(candidate, approved=False)
        if approver is not None:
            approval = Approval(candidate.ref, environment, DEV_APPROVED_AT)
            world.records[candidate.ref, environment] = ApprovalRecord(approval, approver)
            world.approvals[candidate.ref, environment] = approval
            world.current(candidate, environment)
    return world


def promotion_section(candidate):
    """What the reading of the DEV promotion of ``candidate`` found, as the evidence document carries it."""
    return {
        'environment': 'DEV', 'release': str(candidate.ref.release_id), 'source_sha': candidate.source_sha,
        'operation': 'op-promote-r250-a1', 'approval_binds_release': True,
        'reading': {'run': '260', 'attempt': '1', 'conclusion': 'success', 'exit_code': 0, 'complete': True,
                    'coherent': True},
        'units': [{'unit': str(unit), 'outcome': 'PROMOTED', 'effects': 'CONFIRMED',
                   'members': {name: {'candidate': candidate.image(name).digest,
                                      'stable': candidate.image(name).digest, 'hold': None}
                               for name in unit.unit.members}}
                  for unit in candidate.units]}


def hom_document(candidate, **changes):
    document = evidence_document(candidate, schema_version=2, dev_promotion=promotion_section(candidate))
    document.update(changes)
    return document


def calls_of(world, *prefixes):
    return [call for call in world.calls if call[0].startswith(prefixes)]


class HomCase(unittest.TestCase):
    """One release approved by policy and promoted in DEV, and a HOM that has nothing of it."""

    def setUp(self):
        holder = tempfile.TemporaryDirectory()
        self.addCleanup(holder.cleanup)
        self.directory = Path(holder.name)
        patcher = mock.patch.object(cli, 'REVISION', REVISION)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.candidate = release(units=(GO,))
        self.dev = side(DEV, self.candidate, APPROVER)
        self.hom = side(HOM)
        self.configuration = hom_configuration()
        role = self.configuration.role_arn.rpartition('/')[2]
        self.hom_caller = HOM_CALLER.format(account=self.configuration.account, role=role)
        self.match = Preflight(PreflightResult.MATCH, self.configuration.account, self.configuration.role_arn,
                               CallerIdentity(self.configuration.account, self.hom_caller,
                                              'AROAHOMEXAMPLE:github-r200-a1'))

    def destination(self, **changes):
        """The stand-in composition of HOM, over the world of HOM."""
        return stand_in(self.hom.ports, **{'configuration': self.configuration, 'preflight': self.match, **changes})

    def run_hom(self, document=None, *, raw=None, origin=None, destination=None, extra=(), config=CONFIG,
                release_text='r100-a1'):
        path = self.directory / 'evidence.json'
        path.write_bytes(raw if raw is not None else json.dumps(
            hom_document(self.candidate) if document is None else document).encode())
        self.origin = stand_in(self.dev.ports) if origin is None else origin
        self.target = self.destination() if destination is None else destination
        self.invocations = []

        def compose(invocation):
            self.invocations.append(invocation)
            return (self.origin if invocation.environment is DEV else self.target)(invocation)

        argv = ['approve-by-policy', '--config', config, '--env', 'HOM', '--op-id', str(OP), '--release', release_text,
                '--approved-at', APPROVED_AT, '--evidence', str(path), *extra]
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = cli.main(argv, compose=compose, wall_clock=wall_clock())
        report, end = json.JSONDecoder().raw_decode(out.getvalue())
        self.assertEqual(out.getvalue()[end:], '\n')
        self.assertEqual((report['schema_version'], report['environment'], set(report)), (2, 'HOM', HOM_REPORT_KEYS))
        return code, report, err.getvalue()

    def composed(self):
        return [invocation.environment for invocation in self.invocations]

    def refusals(self, report):
        return [(item['gate'], item['detail']) for item in report['refusals']]

    def assert_nothing_written(self):
        for world in (self.dev, self.hom):
            self.assertEqual(calls_of(world, 'ReleaseRecords.create_approval'), [])
            self.assertEqual(world.writes(), [])
        self.assertEqual(self.hom.records, {})
        self.assertEqual(list(self.dev.records), [(self.candidate.ref, DEV)])

    def assert_refused_in_the_origin(self, code, report, gate, text):
        """Refused by ``gate`` with the destination never composed, the verifier never run and nothing written."""
        self.assertEqual((code, report['decision'], report['error']['kind']), (1, 'REFUSED', 'REFUSED'))
        self.assertIn((gate, text), self.refusals(report))
        self.assertEqual(self.composed(), [DEV])
        self.assertEqual(self.hom.calls, [])
        self.assertNotIn('ArtifactVerifier.verify', self.dev.names())
        self.assertIsNone(report['destination_gates'])
        self.assertIsNone(report['provenance']['caller_arn'])
        self.assert_nothing_written()


class HomApprovedTests(HomCase):
    def test_every_gate_passed_writes_one_approval_in_hom_bound_to_the_policy_of_hom_and_reads_it_back(self):
        code, report, err = self.run_hom()
        self.assertEqual((code, report['decision'], report['outcome'], report['refusals']), (0, 'APPROVED', 'DONE', []))
        created = calls_of(self.hom, 'ReleaseRecords.create_approval')
        self.assertEqual(len(created), 1)
        approval, approver = created[0][1], created[0][2]
        self.assertEqual((approval.release, approval.environment, approver), (self.candidate.ref, HOM, HOM_APPROVER))
        self.assertEqual(approval.approved_at, NOW.replace(hour=11, minute=59))
        self.assertEqual(report['write'], {
            'outcome': 'CREATED', 'read_back': {'approver': HOM_APPROVER, 'approved_at': READ_BACK_AT},
            'detail': f'approval of r100-a1 by {HOM_APPROVER} registered (CREATED) and read back'})
        self.assertEqual(report['policy'], {'id': 'approval-HOM-1', 'smoke_platforms': ['linux/amd64', 'linux/arm64'],
                                            'dev_policies': ['approval-DEV-1']})
        self.assertEqual(report['origin'], {'environment': 'DEV', 'caller_arn': CALLER_ARN, 'approval': {
            'approver': APPROVER, 'approved_at': '2026-10-19T10:00:00.000000Z'}})
        self.assertEqual(report['provenance']['caller_arn'], self.hom_caller)
        self.assertEqual(report['release']['digests'],
                         {image.artifact: image.digest for image in self.candidate.images})
        self.assertEqual(report['plan'], {'status': None, 'release_status': None, 'reasons': ['APPROVAL_MISSING']})
        self.assertEqual(report['evidence']['dev_promotion'], promotion_section(self.candidate))
        self.assertEqual(sorted((item['artifact'], item['gate'], item['status']) for item in report['verifier']),
                         sorted((image.artifact, gate.value, 'PASSED')
                                for image in self.candidate.images for gate in Gate))
        self.assertEqual(report['destination_gates']['passed'], True)
        self.assertIn('approve-by-policy HOM r100-a1: APPROVED DONE (exit 0)', err)
        # The only write is the approval, in HOM. DEV keeps what it had, and no state, tag, receipt or event moves.
        self.assertEqual(list(self.hom.records), [(self.candidate.ref, HOM)])
        self.assertEqual(self.hom.approvals[self.candidate.ref, HOM], approval)
        self.assertEqual(list(self.dev.records), [(self.candidate.ref, DEV)])
        self.assertEqual(self.dev.records[self.candidate.ref, DEV].approver, APPROVER)
        self.assertEqual((self.dev.writes(), self.hom.writes()), ([], []))

    def test_the_record_written_is_the_one_the_contract_shows_to_the_promotion(self):
        # CL-12 recorte DEV §3.2 shows the bytes of the approval of HOM to whoever reads it before the copy.
        from distroless_factory.adapters.release_codec import encode_approval
        self.run_hom()
        (_, approval, approver), = calls_of(self.hom, 'ReleaseRecords.create_approval')
        written = encode_approval(approval, approver).decode('ascii')
        contract = (ROOT / 'docs/engineering/registros-release-cl-12-recorte-dev.md').read_text(encoding='utf-8')
        section = contract[contract.index('### 3.2 '):contract.index('## 4. ')]
        self.assertEqual([line for line in section.splitlines() if line.startswith('{"approved_at"')], [written])
        self.assertEqual(cli.approval_policy.parse_policy_approver(approver), ('approval-HOM-1', REVISION))
        self.assertEqual(cli.approval_policy.parse_policy_approver(approver)[0],
                         cli.approval_policy.policy_for(HOM).policy_id)

    def test_each_read_and_the_write_are_of_the_environment_they_belong_to(self):
        self.run_hom()
        self.assertEqual(self.composed(), [DEV, HOM])
        ref = self.candidate.ref
        # The origin: the listing, the Release, the approval of DEV and the verifier, by digest. No write.
        self.assertEqual(calls_of(self.dev, 'ReleaseRecords.', 'ArtifactVerifier.'), [
            ('ReleaseRecords.release_ids', ref.producer), ('ReleaseRecords.release_record', ref),
            ('ReleaseRecords.approval_record', ref, DEV),
            *(('ArtifactVerifier.verify', DEV, ref.producer, image) for image in self.candidate.images)])
        self.assertEqual([call[0] for call in self.dev.calls if call[0].startswith('PolicyProvider.')], [
            'PolicyProvider.accepted_producers', 'PolicyProvider.promotion', 'PolicyProvider.quarantined'])
        self.assertIn(('PolicyProvider.promotion', HOM), self.dev.calls)
        # The destination: the approval that may exist, the write and the read-back. Nothing else.
        written = Approval(ref, HOM, NOW.replace(hour=11, minute=59))
        self.assertEqual(self.hom.calls, [('ReleaseRecords.approval_record', ref, HOM),
                                          ('ReleaseRecords.create_approval', written, HOM_APPROVER),
                                          ('ReleaseRecords.approval_record', ref, HOM)])
        # The gates of the destination are the ones of HOM; the ones of the origin are not run.
        self.assertEqual((self.origin.destination_calls, self.target.destination_calls), (0, 1))
        self.assertEqual([log._environment for log in self.origin.logs], [DEV])

    def test_the_release_is_the_original_record_of_dev_and_hom_has_none(self):
        self.assertEqual(self.hom.releases, {})
        code, report, _ = self.run_hom()
        self.assertEqual((code, report['decision']), (0, 'APPROVED'))
        self.assertEqual(self.hom.releases, {})
        self.assertNotIn('ReleaseRecords.release_record', self.hom.names())
        self.assertEqual(report['release']['release_id'], 'r100-a1')

    def test_an_approval_of_dev_is_not_an_approval_of_hom(self):
        # DEV is approved since the start of the case. The command still judges and writes for HOM.
        self.assertIn((self.candidate.ref, DEV), self.dev.records)
        code, report, _ = self.run_hom()
        self.assertEqual((code, report['decision'], report['write']['outcome']), (0, 'APPROVED', 'CREATED'))

    def test_a_release_of_two_units_is_approved_whole_with_the_proof_of_both(self):
        both = release(units=(GO, PY))
        self.candidate, self.dev = both, side(DEV, both, APPROVER)
        provenance = {key: value for key, value in PROVENANCE.items() if key != 'signature'}
        provenance['signatures'] = {'go1-26': 'sig-go', 'python3-14': None}
        with mock.patch.dict(PROVENANCE, provenance, clear=True):
            code, report, _ = self.run_hom()
            self.assertEqual((code, report['decision'], report['release']['units']),
                             (0, 'APPROVED', ['go1-26', 'python3-14']))
            self.assertEqual(len(calls_of(self.hom, 'ReleaseRecords.create_approval')), 1)
            # The proof of one unit alone: the promotion of part of the release never approves the whole.
            self.dev, self.hom = side(DEV, both, APPROVER), side(HOM)
            document = hom_document(both)
            document['dev_promotion']['units'].pop()
            code, report, _ = self.run_hom(document)
            self.assert_refused_in_the_origin(code, report, 'DEV_PROMOTION',
                                              'python3-14: 0 entry(ies) in the proof, exactly one is needed')


class HomPromotionPolicyTests(HomCase):
    """The promotion policy of HOM decides first: disabled, as it is today, nothing of HOM is even composed."""

    def test_a_disabled_promotion_policy_of_hom_refuses_before_the_destination_is_composed(self):
        self.dev.policy[HOM] = PromotionPolicy(HOM, False, (GO, PY), HOM.minimum_soak)
        for extra in ((), ('--before-verifier',)):
            with self.subTest(extra=extra):
                code, report, _ = self.run_hom(extra=extra)
                self.assert_refused_in_the_origin(code, report, 'PLAN',
                                                  'the plan blocks the release for POLICY_DISABLED')
                self.assertEqual(report['plan'], {'status': None, 'release_status': None,
                                                  'reasons': ['POLICY_DISABLED', 'APPROVAL_MISSING']})

    def test_the_promotion_policy_of_hom_as_it_is_published_today_refuses_and_writes_nothing(self):
        # The files of policies/ of this checkout, read by the real provider: HOM.json is disabled and has
        # no unit. If this test fails because HOM was enabled, the approval of HOM became reachable.
        from distroless_factory.adapters.file_policies import FilePolicies
        from distroless_factory.drivers.policy_files import PolicyDirectory
        published = FilePolicies(PolicyDirectory(str(ROOT / 'policies')))
        self.assertEqual((published.promotion(HOM).enabled, published.promotion(HOM).units), (False, ()))
        producers = published.accepted_producers()
        self.assertEqual(len(producers), 1)
        self.candidate = release(units=(GO,), producer=producers[0])
        self.dev = side(DEV, self.candidate, APPROVER)
        self.dev.ports = replace(self.dev.ports, policies=published)
        code, report, _ = self.run_hom()
        self.assert_refused_in_the_origin(
            code, report, 'PLAN', 'the plan blocks the release for POLICY_DISABLED, OUTSIDE_POLICY_SCOPE')
        self.assertEqual(report['plan']['reasons'], ['POLICY_DISABLED', 'OUTSIDE_POLICY_SCOPE', 'APPROVAL_MISSING'])
        self.assertEqual(self.refusals(report), [
            ('PLAN', 'the plan blocks the release for POLICY_DISABLED, OUTSIDE_POLICY_SCOPE'),
            ('TRUST', 'not evaluated'), ('SCAN', 'not evaluated')])

    def test_a_unit_outside_the_scope_or_a_quarantined_digest_refuses_before_the_destination(self):
        def scope(world):
            world.policy[HOM] = PromotionPolicy(HOM, True, (PY,), HOM.minimum_soak)

        def quarantine(world):
            world.quarantine = frozenset({self.candidate.images[1].digest})

        for name, arrange, reason in (('scope', scope, 'OUTSIDE_POLICY_SCOPE'),
                                      ('quarantine', quarantine, 'QUARANTINED')):
            with self.subTest(case=name):
                self.dev, self.hom = side(DEV, self.candidate, APPROVER), side(HOM)
                arrange(self.dev)
                code, report, _ = self.run_hom()
                self.assert_refused_in_the_origin(code, report, 'PLAN', f'the plan blocks the release for {reason}')
                self.assertIn(reason, report['plan']['reasons'])

    def test_the_promotion_policy_judged_is_the_one_of_hom_not_the_one_of_dev(self):
        # DEV disabled changes nothing for the approval of HOM, and DEV enabled does not open HOM.
        self.dev.policy[DEV] = PromotionPolicy(DEV, False, (), DEV.minimum_soak)
        self.assertEqual(self.run_hom()[0], 0)
        self.dev, self.hom = side(DEV, self.candidate, APPROVER), side(HOM)
        self.dev.policy[HOM] = PromotionPolicy(HOM, False, (), HOM.minimum_soak)
        self.assertEqual(self.run_hom()[0], 1)
        self.assert_nothing_written()


class HomDevApprovalTests(HomCase):
    """The approval of DEV is read in DEV, by the exact release, and has to be the act of an accepted policy."""

    def test_a_release_without_approval_in_dev_refuses(self):
        self.dev = side(DEV, self.candidate)
        code, report, _ = self.run_hom()
        self.assertEqual((code, report['decision'], report['origin']['approval']), (1, 'REFUSED', None))
        self.assertIn(('DEV_PROMOTION', 'the release has no approval in DEV'), self.refusals(report))
        self.assertEqual((self.composed(), self.hom.calls, self.dev.records), ([DEV], [], {}))
        self.assertNotIn('ArtifactVerifier.verify', self.dev.names())

    def test_an_approval_of_dev_that_no_accepted_policy_wrote_refuses_and_is_reported(self):
        for approver in ('owner-login:1', f'policy:approval-HOM-1@{REVISION}', f'policy:approval-DEV-2@{REVISION}',
                         'policy:approval-DEV-1@' + 'c' * 39):
            with self.subTest(approver=approver):
                self.dev, self.hom = side(DEV, self.candidate, approver), side(HOM)
                code, report, _ = self.run_hom()
                self.assertEqual((code, report['decision'], report['origin']['approval']['approver']),
                                 (1, 'REFUSED', approver))
                self.assertEqual(self.refusals(report), [
                    ('DEV_PROMOTION', 'the approval of DEV was not written by a policy this policy accepts'),
                    ('TRUST', 'not evaluated'), ('SCAN', 'not evaluated')])
                self.assertEqual((self.composed(), self.hom.calls), ([DEV], []))
                self.assertEqual(calls_of(self.dev, 'ReleaseRecords.create_approval', 'ArtifactVerifier.'), [])

    def test_approved_in_dev_and_not_promoted_refuses(self):
        document = hom_document(self.candidate)
        document['dev_promotion']['units'][0].update(outcome='REFUSED', effects='NONE')
        code, report, _ = self.run_hom(document)
        self.assert_refused_in_the_origin(code, report, 'DEV_PROMOTION',
                                          'go1-26: the DEV operation ended REFUSED, not PROMOTED')
        self.assertEqual(report['origin']['approval']['approver'], APPROVER)


class HomDevPromotionTests(HomCase):
    """The proof of the promotion of DEV, through the evidence document: each fact refuses by its name."""

    def test_a_proof_that_does_not_show_this_release_promoted_in_dev_refuses_before_the_destination(self):
        other = digest(424242)
        first, second = (image.artifact for image in self.candidate.images)

        def unit(document, **changes):
            document['dev_promotion']['units'][0].update(changes)

        def one(document, name, **changes):
            document['dev_promotion']['units'][0]['members'][name].update(changes)

        def reading(document, **changes):
            document['dev_promotion']['reading'].update(changes)

        def top(document, **changes):
            document['dev_promotion'].update(changes)

        cases = {
            'another release': (lambda d: top(d, release='r99-a1'), 'the proof is of release r99-a1, not r100-a1'),
            'another source': (lambda d: top(d, source_sha='b' * 40), 'the proof names another source commit'),
            'another environment': (lambda d: top(d, environment='HOM'), 'the proof is of HOM, not of DEV'),
            'a recovery operation': (lambda d: top(d, operation='op-recover-r250-a1'),
                                     'the proof is not of a promotion operation'),
            'approval not bound': (lambda d: top(d, approval_binds_release=False),
                                   'the DEV reading does not show the DEV approval bound to the release'),
            'run failure': (lambda d: reading(d, conclusion='failure'), 'the run of the DEV reading concluded failure'),
            'run cancelled': (lambda d: reading(d, conclusion='cancelled'),
                              'the run of the DEV reading concluded cancelled'),
            'exit 1': (lambda d: reading(d, exit_code=1), 'the DEV reading ended with exit 1'),
            'incomplete': (lambda d: reading(d, complete=False), 'the DEV reading is not complete'),
            'incoherent': (lambda d: reading(d, coherent=False), 'the DEV reading is not coherent'),
            'coherence not judged': (lambda d: reading(d, coherent=None), 'the DEV reading is not coherent'),
            'no unit': (lambda d: top(d, units=[]), 'go1-26: 0 entry(ies) in the proof, exactly one is needed'),
            'unit failed': (lambda d: unit(d, outcome='FAILED'),
                            'go1-26: the DEV operation ended FAILED, not PROMOTED'),
            'effects unconfirmed': (lambda d: unit(d, effects='UNCONFIRMED'),
                                    'go1-26: the effects of the DEV promotion are UNCONFIRMED, not CONFIRMED'),
            'a member missing': (lambda d: d['dev_promotion']['units'][0]['members'].pop(second),
                                 'go1-26: the proof is not of exactly the members of the unit'),
            'another digest promoted': (lambda d: one(d, first, candidate=other),
                                        f'{first}: the digest promoted in DEV is not the one of the record'),
            'another digest stable': (lambda d: one(d, second, stable=other),
                                      f'{second}: the DEV stable is not the digest of the record'),
            'no stable': (lambda d: one(d, first, stable=None),
                          f'{first}: the DEV stable is not the digest of the record'),
            'held': (lambda d: one(d, second, hold='INCOMPLETE_OPERATION'),
                     f'{second}: held in DEV when read (INCOMPLETE_OPERATION)'),
        }
        for name, (change, text) in cases.items():
            with self.subTest(case=name):
                self.dev, self.hom = side(DEV, self.candidate, APPROVER), side(HOM)
                document = hom_document(self.candidate)
                change(document)
                code, report, _ = self.run_hom(document)
                self.assert_refused_in_the_origin(code, report, 'DEV_PROMOTION', text)
                self.assertEqual([gate for gate, _ in self.refusals(report)], ['DEV_PROMOTION', 'TRUST', 'SCAN'])

    def test_the_other_evidence_is_judged_again_against_the_record_of_dev(self):
        def smoke_digest(document):
            document['smoke'][0]['digests']['go1-26'] = digest(424242)

        def coverage(document):
            document['coverage'] = [{'unit': 'go1-26', 'required': True, 'gate': 'route_gate', 'result': 'REJECT',
                                     'members': ['go1-26', 'go1-26-dev']}]

        cases = {
            'smoke digest': (smoke_digest, 'CONSUMER_SMOKE',
                             'go1-26: the digests consumed are not the ones of the record'),
            'smoke platform': (lambda d: d['smoke'][0]['platforms'].update({'linux/arm64': 'FAILED'}), 'CONSUMER_SMOKE',
                               'go1-26: linux/arm64 is FAILED'),
            'no smoke': (lambda d: d.update(smoke=[]), 'CONSUMER_SMOKE',
                         'go1-26: 0 summary(ies), exactly one is needed'),
            'coverage': (coverage, 'COVERAGE', 'go1-26: the gate route_gate gave REJECT'),
            'build run': (lambda d: d.update(source_run='99'), 'IDENTITY',
                          'the evidence names another build run or attempt'),
            'evidence release': (lambda d: d.update(release='r99-a1'), 'IDENTITY',
                                 'the evidence is of release r99-a1, not r100-a1'),
        }
        for name, (change, gate, text) in cases.items():
            with self.subTest(case=name):
                self.dev, self.hom = side(DEV, self.candidate, APPROVER), side(HOM)
                document = hom_document(self.candidate)
                change(document)
                code, report, _ = self.run_hom(document)
                self.assert_refused_in_the_origin(code, report, gate, text)


class HomVerifierTests(HomCase):
    """TRUST and SCAN are asked of the verifier of DEV, by digest, when the approval is judged."""

    def test_scan_or_trust_failed_on_one_member_writes_nothing_whatever_dev_proved(self):
        for gate in Gate:
            for image in self.candidate.images:
                with self.subTest(gate=gate, member=image.artifact):
                    self.dev, self.hom = side(DEV, self.candidate, APPROVER), side(HOM)
                    self.dev.gate_failures[image.artifact, gate] = 'the gate did not accept the image'
                    code, report, _ = self.run_hom()
                    self.assertEqual((code, report['decision']), (1, 'REFUSED'))
                    self.assertEqual(self.refusals(report), [(gate.value, f'{image.artifact}: FAILED')])
                    self.assert_nothing_written()

    def test_a_verifier_that_does_not_conclude_or_a_call_its_barrier_refuses_writes_nothing(self):
        self.dev.fail('ArtifactVerifier.verify', Indeterminate('cosign timed out'))
        code, report, _ = self.run_hom()
        self.assertEqual((code, report['decision'], report['outcome']), (3, None, 'NOT_CONCLUDED'))
        self.assert_nothing_written()

        class Unbound:
            def verify(self, environment, producer, image):
                return tuple(GateResult(gate, image.artifact, digest(31337), GateStatus.PASSED) for gate in Gate)

        self.dev, self.hom = side(DEV, self.candidate, APPROVER), side(HOM)
        code, report, _ = self.run_hom(origin=stand_in(replace(self.dev.ports, verifier=Unbound())))
        self.assertEqual((code, report['decision'], report['error']['kind']), (3, None, 'VERIFIER'))
        self.assertIn('the barrier of the verifier refused the call: C-4', report['error']['detail'])
        self.assert_nothing_written()

    def test_the_verifier_of_the_destination_is_never_asked(self):
        class Never:
            def verify(self, environment, producer, image):
                raise AssertionError('the verifier of HOM was asked: HOM has no image of the release yet')

        self.hom.ports = replace(self.hom.ports, verifier=Never())
        self.assertEqual(self.run_hom()[0], 0)
        self.assertEqual([call[1] for call in calls_of(self.dev, 'ArtifactVerifier.verify')], [DEV, DEV])

    def test_before_verifier_stops_ready_after_the_destination_and_never_writes(self):
        code, report, err = self.run_hom(extra=('--before-verifier',))
        self.assertEqual((code, report['decision'], report['error'], report['verifier'], report['write']),
                         (0, 'READY_FOR_VERIFIER', None, None, None))
        self.assertEqual(report['release']['digests'],
                         {image.artifact: image.digest for image in self.candidate.images})
        self.assertEqual(self.refusals(report), [('TRUST', 'not evaluated'), ('SCAN', 'not evaluated')])
        self.assertEqual(self.composed(), [DEV, HOM])
        self.assertEqual(self.hom.calls, [('ReleaseRecords.approval_record', self.candidate.ref, HOM)])
        self.assertNotIn('ArtifactVerifier.verify', self.dev.names())
        self.assert_nothing_written()
        self.assertIn('READY_FOR_VERIFIER DONE (exit 0)', err)


class HomDestinationTests(HomCase):
    """The destination: composed last, read for the approval that may exist, checked, and written once."""

    def test_a_second_run_finds_the_approval_of_hom_and_neither_verifies_nor_writes(self):
        self.assertEqual(self.run_hom()[0], 0)
        before = len(self.hom.calls), len(self.dev.calls)
        for extra in ((), ('--before-verifier',)):
            with self.subTest(extra=extra):
                code, report, _ = self.run_hom(extra=extra)
                self.assertEqual((code, report['decision'], report['error']), (0, 'ALREADY_APPROVED', None))
                self.assertEqual(report['write']['read_back'], {'approver': HOM_APPROVER, 'approved_at': READ_BACK_AT})
        self.assertEqual(len(calls_of(self.hom, 'ReleaseRecords.create_approval')), 1)
        later = [call[0] for call in self.hom.calls[before[0]:] + self.dev.calls[before[1]:]]
        self.assertNotIn('ArtifactVerifier.verify', later)
        self.assertNotIn('ReleaseRecords.create_approval', later)

    def test_an_approval_another_writer_made_in_hom_is_kept_and_reported(self):
        other = ApprovalRecord(Approval(self.candidate.ref, HOM, NOW), 'owner-login:1')
        self.hom.records[self.candidate.ref, HOM] = other
        code, report, _ = self.run_hom()
        self.assertEqual((code, report['decision'], report['write']['read_back']['approver']),
                         (0, 'ALREADY_APPROVED', 'owner-login:1'))
        self.assertEqual(calls_of(self.hom, 'ReleaseRecords.create_approval'), [])
        self.assertEqual(self.hom.records[self.candidate.ref, HOM], other)

    def test_what_refuses_in_the_origin_refuses_even_with_an_approval_already_in_hom(self):
        # The destination is not composed while the origin refuses: the approval that exists is not even read.
        self.hom.records[self.candidate.ref, HOM] = ApprovalRecord(Approval(self.candidate.ref, HOM, NOW), HOM_APPROVER)
        self.dev.policy[HOM] = PromotionPolicy(HOM, False, (GO, PY), HOM.minimum_soak)
        code, report, _ = self.run_hom()
        self.assertEqual((code, report['decision'], self.composed(), self.hom.calls), (1, 'REFUSED', [DEV], []))

    def test_the_gates_of_hom_failed_decline_and_not_concluded_do_not_conclude(self):
        for checks, code, decision, kind, text in (
                (FAILED_CHECKS, 1, 'REFUSED', 'REFUSED', 'the gates of the destination did not pass'),
                (NOT_CONCLUDED_CHECKS, 3, None, 'GATES', 'the gates of the destination did not conclude')):
            with self.subTest(code=code):
                self.dev, self.hom = side(DEV, self.candidate, APPROVER), side(HOM)
                found, report, _ = self.run_hom(destination=self.destination(checks=checks))
                self.assertEqual((found, report['decision'], report['error']['kind']), (code, decision, kind))
                self.assertEqual(self.refusals(report), [('TRUST', 'not evaluated'), ('SCAN', 'not evaluated'),
                                                         ('DESTINATION', text)])
                self.assertIs(report['destination_gates']['passed'], False if code == 1 else None)
                self.assertNotIn('ArtifactVerifier.verify', self.dev.names())
                self.assert_nothing_written()

    def test_a_destination_that_is_refused_or_is_not_the_one_of_a_write_ends_before_any_read_of_hom(self):
        fixed = replace(self.configuration, clock='fixed', fixed_now=NOW)
        prefixed = replace(self.configuration, records=replace(self.configuration.records, base_prefix='runs/x/'))
        other_policies = POLICIES[:-1] + (PolicyDigest(POLICIES[-1].path, 'f' * 64),)
        cases = {
            'configuration': (refusing(configuration_error('schema_version = 9\n')), 'CONFIGURATION', 'schema_version'),
            'preflight': (refusing(preflight_refused()), 'PREFLIGHT', ''),
            'fixed clock': (self.destination(configuration=fixed), 'CONFIGURATION',
                            "clock 'system' and base_prefix ''"),
            'base prefix': (self.destination(configuration=prefixed), 'CONFIGURATION',
                            "clock 'system' and base_prefix ''"),
            'other policies': (self.destination(policies=other_policies), 'CONFIGURATION',
                               'the origin and the destination do not read the same configuration and policies'),
            'other configuration': (self.destination(config_sha256='0' * 64), 'CONFIGURATION',
                                    'the origin and the destination do not read the same configuration and policies'),
        }
        for name, (destination, kind, text) in cases.items():
            with self.subTest(case=name):
                self.dev, self.hom = side(DEV, self.candidate, APPROVER), side(HOM)
                code, report, _ = self.run_hom(destination=destination)
                self.assertEqual((code, report['error']['kind'], report['decision']), (2, kind, None))
                self.assertIn(text, report['error']['detail'])
                self.assertEqual((self.composed(), self.hom.calls), ([DEV, HOM], []))
                self.assertNotIn('ArtifactVerifier.verify', self.dev.names())
                self.assert_nothing_written()

    def test_an_origin_that_is_refused_or_is_not_canonical_ends_before_any_record_is_read(self):
        fixed = replace(DEV_CONFIGURATION, clock='fixed', fixed_now=NOW)
        prefixed = replace(DEV_CONFIGURATION, records=replace(DEV_CONFIGURATION.records, base_prefix='runs/x/'))
        cases = {'configuration': (refusing(configuration_error('schema_version = 9\n')), 'CONFIGURATION'),
                 'preflight': (refusing(preflight_refused()), 'PREFLIGHT'),
                 'fixed clock': (stand_in(self.dev.ports, configuration=fixed), 'CONFIGURATION'),
                 'base prefix': (stand_in(self.dev.ports, configuration=prefixed), 'CONFIGURATION')}
        for name, (origin, kind) in cases.items():
            with self.subTest(case=name):
                code, report, _ = self.run_hom(origin=origin)
                self.assertEqual((code, report['error']['kind'], report['decision']), (2, kind, None))
                self.assertEqual(self.composed(), [DEV])
                self.assertEqual(calls_of(self.dev, 'ReleaseRecords.'), [])
                self.assert_nothing_written()

    def test_the_real_composition_does_not_compose_hom_yet_so_no_approval_of_hom_is_written_today(self):
        # The stop of #233, part B: compose() has no registry backend for HOM (CL-13 §1.3), by code and not
        # by configuration, and refuses before any session. Everything of the origin passed; the command ends
        # with 2 where the destination would be composed. When HOM gains its composition this test changes.
        from distroless_factory import composition
        from tests.unit.test_composition import EcrAws, HOM_ANSWER, HOM_POLICY, HOM_TEXT, Workspace
        workspace = Workspace(self, HOM_TEXT)
        aws = EcrAws(HOM_ANSWER, policy=HOM_POLICY)
        code, report, _ = self.run_hom(destination=lambda invocation: composition.compose(invocation, aws=aws),
                                       config=str(workspace.config))
        self.assertEqual((code, report['error']['kind'], report['decision']), (2, 'CONFIGURATION', None))
        self.assertIn('AWS mode cannot be composed yet: no backend for registry (CL-13)', report['error']['detail'])
        self.assertEqual((aws.calls, aws.transports), ([], []))
        self.assertEqual((self.composed(), self.hom.calls), ([DEV, HOM], []))
        self.assertEqual(report['plan']['reasons'], ['APPROVAL_MISSING'])
        self.assertEqual(report['origin']['approval']['approver'], APPROVER)
        self.assertNotIn('ArtifactVerifier.verify', self.dev.names())
        self.assert_nothing_written()

    def test_a_concurrent_writer_or_a_read_back_that_does_not_match_is_not_concluded_never_approved(self):
        class Conflict(PortError):
            pass

        self.hom.fail('ReleaseRecords.create_approval', Conflict('another approval of this release exists'))
        code, report, _ = self.run_hom()
        self.assertEqual((code, report['decision'], report['outcome']), (3, None, 'NOT_CONCLUDED'))
        self.assertEqual(self.hom.records, {})
        written = Approval(self.candidate.ref, HOM, NOW.replace(hour=11, minute=59))
        cases = {'absent': None, 'another approver': ApprovalRecord(written, APPROVER),
                 'another instant': ApprovalRecord(Approval(self.candidate.ref, HOM, NOW), HOM_APPROVER)}
        for name, answer in cases.items():
            with self.subTest(case=name):
                self.dev, self.hom = side(DEV, self.candidate, APPROVER), side(HOM)

                class ReadBack(BoundRecords):
                    def approval_record(self, ref, environment):
                        found = super().approval_record(ref, environment)
                        return found if found is None else answer

                self.hom.ports = replace(self.hom.ports, releases=ReadBack(self.hom, HOM))
                code, report, _ = self.run_hom()
                self.assertEqual((code, report['decision'], report['error']['kind']), (3, None, 'READ_BACK'))
                self.assertEqual(report['write'], {'outcome': 'CREATED', 'detail': None, 'read_back': None})

    def test_records_that_serve_another_environment_refuse_the_read_and_the_write(self):
        # What the tests above rely on, shown once: a command that read or wrote the approval of HOM through
        # the records of DEV, or the reverse, would stop here and not pass on a shared fake.
        code, report, _ = self.run_hom(destination=stand_in(self.dev.ports, configuration=self.configuration,
                                                            preflight=self.match))
        self.assertEqual((code, report['outcome']), (3, 'NOT_CONCLUDED'))
        self.assertIn('this adapter serves DEV, not HOM', report['error']['detail'])
        self.assert_nothing_written()


class HomOverTheRecordsAdapterTests(HomCase):
    """The same command over ``S3ReleaseRecords`` and the S3 model, one bucket per environment.

    What is real here: the adapter, its keys and its create-once over the model of S3. The classes above
    use records bound by hand; this one shows the binding they imitate. Still no AWS and no HOM.
    """

    RELEASE_KEY, DEV_APPROVAL_KEY = 'v2/DEV/releases/100-10/r100-a1.json', 'v2/DEV/approvals/100-10/r100-a1.json'
    HOM_APPROVAL_KEY = 'v2/HOM/approvals/100-10/r100-a1.json'

    def setUp(self):
        super().setUp()
        from distroless_factory.adapters.s3_releases import S3ReleaseRecords
        from tests.reference_s3.model import FakeBucket
        from tests.unit.adapters.model_transport import ModelTransport
        self.buckets = {environment: FakeBucket(page_size=1) for environment in (DEV, HOM)}
        adapters = {environment: S3ReleaseRecords(ModelTransport(bucket), environment)
                    for environment, bucket in self.buckets.items()}
        self.dev, self.hom = World(), World()
        self.dev.ports = replace(self.dev.ports, releases=adapters[DEV])
        self.hom.ports = replace(self.hom.ports, releases=adapters[HOM])
        self.assertEqual(adapters[DEV].create_release(self.candidate, dict(PROVENANCE)), CreateOutcome.CREATED)
        self.assertEqual(adapters[DEV].create_approval(Approval(self.candidate.ref, DEV, DEV_APPROVED_AT), APPROVER),
                         CreateOutcome.CREATED)
        self.before = self.stored(DEV)
        self.assertEqual(sorted(self.before), [self.DEV_APPROVAL_KEY, self.RELEASE_KEY])

    def stored(self, environment):
        """{key: the bytes of every version} of the bucket of ``environment``: what was preserved."""
        return {key: [version.body for version in versions]
                for key, versions in self.buckets[environment].versions.items()}

    def test_the_approval_lands_once_in_the_key_of_hom_and_the_bucket_of_dev_gains_nothing(self):
        from distroless_factory.adapters.release_codec import encode_approval
        code, report, _ = self.run_hom()
        self.assertEqual((code, report['decision'], report['write']['outcome']), (0, 'APPROVED', 'CREATED'))
        expected = encode_approval(Approval(self.candidate.ref, HOM, NOW.replace(hour=11, minute=59)), HOM_APPROVER)
        self.assertEqual(self.stored(HOM), {self.HOM_APPROVAL_KEY: [expected]})
        self.assertEqual(self.buckets[HOM].get_object(self.HOM_APPROVAL_KEY).body, expected)
        self.assertEqual(self.stored(DEV), self.before)
        # The report names the bytes of the original record: the SHA-256 is of what DEV stores.
        self.assertEqual(report['release']['release_sha256'],
                         hashlib.sha256(self.buckets[DEV].get_object(self.RELEASE_KEY).body).hexdigest())
        self.assertEqual(report['origin']['approval']['approver'], APPROVER)
        # A second run finds the approval of HOM: no second version, in either bucket.
        code, report, _ = self.run_hom()
        self.assertEqual((code, report['decision']), (0, 'ALREADY_APPROVED'))
        self.assertEqual((self.stored(HOM), self.stored(DEV)), ({self.HOM_APPROVAL_KEY: [expected]}, self.before))

    def test_a_refusal_leaves_both_buckets_as_they_were(self):
        self.dev.policy[HOM] = PromotionPolicy(HOM, False, (GO, PY), HOM.minimum_soak)
        code, report, _ = self.run_hom()
        self.assertEqual((code, report['decision'], self.composed()), (1, 'REFUSED', [DEV]))
        self.assertEqual((self.stored(HOM), self.stored(DEV)), ({}, self.before))

    def test_a_record_of_dev_with_a_second_version_is_not_the_original_and_nothing_is_approved(self):
        # Something wrote over the record of DEV without the create-once condition. The listing, the same
        # one of the plan, asks for exactly one version under each key: the read does not conclude.
        self.buckets[DEV].put_object(self.RELEASE_KEY, self.before[self.RELEASE_KEY][0])
        code, report, _ = self.run_hom()
        self.assertEqual((code, report['outcome'], report['decision'], report['release']),
                         (3, 'NOT_CONCLUDED', None, None))
        self.assertIn('RecordIntegrityError', report['error']['detail'])
        self.assertIn('one non-null object version', report['error']['detail'])
        self.assertEqual((self.composed(), self.stored(HOM)), ([DEV], {}))

    def test_an_approval_of_hom_with_other_bytes_already_there_is_never_overwritten(self):
        from distroless_factory.adapters.release_codec import encode_approval
        other = encode_approval(Approval(self.candidate.ref, HOM, NOW), 'owner-login:1')
        self.buckets[HOM].put_object(self.HOM_APPROVAL_KEY, other, if_none_match=True)
        code, report, _ = self.run_hom()
        self.assertEqual((code, report['decision'], report['write']['read_back']['approver']),
                         (0, 'ALREADY_APPROVED', 'owner-login:1'))
        self.assertEqual(self.stored(HOM), {self.HOM_APPROVAL_KEY: [other]})


class HomInvocationTests(HomCase):
    def test_a_release_that_is_not_in_the_listing_of_dev_or_has_no_record_is_an_invalid_invocation(self):
        code, report, _ = self.run_hom(release_text='r777-a1')
        self.assertEqual((code, report['error']['kind']), (2, 'RELEASE'))
        self.assertIn('no Release is registered', report['error']['detail'])
        self.assertEqual(calls_of(self.dev, 'ReleaseRecords.'),
                         [('ReleaseRecords.release_ids', self.candidate.ref.producer)])
        self.assertEqual((self.composed(), self.hom.calls), ([DEV], []))
        # Registered in HOM and not in DEV is still not registered: the record that counts is the one of DEV.
        self.dev, self.hom = side(DEV), side(HOM, self.candidate)
        code, report, _ = self.run_hom()
        self.assertEqual((code, report['error']['kind'], self.hom.calls), (2, 'RELEASE', []))

    def test_a_listing_of_dev_that_does_not_conclude_is_not_concluded(self):
        self.dev.fail('ReleaseRecords.release_ids', Indeterminate('more than one version under the key'))
        code, report, _ = self.run_hom()
        self.assertEqual((code, report['outcome'], report['decision']), (3, 'NOT_CONCLUDED', None))
        self.assertNotIn('ReleaseRecords.release_record', self.dev.names())
        self.assertEqual((self.composed(), self.hom.calls), ([DEV], []))

    def test_a_build_that_is_not_pinned_does_not_approve(self):
        for revision in (None, 'unavailable', 'c' * 39, 'C' * 40):
            with self.subTest(revision=revision), mock.patch.object(cli, 'REVISION', revision):
                code, report, _ = self.run_hom()
                self.assertEqual((code, report['error']['kind'], report['decision']), (2, 'EXECUTOR', None))
                self.assertEqual(self.composed(), [])
                self.assert_nothing_written()

    def test_a_defect_is_exit_70_and_writes_nothing(self):
        self.dev.fail('ArtifactVerifier.verify', RuntimeError('unexpected'))
        with redirect_stderr(io.StringIO()):
            code, report, _ = self.run_hom()
        self.assertEqual((code, report['outcome'], report['error']['kind']), (70, 'DEFECT', 'DEFECT'))
        self.assert_nothing_written()


class HomEvidenceDocumentTests(HomCase):
    """Schema 2 of the evidence: schema 1 plus ``dev_promotion``, read as strictly, and of HOM alone."""

    def assert_not_an_evidence(self, raw, text=''):
        code, report, _ = self.run_hom(raw=raw)
        self.assertEqual((code, report['error']['kind'], report['decision'], report['evidence']),
                         (2, 'EVIDENCE', None, None))
        self.assertIn(text, report['error']['detail'])
        self.assertEqual((self.composed(), self.dev.calls, self.hom.calls), ([], [], []))

    def test_the_document_of_dev_is_not_an_evidence_of_hom_and_the_one_of_hom_is_not_one_of_dev(self):
        self.assert_not_an_evidence(json.dumps(evidence_document(self.candidate)).encode(),
                                    'the evidence has no dev_promotion section')
        # The same in DEV, over a world of DEV of its own: the schema 2 document is refused whole.
        world = world_with(self.candidate)
        path = self.directory / 'dev.json'
        path.write_bytes(json.dumps(hom_document(self.candidate)).encode())
        compose = stand_in(world.ports)
        out = io.StringIO()
        with redirect_stdout(out), redirect_stderr(io.StringIO()):
            code = cli.main(['approve-by-policy', '--config', CONFIG, '--env', 'DEV', '--op-id', str(OP), '--release',
                             'r100-a1', '--approved-at', APPROVED_AT, '--evidence', str(path)], compose=compose,
                            wall_clock=wall_clock())
        report = json.loads(out.getvalue())
        self.assertEqual((code, report['schema_version'], report['error']['kind'], set(report)),
                         (2, 1, 'EVIDENCE', REPORT_KEYS))
        self.assertIn('the keys are not the ones of the evidence', report['error']['detail'])
        self.assertEqual((compose.invocations, world.records, world.writes()), ([], {}, []))

    def test_the_document_and_the_report_of_dev_keep_schema_1_and_their_keys(self):
        self.assertEqual((cli.EVIDENCE_RECORD, cli.EVIDENCE_SCHEMA_VERSION, cli.EVIDENCE_PROMOTION_SCHEMA_VERSION),
                         ('approval-evidence', 1, 2))
        self.assertEqual((cli.POLICY_REPORT_RECORD, cli.POLICY_REPORT_SCHEMA_VERSION,
                          cli.POLICY_REPORT_PROMOTION_SCHEMA_VERSION), ('approval-policy-report', 1, 2))
        self.assertEqual(cli._EVIDENCE_KEYS, {'record', 'schema_version', 'release', 'source_sha', 'source_run',
                                              'source_attempt', 'coverage', 'smoke', 'sources'})
        content = json.dumps(evidence_document(self.candidate)).encode()
        evidence, document = cli._approval_evidence(content)
        self.assertEqual((document, evidence.dev_promotion), (evidence_document(self.candidate), None))
        with self.assertRaisesRegex(ValueError, 'not an approval evidence of schema 1'):
            cli._approval_evidence(json.dumps(evidence_document(self.candidate, schema_version=2)).encode())

    def test_the_reader_gives_the_rule_exactly_what_the_document_says(self):
        content = json.dumps(hom_document(self.candidate)).encode()
        evidence, document = cli._approval_evidence(content, True)
        proof = evidence.dev_promotion
        self.assertEqual(document, hom_document(self.candidate))
        self.assertEqual((proof.environment, str(proof.release_id), proof.source_sha, str(proof.operation)),
                         (DEV, 'r100-a1', self.candidate.source_sha, 'op-promote-r250-a1'))
        self.assertEqual((proof.run, proof.attempt, proof.conclusion, proof.exit_code, proof.complete, proof.coherent,
                          proof.approval_binds_release), ('260', '1', 'success', 0, True, True, True))
        self.assertEqual([(str(unit.unit), unit.outcome, unit.effects) for unit in proof.units],
                         [('go1-26', 'PROMOTED', 'CONFIRMED')])
        self.assertEqual([(item.member, item.candidate, item.stable, item.hold) for item in proof.units[0].members],
                         [(image.artifact, image.digest, image.digest, None) for image in self.candidate.images])

    def test_a_section_of_another_shape_is_refused_before_any_composition(self):
        good = hom_document(self.candidate)

        def changed(change):
            document = json.loads(json.dumps(good))
            change(document)
            return json.dumps(document).encode()

        def section(**changes):
            return changed(lambda d: d['dev_promotion'].update(changes))

        def reading(**changes):
            return changed(lambda d: d['dev_promotion']['reading'].update(changes))

        def unit(**changes):
            return changed(lambda d: d['dev_promotion']['units'][0].update(changes))

        def member(**changes):
            return changed(lambda d: d['dev_promotion']['units'][0]['members']['go1-26'].update(changes))

        raw = json.dumps(good).encode()
        cases = {
            'schema 1 with the section': changed(lambda d: d.update(schema_version=1)),
            'schema 3': changed(lambda d: d.update(schema_version=3)),
            'schema as text': changed(lambda d: d.update(schema_version='2')),
            'a key more': changed(lambda d: d.update(approved=True)),
            'the section null': changed(lambda d: d.update(dev_promotion=None)),
            'the section a list': changed(lambda d: d.update(dev_promotion=[])),
            'a section key missing': changed(lambda d: d['dev_promotion'].pop('approval_binds_release')),
            'a section key more': section(approved=True),
            'a section key twice': raw.replace(b'"operation":', b'"operation": "op-promote-r1-a1", "operation":', 1),
            'environment unknown': section(environment='PROD'),
            'environment not text': section(environment=1),
            'release id': section(release='latest'),
            'operation id': section(operation='promote'),
            'source not text': section(source_sha=None),
            'approval as text': section(approval_binds_release='true'),
            'approval as number': section(approval_binds_release=1),
            'reading a list': section(reading=[]),
            'a reading key missing': changed(lambda d: d['dev_promotion']['reading'].pop('coherent')),
            'a reading key more': reading(note='x'),
            'run not a number': reading(run='r260'),
            'run zero': reading(run='0'),
            'run as integer': reading(run=260),
            'attempt not a number': reading(attempt='first'),
            'conclusion null': reading(conclusion=None),
            'exit as text': reading(exit_code='0'),
            'exit as boolean': reading(exit_code=False),
            'exit as float': reading(exit_code=0.0),
            'complete as text': reading(complete='true'),
            'complete null': reading(complete=None),
            'coherent as number': reading(coherent=1),
            'units an object': section(units={}),
            'a unit that is text': section(units=['go1-26']),
            'a unit key more': unit(note='x'),
            'a unit key missing': changed(lambda d: d['dev_promotion']['units'][0].pop('effects')),
            'a unit that is not one': unit(unit='go1-28'),
            'outcome null': unit(outcome=None),
            'effects null': unit(effects=None),
            'members a list': unit(members=[]),
            'a member that is text': unit(members={'go1-26': 'sha256:x'}),
            'a member key more': member(note='x'),
            'a member key missing': changed(lambda d: d['dev_promotion']['units'][0]['members']['go1-26'].pop('hold')),
            'candidate null': member(candidate=None),
            'stable a number': member(stable=1),
            'hold an object': member(hold={'cause': 'INCOMPLETE_OPERATION'}),
            'NaN in the sources': raw.replace(b'"build_run": "100"', b'"build_run": NaN', 1),
            'Infinity in the section': raw.replace(b'"exit_code": 0', b'"exit_code": -Infinity', 1),
            'a float out of range in the sources': raw.replace(b'"build_run": "100"', b'"build_run": 1e999', 1),
            'too large': raw + b' ' * 262_144,
            'not json': b'{',
            'a list': b'[]',
        }
        for name, content in cases.items():
            with self.subTest(case=name):
                self.dev, self.hom = side(DEV, self.candidate, APPROVER), side(HOM)
                self.assertNotEqual(content, raw)
                self.assert_not_an_evidence(content)

    def test_a_number_json_cannot_write_is_refused_in_hom_before_the_write_not_after_it(self):
        # The report copies sections of the document. In schema 2 such a number never reaches the write.
        raw = json.dumps(hom_document(self.candidate)).encode().replace(b'"build_run": "100"', b'"build_run": NaN', 1)
        self.assert_not_an_evidence(raw, 'Out of range float values are not JSON compliant')
        self.assert_nothing_written()


if __name__ == '__main__':
    unittest.main()
