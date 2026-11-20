"""``distroless-factory approve-by-policy`` over the lifecycle fakes (D20, D51; #219).

The command writes one thing, the approval record, and only after the plan, the destination gates,
the verifier and the evidence document all agree for the exact release. Every negative below asserts
the reason that decided it and that no approval was written. No network, no AWS, no file but the
evidence document in a temporary directory.
"""
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import replace
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from distroless_factory import cli
from distroless_factory.adapters.release_codec import ApprovalRecord, ReleaseRecord
from distroless_factory.lifecycle.model import (
    Approval, Environment, Gate, GateResult, GateStatus, Hold, HoldCause, PromotionPolicy,
)
from distroless_factory.lifecycle.ports import CreateOutcome, Indeterminate, PortError
from tests.unit.composition_fakes import (
    DEV_CONFIGURATION, FAILED_CHECKS, NOT_CONCLUDED_CHECKS, configuration_error, preflight_refused, refusing, stand_in,
    wall_clock,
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
    """The approval by policy never writes for HOM, by the parser, by the rule and by the record."""

    def test_the_command_does_not_accept_hom(self):
        compose = stand_in(self.world.ports)
        err = io.StringIO()
        with redirect_stderr(err), redirect_stdout(io.StringIO()), self.assertRaises(SystemExit) as stopped:
            cli.main(['approve-by-policy', '--config', CONFIG, '--env', 'HOM', '--op-id', str(OP), '--release',
                      'r100-a1', '--approved-at', APPROVED_AT, '--evidence', 'unused.json'], compose=compose)
        self.assertEqual(stopped.exception.code, 2)
        self.assertIn("invalid choice: 'HOM'", err.getvalue())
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

    def test_the_owner_form_of_approve_is_unchanged_and_still_dev_only(self):
        parser = cli.parser()
        approve = parser.writers['approve']
        self.assertEqual(next(a for a in approve._actions if a.dest == 'env').choices, ('DEV',))
        self.assertIn('--approver', approve.format_help())
        self.assertNotIn('--approver', parser.writers['approve-by-policy'].format_help())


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


if __name__ == '__main__':
    unittest.main()
