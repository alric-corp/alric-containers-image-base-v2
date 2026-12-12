"""R1, offline parity, approval scenarios traced by ID: LC-03, LC-17, LC-19 and LC-50 (#53, admission #53/7490647913).

Each test calls the production code (``approve-by-policy`` through ``cli.main``, ``plan_promotion`` and
``execute_promotion``) over the in-memory worlds of the existing approval tests, and asserts the effect:
what is written or refused, how many creations, and which result. The name with the ID proves nothing by
itself, so every test also carries the negative counter-proof of its predicate. No AWS, no network.

Readings declared here, as the admission asks:

- LC-17 and D51 (#36/7035187448): no soak is mandatory. The soak exercised below is the optional one a
  promotion policy configures (2 h here), and a control proves that a policy with no soak waits for nothing.
- LC-50: "leg" (perna) is read as the unit of the release. The Owner confirms this reading (#53/7489794701).
  The catalog is derived from ``canonical_units()``, and no count of units is fixed.
"""
from datetime import timedelta
import unittest
from unittest import mock

from distroless_factory.catalog.units import canonical_units
from distroless_factory.lifecycle.approval_policy import NOT_EVALUATED
from distroless_factory.lifecycle.identity import UnitId
from distroless_factory.lifecycle.model import (
    ArtifactState, Eligibility, Hold, HoldCause, PromotionPolicy,
)
from distroless_factory.lifecycle.ports import Indeterminate
from distroless_factory.lifecycle.usecases import PlanStatus, execute_promotion, plan_promotion
from tests.unit import test_cli_approval_policy as approval
from tests.unit.lifecycle.usecase_fakes import DEV, GO, OP, PY, context, digest, release


class ParityCase(approval.Case):
    def judged(self, report):
        """The refusals that judged something: the gates the policy did not evaluate are left out."""
        return [(gate, detail) for gate, detail in self.refusals(report) if detail != NOT_EVALUATED]

    def world_of(self, candidate, soak=None):
        world = approval.world_with(candidate)
        if soak is not None:
            world.policy[DEV] = PromotionPolicy(DEV, True, (GO, PY), soak)
        return world


class LC03UnapprovedOrIncompleteConsumerResultsTests(ParityCase):
    def test_lc_03_unapproved_or_incomplete_consumer_results_never_authorize(self):
        other = digest(424242)

        def smoke(change):
            def apply(document):
                change(document['smoke'])
            return apply

        cases = {
            'summary FAILED': (smoke(lambda items: items[0].update(result='FAILED')),
                               'go1-26: the summary is FAILED'),
            'platform FAILED': (smoke(lambda items: items[0]['platforms'].update({'linux/arm64': 'FAILED'})),
                                'go1-26: linux/arm64 is FAILED'),
            'platform missing': (smoke(lambda items: items[0]['platforms'].pop('linux/arm64')),
                                 "go1-26: the platforms are ['linux/amd64'], not ['linux/amd64', 'linux/arm64']"),
            'summary absent': (smoke(lambda items: items.clear()),
                               'go1-26: 0 summary(ies), exactly one is needed'),
            'summary twice': (smoke(lambda items: items.append(dict(items[0]))),
                              'go1-26: 2 summary(ies), exactly one is needed'),
            'summary of another release': (smoke(lambda items: items[0].update(release='r99-a1')),
                                           'go1-26: the summary is of release r99-a1'),
            'digest not of the record': (smoke(lambda items: items[0]['digests'].update({'go1-26': other})),
                                         'go1-26: the digests consumed are not the ones of the record'),
        }
        for name, (damage, text) in cases.items():
            with self.subTest(case=name):
                world = approval.world_with(self.candidate)
                document = approval.evidence_document(self.candidate)
                damage(document)
                code, report, _ = self.run_cli(document, world=world)
                self.assertEqual((code, report['decision'], report['outcome']), (1, 'REFUSED', 'DECLINED'))
                self.assertEqual({gate for gate, _ in self.judged(report)}, {'CONSUMER_SMOKE'})
                self.assertIn(('CONSUMER_SMOKE', text), self.refusals(report))
                # The verifier is never asked, and nothing is written: no approval, no state, no tag.
                self.assertNotIn('ArtifactVerifier.verify', world.names())
                self.assertIsNone(report['verifier'])
                self.assertIsNone(report['write'])
                self.assert_nothing_written(world)

        # Counter-proof: the same release with complete, PASSED evidence is approved, with one record.
        world = approval.world_with(self.candidate)
        code, report, _ = self.run_cli(world=world)
        self.assertEqual((code, report['decision'], report['refusals']), (0, 'APPROVED', []))
        self.assertEqual(len(self.creations(world)), 1)
        self.assertIn('ArtifactVerifier.verify', world.names())


class LC17PersistedIdentityResumesWithoutRebuildTests(ParityCase):
    SOAK = timedelta(hours=2)

    def approved_world(self, soak):
        world = self.world_of(self.candidate, soak)
        code, report, _ = self.run_cli(world=world)
        self.assertEqual((code, report['decision']), (0, 'APPROVED'))
        return world

    def test_lc_17_persisted_identity_resumes_after_the_soak_without_rebuild(self):
        world = self.approved_world(self.SOAK)
        ref = self.candidate.ref
        approved_at = world.records[ref, DEV].approval.approved_at
        ready_at = approved_at + self.SOAK
        persisted = dict(world.releases)

        # Inside the soak the release is admitted and WAITING, and nothing is selected to run.
        for now in (world.now, ready_at - timedelta(seconds=1)):
            world.now = now
            plan = plan_promotion(world.ports, DEV, OP)
            self.assertEqual((plan.status, plan.release), (PlanStatus.NOTHING_TO_DO, None))
            self.assertEqual([(item.release, item.status, item.ready_at) for item in plan.decisions],
                             [(ref, Eligibility.WAITING, ready_at)])

        # At the end of the soak the plan picks the very identity that was persisted, with the same digests.
        world.now = ready_at
        plan = plan_promotion(world.ports, DEV, OP)
        self.assertEqual(plan.status, PlanStatus.EXECUTABLE)
        self.assertEqual([(item.release, item.status) for item in plan.decisions], [(ref, Eligibility.ELIGIBLE)])
        self.assertEqual(plan.release.ref, ref)
        self.assertEqual({image.artifact: image.digest for image in plan.release.images},
                         {image.artifact: image.digest for image in self.candidate.images})

        # Executing it writes the stable tags of those digests and builds, copies and creates nothing.
        report = execute_promotion(world.ports, plan, context(op_id=OP))
        self.assertEqual(report.promoted, (GO,))
        self.assertEqual({name: world.stable[DEV, name] for name in GO.unit.members},
                         {image.artifact: image.digest for image in self.candidate.images})
        self.assertEqual(world.releases, persisted)
        self.assertNotIn('ImageRegistry.copy_image', world.names())
        self.assertEqual(len(self.creations(world)), 1)   # the approval of the first step, and no other record

        # The approval command repeated after the soak finds the persisted approval and writes nothing.
        before = len(world.calls)
        code, again, _ = self.run_cli(world=world)
        self.assertEqual((code, again['decision']), (0, 'ALREADY_APPROVED'))
        later = [call[0] for call in world.calls[before:]]
        self.assertNotIn('ReleaseRecords.create_approval', later)
        self.assertNotIn('ArtifactVerifier.verify', later)
        self.assertEqual(len(self.creations(world)), 1)

    def test_lc_17_a_policy_with_no_soak_waits_for_nothing_because_no_soak_is_mandatory(self):
        # D51 counter-proof: the same flow with the soak of the policy at zero is eligible at once.
        world = self.approved_world(timedelta(0))
        plan = plan_promotion(world.ports, DEV, OP)
        self.assertEqual(plan.status, PlanStatus.EXECUTABLE)
        self.assertEqual([item.status for item in plan.decisions], [Eligibility.ELIGIBLE])
        self.assertEqual(plan.release.ref, self.candidate.ref)


class LC19FailedApprovalPersistenceTests(ParityCase):
    def test_lc_19_failed_approval_persistence_is_reported_and_retried_by_exact_identity(self):
        ref = self.candidate.ref

        # Failure before the effect: reported as not concluded, nothing persisted, the retry approves once.
        world = approval.world_with(self.candidate)
        world.fail('ReleaseRecords.create_approval', Indeterminate('the write did not conclude'))
        code, report, _ = self.run_cli(world=world)
        self.assertEqual((code, report['decision'], report['outcome']), (3, None, 'NOT_CONCLUDED'))
        self.assertEqual(report['error']['kind'], 'NOT_CONCLUDED')
        self.assertIn('Indeterminate: the write did not conclude', report['error']['detail'])
        self.assertEqual(world.records, {})
        self.assertEqual(world.approvals, {})
        code, report, _ = self.run_cli(world=world)
        self.assertEqual((code, report['decision'], report['error']), (0, 'APPROVED', None))
        created = self.creations(world)
        self.assertEqual(len(created), 2)
        # The retry asks for the exact identity of the first attempt: same release, environment, instant, approver.
        self.assertEqual(created[0][1:], created[1][1:])
        self.assertEqual(created[1][1].release, ref)
        self.assertEqual(list(world.records), [(ref, DEV)])
        self.assertEqual(world.records[ref, DEV].approver, approval.APPROVER)

        # Failure after the effect (the answer was lost): reported, and the retry finds the record, no second one.
        world = approval.world_with(self.candidate)
        world.fail('ReleaseRecords.create_approval', Indeterminate('the answer was lost'), after=True)
        code, report, _ = self.run_cli(world=world)
        self.assertEqual((code, report['decision'], report['outcome']), (3, None, 'NOT_CONCLUDED'))
        self.assertIn('Indeterminate: the answer was lost', report['error']['detail'])
        self.assertEqual(list(world.records), [(ref, DEV)])
        stored = world.records[ref, DEV]
        before = len(world.calls)
        code, report, _ = self.run_cli(world=world)
        self.assertEqual((code, report['decision'], report['error']), (0, 'ALREADY_APPROVED', None))
        self.assertEqual(report['write']['read_back'],
                         {'approver': approval.APPROVER, 'approved_at': approval.READ_BACK_AT})
        later = [call[0] for call in world.calls[before:]]
        self.assertNotIn('ReleaseRecords.create_approval', later)
        self.assertNotIn('ArtifactVerifier.verify', later)
        self.assertEqual(len(self.creations(world)), 1)
        self.assertEqual(world.records[ref, DEV], stored)

        # Counter-proof: with no failure the first run approves with exactly one creation.
        world = approval.world_with(self.candidate)
        code, report, _ = self.run_cli(world=world)
        self.assertEqual((code, report['decision']), (0, 'APPROVED'))
        self.assertEqual(len(self.creations(world)), 1)


class LC50PublicationIsolatedButApprovalNeedsEveryUnitTests(ParityCase):
    def setUp(self):
        super().setUp()
        catalog = {UnitId.of(unit) for unit in canonical_units()}
        self.assertLessEqual({GO, PY}, catalog)   # the units of the scenario come from the catalog
        self.candidate = release(units=(GO, PY))
        provenance = {key: value for key, value in approval.PROVENANCE.items() if key != 'signature'}
        provenance['signatures'] = {'go1-26': 'sig-go', 'python3-14': None}
        patcher = mock.patch.dict(approval.PROVENANCE, provenance, clear=True)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_lc_50_publication_is_isolated_per_unit_but_dev_approval_needs_every_unit(self):
        ref = self.candidate.ref

        # Smoke of the first unit only: the whole release is refused, naming the second, and nothing is written.
        world = approval.world_with(self.candidate)
        document = approval.evidence_document(self.candidate)
        document['smoke'] = [item for item in document['smoke'] if item['unit'] == str(GO)]
        code, report, _ = self.run_cli(document, world=world)
        self.assertEqual((code, report['decision']), (1, 'REFUSED'))
        self.assertEqual(self.judged(report),
                         [('CONSUMER_SMOKE', 'python3-14: 0 summary(ies), exactly one is needed')])
        self.assertNotIn('ArtifactVerifier.verify', world.names())
        self.assert_nothing_written(world)

        # Counter-proof: the smoke of both units approves the release as a whole, with one record.
        world = approval.world_with(self.candidate)
        code, report, _ = self.run_cli(world=world)
        self.assertEqual((code, report['decision'], report['release']['units']),
                         (0, 'APPROVED', ['go1-26', 'python3-14']))
        self.assertEqual(len(self.creations(world)), 1)
        self.assertEqual(list(world.records), [(ref, DEV)])

        # Publication is per unit: a unit held locally does not stop the other from being promoted.
        world.states[DEV, 'python3-14'] = ArtifactState(
            DEV, 'python3-14', hold=Hold(HoldCause.POST_RECOVERY, 'Operator pause.'))
        plan = plan_promotion(world.ports, DEV, OP)
        self.assertEqual(plan.status, PlanStatus.EXECUTABLE)
        self.assertEqual({unit: item.status for unit, item in plan.units},
                         {GO: Eligibility.ELIGIBLE, PY: Eligibility.BLOCKED})
        report = execute_promotion(world.ports, plan, context(op_id=OP))
        self.assertEqual(report.promoted, (GO,))
        self.assertEqual({name: world.stable[DEV, name] for name in GO.unit.members},
                         {image.artifact: image.digest for image in self.candidate.images
                          if image.artifact in GO.unit.members})
        self.assertFalse(any(key[1] in PY.unit.members for key in world.stable))
        self.assertEqual(world.state('python3-14').hold.cause, HoldCause.POST_RECOVERY)
        self.assertEqual(len(self.creations(world)), 1)


if __name__ == '__main__':
    unittest.main()
