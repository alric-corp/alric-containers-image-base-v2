"""Lifecycle records: invariants of releases, policy, state, operations and outcomes."""
from dataclasses import FrozenInstanceError
from datetime import datetime, timedelta, timezone
import unittest

from distroless_factory.catalog.model import SelectionError
from distroless_factory.catalog.units import catalog_artifacts
from distroless_factory.lifecycle.identity import (
    BuildTag, OperationId, ProducerIdentity, ProducerOrderUndefined, ReleaseId, ReleaseRef, UnitId,
)
from distroless_factory.lifecycle.model import (
    FAILABLE_PHASES, MAXIMUM_SOAK, Approval, ArtifactState, BlockReason, DerivedEvidence,
    Eligibility, EligibilityDecision, Environment, EvidenceKind, Gate, GateResult, GateStatus,
    Hold, HoldCause, ImageCandidate, Operation, OperationPhase, PromotionPolicy, Release,
    StableObservation, TerminalReceipt, TerminalStatus, UnitObservation, V1PromotionReceipt,
    Watermark,
)

V1 = ProducerIdentity('alric-corp/alric-containers-image-base', 1360616627, 178685987)
V2 = ProducerIdentity('alric-corp/alric-containers-image-base-v2', 2000000001, 178685987)
REF = ReleaseRef(V1, ReleaseId.parse('r100-a1'))
NEWER = ReleaseRef(V1, ReleaseId.parse('r101-a1'))
TAG = BuildTag.parse('181026-0809-r100-a1')
NOW = datetime(2026, 10, 19, 12, 0, tzinfo=timezone.utc)
GO, PYTHON = UnitId('go1-26'), UnitId('python3-14')
PROMOTE, RECOVER = OperationId.parse('op-promote-r200-a1'), OperationId.parse('op-recover-r201-a1')


def digest(number):
    return f'sha256:{number:064x}'


def image(artifact, number, tag=TAG):
    return ImageCandidate(artifact, digest(number), tag)


def go_release(ref=REF):
    return Release(ref, 'a' * 40, (image('go1-26', 1), image('go1-26-dev', 2)))


def receipt(**changes):
    fields = dict(unit=GO, op_id=PROMOTE, environment=Environment.DEV, release=REF,
                  status=TerminalStatus.PROMOTED, completed_at=NOW,
                  digests=(('go1-26', digest(1)), ('go1-26-dev', digest(2))))
    fields.update(changes)
    return TerminalReceipt(**fields)


def failed(**changes):
    return receipt(**dict(dict(status=TerminalStatus.FAILED, digests=(),
                               failed_phase=OperationPhase.REGISTRY_WRITE, detail='put-image failed'),
                          **changes))


class ReleaseTests(unittest.TestCase):
    def test_complete_units_in_canonical_order(self):
        release = go_release()
        self.assertEqual(release.units, (GO,))
        self.assertEqual(release.image('go1-26-dev').digest, digest(2))
        with self.assertRaises(KeyError):
            release.image('python3-14')

    def test_full_catalog_release_has_nine_units(self):
        release = Release(REF, 'b' * 40, tuple(image(name, n) for n, name in enumerate(catalog_artifacts(), 1)))
        self.assertEqual(len(release.units), 12)   # twelve since D11 (#211); the name keeps the ID

    def test_partial_pair_duplicates_and_emptiness_are_refused(self):
        for images in ((image('go1-26', 1),), (image('go1-26', 1), image('go1-26', 1)), ()):
            with self.subTest(images=[i.artifact for i in images]), self.assertRaises(SelectionError):
                Release(REF, 'a' * 40, images)

    def test_images_follow_canonical_order(self):
        with self.assertRaises(ValueError):
            Release(REF, 'a' * 40, (image('go1-26-dev', 2), image('go1-26', 1)))

    def test_every_build_tag_binds_the_release(self):
        other = BuildTag.parse('181026-0809-r101-a1')
        with self.assertRaises(ValueError):
            Release(REF, 'a' * 40, (image('go1-26', 1), image('go1-26-dev', 2, other)))

    def test_source_sha_and_image_fields_are_validated(self):
        for sha in ('a' * 39, 'A' * 40, None):
            with self.subTest(sha=sha), self.assertRaises(ValueError):
                Release(REF, sha, go_release().images)
        for artifact, value in (('ruby3', digest(1)), ('go1-26', 'sha256:xyz'), ('go1-26', None)):
            with self.subTest(artifact=artifact, value=value), self.assertRaises(ValueError):
                ImageCandidate(artifact, value, TAG)


class PolicyAndApprovalTests(unittest.TestCase):
    def test_soak_floor_per_environment_and_ceiling(self):
        # D51 (#233): no environment has a floor above zero. The ceiling is the same for both.
        for environment in Environment:
            for soak in (timedelta(0), timedelta(microseconds=1), timedelta(hours=5, minutes=59),
                         timedelta(hours=6), MAXIMUM_SOAK):
                with self.subTest(environment=environment, accepted=soak):
                    self.assertEqual(PromotionPolicy(environment, True, (GO,), soak).soak, soak)
            for soak in (timedelta(microseconds=-1), timedelta(seconds=-1),
                         MAXIMUM_SOAK + timedelta(microseconds=1), MAXIMUM_SOAK + timedelta(seconds=1), 6, 0, None):
                with self.subTest(environment=environment, refused=soak), self.assertRaises(ValueError):
                    PromotionPolicy(environment, True, (GO,), soak)

    def test_scope_is_distinct_units_in_canonical_order(self):
        for units in ((PYTHON, GO), (GO, GO), ('go1-26',), [GO]):
            with self.subTest(units=units), self.assertRaises(ValueError):
                PromotionPolicy(Environment.DEV, True, units, timedelta(0))
        with self.assertRaises(ValueError):
            PromotionPolicy(Environment.DEV, 1, (GO,), timedelta(0))

    def test_approval_needs_an_aware_moment(self):
        Approval(REF, Environment.HOM, NOW)
        with self.assertRaises(ValueError):
            Approval(REF, Environment.HOM, NOW.replace(tzinfo=None))


class SafetyStateTests(unittest.TestCase):
    def test_hold_names_cause_and_detail(self):
        Hold(HoldCause.WRITE_IN_PROGRESS, 'stable write in progress', REF, PROMOTE)
        Hold(HoldCause.INCOMPLETE_OPERATION, 'incomplete stable operation')
        for cause, detail in (('WRITE_IN_PROGRESS', 'x'), (HoldCause.POST_RECOVERY, ' ')):
            with self.subTest(cause=cause, detail=detail), self.assertRaises(ValueError):
                Hold(cause, detail)

    def test_watermark_only_moves_forward(self):
        mark = Watermark(REF)
        self.assertTrue(mark.admits(REF))
        self.assertTrue(mark.admits(NEWER))
        self.assertFalse(Watermark(NEWER).admits(REF))
        self.assertEqual(mark.advanced_to(NEWER), Watermark(NEWER))
        self.assertEqual(Watermark(NEWER).advanced_to(REF), Watermark(NEWER))

    def test_watermark_never_compares_producers(self):
        other = ReleaseRef(V2, ReleaseId.parse('r999-a1'))
        for call in (lambda: Watermark(REF).admits(other), lambda: Watermark(REF).advanced_to(other)):
            with self.assertRaises(ProducerOrderUndefined):
                call()

    def test_artifact_state_sets_release_and_digest_together(self):
        empty = ArtifactState(Environment.DEV, 'go1-26')
        self.assertFalse(empty.held)
        held = ArtifactState(Environment.DEV, 'go1-26', REF, digest(1), Watermark(REF),
                             Hold(HoldCause.POST_RECOVERY, 'operator reason'))
        self.assertTrue(held.held)
        for current, value in ((REF, None), (None, digest(1))):
            with self.subTest(current=current, digest=value), self.assertRaises(ValueError):
                ArtifactState(Environment.DEV, 'go1-26', current, value)
        with self.assertRaises(ValueError):
            ArtifactState(Environment.DEV, 'ruby3')

    def test_unit_observation_covers_members_in_order(self):
        states = tuple(ArtifactState(Environment.HOM, name) for name in ('go1-26', 'go1-26-dev'))
        stable = tuple(StableObservation(Environment.HOM, name, None) for name in ('go1-26', 'go1-26-dev'))
        self.assertFalse(UnitObservation(GO, Environment.HOM, states, stable).held)
        for bad_states, bad_stable in ((states[::-1], stable), (states[:1], stable), (states, stable[:1]),
                                       (tuple(ArtifactState(Environment.DEV, s.artifact) for s in states), stable)):
            with self.subTest(states=bad_states, stable=bad_stable), self.assertRaises(ValueError):
                UnitObservation(GO, Environment.HOM, bad_states, bad_stable)
        held = (states[0], ArtifactState(Environment.HOM, 'go1-26-dev', hold=Hold(HoldCause.WRITE_IN_PROGRESS, 'x')))
        self.assertTrue(UnitObservation(GO, Environment.HOM, held, stable).held)


class OperationTests(unittest.TestCase):
    def test_recovery_needs_a_reason(self):
        Operation(PROMOTE, Environment.HOM, REF, (GO,))
        Operation(RECOVER, Environment.HOM, REF, (GO,), 'bad image in HOM')
        for reason in ('', '   '):
            with self.subTest(reason=reason), self.assertRaises(ValueError):
                Operation(RECOVER, Environment.HOM, REF, (GO,), reason)

    def test_scope_is_distinct_units_in_canonical_order(self):
        for units in ((), (PYTHON, GO), (GO, GO)):
            with self.subTest(units=units), self.assertRaises(ValueError):
                Operation(PROMOTE, Environment.DEV, REF, units)

    def test_phases_are_ordered_and_never_terminal(self):
        self.assertEqual([phase.name for phase in OperationPhase],
                         ['GATES', 'COPY', 'HOLDS', 'REGISTRY_WRITE', 'READ_BACK', 'RECEIPT', 'EVIDENCE'])
        self.assertEqual(FAILABLE_PHASES, tuple(OperationPhase)[:5])
        self.assertFalse({phase.value for phase in OperationPhase} & {status.value for status in TerminalStatus})


class TerminalReceiptTests(unittest.TestCase):
    def test_only_promoted_and_failed_are_terminal(self):
        self.assertEqual([status.value for status in TerminalStatus], ['PROMOTED', 'FAILED'])
        for value in ('WAITING', 'SKIPPED', 'PASS', 'IN_PROGRESS', 'CURRENT'):
            with self.subTest(value=value), self.assertRaises(ValueError):
                TerminalStatus(value)

    def test_promoted_carries_the_read_back_digest_of_every_member(self):
        self.assertEqual(receipt().evidence, EvidenceKind.COMPLETED)
        for digests in ((('go1-26', digest(1)),), (('go1-26-dev', digest(2)), ('go1-26', digest(1))),
                        (('go1-26', digest(1)), ('go1-26-dev', 'sha256:bad')), ()):
            with self.subTest(digests=digests), self.assertRaises(ValueError):
                receipt(digests=digests)
        for change in (dict(failed_phase=OperationPhase.READ_BACK), dict(detail='x')):
            with self.subTest(change=change), self.assertRaises(ValueError):
                receipt(**change)

    def test_failed_names_a_phase_before_the_receipt_and_a_cause(self):
        self.assertEqual(failed().evidence, EvidenceKind.FAILED)
        for phase in FAILABLE_PHASES:
            failed(failed_phase=phase)
        for change in (dict(failed_phase=OperationPhase.RECEIPT), dict(failed_phase=OperationPhase.EVIDENCE),
                       dict(failed_phase=None), dict(detail=''), dict(digests=(('go1-26', digest(1)),))):
            with self.subTest(change=change), self.assertRaises(ValueError):
                failed(**change)

    def test_completion_moment_is_aware(self):
        with self.assertRaises(ValueError):
            receipt(completed_at=NOW.replace(tzinfo=None))

    def test_derived_evidence_agrees_only_with_its_receipt(self):
        def event(kind, op_id=PROMOTE):
            return DerivedEvidence(kind, GO, op_id, Environment.DEV, REF, NOW)
        promoted, refused = receipt(), failed()
        self.assertTrue(event(EvidenceKind.STARTED).agrees_with(promoted))
        self.assertTrue(event(EvidenceKind.STARTED).agrees_with(refused))
        self.assertTrue(event(EvidenceKind.COMPLETED).agrees_with(promoted))
        self.assertFalse(event(EvidenceKind.COMPLETED).agrees_with(refused))
        self.assertTrue(event(EvidenceKind.FAILED).agrees_with(refused))
        self.assertFalse(event(EvidenceKind.FAILED).agrees_with(promoted))
        self.assertFalse(event(EvidenceKind.COMPLETED, OperationId.parse('op-promote-r200-a2')).agrees_with(promoted))


class HistoricalAndGateTests(unittest.TestCase):
    def test_v1_aggregate_covers_complete_units_in_canonical_order(self):
        V1PromotionReceipt(REF, digest(9), (('go1-26', digest(1)), ('go1-26-dev', digest(2))))
        for digests in ((('go1-26', digest(1)),), (('go1-26-dev', digest(2)), ('go1-26', digest(1))),
                        (('go1-26', digest(1)), 'go1-26-dev')):
            with self.subTest(digests=digests), self.assertRaises(ValueError):
                V1PromotionReceipt(REF, digest(9), digests)

    def test_a_failed_gate_explains_itself(self):
        GateResult(Gate.TRUST, 'go1-26', digest(1), GateStatus.PASSED)
        with self.assertRaises(ValueError):
            GateResult(Gate.SCAN, 'go1-26', digest(1), GateStatus.FAILED)


class EligibilityTests(unittest.TestCase):
    def decision(self, status, reasons=(), ready_at=None):
        return EligibilityDecision(REF, Environment.HOM, status, reasons, ready_at)

    def test_only_blocked_has_reasons_and_only_waiting_has_ready_at(self):
        self.decision(Eligibility.BLOCKED, (BlockReason.UNIT_HELD, BlockReason.WATERMARK_AHEAD))
        self.decision(Eligibility.WAITING, ready_at=NOW)
        for status in (Eligibility.ELIGIBLE, Eligibility.CURRENT, Eligibility.NOT_SELECTED):
            self.decision(status)
            with self.subTest(status=status), self.assertRaises(ValueError):
                self.decision(status, (BlockReason.UNIT_HELD,))
            with self.subTest(status=status), self.assertRaises(ValueError):
                self.decision(status, ready_at=NOW)
        for status, reasons, ready_at in ((Eligibility.BLOCKED, (), None), (Eligibility.WAITING, (), None),
                                          (Eligibility.WAITING, (), NOW.replace(tzinfo=None))):
            with self.subTest(status=status), self.assertRaises(ValueError):
                self.decision(status, reasons, ready_at)

    def test_reasons_are_distinct_and_in_declaration_order(self):
        for reasons in ((BlockReason.WATERMARK_AHEAD, BlockReason.UNIT_HELD),
                        (BlockReason.UNIT_HELD, BlockReason.UNIT_HELD), ('UNIT_HELD',)):
            with self.subTest(reasons=reasons), self.assertRaises(ValueError):
                self.decision(Eligibility.BLOCKED, reasons)


class VocabularyTests(unittest.TestCase):
    def test_values_are_frozen_contract_names(self):
        expected = {
            Environment: ['DEV', 'HOM'],
            HoldCause: ['WRITE_IN_PROGRESS', 'INCOMPLETE_OPERATION', 'POST_RECOVERY'],
            EvidenceKind: ['STARTED', 'COMPLETED', 'FAILED'],
            Gate: ['TRUST', 'SCAN'],
            GateStatus: ['PASSED', 'FAILED'],
            Eligibility: ['ELIGIBLE', 'WAITING', 'CURRENT', 'NOT_SELECTED', 'BLOCKED'],
            BlockReason: ['POLICY_DISABLED', 'PRODUCER_NOT_ACCEPTED', 'PRODUCER_ORDER_UNDEFINED',
                          'NOT_REQUESTED', 'OUTSIDE_POLICY_SCOPE', 'APPROVAL_MISSING', 'QUARANTINED',
                          'UNIT_HELD', 'WATERMARK_AHEAD', 'STABLE_DIVERGED'],
        }
        for vocabulary, values in expected.items():
            with self.subTest(vocabulary=vocabulary.__name__):
                self.assertEqual([member.value for member in vocabulary], values)
                self.assertTrue(all(member.value == member.name for member in vocabulary))
        self.assertEqual(Environment.HOM.minimum_soak, timedelta(0))   # six hours until D51 (#233)
        self.assertEqual(Environment.DEV.minimum_soak, timedelta(0))

    def test_eligibility_never_overlaps_terminal_outcomes(self):
        self.assertFalse({member.value for member in Eligibility} & {member.value for member in TerminalStatus})


class ImmutabilityTests(unittest.TestCase):
    def test_records_are_frozen(self):
        for value, field in ((go_release(), 'images'), (image('go1-26', 1), 'digest'),
                             (Approval(REF, Environment.DEV, NOW), 'approved_at'),
                             (PromotionPolicy(Environment.DEV, True, (GO,), timedelta(0)), 'enabled'),
                             (Hold(HoldCause.WRITE_IN_PROGRESS, 'x'), 'detail'), (Watermark(REF), 'release'),
                             (ArtifactState(Environment.DEV, 'go1-26'), 'hold'),
                             (Operation(PROMOTE, Environment.DEV, REF, (GO,)), 'units'),
                             (receipt(), 'status'), (failed(), 'detail'),
                             (EligibilityDecision(REF, Environment.DEV, Eligibility.ELIGIBLE), 'status')):
            with self.subTest(kind=type(value).__name__), self.assertRaises(FrozenInstanceError):
                setattr(value, field, None)


if __name__ == '__main__':
    unittest.main()
