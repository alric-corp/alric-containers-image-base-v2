"""KI-21 (#145): a resume bound to the holds it may supersede (slice 2 of #135).

Today a resume supersedes every hold of the units it promotes, whoever owns it. The binding is optional
and no entry point passes it: with it, the plan lets the resume supersede a hold only when the caller
named its (unit, operation) and the receipt of that operation, in the history the plan already reads, is
a FAILED one whose record_sha256 is the declared one. Any other hold keeps the UNIT_HELD of always. Under
the lock, a bound resume also compares the holds it supersedes and the receipt history with the plan.

Each counter-proof of the request, (a) to (p), has a line here, with the result it must give. Two forms
of execution are used: the rules, with the holds already verified, and the use cases, with the digests
declared. The doubles of ``usecase_fakes`` model the port contracts only; nothing here proves S3 or ECR.
The digest function is the one of the CLI: the lifecycle layer may not import the codec, so the caller
hands it over.

Without the binding the resume stays the one of today, by the owner's decision of 2026-11-11 on #145, and
so does its risk: it supersedes a hold whoever owns it, and its replan does not see a hold that changed
owner. ``UnboundResumeTests`` records that risk with the real results, so that it does not change unseen.
"""
from dataclasses import replace
import hashlib
import unittest

from distroless_factory.adapters.receipt_codec import encode_receipt
from distroless_factory.lifecycle import rules
from distroless_factory.lifecycle.identity import OperationId, ReleaseId, ReleaseRef
from distroless_factory.lifecycle.model import (
    ArtifactState, BlockReason, Eligibility, Hold, HoldCause, OperationPhase, StableObservation, TerminalReceipt,
    TerminalStatus, UnitObservation,
)
from distroless_factory.lifecycle.ports import Indeterminate
from distroless_factory.lifecycle.usecases import (
    Attempt, EndCause, PlanStatus, UnitOutcome, execute_promotion, plan_promotion,
)
from tests.unit.lifecycle.usecase_fakes import (
    DEV, GO, HOM, NOW, OP, PRODUCER, PY, WRITES, World, context, release,
)

NEW_OP = OperationId.parse('op-promote-r300-a1')
OTHER_OP = OperationId.parse('op-promote-r250-a1')
MEMBER, DEV_MEMBER = GO.unit.members
HELD = (BlockReason.UNIT_HELD,)


def record_sha256(receipt):
    """The record_sha256 of the CLI: the SHA-256 of the canonical bytes of the receipt (CL-09 §9.4)."""
    return hashlib.sha256(encode_receipt(receipt)).hexdigest()


def ref(run):
    return ReleaseRef(PRODUCER, ReleaseId.parse(f'r{run}-a1'))


# --- arrangements: each returns a new world and the release a resume asks for ---------------------------

def failed(units=(GO,)):
    """Release 100 fails on go1-26 under OP: a FAILED receipt and conservative holds on its two members.
    Release 101 is published after it. Any other unit of the release was promoted by OP."""
    world = World()
    world.publish(release(100, units=units))
    world.lost_writes = {DEV_MEMBER}
    execute_promotion(world.ports, plan_promotion(world.ports, DEV, OP), context())
    world.lost_writes.clear()
    return world, world.publish(release(101, units=units))


def interrupted():
    """The read-back of release 100 never concludes: holds of OP and no receipt."""
    world = World()
    world.publish(release(100, units=(GO,)))
    world.fail('ImageRegistry.read_stable', Indeterminate('read-back did not conclude'),
               when=lambda environment, artifact: world.written(artifact), times=3)
    execute_promotion(world.ports, plan_promotion(world.ports, DEV, OP), context())
    return world, world.publish(release(101, units=(GO,)))


def promoted_with_holds():
    """Release 100 is PROMOTED under OP, but its event write did not conclude: the holds stay."""
    world = World()
    world.publish(release(100, units=(GO,)))
    world.fail('TerminalReceipts.record', Indeterminate('the event write did not conclude'))
    execute_promotion(world.ports, plan_promotion(world.ports, DEV, OP), context())
    return world, world.publish(release(101, units=(GO,)))


def hold(world, name, value):
    """Record ``value`` (a Hold or None) as the hold of ``name``, as another writer would."""
    world.states[DEV, name] = replace(world.state(name), hold=value)


def owned(operation=OP, pending=100, cause=HoldCause.INCOMPLETE_OPERATION):
    return Hold(cause, 'Arranged.', None if pending is None else ref(pending), operation)


def everywhere(value):
    """A change of the world: ``value`` becomes the hold of the two members of go1-26."""
    def change(world):
        for name in GO.unit.members:
            hold(world, name, value)
    return change


def held_on_one_member():
    """As ``failed``, but go1-26-dev has no hold: only one member of the unit is held."""
    world, candidate = failed()
    hold(world, DEV_MEMBER, None)
    world.stable[DEV, DEV_MEMBER] = world.state(DEV_MEMBER).digest
    return world, candidate


def two_units():
    """As ``failed``, on a release of two units: python3-14 was promoted by OP and has no hold."""
    return failed((GO, PY))


def other_receipt(world, run=100, unit=GO):
    """A receipt of another operation, for release ``run``, joins the history of ``unit``."""
    world.receipts[DEV, unit, OTHER_OP] = TerminalReceipt(unit, OTHER_OP, DEV, ref(run), TerminalStatus.FAILED, NOW,
                                                          failed_phase=OperationPhase.READ_BACK, detail='Another.')


def rewritten(world):
    """The FAILED receipt of OP is written again with other content, as only a foreign writer could."""
    world.receipts[DEV, GO, OP] = replace(world.receipts[DEV, GO, OP], detail='Another failure text.')


def declared(world, unit=GO, operation=OP):
    """The binding a caller declares for the hold of ``operation`` on ``unit``, from the receipt stored."""
    return unit, operation, record_sha256(world.receipts[DEV, GO, OP])


def resume(world, candidate, superseding, digest=record_sha256):
    return plan_promotion(world.ports, DEV, NEW_OP, requested=candidate.ref, resume=True,
                          superseding=superseding, receipt_digest=digest)


def execute(world, plan):
    """(report, the write calls of the execution)."""
    mark = len(world.calls)
    report = execute_promotion(world.ports, plan, context(op_id=NEW_OP))
    return report, [call[0] for call in world.calls[mark:] if call[0] in WRITES]


def decision(plan, unit=GO):
    return dict(plan.units)[unit]


def stores(world):
    """What the destination holds: the states, the receipts, the stable tags and the events."""
    return dict(world.states), dict(world.receipts), dict(world.stable), dict(world.events)


# --- the counter-proofs of the plan: one line per way a hold is not superseded ---------------------------
# name: (arrangement, a change of the world before the plan or None, the binding from the world, the plan
# status, and the reasons of go1-26 when the plan is not executable for it)
REFUSED = {
    '(g) the operation of the hold is not the one authorized': (
        failed, None, lambda world: ((GO, OTHER_OP, record_sha256(world.receipts[DEV, GO, OP])),)),
    '(h) a hold of V1, with no operation': (
        failed, everywhere(Hold(HoldCause.INCOMPLETE_OPERATION, 'V1.')), lambda world: (declared(world),)),
    '(i) a POST_RECOVERY pause, even of the authorized operation': (
        failed, everywhere(owned(cause=HoldCause.POST_RECOVERY)), lambda world: (declared(world),)),
    '(i) a POST_RECOVERY pause with no operation': (
        failed, everywhere(Hold(HoldCause.POST_RECOVERY, 'Paused after a recovery.')),
        lambda world: (declared(world),)),
    '(j) the authorized operation has a PROMOTED receipt': (
        promoted_with_holds, None, lambda world: (declared(world),)),
    '(k) the receipt has another digest than the declared one': (
        failed, None, lambda world: ((GO, OP, 'f' * 64),)),
    '(k) the receipt was rewritten after its digest was declared': (
        failed, None, lambda world: (declared(world), rewritten(world))[:1]),
    '(l) the authorized operation has no receipt': (
        interrupted, None, lambda world: ((GO, OP, 'a' * 64),)),
    '(m) the operation is authorized for another unit of the release': (
        failed, None, lambda world: (declared(world, unit=PY),)),
    '(n) an empty binding': (failed, None, lambda world: ()),
    '(e) the pending release of the hold is not the release of the authorized operation': (
        failed, everywhere(owned(pending=99)), lambda world: (declared(world),)),
    'the hold of one member is of another operation': (
        failed, lambda world: hold(world, DEV_MEMBER, owned(OTHER_OP)), lambda world: (declared(world),)),
}

# --- the counter-proofs of the replan: the world changes between the plan and the replan -----------------
# name: (arrangement, the change, the difference a bound resume reports, the reasons of the release in its
# replan, whether a resume WITHOUT the binding also ends on it)
# The third and the fourth say what caught the change. UNIT_HELD: the owner rule, recomputed by the replan,
# no longer lets the resume supersede the hold; on a release of two units the release stays eligible by
# the other unit, and the same rule shows as DECISIONS, with go1-26 held. HOLDS and HISTORY: no decision
# changed, and only the comparisons of this slice see it. STABLE_DIVERGED: the comparison of the decisions
# that every execution makes, with or without the binding. The last element is the risk the path without
# the binding keeps: False means that a resume of today concludes over the change, and
# ``UnboundResumeTests`` asserts it.
BLOCKED_REPLAN, DECISIONS = 'The replan under the lock is BLOCKED.', 'A unit decision or its reasons changed.'
HOLDS, HISTORY = 'A hold the resume supersedes changed.', 'The receipt history of the units changed.'
DIVERGED = (BlockReason.STABLE_DIVERGED,)
STALE = {
    '(a) the hold passes to another operation, same pending release': (
        failed, everywhere(owned(OTHER_OP)), BLOCKED_REPLAN, HELD, False),
    '(a) the hold of one member passes to another operation': (
        failed, lambda world: hold(world, DEV_MEMBER, owned(OTHER_OP)), BLOCKED_REPLAN, HELD, False),
    '(a) on a release of two units, the hold of go1-26 passes to another operation': (
        two_units, everywhere(owned(OTHER_OP)), DECISIONS, (), False),
    '(b) the hold is removed, and the stable tag it explained blocks the unit': (
        failed, everywhere(None), BLOCKED_REPLAN, DIVERGED, True),
    '(b) the hold is removed on the member whose stable tag diverged': (
        failed, lambda world: hold(world, MEMBER, None), BLOCKED_REPLAN, DIVERGED, True),
    '(b) the hold is removed on the other member, and no decision changes': (
        failed, lambda world: hold(world, DEV_MEMBER, None), HOLDS, (), False),
    '(c) the authorized operation holds a member that was not held, and no decision changes': (
        held_on_one_member, lambda world: hold(world, DEV_MEMBER, owned()), HOLDS, (), False),
    '(d) the cause becomes POST_RECOVERY, of the same operation': (
        failed, everywhere(owned(cause=HoldCause.POST_RECOVERY)), BLOCKED_REPLAN, HELD, False),
    '(d) the hold becomes a POST_RECOVERY pause with no operation': (
        failed, everywhere(Hold(HoldCause.POST_RECOVERY, 'Paused.')), BLOCKED_REPLAN, HELD, False),
    '(e) the pending release becomes another release': (
        failed, everywhere(owned(pending=99)), BLOCKED_REPLAN, HELD, False),
    '(f) a receipt of another operation joins the history': (failed, other_receipt, HISTORY, (), False),
    '(f) on a release of two units, a receipt joins the history of the unit that is not held': (
        two_units, lambda world: other_receipt(world, unit=PY), HISTORY, (), False),
    '(f) the receipt of the authorized operation is rewritten': (failed, rewritten, BLOCKED_REPLAN, HELD, False),
    'the hold becomes a hold of V1': (
        failed, everywhere(Hold(HoldCause.INCOMPLETE_OPERATION, 'V1.')), BLOCKED_REPLAN, HELD, False),
}


class PlanTests(unittest.TestCase):
    """The owner rule through the use case: the digests are declared, and the plan verifies them."""

    def test_an_authorized_hold_with_its_failed_receipt_is_superseded(self):
        world, candidate = failed()
        plan = resume(world, candidate, (declared(world),))
        self.assertEqual((plan.status, decision(plan).status), (PlanStatus.EXECUTABLE, Eligibility.ELIGIBLE))
        self.assertEqual((plan.superseding, plan.superseded), ((declared(world),), (world.receipts[DEV, GO, OP],)))
        report, writes = execute(world, plan)
        self.assertEqual((report.attempt, report.cause, report.unit(GO).outcome),
                         (Attempt.CONCLUDED, None, UnitOutcome.PROMOTED))
        self.assertTrue(writes)
        self.assertEqual([world.state(name).current for name in GO.unit.members], [candidate.ref] * 2)
        self.assertEqual(world.receipts[DEV, GO, NEW_OP].status, TerminalStatus.PROMOTED)

    def test_each_hold_that_is_not_authorized_keeps_the_unit_held_and_nothing_is_written(self):
        for name, (arrange, change, binding) in REFUSED.items():
            with self.subTest(case=name):
                world, candidate = arrange()
                if change is not None:
                    change(world)
                superseding = binding(world)
                kept, mark = stores(world), len(world.writes())
                plan = resume(world, candidate, superseding)
                self.assertEqual((plan.status, plan.release, plan.operation, plan.units),
                                 (PlanStatus.BLOCKED, None, None, ()))
                found, = [item for item in plan.decisions if item.release == candidate.ref]
                self.assertEqual((found.status, found.reasons), (Eligibility.BLOCKED, HELD))
                self.assertRaises(ValueError, execute_promotion, world.ports, plan, context(op_id=NEW_OP))
                self.assertEqual((len(world.writes()), stores(world)), (mark, kept))

    def test_the_same_holds_are_superseded_without_the_binding_as_today(self):
        # The control of every line above: with no binding the resume ignores the hold, whoever owns it.
        for name, (arrange, change, _) in REFUSED.items():
            with self.subTest(case=name):
                world, candidate = arrange()
                if change is not None:
                    change(world)
                plan = plan_promotion(world.ports, DEV, NEW_OP, requested=candidate.ref, resume=True)
                self.assertEqual((plan.status, decision(plan).status, plan.superseding, plan.superseded,
                                  plan.receipt_digest),
                                 (PlanStatus.EXECUTABLE, Eligibility.ELIGIBLE, None, (), None))

    def test_without_resume_every_hold_blocks_with_or_without_a_change(self):
        world, candidate = failed()
        for options in ({}, {'requested': candidate.ref}):
            plan = plan_promotion(world.ports, DEV, NEW_OP, **options)
            self.assertEqual(plan.status, PlanStatus.BLOCKED)

    def test_the_binding_does_not_reopen_the_release_that_failed(self):
        # The veto of the same release (P1 baseline) is another rule, and it stays: an authorized resume of
        # release 100 itself plans, and the execution refuses the unit without writing.
        world, _ = failed()
        states, receipts = dict(world.states), dict(world.receipts)
        plan = plan_promotion(world.ports, DEV, NEW_OP, requested=ref(100), resume=True,
                              superseding=(declared(world),), receipt_digest=record_sha256)
        self.assertEqual((plan.status, decision(plan).status), (PlanStatus.EXECUTABLE, Eligibility.ELIGIBLE))
        report, writes = execute(world, plan)
        self.assertEqual((report.unit(GO).outcome, writes), (UnitOutcome.REFUSED, []))
        self.assertEqual((dict(world.states), dict(world.receipts)), (states, receipts))

    def test_the_binding_reaches_one_unit_and_leaves_the_other_as_it_was(self):
        # (m) again, on a release of two units: python3-14 has no hold and is promoted; go1-26 is held by
        # an operation authorized only for python3-14, and nothing of it is written.
        world, candidate = failed((GO, PY))
        states = {name: world.state(name) for name in GO.unit.members}
        plan = resume(world, candidate, (declared(world, unit=PY),))
        self.assertEqual((plan.status, decision(plan).reasons, decision(plan, PY).status),
                         (PlanStatus.EXECUTABLE, HELD, Eligibility.ELIGIBLE))
        report, _ = execute(world, plan)
        self.assertEqual((report.unit(GO).outcome, report.unit(PY).outcome),
                         (UnitOutcome.REFUSED, UnitOutcome.PROMOTED))
        self.assertEqual({name: world.state(name) for name in GO.unit.members}, states)
        self.assertNotIn((DEV, GO, NEW_OP), world.receipts)

    def test_m_the_operation_verified_for_one_unit_does_not_supersede_its_hold_on_another(self):
        # The same operation failed on the two units, and each has its FAILED receipt. Only python3-14 is
        # authorized, with the digest of its own receipt: it is promoted, and go1-26 stays held.
        world = World()
        world.publish(release(100))
        world.lost_writes = {DEV_MEMBER, PY.unit.members[1]}
        execute_promotion(world.ports, plan_promotion(world.ports, DEV, OP), context())
        world.lost_writes.clear()
        candidate = world.publish(release(101))
        receipts = {unit: world.receipts[DEV, unit, OP] for unit in (GO, PY)}
        self.assertEqual({item.status for item in receipts.values()}, {TerminalStatus.FAILED})
        states = {name: world.state(name) for name in GO.unit.members}
        # The digest of one receipt never verifies the other one: nothing is superseded, and both stay held.
        crossed = resume(world, candidate, ((GO, OP, record_sha256(receipts[PY])),))
        found, = [item for item in crossed.decisions if item.release == candidate.ref]
        self.assertEqual((crossed.status, crossed.superseded, found.reasons), (PlanStatus.BLOCKED, (), HELD))
        plan = resume(world, candidate, ((PY, OP, record_sha256(receipts[PY])),))
        self.assertEqual((plan.status, plan.superseded, decision(plan).reasons, decision(plan, PY).status),
                         (PlanStatus.EXECUTABLE, (receipts[PY],), HELD, Eligibility.ELIGIBLE))
        report, _ = execute(world, plan)
        self.assertEqual((report.unit(GO).outcome, report.unit(PY).outcome),
                         (UnitOutcome.REFUSED, UnitOutcome.PROMOTED))
        self.assertEqual({name: world.state(name) for name in GO.unit.members}, states)

    def test_a_binding_that_names_no_hold_changes_nothing(self):
        # An authorization for a unit that is not held: the plan is the one of a resume of today.
        world, candidate = failed((GO, PY))
        plain = plan_promotion(world.ports, DEV, NEW_OP, requested=candidate.ref, resume=True)
        hold_free = World()
        hold_free.publish(release(100))
        bound = plan_promotion(hold_free.ports, DEV, NEW_OP, requested=ref(100), resume=True,
                               superseding=((GO, OP, 'a' * 64),), receipt_digest=record_sha256)
        self.assertEqual((bound.status, bound.superseded, plain.status),
                         (PlanStatus.EXECUTABLE, (), PlanStatus.EXECUTABLE))
        self.assertEqual([item.status for _, item in bound.units], [Eligibility.ELIGIBLE] * 2)

    def test_the_plan_reads_what_a_resume_of_today_reads_and_nothing_else(self):
        # No read is added, moved or dropped by the binding: executable, blocked by it, or empty.
        for name, superseding in (('authorized', lambda world: (declared(world),)), ('empty', lambda world: ()),
                                  ('another digest', lambda world: ((GO, OP, 'f' * 64),))):
            with self.subTest(binding=name):
                world, candidate = failed((GO, PY))
                mark = len(world.calls)
                plan_promotion(world.ports, DEV, NEW_OP, requested=candidate.ref, resume=True)
                plain, mark = world.calls[mark:], len(world.calls)
                resume(world, candidate, superseding(world))
                self.assertEqual(world.calls[mark:], plain)
                self.assertFalse([call for call in plain if call[0] in WRITES])

    def test_the_digest_is_computed_from_the_receipt_the_plan_read(self):
        # The function is called with the receipt of the history, never with a value of the caller.
        world, candidate = failed()
        seen = []

        def digest(receipt):
            seen.append(receipt)
            return record_sha256(receipt)
        resume(world, candidate, (declared(world),), digest)
        self.assertEqual(seen, [world.receipts[DEV, GO, OP]])
        self.assertIs(seen[0], world.receipts[DEV, GO, OP])


class InputTests(unittest.TestCase):
    """(o) and (p): a binding that is not exactly one is refused before any read."""

    def refused(self, error, **options):
        world, candidate = failed()
        mark = len(world.calls)
        options.setdefault('requested', candidate.ref)
        options.setdefault('receipt_digest', record_sha256)
        with self.assertRaises(error):
            plan_promotion(world.ports, DEV, NEW_OP, **options)
        self.assertEqual(world.calls[mark:], [])

    def test_p_a_binding_without_resume_is_refused(self):
        self.refused(ValueError, resume=False, superseding=())
        self.refused(ValueError, superseding=((GO, OP, 'a' * 64),))
        self.refused(ValueError, resume=False, superseding=((GO, OP, 'a' * 64),))

    def test_o_duplicates_wrong_types_and_wildcards_are_refused(self):
        entry = (GO, OP, 'a' * 64)
        for name, superseding, error in (
                ('the same pair twice', (entry, entry), ValueError),
                ('the same pair with two digests', (entry, (GO, OP, 'b' * 64)), ValueError),
                ('a list', [entry], ValueError),
                ('a set', frozenset({entry}), ValueError),
                ('a pair, with no digest', ((GO, OP),), ValueError),
                ('a text for the unit', (('go1-26', OP, 'a' * 64),), TypeError),
                ('a text for the operation', ((GO, str(OP), 'a' * 64),), TypeError),
                ('no operation', ((GO, None, 'a' * 64),), TypeError),
                ('a wildcard for the unit', (('*', OP, 'a' * 64),), TypeError),
                ('a short digest', ((GO, OP, 'a' * 63),), ValueError),
                ('an uppercase digest', ((GO, OP, 'A' * 64),), ValueError),
                ('a prefixed digest', ((GO, OP, 'sha256:' + 'a' * 57),), ValueError),
                ('no digest', ((GO, OP, None),), ValueError),
                ('a wildcard for the digest', ((GO, OP, '*'),), ValueError)):
            with self.subTest(case=name):
                self.refused(error, resume=True, superseding=superseding)

    def test_the_digest_function_comes_with_the_binding_and_only_with_it(self):
        self.refused(ValueError, resume=True, superseding=(), receipt_digest=None)
        self.refused(ValueError, resume=True, superseding=(), receipt_digest='sha256')
        self.refused(ValueError, resume=True, receipt_digest=record_sha256)
        self.refused(ValueError, receipt_digest=record_sha256)

    def test_n_an_empty_binding_is_not_the_absence_of_one(self):
        world, candidate = failed()
        self.assertEqual(resume(world, candidate, ()).status, PlanStatus.BLOCKED)
        self.assertEqual(plan_promotion(world.ports, DEV, NEW_OP, requested=candidate.ref, resume=True).status,
                         PlanStatus.EXECUTABLE)


class RuleTests(unittest.TestCase):
    """The same rule in the rules, the second form of execution: the holds arrive already verified, as
    (unit, operation, pending release)."""

    def facts(self, change=None):
        world, candidate = failed((GO, PY))
        if change is not None:
            change(world)
        plan = plan_promotion(world.ports, DEV, NEW_OP, requested=candidate.ref, resume=True)
        return (candidate, world.approvals[candidate.ref, DEV], plan.observations, world.policy[DEV],
                world.producers, world.quarantine, world.now), candidate

    def units(self, superseded, change=None, resume=True):
        facts, candidate = self.facts(change)
        found = dict(rules.evaluate_units(*facts, requested=candidate.ref, resume=resume, superseded=superseded))
        whole = rules.evaluate(*facts, requested=candidate.ref, resume=resume, superseded=superseded)
        return found[GO].reasons, found[PY].status, whole.status

    def test_only_the_verified_hold_of_its_unit_operation_and_release_is_superseded(self):
        verified = (GO, OP, ref(100))
        cases = (
            ('no binding, as today', None, None, ()),
            ('the verified hold', (verified,), None, ()),
            ('(n) an empty binding', (), None, HELD),
            ('(g) another operation verified', ((GO, OTHER_OP, ref(100)),), None, HELD),
            ('(m) the operation verified for another unit', ((PY, OP, ref(100)),), None, HELD),
            ('(e) another pending release verified', ((GO, OP, ref(99)),), None, HELD),
            ('(h) a hold of V1', (verified,), everywhere(Hold(HoldCause.INCOMPLETE_OPERATION, 'V1.')), HELD),
            ('(i) a POST_RECOVERY pause of the operation', (verified,),
             everywhere(owned(cause=HoldCause.POST_RECOVERY)), HELD),
            ('a hold with no pending release', (verified,), everywhere(owned(pending=None)), HELD),
            ('(a) a hold of another operation', (verified,), everywhere(owned(OTHER_OP)), HELD),
            ('one member held by another operation', (verified,),
             lambda world: hold(world, DEV_MEMBER, owned(OTHER_OP)), HELD),
            ('one member with no hold', (verified,), lambda world: hold(world, DEV_MEMBER, None), ()),
            ('each member held by its own verified operation', (verified, (GO, OTHER_OP, ref(99))),
             lambda world: hold(world, DEV_MEMBER, owned(OTHER_OP, pending=99)), ()),
            ('each member held by an operation, one of them not verified', (verified,),
             lambda world: hold(world, DEV_MEMBER, owned(OTHER_OP, pending=99)), HELD),
        )
        for name, superseded, change, reasons in cases:
            with self.subTest(case=name):
                found, other, whole = self.units(superseded, change)
                self.assertEqual((found, other, whole), (reasons, Eligibility.ELIGIBLE, Eligibility.ELIGIBLE))

    def test_p_o_the_rules_refuse_a_binding_without_resume_and_a_malformed_one(self):
        entry = (GO, OP, ref(100))
        self.assertRaises(ValueError, self.units, (), None, False)
        self.assertRaises(ValueError, self.units, (entry,), None, False)
        for name, superseded, error in (('twice', (entry, entry), ValueError), ('a list', [entry], ValueError),
                                        ('a pair', ((GO, OP),), ValueError),
                                        ('a text for the unit', (('go1-26', OP, ref(100)),), TypeError),
                                        ('no operation', ((GO, None, ref(100)),), TypeError),
                                        ('a text for the release', ((GO, OP, 'r100-a1'),), TypeError)):
            with self.subTest(case=name):
                self.assertRaises(error, self.units, superseded)

    def test_the_binding_decides_unit_held_in_hom_as_in_dev(self):
        # The plan of HOM is read only (its execution is outside the first increment). The rule is the same:
        # the unit of a HOM observation, the operation of its hold and the pending release.
        world = World()
        candidate = world.publish(release(101, units=(GO,)), environments=(DEV, HOM))
        observation = UnitObservation(
            GO, HOM, tuple(ArtifactState(HOM, name, hold=owned()) for name in GO.unit.members),
            tuple(StableObservation(HOM, name, None) for name in GO.unit.members))
        facts = (candidate, world.approvals[candidate.ref, HOM], (observation,), world.policy[HOM], world.producers,
                 world.quarantine, world.now)
        for name, superseded, held in (('no binding', None, False), ('empty', (), True),
                                       ('verified', ((GO, OP, ref(100)),), False),
                                       ('another operation', ((GO, OTHER_OP, ref(100)),), True)):
            with self.subTest(binding=name):
                found = rules.evaluate(*facts, requested=candidate.ref, resume=True, superseded=superseded)
                units = dict(rules.evaluate_units(*facts, requested=candidate.ref, resume=True,
                                                  superseded=superseded))
                self.assertEqual((BlockReason.UNIT_HELD in found.reasons, BlockReason.UNIT_HELD in units[GO].reasons),
                                 (held, held))

    def test_the_binding_never_lifts_another_reason(self):
        # Quarantine, the watermark and the approval stay as they are: the binding only decides UNIT_HELD.
        facts, candidate = self.facts()
        for name, changed, reason in (
                ('quarantined', {5: frozenset({candidate.image(MEMBER).digest})}, BlockReason.QUARANTINED),
                ('no approval', {1: None}, BlockReason.APPROVAL_MISSING)):
            with self.subTest(case=name):
                arguments = tuple(changed.get(index, value) for index, value in enumerate(facts))
                found = dict(rules.evaluate_units(*arguments, requested=candidate.ref, resume=True,
                                                  superseded=((GO, OP, ref(100)),)))
                self.assertIn(reason, found[GO].reasons)
                self.assertNotIn(BlockReason.UNIT_HELD, found[GO].reasons)


class ReplanTests(unittest.TestCase):
    """Under the lock: what the bound resume superseded and read must be what the replan finds."""

    def planned(self):
        world, candidate = failed()
        plan = resume(world, candidate, (declared(world),))
        self.assertEqual(plan.status, PlanStatus.EXECUTABLE)
        return world, candidate, plan

    def test_nothing_changed_and_the_bound_resume_promotes(self):
        world, candidate, plan = self.planned()
        report, writes = execute(world, plan)
        self.assertEqual((report.attempt, report.unit(GO).outcome), (Attempt.CONCLUDED, UnitOutcome.PROMOTED))
        self.assertEqual((report.replan.history, report.replan.superseded), (plan.history, plan.superseded))

    def test_each_change_between_the_plan_and_the_replan_is_a_stale_plan_with_no_write(self):
        # No write call, no unit started, and the destination holds what it held: on a release of two
        # units, the unit that did not change is not promoted either.
        for name, (arrange, change, text, reasons, _) in STALE.items():
            with self.subTest(case=name):
                world, candidate = arrange()
                plan = resume(world, candidate, (declared(world),))
                self.assertEqual(plan.status, PlanStatus.EXECUTABLE)
                change(world)
                kept = stores(world)
                report, writes = execute(world, plan)
                self.assertEqual((report.attempt, report.cause, writes), (Attempt.ENDED, EndCause.STALE_PLAN, []))
                self.assertEqual({item.outcome for item in report.units}, {UnitOutcome.NOT_STARTED})
                found, = [item for item in report.replan.decisions if item.release == candidate.ref]
                self.assertEqual((report.detail, found.reasons), (text, reasons))
                held = [unit for unit, item in report.replan.units if BlockReason.UNIT_HELD in item.reasons]
                self.assertEqual(held, [GO] if text == DECISIONS else [])
                self.assertEqual(stores(world), kept)

    def test_the_owner_changes_between_the_read_of_the_plan_and_the_read_of_the_replan(self):
        # Lesson 6: the change is interposed inside the execution call, at its first state read, before
        # the replan reads the states. The replan sees the new owner, and nothing is written: what the
        # destination holds at the end is what the other writer left.
        world, candidate, plan = self.planned()
        fired = []

        def interpose(environment, artifact):
            if not fired:
                everywhere(owned(OTHER_OP))(world)
                fired.append(stores(world))
            return False
        world.fail('UnitStates.read', Indeterminate('never raised'), when=interpose)
        report, writes = execute(world, plan)
        self.assertEqual((len(fired), report.cause, writes), (1, EndCause.STALE_PLAN, []))
        self.assertEqual(stores(world), fired[0])
        self.assertEqual({world.state(name).hold.operation for name in GO.unit.members}, {OTHER_OP})

    def test_not_covered_the_owner_changes_after_the_replan_and_the_hold_is_superseded(self):
        # Lesson 6, the other side, and a limit of this slice: after the replan nothing compares again.
        # The change is interposed at the first gate call, after the replan and before the first write.
        # The real result is asserted, not the wanted one: the execution writes over the new owner.
        world, candidate, plan = self.planned()
        fired = []

        def interpose(environment, producer, image):
            if not fired:
                fired.append(image.artifact)
                everywhere(owned(OTHER_OP))(world)
            return False
        world.fail('ArtifactVerifier.verify', Indeterminate('never raised'), when=interpose)
        report, writes = execute(world, plan)
        self.assertEqual((len(fired), report.attempt, report.cause, report.unit(GO).outcome),
                         (1, Attempt.CONCLUDED, None, UnitOutcome.PROMOTED))
        self.assertIn('UnitStates.write', writes)
        self.assertEqual([world.state(name).current for name in GO.unit.members], [candidate.ref] * 2)


class UnboundResumeTests(unittest.TestCase):
    """Without the binding nothing of this slice applies: the resume of today, also under the lock.

    The risk that stays on this path, by the owner's decision of 2026-11-11 on #145: a resume without the
    binding supersedes a hold whoever owns it, and its replan does not see the hold, or the receipt
    history, that changed after the plan. The changes are the ones of ``STALE``, each read here without
    the binding. The real results are asserted, not the wanted ones."""

    def executed(self, arrange, change):
        """A resume of today plans, the world changes, and the execution runs."""
        world, candidate = arrange()
        plan = plan_promotion(world.ports, DEV, NEW_OP, requested=candidate.ref, resume=True)
        self.assertEqual(plan.status, PlanStatus.EXECUTABLE)
        change(world)
        kept = stores(world)
        report, writes = execute(world, plan)
        return world, candidate, report, writes, kept

    def test_a_resume_without_the_binding_concludes_over_each_change_it_does_not_see(self):
        # A hold that passed to another owner, became a pause or a hold of V1, changed its pending
        # release, was added or removed without changing a decision; a receipt that joined the history or
        # was rewritten. The execution concludes, and writes over the hold of the new owner.
        unseen = {name: line for name, line in STALE.items() if not line[4]}
        self.assertEqual(len(unseen), 12)
        for name, (arrange, change, *_) in unseen.items():
            with self.subTest(case=name):
                world, candidate, report, writes, _ = self.executed(arrange, change)
                self.assertEqual((report.attempt, report.cause, len(writes)),
                                 (Attempt.CONCLUDED, None, 8 * len(report.units)))
                self.assertEqual({item.outcome for item in report.units}, {UnitOutcome.PROMOTED})
                self.assertEqual({(world.state(member).current, world.state(member).hold)
                                  for item in report.units for member in item.unit.unit.members},
                                 {(candidate.ref, None)})

    def test_a_resume_without_the_binding_sees_a_removed_hold_only_by_the_stable_tag_it_explained(self):
        # A removal was already a stale plan, but not by the hold: without the hold of go1-26 the stable
        # tag that diverged blocks the unit, and the replan always compared the decisions. The removal on
        # the member whose stable tag did not diverge is in the test above: unseen, like the others.
        seen = {name: line for name, line in STALE.items() if line[4]}
        self.assertEqual(len(seen), 2)
        for name, (arrange, change, text, reasons, _) in seen.items():
            with self.subTest(case=name):
                world, candidate, report, writes, kept = self.executed(arrange, change)
                self.assertEqual((report.attempt, report.cause, report.detail, writes),
                                 (Attempt.ENDED, EndCause.STALE_PLAN, text, []))
                found, = [item for item in report.replan.decisions if item.release == candidate.ref]
                self.assertEqual((reasons, found.reasons), (DIVERGED, DIVERGED))
                self.assertEqual(stores(world), kept)

    def test_a_promotion_without_resume_is_not_compared_on_holds_or_history(self):
        # The receipt that joins is of an older release: the veto of the same release (P1) is another rule.
        world = World()
        candidate = world.publish(release(100, units=(GO,)))
        plan = plan_promotion(world.ports, DEV, NEW_OP)
        other_receipt(world, run=90)
        report, _ = execute(world, plan)
        self.assertEqual((report.attempt, report.unit(GO).outcome), (Attempt.CONCLUDED, UnitOutcome.PROMOTED))
        self.assertEqual(world.state(MEMBER).current, candidate.ref)


if __name__ == '__main__':
    unittest.main()
