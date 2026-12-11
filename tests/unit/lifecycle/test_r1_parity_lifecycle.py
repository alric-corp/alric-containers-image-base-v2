"""R1 (#53): parity scenarios LC-07, LC-14, LC-36, A2-01 and A2-02, traceable by their id.

Each test calls the real catalog, identity, rules, use-case and HOM promotion code over the
in-memory ports of ``usecase_fakes`` and asserts the effect: what is written or refused, how
many writes, which receipts. The fakes model the port contracts only; they prove nothing about
S3 or ECR. The catalog always comes from ``canonical_units()``, so no test fixes a unit count,
and nothing here requires a soak (D51): the soak exercised elsewhere is the policy's.
"""
from dataclasses import replace
from itertools import product
from pathlib import Path
import json
import re
from unittest.mock import Mock
import unittest

from distroless_factory.catalog.model import DEV_SUFFIX, IssueCode, SelectionError
from distroless_factory.catalog.units import (
    canonical_units, catalog_artifacts, check_coverage, validate_selection,
)
from distroless_factory.lifecycle import rules
from distroless_factory.lifecycle.hom_promotion import (
    PromotionHold, RecordsView, execute_hom, verify_gates,
)
from distroless_factory.lifecycle.identity import (
    BuildTag, OperationAction, OperationId, ReleaseId, ReleaseRef, RunAttempt, UnitId,
)
from distroless_factory.lifecycle.model import (
    Gate, HoldCause, ImageCandidate, Operation, Release, StableObservation, TerminalStatus,
)
from distroless_factory.lifecycle.ports import CreateOutcome, Indeterminate, RecordConflict
from distroless_factory.lifecycle.usecases import PlanStatus, UnitOutcome, execute_promotion, plan_promotion
from tests.unit.lifecycle.usecase_fakes import (
    DEV, HOM, NOW, OP, PRODUCER, World, context, digest, release,
)

REPO = Path(__file__).resolve().parents[3]
SCRIPT = REPO / 'docs' / 'engineering' / 'aceite-demonstracao-dev.md'
CATALOG = REPO / 'tests' / 'fixtures' / 'scenarios' / 'catalog.json'


# The id families the DEV script cites as catalog scenarios. They come from the script, not from the catalog:
# a family that the catalog loses must still be read in the script and reported as missing.
SCRIPT_FAMILIES = ('LC-', 'A2-')
# The 15 scenario ids the script cites at the blob 58984b0f (8 of LC-, 7 of A2-).
SCRIPT_IDS = ('A2-05', 'A2-07', 'A2-08', 'A2-09', 'A2-11', 'A2-13', 'A2-17',
              'LC-11', 'LC-12', 'LC-18', 'LC-29', 'LC-32', 'LC-34', 'LC-35', 'LC-48')


def cited_scenarios(text):
    """Scenario ids cited in ``text``, for the fixed id families of the script (not the catalog's)."""
    pattern = r'\b(?:' + '|'.join(re.escape(family) for family in SCRIPT_FAMILIES) + r')\d+\b'
    return sorted(set(re.findall(pattern, text)))


def missing_from_catalog(text, catalog_ids):
    """Cited scenario ids that the catalog does not define, as a diagnostic list."""
    return [scenario for scenario in cited_scenarios(text) if scenario not in set(catalog_ids)]


def release_of(names, run=100):
    """A release holding exactly ``names`` (in the given order), one image per name."""
    ref = ReleaseRef(PRODUCER, ReleaseId.parse(f'r{run}-a1'))
    tag = BuildTag('191026-1200', ref.release_id)
    return Release(ref, 'a' * 40, tuple(
        ImageCandidate(name, digest(run * 1000 + index), tag) for index, name in enumerate(names)))


class R1ParityLifecycleTests(unittest.TestCase):
    # --- LC-07 -------------------------------------------------------------------------------
    def test_lc_07_release_units_cover_node_companions_and_full_catalog(self):
        units = canonical_units()
        full = release_of(catalog_artifacts())
        # The whole catalog is one release with exactly one release unit per canonical unit.
        self.assertEqual(full.units, tuple(UnitId.of(unit) for unit in units))
        self.assertEqual(tuple(image.artifact for image in full.images), catalog_artifacts())
        self.assertEqual(validate_selection(list(catalog_artifacts())).units, units)

        nodes = [unit for unit in units if unit.runtime.startswith('nodejs')]
        self.assertTrue(nodes)
        for unit in nodes:
            with self.subTest(unit=unit.unit_id):
                # A node unit carries its runtime and its -dev companion, and releases as a pair.
                self.assertEqual(unit.members, (unit.runtime, unit.runtime + DEV_SUFFIX))
                alone = release_of(unit.members)
                self.assertEqual(alone.units, (UnitId.of(unit),))
                self.assertEqual(tuple(image.artifact for image in alone.images), unit.members)
                # Counter-proof: a release without either member is refused, naming the unit.
                for kept in unit.members:
                    with self.assertRaises(SelectionError) as refused:
                        release_of((kept,))
                    issue, = refused.exception.issues
                    self.assertEqual((issue.code, issue.subject), (IssueCode.INCOMPLETE_UNIT, unit.unit_id))
                    without = [name for name in catalog_artifacts() if name != next(
                        m for m in unit.members if m != kept)]
                    with self.assertRaises(SelectionError) as refused:
                        release_of(without)
                    self.assertEqual([(i.code, i.subject) for i in refused.exception.issues],
                                     [(IssueCode.INCOMPLETE_UNIT, unit.unit_id)])
        # Counter-proof: an artifact outside the catalog is refused, not ignored.
        unknown = 'nodejs-unknown' + DEV_SUFFIX
        with self.assertRaises(SelectionError) as refused:
            validate_selection([*catalog_artifacts(), unknown])
        self.assertEqual([(i.code, i.subject) for i in refused.exception.issues],
                         [(IssueCode.UNKNOWN_NAME, unknown)])
        with self.assertRaises(ValueError):
            release_of((*catalog_artifacts(), unknown))

    # --- LC-14 -------------------------------------------------------------------------------
    def hom_world(self):
        world = World()
        candidate = world.publish(release(), environments=(DEV, HOM))
        ports = world.ports
        view = RecordsView(ports.states, ports.receipts, ports.registry)
        operation = Operation(OP, HOM, candidate.ref, candidate.units)
        return world, candidate, view, operation

    def run_hom(self, world, candidate, view, operation, copy, *, bound=False, bind=None):
        ports = world.ports
        return execute_hom(operation, candidate, writer=view, reader=view, policies=ports.policies,
                           approval=world.approvals.get((candidate.ref, HOM)), clock=ports.clock,
                           copy_and_verify=copy, previously_bound=bound, bind_plan=bind or Mock())

    def test_lc_14_trust_or_scan_failure_in_the_copy_never_moves_a_stable_tag(self):
        probe, candidate, *_ = self.hom_world()
        names = [image.artifact for image in candidate.images]
        for gate, name in product((Gate.TRUST, Gate.SCAN), (names[0], names[-1])):
            with self.subTest(gate=gate.value, member=name):
                world, candidate, view, operation = self.hom_world()
                world.gate_failures[name, gate] = 'failed in the copy'
                before = (dict(world.stable), dict(world.states))
                verifier = world.ports.verifier
                # One failed gate of one member holds the whole release.
                with self.assertRaisesRegex(PromotionHold, 'inconclusive for ' + name):
                    verify_gates(verifier, HOM, candidate)
                with self.assertRaises(PromotionHold):
                    self.run_hom(world, candidate, view, operation,
                                 lambda read_only: verify_gates(verifier, HOM, candidate))
                self.assertEqual(world.names().count('ImageRegistry.write_stable'), 0)
                self.assertEqual((world.receipts, world.events), ({}, {}))
                self.assertEqual((dict(world.stable), dict(world.states)), before)
                self.assertEqual(world.writes(), [])
                for image in candidate.images:
                    self.assertEqual(view.registry.read_stable(HOM, image.artifact).digest,
                                     before[0].get((HOM, image.artifact)))
        # Counter-proof: the same wiring with every gate PASSED promotes every member.
        world, candidate, view, operation = self.hom_world()
        verifier = world.ports.verifier
        receipts = self.run_hom(world, candidate, view, operation,
                                lambda read_only: verify_gates(verifier, HOM, candidate))
        self.assertEqual(len(receipts), len(candidate.units))
        self.assertEqual({(a, d) for (_, a), d in world.stable.items()},
                         {(image.artifact, image.digest) for image in candidate.images})

    # --- LC-36 -------------------------------------------------------------------------------
    def test_lc_36_interruption_between_manifest_and_writes_completes_exactly_once(self):
        world, candidate, view, operation = self.hom_world()
        bind, copy = Mock(), Mock()
        last = candidate.images[-1].artifact
        world.fail('ImageRegistry.write_stable', Indeterminate('interrupted after the plan was bound'),
                   when=lambda environment, image: image.artifact == last)

        with self.assertRaises(Indeterminate):
            self.run_hom(world, candidate, view, operation, copy, bind=bind)
        bind.assert_called_once_with()  # the plan was bound before the interruption
        self.assertEqual(world.receipts, {})
        self.assertEqual({a for (_, a) in world.stable}, {i.artifact for i in candidate.images[:-1]})
        for image in candidate.images:
            state = world.state(image.artifact, HOM)
            self.assertTrue(state.held)
            self.assertEqual((state.hold.cause, state.hold.operation, state.hold.pending),
                             (HoldCause.WRITE_IN_PROGRESS, OP, candidate.ref))

        # Counter-proof: without the durable plan the same state is a foreign hold, nothing is written.
        mark = len(world.calls)
        with self.assertRaisesRegex(PromotionHold, 'foreign hold'):
            self.run_hom(world, candidate, view, operation, copy)
        self.assertEqual([c for c in world.calls[mark:] if c[0] in (
            'ImageRegistry.write_stable', 'TerminalReceipts.create', 'UnitStates.write')], [])

        resumed = self.run_hom(world, candidate, view, operation, copy, bound=True, bind=bind)
        self.assertEqual(len(resumed), len(candidate.units))
        self.assertEqual({r.unit for r in resumed}, set(candidate.units))
        self.assertEqual(len(world.receipts), len(candidate.units))
        self.assertEqual(world.names().count('TerminalReceipts.create'), len(candidate.units))
        self.assertEqual({(a, d) for (_, a), d in world.stable.items()},
                         {(image.artifact, image.digest) for image in candidate.images})
        # Exactly one effective write per member: the interrupted one is the only one written twice.
        for image in candidate.images:
            attempts = sum(c[0] == 'ImageRegistry.write_stable' and c[2].artifact == image.artifact
                           for c in world.calls)
            self.assertEqual(attempts, 2 if image.artifact == last else 1, image.artifact)

        world.calls.clear()
        self.assertEqual(self.run_hom(world, candidate, view, operation, copy, bound=True, bind=bind), resumed)
        self.assertEqual(world.writes(), [])
        copy.assert_called_with(read_only=True)

    # --- A2-01 -------------------------------------------------------------------------------
    def test_a2_01_internal_retry_keeps_the_op_id_and_rerun_or_recovery_get_a_new_one(self):
        base = OperationId.parse('op-promote-r200-a1')
        again = OperationId(OperationAction.PROMOTE, RunAttempt(200, 1))
        rerun = OperationId.parse('op-promote-r200-a2')
        new_promotion = OperationId.parse('op-promote-r201-a1')
        recovery = OperationId.parse('op-recover-r200-a1')
        self.assertEqual((again, str(again), hash(again)), (base, str(base), hash(base)))
        self.assertEqual(rerun.run, RunAttempt(base.run.run, base.run.attempt + 1))
        ids = [base, rerun, new_promotion, recovery]
        self.assertEqual(len({*ids}), len(ids))
        self.assertEqual(len({str(i) for i in ids}), len(ids))
        for item in ids:
            self.assertEqual(OperationId.parse(str(item)), item)

        # Internal retry inside one attempt: the failed create is reread, then the very same
        # receipt, under the same op_id, is created once more, and the unit is PROMOTED.
        world = World()
        candidate = world.publish(release(100))
        world.fail('TerminalReceipts.create', Indeterminate('create failed before its effect'))
        plan = plan_promotion(world.ports, DEV, base)
        self.assertIs(plan.status, PlanStatus.EXECUTABLE)
        report = execute_promotion(world.ports, plan, context(op_id=base))
        first = report.units[0]
        self.assertIs(first.outcome, UnitOutcome.PROMOTED)
        creates = [call[1] for call in world.calls if call[0] == 'TerminalReceipts.create']
        self.assertEqual(len(creates), 2)
        self.assertEqual(creates[0], creates[1])
        self.assertEqual({receipt.op_id for receipt in creates}, {base})
        self.assertEqual(world.receipts, {(DEV, first.unit, base): creates[0]})
        retried = dict(world.receipts)
        for key, receipt in retried.items():
            self.assertIs(world.ports.receipts.create(receipt), CreateOutcome.ALREADY_PRESENT)
            with self.assertRaises(RecordConflict):  # the same key never takes other content
                world.ports.receipts.create(replace(receipt, completed_at=NOW.replace(hour=13)))
        self.assertEqual(world.receipts, retried)

        # A rerun (attempt + 1), a new promotion and a recovery each take their own keys and
        # leave every earlier record byte for byte as it was.
        read_back = tuple(StableObservation(DEV, image.artifact, image.digest) for image in candidate.images)
        for op_id in (rerun, new_promotion, recovery):
            before = dict(world.receipts)
            reason = 'recover' if op_id.action is OperationAction.RECOVER else ''
            operation = Operation(op_id, DEV, candidate.ref, candidate.units, reason)
            for unit in candidate.units:
                members = tuple(o for o in read_back if o.artifact in unit.unit.members)
                receipt = rules.receipt_from_read_back(operation, candidate, unit, members, NOW)
                self.assertIs(receipt.status, TerminalStatus.PROMOTED)
                self.assertIs(world.ports.receipts.create(receipt), CreateOutcome.CREATED)
            self.assertEqual({k: v for k, v in world.receipts.items() if k in before}, before)
            self.assertEqual(len(world.receipts), len(before) + len(candidate.units))
        self.assertEqual({key[2] for key in world.receipts}, set(ids))

    # --- A2-02 -------------------------------------------------------------------------------
    def test_a2_02_units_cover_the_catalog_exactly_and_disjoint(self):
        units, names = canonical_units(), catalog_artifacts()
        members = [name for unit in units for name in unit.members]
        self.assertEqual(sorted(members), sorted(names))
        self.assertEqual(len(set(members)), len(members))
        for name in names:
            self.assertEqual(sum(name in unit.members for unit in units), 1, name)
        self.assertEqual(len({unit.unit_id for unit in units}), len(units))
        # Every unit is a pair, runtime and -dev: the V1 singletons do not exist in the V2 catalog.
        for unit in units:
            self.assertEqual(unit.members, (unit.runtime, unit.runtime + DEV_SUFFIX), unit.unit_id)
        self.assertIsNone(check_coverage(names))

        # Counter-proofs: coverage fails on a missing, a repeated and an unknown artifact.
        with self.assertRaisesRegex(ValueError, 'missing=.*' + names[-1]):
            check_coverage(names[:-1])
        with self.assertRaisesRegex(ValueError, 'duplicates=.*' + names[0]):
            check_coverage((*names, names[0]))
        with self.assertRaisesRegex(ValueError, 'unknown=.*not-in-the-catalog'):
            check_coverage((*names, 'not-in-the-catalog'))
        # A runtime without its -dev companion is not a unit, so no singleton can be selected.
        for unit in units:
            with self.assertRaises(SelectionError) as refused:
                validate_selection([unit.runtime])
            self.assertEqual([(i.code, i.subject) for i in refused.exception.issues],
                             [(IssueCode.INCOMPLETE_UNIT, unit.unit_id)])
        self.assertEqual(validate_selection(list(names)).units, units)

    # --- LC-44 -------------------------------------------------------------------------------
    def test_lc_44_scenario_ids_cited_by_the_dev_script_exist_in_the_catalog(self):
        catalog_ids = [entry['id'] for entry in json.loads(CATALOG.read_text('utf-8'))['scenarios']]
        self.assertEqual(len(catalog_ids), len(set(catalog_ids)))
        text = SCRIPT.read_text('utf-8')
        cited = cited_scenarios(text)
        self.assertEqual(cited, sorted(SCRIPT_IDS), 'the DEV acceptance script no longer cites the 15 expected ids')
        self.assertEqual(missing_from_catalog(text, catalog_ids), [],
                         'scenario ids cited by docs/engineering/aceite-demonstracao-dev.md '
                         'are absent from tests/fixtures/scenarios/catalog.json')

    def test_lc_44_counter_proof_an_invalid_cited_id_is_detected(self):
        catalog_ids = [entry['id'] for entry in json.loads(CATALOG.read_text('utf-8'))['scenarios']]
        text = SCRIPT.read_text('utf-8')
        invalid = 'LC-99'
        self.assertNotIn(invalid, catalog_ids)
        self.assertEqual(missing_from_catalog(text + ' ' + invalid, catalog_ids), [invalid])
        # Removing a valid id from the catalog is detected the same way, naming that id.
        victim = cited_scenarios(text)[0]
        self.assertEqual(missing_from_catalog(text, [i for i in catalog_ids if i != victim]), [victim])
        # A whole family that the script still cites is lost by the catalog: every cited id of that family is
        # named, and the catalog copy no longer defines the family, so the grammar must not follow the catalog.
        for family in SCRIPT_FAMILIES:
            with self.subTest(family=family):
                kept = [i for i in catalog_ids if not i.startswith(family)]
                self.assertLess(len(kept), len(catalog_ids))
                lost = [i for i in SCRIPT_IDS if i.startswith(family)]
                self.assertTrue(lost)
                self.assertEqual(missing_from_catalog(text, kept), lost)
        self.assertEqual(len(missing_from_catalog(text, [])), len(SCRIPT_IDS))


if __name__ == '__main__':
    unittest.main()
