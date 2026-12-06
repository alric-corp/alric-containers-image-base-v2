"""Offline counter-proofs for the `recover` guards the review of #408 found unpinned (#44, #50, #54).

They complement build_tests/test_promote_hom.py and add only what survived it: the destination guard of a FAILED
recovery that compares the whole state (not only the stable digest), the three bindings of a retry to the bound
recovery intent, the create-once refusal of an operation that already has a receipt, and the R3 reconciliation
that runs at the end of the first recovery. Every effect lands in the in-memory two-account model of
test_promote_hom; nothing here reaches AWS, dispatches a workflow or promotes anything.
"""
from copy import deepcopy
from dataclasses import replace
from datetime import timedelta
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'pipeline/hom'), str(ROOT / 'pipeline/scripts')]
from retention import MATURE_TAG, R3_PROFILE, RetentionLedger
from storage import LOCK
from distroless_factory.lifecycle import rules
from distroless_factory.lifecycle.hom_promotion import PromotionHold
from distroless_factory.lifecycle.identity import OperationId
from distroless_factory.lifecycle.model import (
    Environment, Operation, OperationPhase, TerminalReceipt, TerminalStatus, Watermark)

HOM = Environment.HOM
TAKEOVER = lambda previous: previous == 'r700-a1'


def recovery_operation(release, op_id, reason):
    return Operation(OperationId.parse(op_id), HOM, release.ref, release.units, reason)


class Scenario(unittest.TestCase):
    """The promotion fixture of test_promote_hom, built per test, with a view of what a refusal must not change."""
    def setUp(self):
        from build_tests import test_promote_hom as fixtures
        self.fixture = fixtures.ComposedPromotionTests()
        self.addCleanup(self.fixture.doCleanups)
        self.fixture.setUp()
        self.runtime = self.fixture.runtime
        self.endpoint = self.fixture.endpoints[1]

    def interrupted(self, point='intent'):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        args, before, current = self.fixture.interrupted_recovery(Path(folder.name), point)
        return args, before, current

    def untouched(self, release):
        """Stable pointers, unit states, receipts, ECR and the ledger position."""
        view = self.endpoint.view
        ledger = RetentionLedger(self.endpoint.transport).load()
        return {
            'stable': {i.artifact: view.registry.read_stable(HOM, i.artifact).digest for i in release.images},
            'states': {i.artifact: view.states.read(HOM, i.artifact) for i in release.images},
            'receipts': {str(u): [str(r.op_id) for r in view.receipts.history(HOM, u)] for u in release.units},
            'ecr': (deepcopy(self.fixture.destination.manifests), deepcopy(self.fixture.destination.tags)),
            'ledger': (ledger.sequence, ledger.pending(), set(ledger.aborted_ops), set(ledger.recovered_ops)),
        }

    def with_projection(self, edit):
        """Make the ledger projection read by recover() carry a binding that `edit` changes."""
        real = RetentionLedger.load_for

        def load_for(ledger, foundation):
            snapshot = real(ledger, foundation)
            edit(snapshot)
            return snapshot
        return patch.object(RetentionLedger, 'load_for', load_for)


class FailedRecoveryDestinationTests(Scenario):
    def test_a_failed_recovery_whose_stable_digest_is_unchanged_but_state_differs_is_not_resolved(self):
        """Pins `state == baseline[artifact]` of the reconciliation guard: the stable digest alone is not enough."""
        args, _, _ = self.interrupted('intent')
        release, op = args['release'], args['operation']
        view = self.endpoint.view
        artifact = release.images[0].artifact
        genuine = view.states.read(HOM, artifact)
        view.states.write(replace(genuine, watermark=Watermark(release.ref)))
        view.receipts.create(rules.receipt_for_failure(op, release, release.units[0], OperationPhase.GATES,
                                                       'recovery failed', args['clock'].now()))
        changed = view.states.read(HOM, artifact)
        self.assertNotEqual(changed, genuine)
        self.assertEqual(view.registry.read_stable(HOM, artifact).digest, changed.digest)
        before = self.untouched(release)
        with self.assertRaisesRegex(PromotionHold, 'requires reconciliation to the frozen destination'):
            self.runtime.recover(**args, terminated=TAKEOVER)
        ledger = RetentionLedger(self.endpoint.transport).load()
        self.assertEqual(ledger.pending(), {str(op.op_id)})
        self.assertNotIn(str(op.op_id), ledger.aborted_ops)
        self.assertIn(str(op.op_id), ledger.failed_recoveries)
        after = self.untouched(release)
        # The only write before the refusal is the durable failed_recovery record.
        self.assertEqual(after['ledger'][0], before['ledger'][0] + 1)
        self.assertEqual({k: v for k, v in after.items() if k != 'ledger'},
                         {k: v for k, v in before.items() if k != 'ledger'})
        self.assertEqual(view.states.read(HOM, artifact), changed)


class RetryBindingTests(Scenario):
    def test_a_retry_for_another_release_than_the_reserved_one_is_refused_by_the_binding(self):
        """Pins `reserved[original].release == release`: refusal comes from the binding, not from a later check."""
        args, before_ledger, current = self.interrupted('intent')
        other, _ = current
        self.assertNotEqual(other.ref, args['release'].ref)
        retry = dict(args, release=other, operation=replace(args['operation'], release=other.ref,
                                                            units=other.units))
        before = self.untouched(args['release'])
        with self.assertRaisesRegex(PromotionHold, 'retry differs from the bound recovery intent'):
            self.runtime.recover(**retry, terminated=TAKEOVER)
        self.assertEqual(self.untouched(args['release']), before)
        self.assertEqual(before['ledger'][0], before_ledger.sequence)

    def test_a_ledger_that_binds_the_intent_to_another_original_operation_is_refused(self):
        """Pins `recovering[op] == original_op`: the other binding clauses cannot catch a re-bound original."""
        args, _, current = self.interrupted('intent')
        op, other_original = str(args['operation'].op_id), str(current[1])
        self.assertNotEqual(other_original, str(args['original_op']))
        before = self.untouched(args['release'])
        with self.with_projection(lambda snapshot: snapshot.recovering.update({op: other_original})), \
                self.assertRaisesRegex(PromotionHold, 'retry differs from the bound recovery intent'):
            self.runtime.recover(**args, terminated=TAKEOVER)
        self.assertEqual(self.untouched(args['release']), before)

    def test_a_ledger_whose_baseline_covers_other_artifacts_is_refused_by_the_binding(self):
        """Pins `set(baseline) == set(artifacts)`: the later baseline check reports a different refusal."""
        args, _, _ = self.interrupted('intent')
        op = str(args['operation'].op_id)
        name = args['release'].images[0].artifact

        def widen(snapshot):
            snapshot.intents[op] = dict(snapshot.intents[op], baseline=dict(snapshot.intents[op]['baseline']))
            snapshot.intents[op]['baseline']['extra-' + name] = snapshot.intents[op]['baseline'][name]
        before = self.untouched(args['release'])
        with self.with_projection(widen), \
                self.assertRaisesRegex(PromotionHold, 'retry differs from the bound recovery intent'):
            self.runtime.recover(**args, terminated=TAKEOVER)
        self.assertEqual(self.untouched(args['release']), before)


class PendingRecoveryGuardTests(Scenario):
    """Pins `not pending or pending == {op}`: an unresolved recovery blocks every other recovery operation.

    The state is reachable without any takeover: the first recovery failed, its retry was refused for lack of
    reconciliation and released the destination lock, so the ledger still lists the recovery as pending.
    """
    GUARD = 'previous HOM recovery is unresolved'

    def pending_after_failed_recovery(self):
        args, _, current = self.interrupted('intent')
        release, op = args['release'], args['operation']
        view = self.endpoint.view
        artifact = release.images[0].artifact
        view.states.write(replace(view.states.read(HOM, artifact), watermark=Watermark(release.ref)))
        view.receipts.create(rules.receipt_for_failure(op, release, release.units[0], OperationPhase.GATES,
                                                       'recovery failed', args['clock'].now()))
        with self.assertRaisesRegex(PromotionHold, 'requires reconciliation to the frozen destination'):
            self.runtime.recover(**args, terminated=TAKEOVER)
        ledger = RetentionLedger(self.endpoint.transport).load()
        self.assertEqual(ledger.pending(), {str(op.op_id)})
        return args, current

    def refused(self, args, other):
        before = self.untouched(args['release'])
        versions = deepcopy(self.endpoint.transport.bucket.versions)
        with patch.object(self.runtime, 'execute_hom_recovery') as runner, \
                patch.object(self.runtime, 'recovery_admission') as admission, \
                self.assertRaisesRegex(PromotionHold, self.GUARD):
            self.runtime.recover(**other)
        runner.assert_not_called()
        admission.assert_not_called()
        self.assertEqual(self.untouched(args['release']), before)
        self.assertIsNone(self.endpoint.view.receipts.read(HOM, other['release'].units[0], other['operation'].op_id))
        ledger = RetentionLedger(self.endpoint.transport).load()
        self.assertEqual(ledger.pending(), {str(args['operation'].op_id)})
        self.assertNotIn(str(other['operation'].op_id), ledger.intents)
        # Records and journal: only the destination lock moved (acquired then released), nothing else was written.
        after = self.endpoint.transport.bucket.versions
        moved = {key for key in set(versions) | set(after) if versions.get(key) != after.get(key)}
        self.assertLessEqual(moved, {LOCK})

    def test_a_recovery_of_another_original_operation_is_refused_while_one_is_pending(self):
        args, current = self.pending_after_failed_recovery()
        release, original = current
        self.assertNotEqual(str(original), str(args['original_op']))
        other = dict(args, release=release, original_op=original,
                     operation=recovery_operation(release, 'op-recover-r701-a1', 'offline'), execution='r701-a1')
        self.refused(args, other)

    def test_another_operation_for_the_same_original_is_refused_while_one_is_pending(self):
        args, _ = self.pending_after_failed_recovery()
        other = dict(args, operation=recovery_operation(args['release'], 'op-recover-r701-a1', 'offline'),
                     execution='r701-a1')
        self.refused(args, other)


class CreateOnceReceiptTests(Scenario):
    def test_an_operation_that_already_has_a_receipt_is_refused_before_any_intent(self):
        """Pins `operation already has a receipt`: no intent, no runner, no stable write for an existing receipt."""
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        target, _ = self.fixture.promote_series(2)
        release, original = target
        operation = recovery_operation(release, 'op-recover-r700-a1', 'offline')
        view = self.endpoint.view
        unit = release.units[0]
        receipt = TerminalReceipt(unit, operation.op_id, HOM, release.ref, TerminalStatus.PROMOTED,
                                  self.fixture.opts['clock'].now(),
                                  tuple((a, release.image(a).digest) for a in unit.unit.members))
        view.receipts.create(receipt)
        args = dict(writer=self.endpoint, reader=self.endpoint, operation=operation, release=release,
                    original_op=original, clock=self.fixture.opts['clock'], foundation=self.fixture.opts['foundation'],
                    authorize=lambda *_: True, root=Path(folder.name) / 'first', execution='r700-a1')
        before = self.untouched(release)
        with patch.object(self.runtime, 'execute_hom_recovery') as runner, \
                self.assertRaisesRegex(PromotionHold, 'already has a receipt'):
            self.runtime.recover(**args)
        runner.assert_not_called()
        after = self.untouched(release)
        self.assertEqual(after, before)
        self.assertFalse(after['ledger'][1])
        self.assertEqual(view.receipts.read(HOM, unit, operation.op_id), receipt)

class R3ReconciliationTests(Scenario):
    def test_the_first_recovery_after_maturity_reconciles_the_r3_records_without_a_replay(self):
        """Pins the R3 reconciliation at the end of the first run, which a replay would otherwise hide."""
        from build_tests.test_hom_retirement_maturity import VersionClient, VersionedBucket
        from distroless_factory.adapters.s3_receipts import S3TerminalReceipts
        fixture = self.fixture
        target = self.endpoint
        target.transport.bucket = bucket = VersionedBucket()
        client = VersionClient(bucket, {'Bucket': target.config.records.bucket,
                                        'ExpectedBucketOwner': target.config.account})
        for method in ('head_object', 'get_object_tagging', 'put_object_tagging'):
            setattr(target.s3, method, getattr(client, method))
        prefix = target.config.registry.repository_prefix
        fixture.destination.aliases = {prefix + image.artifact for image in fixture.release.images}
        fixture.opts['foundation']['retention_profile'] = R3_PROFILE
        ledger = RetentionLedger.for_endpoint(target)
        target.view = replace(target.view, receipts=S3TerminalReceipts(
            target.transport, hom_history=lambda key_prefix: ledger.load().history_bindings(key_prefix)))
        a, b, c, d = fixture.promote_series()
        self.assertFalse(bucket.tags)
        self.assertFalse(ledger.load().matured)
        release, original = b
        operation = recovery_operation(release, 'op-recover-r705-a1', 'model')
        bucket.now += timedelta(days=91)
        with tempfile.TemporaryDirectory() as folder:
            receipts = self.runtime.recover(
                writer=target, reader=target, operation=operation, release=release, original_op=original,
                clock=fixture.opts['clock'], foundation=fixture.opts['foundation'], root=Path(folder) / 'first',
                execution='r705-a1', authorize=lambda *_: True)
        self.assertEqual({r.op_id for r in receipts}, {operation.op_id})
        mature = ledger.load()
        self.assertEqual(set(mature.matured), {self.runtime.release_identity(a[0].ref)})
        keys = mature.completed[str(a[1])]
        self.assertEqual({(key, version): [MATURE_TAG] for key, (version, _) in keys.items()}, bucket.tags)
        self.assertFalse(mature.pending())


if __name__ == '__main__':
    unittest.main()
