"""R1 (#53) traceability by scenario ID for the HOM copy and the HOM recovery: LC-23, A2-14, LC-38.

They reuse the in-memory two-account model of ``build_tests/test_promote_hom.py`` (the same way
``test_hom_recovery_dispatch.py`` and ``test_hom_recovery_followup_408.py`` do) and call the real
``ClosureReader.collect``, ``oci.publish`` and ``runtime.recover``. Nothing here reaches AWS or a workflow.

LC-23 proves the referrers only. Attachments in the legacy tag scheme are outside this test: the V2 writes and
copies referrers by digest, and whether that trecho is applicable is a decision of the Owner (#53/7489794701).
A2-14 proves that the copy carries the signature, SBOM and provenance referrers with the same digests, without a
rebuild. It does not run cosign: reading those attestations from a real destination is a hosted proof.
"""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from build_tests import test_promote_hom as fixtures
from prefetch_candidate import PrefetchError
from distroless_factory.lifecycle.hom_promotion import PromotionHold, verify_gates
from distroless_factory.lifecycle.identity import OperationId
from distroless_factory.lifecycle.model import Environment, Gate, Operation

HOM = Environment.HOM
ROLES = {'signature', 'sbom', 'provenance'}


def role_of(registry, referrer):
    """The role a referrer carries, read from its single layer blob (``seed`` writes ``role + subject``)."""
    layer = json.loads(registry.manifests[referrer])['layers'][0]['digest']
    blob = registry.blobs[layer].decode()
    return next(role for role in ROLES if blob.startswith(role))


class CopyTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.dev = fixtures.Registry('111111111111', 'source')
        self.hom = fixtures.Registry('222222222222', 'target')
        self.index = self.dev.seed()

    def copy(self, name='dev'):
        closure = fixtures.collect(self.dev, self.root / name, self.index)
        fixtures.publish(self.hom, self.hom.account, self.hom.repo, self.root / name, closure)
        return closure

    def children(self):
        return [item['digest'] for item in json.loads(self.dev.manifests[self.index])['manifests']]

    def test_lc_23_copy_includes_referrers_without_build(self):
        closure = self.copy()
        subjects = {subject for subject, refs in closure.referrers if refs}
        self.assertEqual(subjects, set(self.dev.refs))
        self.assertEqual(len(subjects), 3)  # the index and its two platform manifests
        for subject in subjects:
            with self.subTest(subject=subject[:19]):
                # The destination carries exactly the referrers of the origin, by digest.
                self.assertEqual(set(self.hom.refs[subject]), set(self.dev.refs[subject]))
                self.assertEqual(len(self.hom.refs[subject]), len(self.dev.refs[subject]))
        self.assertEqual(sum(len(refs) for refs in self.hom.refs.values()), 5)
        # No build: nothing in the destination that the origin does not have, and the other way round.
        self.assertEqual(self.hom.manifests, self.dev.manifests)
        self.assertEqual(self.hom.blobs, self.dev.blobs)
        self.assertEqual(fixtures.collect(self.hom, self.root / 'hom', self.index), closure)

    def test_lc_23_a_referrer_lost_by_the_destination_is_not_the_same_copy(self):
        # Counter-proof: with one referrer of the index missing the destination closure differs, even though
        # every manifest and the tag of the index would still match.
        closure = self.copy()
        lost = self.hom.refs[self.index].pop()
        self.assertIn(lost, self.dev.refs[self.index])
        self.assertNotEqual(fixtures.collect(self.hom, self.root / 'hom', self.index), closure)
        # And an origin whose mandatory referrer is absent is refused before anything is copied.
        self.dev.refs[self.index] = []
        with self.assertRaisesRegex(PromotionHold, 'referrer is absent'):
            fixtures.collect(self.dev, self.root / 'no-referrer', self.index)

    def test_a2_14_copy_preserves_signature_slsa_spdx_and_digests_without_rebuild(self):
        closure = self.copy()
        children = self.children()
        self.assertEqual(len(children), 2)
        # The index keeps its signature, SBOM and provenance; each platform manifest keeps its SBOM.
        self.assertEqual({role_of(self.hom, ref) for ref in self.hom.refs[self.index]}, ROLES)
        for child in children:
            self.assertEqual({role_of(self.hom, ref) for ref in self.hom.refs[child]}, {'sbom'})
        for subject, refs in self.dev.refs.items():
            for ref in refs:
                # Same referrer digest, same bundle blob, and the referrer still names its own subject.
                self.assertEqual(self.hom.manifests[ref], self.dev.manifests[ref])
                layer = json.loads(self.hom.manifests[ref])['layers'][0]['digest']
                self.assertEqual(self.hom.blobs[layer], self.dev.blobs[layer])
                self.assertEqual(json.loads(self.hom.manifests[ref])['subject']['digest'], subject)
        # No rebuild: every manifest digest of the origin is, unchanged, a manifest of the destination.
        self.assertEqual(set(self.dev.manifests), set(self.hom.manifests))
        self.assertEqual({k: set(v) for k, v in self.hom.refs.items()}, {k: set(v) for k, v in self.dev.refs.items()})

    def test_a2_14_a_signature_that_no_longer_names_the_subject_is_refused(self):
        # Counter-proof: a signature referrer moved to another subject no longer names its subject and is refused.
        closure = self.copy()
        self.assertEqual(closure, fixtures.collect(self.hom, self.root / 'same', self.index))
        signature = next(ref for ref in self.hom.refs[self.index] if role_of(self.hom, ref) == 'signature')
        child = self.children()[0]
        self.hom.refs[self.index].remove(signature)
        self.hom.refs[child].append(signature)
        with self.assertRaisesRegex(PrefetchError, 'does not point back at its subject'):
            fixtures.collect(self.hom, self.root / 'moved', self.index)


class RecoveryTests(unittest.TestCase):
    """``runtime.recover`` over the promotion fixture of ``test_promote_hom`` (the model of two accounts)."""

    def setUp(self):
        self.fixture = fixtures.ComposedPromotionTests()
        self.addCleanup(self.fixture.doCleanups)
        self.fixture.setUp()
        self.runtime = self.fixture.runtime
        self.endpoint = self.fixture.endpoints[1]
        self.expired, (self.target, self.original), *_ = self.fixture.promote_series()
        self.prefix = self.endpoint.config.registry.repository_prefix
        self.fixture.destination.aliases = {self.prefix + image.artifact for image in self.target.images}
        self.operation = Operation(OperationId.parse('op-recover-r700-a1'), HOM, self.target.ref,
                                   self.target.units, 'offline test')
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)

    def recover(self, name, **overrides):
        arguments = dict(
            writer=self.endpoint, reader=self.endpoint, operation=self.operation, release=self.target,
            original_op=self.original, clock=self.fixture.opts['clock'], foundation=self.fixture.opts['foundation'],
            root=Path(self.folder.name) / name, authorize=lambda *_: True, execution='r700-a1')
        return self.runtime.recover(**(arguments | overrides))

    def stable(self):
        return {image.artifact: self.endpoint.view.registry.read_stable(HOM, image.artifact).digest
                for image in self.target.images}

    def ledger(self):
        from retention import RetentionLedger
        return RetentionLedger(self.endpoint.transport).load()

    def mark_everything_the_ledger_keeps(self):
        from retention import tag_manifest
        snapshot = self.ledger()
        for op in {op for window in snapshot.windows.values() for op in window}:
            for artifact, digests in snapshot.reserved[op].manifests.items():
                for digest in digests:
                    tag_manifest(self.endpoint.ecr, self.endpoint.ecr, self.endpoint.config.account,
                                 self.prefix + artifact, digest, expire=False)

    def test_lc_38_recovery_is_blocked_by_missing_retention_marks(self):
        # The retention profile is active and the retained manifests carry no keep mark: the bytes the recovery
        # needs are not protected from expiry, so it refuses before the first write of stable.
        self.fixture.opts['foundation']['retention_profile'] = 'D59-v1'
        before_stable, before_ledger = self.stable(), self.ledger()
        write_stable = self.endpoint.view.registry.write_stable
        with patch.object(self.endpoint.view.registry, 'write_stable', side_effect=write_stable) as write:
            with self.assertRaisesRegex(PromotionHold, 'missing or contradictory mark'):
                self.recover('without-marks')
        self.assertEqual(write.call_count, 0)
        self.assertEqual(self.stable(), before_stable)
        self.assertEqual(self.ledger().pending(), set())
        self.assertEqual(self.ledger().sequence, before_ledger.sequence)
        self.assertFalse(self.ledger().recovered_ops)
        # Control: with the keep marks in place the same call recovers the release and writes stable once per member.
        self.mark_everything_the_ledger_keeps()
        with patch.object(self.endpoint.view.registry, 'write_stable', side_effect=write_stable) as write:
            receipts = self.recover('with-marks')
        self.assertEqual(write.call_count, len(self.target.images))
        self.assertEqual(len(receipts), len(self.target.units))
        self.assertEqual(self.stable(), {image.artifact: image.digest for image in self.target.images})

    def test_lc_38_recovery_is_blocked_by_a_failed_trust_or_scan_gate(self):
        # The gates of the destination run again before any write: TRUST or SCAN FAILED on a member stops it.
        world = self.fixture.world
        before_stable, before_ledger = self.stable(), self.ledger()
        self.endpoint.gates.side_effect = lambda release, root, op: verify_gates(
            world.ports.verifier, HOM, release)
        write_stable = self.endpoint.view.registry.write_stable
        for gate in (Gate.TRUST, Gate.SCAN):
            with self.subTest(gate=gate.value):
                world.gate_failures[self.target.images[-1].artifact, gate] = f'{gate.value} failed on the copy'
                with patch.object(self.endpoint.view.registry, 'write_stable', side_effect=write_stable) as write:
                    with self.assertRaisesRegex(PromotionHold, 'inconclusive'):
                        self.recover(f'failed-{gate.value}')
                self.assertEqual(write.call_count, 0)
                self.assertEqual(self.stable(), before_stable)
                self.assertEqual(self.ledger().sequence, before_ledger.sequence)
                self.assertEqual(self.ledger().pending(), set())
                world.gate_failures.clear()
        # Control: with both gates passing the same call recovers.
        with patch.object(self.endpoint.view.registry, 'write_stable', side_effect=write_stable) as write:
            self.assertEqual(len(self.recover('gates-pass')), len(self.target.units))
        self.assertEqual(write.call_count, len(self.target.images))

    def test_lc_38_recovery_is_blocked_for_an_expired_release(self):
        # The first release of the series left the retention window: its manifests are retired, so recovering it
        # is refused before the first write of stable, and nothing changes in stable or in the ledger.
        expired, original = self.expired
        self.assertIn(self.runtime.release_identity(expired.ref), self.ledger().retired)
        operation = Operation(OperationId.parse('op-recover-r701-a1'), HOM, expired.ref, expired.units, 'offline test')
        before_stable, before_ledger = self.stable(), self.ledger()
        write_stable = self.endpoint.view.registry.write_stable
        with patch.object(self.endpoint.view.registry, 'write_stable', side_effect=write_stable) as write:
            with self.assertRaisesRegex(PromotionHold, 'outside'):
                self.recover('expired', operation=operation, release=expired, original_op=original)
        self.assertEqual(write.call_count, 0)
        self.assertEqual(self.stable(), before_stable)
        self.assertEqual(self.ledger().pending(), set())
        self.assertEqual(self.ledger().sequence, before_ledger.sequence)
        self.assertFalse(self.ledger().recovered_ops)
        # Control A: the release that is still inside the window recovers with its own operation.
        with patch.object(self.endpoint.view.registry, 'write_stable', side_effect=write_stable) as write:
            receipts = self.recover('in-window')
        self.assertEqual(write.call_count, len(self.target.images))
        self.assertEqual(len(receipts), len(self.target.units))
        self.assertEqual(self.stable(), {image.artifact: image.digest for image in self.target.images})
        # Control B: a second fixture with three promotions keeps the first release inside the window. The same
        # release, the same promotion of origin and the same operation r701 as the refused call recover there,
        # so the only thing that differs from the refusal is the expiry condition.
        other = fixtures.ComposedPromotionTests()
        self.addCleanup(other.doCleanups)
        other.setUp()
        kept, kept_original = other.promote_series(total=3)[0]
        self.assertEqual(kept.ref, expired.ref)
        self.assertEqual(kept_original, original)
        endpoint = other.endpoints[1]
        from retention import RetentionLedger
        self.assertNotIn(other.runtime.release_identity(kept.ref), RetentionLedger(endpoint.transport).load().retired)
        prefix = endpoint.config.registry.repository_prefix
        other.destination.aliases = {prefix + image.artifact for image in kept.images}
        operation = Operation(OperationId.parse('op-recover-r701-a1'), HOM, kept.ref, kept.units, 'offline test')
        write_stable = endpoint.view.registry.write_stable
        with patch.object(endpoint.view.registry, 'write_stable', side_effect=write_stable) as write:
            receipts = other.runtime.recover(
                writer=endpoint, reader=endpoint, operation=operation, release=kept, original_op=kept_original,
                clock=other.opts['clock'], foundation=other.opts['foundation'],
                root=Path(self.folder.name) / 'retained', authorize=lambda *_: True, execution='r700-a1')
        self.assertEqual(write.call_count, len(kept.images))
        self.assertEqual(len(receipts), len(kept.units))
        self.assertEqual({image.artifact: endpoint.view.registry.read_stable(HOM, image.artifact).digest
                          for image in kept.images}, {image.artifact: image.digest for image in kept.images})

    def test_lc_38_recovery_is_blocked_by_a_quarantined_digest(self):
        # One digest of the retained closure is quarantined: recovery refuses before the first write of stable.
        manifests = self.ledger().target(str(self.original)).manifests
        digest = next(member for members in manifests.values() for member in members)
        before_stable, before_ledger = self.stable(), self.ledger()
        write_stable = self.endpoint.view.registry.write_stable
        with patch.object(self.endpoint.view.registry, 'write_stable', side_effect=write_stable) as write:
            with self.assertRaisesRegex(PromotionHold, 'quarantined digest'):
                self.recover('quarantined', quarantined=frozenset({digest}))
        self.assertEqual(write.call_count, 0)
        self.assertEqual(self.stable(), before_stable)
        self.assertEqual(self.ledger().pending(), set())
        self.assertEqual(self.ledger().sequence, before_ledger.sequence)
        self.assertFalse(self.ledger().recovered_ops)
        # Control: the same call without the quarantine recovers the release and writes stable once per member.
        with patch.object(self.endpoint.view.registry, 'write_stable', side_effect=write_stable) as write:
            receipts = self.recover('not-quarantined')
        self.assertEqual(write.call_count, len(self.target.images))
        self.assertEqual(len(receipts), len(self.target.units))
        self.assertEqual(self.stable(), {image.artifact: image.digest for image in self.target.images})


if __name__ == '__main__':
    unittest.main()
