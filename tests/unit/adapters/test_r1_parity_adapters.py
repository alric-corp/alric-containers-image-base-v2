"""R1 (#53) traceability by scenario ID for adapter behaviors that already exist: LC-16, LC-21, LC-22, LC-25, LC-26.

Each test calls the real adapter or use case over the reference models and asserts the effect (puts, versions,
bytes, ``RecordConflict``, ``ALREADY_PRESENT``), then the negative counter-proof. The scenario IDs are those of
``tests/fixtures/scenarios/catalog.json``. These tests add no behavior: they name the proof and strengthen the
predicate. A green run proves the adapters over the reference models and the scripted answers. It proves
nothing about hosted ECR, hosted S3 or a real cosign run (the content of an SPDX predicate on a real image is a
hosted proof, E3).

The ``TestCase`` base of ``test_ecr_registry`` has no test of its own, so importing it does not run anything again.
"""
from dataclasses import replace
import json
import unittest
from unittest import mock

from distroless_factory.adapters.ecr_registry import STABLE_TAG
from distroless_factory.adapters.hom_records import PromotionRecords
from distroless_factory.lifecycle.model import OperationPhase
from distroless_factory.lifecycle.ports import CreateOutcome, RecordConflict, RecordIntegrityError
from distroless_factory.lifecycle.usecases import Attempt, UnitOutcome, execute_promotion, plan_promotion
from tests.reference_ecr.model import OCI_INDEX
from tests.reference_s3.model import FakeBucket
from tests.unit.adapters import test_ecr_usecase as ecr_usecase
from tests.unit.adapters import test_s3_receipts as receipts_module
from tests.unit.adapters import test_s3_releases as releases_module
from tests.unit.adapters import test_trust_policy as trust_module
from tests.unit.adapters.ecr_model_transport import ACCOUNT, repository_of, stable_digests
from tests.unit.adapters.model_transport import ModelTransport
from tests.unit.adapters.test_ecr_registry import (
    DEV as REGISTRY_DEV, GO, INDEX_DIGEST, INDEX_TEXT, REPO, RegistryCase, candidate, fetched, get_step,
)
from tests.unit.lifecycle.usecase_fakes import DEV, OP, PY, context


class StableWriteTests(RegistryCase):
    def test_lc_16_stable_write_uses_exact_original_manifest_and_checks_remote_digest(self):
        self.model(GO)
        text, digest = self.publisher.index(REPO, 'r100')
        self.assertIsNone(self.registry.write_stable(REGISTRY_DEV, candidate(GO, digest)))
        # One read of the original bytes by digest and one PutImage, nothing else, before the remote read.
        self.assertEqual([call[0] for call in self.transport.calls], ['get_manifest', 'put_image'])
        received = self.transport.outcomes[0].images[0].manifest
        put = self.transport.calls[1]
        self.assertEqual(put, ('put_image', ACCOUNT, REPO, received, OCI_INDEX, STABLE_TAG, digest))
        self.assertIs(put[3], received)  # the very text object fetched: never re-encoded or rebuilt
        self.assertEqual(received, text)
        self.assertEqual(self.transport.count('put_image'), 1)
        # The remote digest is read apart from the write, by the adapter and by an observer of its own.
        self.assertEqual(self.registry.read_stable(REGISTRY_DEV, GO).digest, digest)
        self.assertEqual(self.transport.calls[-1][0], 'describe_tag')
        self.assertEqual(stable_digests(self.observer, REPO), [digest])

    def test_lc_16_bytes_that_do_not_prove_the_digest_send_no_put(self):
        # Counter-proof: only the exact original text may reach PutImage.
        compact = json.dumps(json.loads(INDEX_TEXT), separators=(',', ':'))
        for label, manifest in (('compact re-serialization', compact), ('trailing newline removed', INDEX_TEXT.rstrip('\n')),
                                ('extra whitespace', INDEX_TEXT + ' ')):
            with self.subTest(case=label):
                transport, registry = self.scripted(get_step(fetched(manifest)))
                self.write_fails(RecordIntegrityError, candidate(GO, INDEX_DIGEST), registry)
                self.assertEqual([call[0] for call in transport.calls], ['get_manifest'])


class ImmutableRecordTests(unittest.TestCase):
    def test_lc_21_changed_immutable_record_is_rejected(self):
        # Release record under one identity: a changed body, or only a changed provenance, is a conflict.
        bucket, _, adapter = releases_module.arrangement(page_size=1)
        original = releases_module.release()
        self.assertEqual(adapter.create_release(original, releases_module.PROVENANCE), CreateOutcome.CREATED)
        versions = bucket.list_object_versions(releases_module.RELEASE_KEY)
        body = bucket.get_object(releases_module.RELEASE_KEY).body
        self.assertEqual(len(versions.versions), 1)
        changes = ((replace(original, source_sha='b' * 40), releases_module.PROVENANCE),
                   (original, {**releases_module.PROVENANCE, 'signature': 'other'}))
        for changed, provenance in changes:
            with self.subTest(changed=changed.source_sha, provenance=provenance.get('signature')):
                with self.assertRaises(RecordConflict):
                    adapter.create_release(changed, provenance)
                self.assertEqual(bucket.list_object_versions(releases_module.RELEASE_KEY), versions)
                self.assertEqual(bucket.get_object(releases_module.RELEASE_KEY).body, body)
        # The same bytes again are not a conflict and write nothing.
        self.assertEqual(adapter.create_release(original, releases_module.PROVENANCE), CreateOutcome.ALREADY_PRESENT)
        self.assertEqual(bucket.list_object_versions(releases_module.RELEASE_KEY), versions)

    def test_lc_21_changed_terminal_receipt_is_rejected(self):
        # The same rule on the terminal receipt of an operation.
        bucket, transport, adapter = receipts_module.arrangement()
        key, receipt = receipts_module.KEY, receipts_module.RECEIPT
        self.assertEqual(adapter.create(receipt), CreateOutcome.CREATED)
        versions = bucket.list_object_versions(key)
        body = bucket.get_object(key, version_id=versions.versions[0].version_id).body
        other = replace(receipt, digests=(('go1-26', 'sha256:' + 'c' * 64), ('go1-26-dev', 'sha256:' + 'd' * 64)))
        self.assertNotEqual(other, receipt)
        with self.assertRaises(RecordConflict):
            adapter.create(other)
        self.assertEqual(bucket.list_object_versions(key), versions)
        self.assertEqual(bucket.get_object(key, version_id=versions.versions[0].version_id).body, body)
        self.assertEqual(adapter.read(receipts_module.ENV, receipts_module.UNIT, receipts_module.OP), receipt)
        self.assertEqual(adapter.create(receipt), CreateOutcome.ALREADY_PRESENT)
        self.assertEqual(bucket.list_object_versions(key), versions)


class SpdxAttestationTests(unittest.TestCase):
    def check(self, runner, **changes):
        arguments = dict(manifest_digests=trust_module._resolver)
        arguments.update(changes)
        signer = trust_module.AcceptedSigner(trust_module.IDENTITY)
        return trust_module.CosignTrustCheck(runner, signer, **arguments).check(
            trust_module.Environment.DEV, trust_module.ProducerIdentity(
                'alric-corp/alric-containers-image-base-v2', 1424800881, 178685987),
            trust_module._image(), trust_module.REFERENCE)

    def test_lc_22_spdx_requires_verified_original_predicate_and_exact_subject(self):
        runner = trust_module.FakeRunner()
        conclusion = self.check(runner)
        self.assertTrue(conclusion.satisfied)
        spdx = [call.arguments for call in runner.calls
                if call.arguments[0] == 'verify-attestation' and call.arguments[call.arguments.index('--type') + 1] == 'spdxjson']
        # Three SPDX attestations: the index and each platform manifest, each on the exact digest of its subject.
        self.assertEqual([arguments[-1] for arguments in spdx],
                         [trust_module.REFERENCE, f'{trust_module.REPO}@{trust_module.AMD64_DIGEST}',
                          f'{trust_module.REPO}@{trust_module.ARM64_DIGEST}'])
        for call in runner.calls:
            arguments = call.arguments
            self.assertEqual(arguments[arguments.index('--certificate-identity') + 1], trust_module.IDENTITY)
            self.assertEqual(arguments[arguments.index('--certificate-oidc-issuer') + 1],
                             trust_module.GITHUB_OIDC_ISSUER)
            self.assertNotIn('--certificate-identity-regexp', arguments)

    def test_lc_22_a_failed_spdx_attestation_on_any_subject_is_not_satisfied(self):
        # Counter-proof: failing exactly one of the three SPDX runs, in turn, never satisfies the check.
        for failing in range(3):
            with self.subTest(failing_spdx_run=failing):
                seen = []

                class Failing(trust_module.FakeRunner):
                    def run(self, call):
                        self.calls.append(call)
                        arguments = call.arguments
                        if arguments[0] == 'verify-attestation' and arguments[arguments.index('--type') + 1] == 'spdxjson':
                            seen.append(arguments[-1])
                            return trust_module._completion(1 if len(seen) - 1 == failing else 0)
                        return trust_module._completion(0)
                conclusion = self.check(Failing())
                self.assertFalse(conclusion.satisfied)
                self.assertEqual(len(seen), failing + 1)  # it stops at the first failure

    def test_lc_22_a_reference_that_is_not_the_exact_subject_runs_nothing(self):
        for reference in (f'{trust_module.REPO}:stable', trust_module.REFERENCE.replace('a' * 64, 'b' * 64)):
            with self.subTest(reference=reference):
                runner = trust_module.FakeRunner()
                signer = trust_module.AcceptedSigner(trust_module.IDENTITY)
                conclusion = trust_module.CosignTrustCheck(runner, signer, manifest_digests=trust_module._resolver).check(
                    trust_module.Environment.DEV, trust_module.ProducerIdentity(
                        'alric-corp/alric-containers-image-base-v2', 1424800881, 178685987),
                    trust_module._image(), reference)
                self.assertFalse(conclusion.satisfied)
                self.assertEqual(runner.calls, [])


class HomManifestTests(unittest.TestCase):
    def arranged(self):
        source = PromotionRecords(ModelTransport(FakeBucket()), releases_module.DEV)
        source.create_release(releases_module.release(), releases_module.PROVENANCE)
        bucket = FakeBucket()
        transport = mock.Mock(wraps=ModelTransport(bucket))
        return source.original(releases_module.REF), bucket, transport, PromotionRecords(transport, releases_module.HOM), source

    def test_lc_25_divergent_hom_manifest_for_the_same_release_is_rejected(self):
        original, bucket, _, target, _ = self.arranged()
        key = releases_module.RELEASE_KEY.replace('/DEV/', '/HOM/')
        # A HOM manifest of the same release, with other bytes, is already there.
        target.create_release(replace(releases_module.release(), source_sha='b' * 40), releases_module.PROVENANCE)
        before = target.original(releases_module.REF)
        versions = bucket.list_object_versions(key)
        self.assertEqual(len(versions.versions), 1)
        self.assertNotEqual(before.body, original.body)
        with self.assertRaises(RecordConflict):
            target.copy_original(releases_module.REF, original)
        self.assertEqual(target.original(releases_module.REF), before)
        self.assertEqual(bucket.list_object_versions(key), versions)  # still one version, same bytes

    def test_lc_25_identical_hom_manifest_replays_without_a_second_put_and_dev_cannot_receive_it(self):
        original, bucket, transport, target, source = self.arranged()
        key = releases_module.RELEASE_KEY.replace('/DEV/', '/HOM/')
        self.assertEqual(target.copy_original(releases_module.REF, original), CreateOutcome.CREATED)
        versions = bucket.list_object_versions(key)
        self.assertEqual(len(versions.versions), 1)
        transport.reset_mock()
        self.assertEqual(target.copy_original(releases_module.REF, original), CreateOutcome.ALREADY_PRESENT)
        transport.put_if_absent.assert_not_called()
        self.assertEqual(bucket.list_object_versions(key), versions)
        self.assertEqual(target.original(releases_module.REF).body, original.body)
        with self.assertRaises(RecordIntegrityError):  # a DEV endpoint never receives the HOM copy
            source.copy_original(releases_module.REF, original)


class TargetTagTests(unittest.TestCase):
    def execute(self, other_writer):
        run = ecr_usecase.arrange(True)
        plan = plan_promotion(run.ports, DEV, OP)
        python = repository_of('python3-13')
        patcher = None
        if other_writer:
            real_put = run.client.put_image

            def put_then_other_writer(**request):
                answer = real_put(**request)
                if request['repositoryName'] == python:
                    run.publisher.point(python, 'stable', ecr_usecase.PUBLISHED['python3-13', 99][0])
                return answer
            patcher = mock.patch.object(run.client, 'put_image', wraps=run.client.put_image,
                                        side_effect=put_then_other_writer)
            patcher.start()
            self.addCleanup(patcher.stop)
        run.start = len(run.world.calls)
        run.report = execute_promotion(run.ports, plan, context())
        run.end = len(run.world.calls)
        return run, python

    def test_lc_26_target_tag_resolving_to_another_digest_blocks_the_release(self):
        run, python = self.execute(other_writer=True)
        report = run.report
        self.assertEqual((report.attempt, report.cause), (Attempt.CONCLUDED, None))
        self.assertIs(report.aggregate_ready, False)
        blocked = report.unit(ecr_usecase.PY13)
        self.assertEqual((blocked.outcome, blocked.phase), (UnitOutcome.FAILED, OperationPhase.READ_BACK))
        self.assertNotIn(ecr_usecase.PY13, report.promoted)
        # Never rewritten and never compensated: one put, and stable stays where the other writer left it.
        self.assertEqual(len(ecr_usecase.EcrUseCaseTests.puts(run, 'python3-13')), 1)
        self.assertEqual(stable_digests(run.observer, python), [ecr_usecase.OLDER.image('python3-13').digest])
        # V2 isolates the unit: the witness unit that runs after it is promoted (LC-48), the release is not.
        self.assertEqual(report.unit(PY).outcome, UnitOutcome.PROMOTED)

    def test_lc_26_without_the_other_writer_the_same_release_is_ready(self):
        run, python = self.execute(other_writer=False)
        self.assertIs(run.report.aggregate_ready, True)
        self.assertEqual(run.report.promoted, ecr_usecase.UNITS)
        self.assertEqual(stable_digests(run.observer, python), [ecr_usecase.NEWER.image('python3-13').digest])


if __name__ == '__main__':
    unittest.main()
