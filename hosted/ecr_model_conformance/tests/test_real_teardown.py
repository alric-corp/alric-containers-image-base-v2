"""The cleanup of F5 through RealBackend's ledger hooks: complete, with a leftover, and indeterminate."""
import tempfile
import json

from botocore.stub import Stubber

from hosted.ecr_model_conformance import controls, harness, images, scenarios
from hosted.ecr_model_conformance import real_backend as rb
from hosted.ecr_model_conformance.tests import support

CATALOG = ("111122223333", "us-east-1")
NAME = f"{support.PREFIX}{support.RUN_TOKEN}-s01-r01"


class LedgerHookTests(support.OfflineCase):
    """With the KI-07 model behind the double: deletes and re-reads really change and observe state."""

    def arranged(self, ecr, **options):
        real = self.backend(ecr, **options)
        real.create_repository(*CATALOG, "REPO", mutability="MUTABLE")
        preimages = rb.BlobPreimages()
        with preimages.recording():
            image = images.build_images()["S"]
            real._preimages = preimages
            manifest = image.child_manifests()[0]
            real.seed_blobs(*CATALOG, "REPO", *manifest.blobs)
            real.put_image(*CATALOG, repositoryName="REPO", imageManifest=manifest.text)
        return real

    def test_a_complete_cleanup_deletes_the_image_then_the_repository_and_confirms_both_absent(self):
        ecr = support.ModelEcrClient()
        real = self.arranged(ecr)
        before = len(ecr.calls)
        real.ledger.teardown()
        cleanup = [operation for operation, _ in ecr.calls[before:]]
        self.assertEqual(cleanup, ["batch_delete_image", "delete_repository", "describe_images", "describe_repositories"])
        self.assertEqual(ecr.calls[before + 1][1], {"registryId": support.ACCOUNT, "repositoryName": NAME, "force": False})
        self.assertNotIn(NAME, ecr._registry()._repositories)

    def test_a_resource_that_survives_its_deletion_fails_the_cleanup(self):
        ecr = support.ModelEcrClient()
        real = self.arranged(ecr, reread_delays=(0, 2, 5))
        real.ledger.created.remove(next(item for item in real.ledger.created if item[0] == "image"))
        sleeps = []
        real._sleep = sleeps.append
        with self.assertRaises(controls.CleanupIncomplete):  # the image was not recorded: the repository is not empty
            real.ledger.teardown()
        self.assertIn(NAME, ecr._registry()._repositories)  # never forced
        self.assertEqual(sleeps, [2, 5])  # re-read through the whole window before calling it a leftover
        self.assertIn("RepositoryNotEmptyException", " ".join(e.reason for e in real.events if e.kind == "cleanup"))

    def test_a_re_read_that_never_answers_is_indeterminate_and_fails_the_cleanup(self):
        ecr = support.ModelEcrClient()
        real = self.arranged(ecr)
        original = ecr.describe_repositories

        def unanswered(**params):
            from botocore.exceptions import ReadTimeoutError
            ecr.calls.append(("describe_repositories", params))
            raise ReadTimeoutError(endpoint_url="https://api.ecr.us-east-1.amazonaws.com")
        ecr.describe_repositories = unanswered
        with self.assertRaises(controls.CleanupIncomplete) as caught:
            real.ledger.teardown()
        self.assertIn("indeterminate", str(caught.exception))
        ecr.describe_repositories = original

    def test_only_recorded_resources_of_this_backend_are_ever_deleted(self):
        ecr = support.ModelEcrClient()
        real = self.backend(ecr)
        foreign = f"{support.PREFIX}{support.RUN_TOKEN}-s09-r01"
        real._delete("repository", foreign)
        real._delete("repository", "image-base-go1-26")
        real._delete("image", f"{foreign}@sha256:{'a' * 64}")
        self.assertEqual(ecr.calls, [])
        self.assertIsNone(real._exists("repository", foreign))
        self.assertEqual([e.kind for e in real.events], ["cleanup"] * 3)

    def test_the_hooks_never_raise_so_every_recorded_resource_is_re_read(self):
        ecr = support.ModelEcrClient()
        real = self.arranged(ecr)

        def broken(**params):
            ecr.calls.append(("batch_delete_image", params))
            raise ValueError("unexpected")  # not a botocore error: still recorded, still re-read
        ecr.batch_delete_image = broken
        before = len(ecr.calls)
        with self.assertRaises(controls.CleanupIncomplete):
            real.ledger.teardown()
        operations = [operation for operation, _ in ecr.calls[before:]]
        self.assertEqual(operations[:2], ["batch_delete_image", "delete_repository"])
        self.assertIn("describe_images", operations)
        self.assertIn("describe_repositories", operations)


class StubbedLedgerTests(support.OfflineCase):
    def test_an_absent_answer_of_each_kind_confirms_absence(self):
        ecr, _ = self.clients()
        stub = Stubber(ecr)
        stub.activate()
        self.addCleanup(stub.deactivate)
        real = self.backend(ecr)
        stub.add_response("create_repository", {"repository": {"repositoryName": NAME,
                                                               "registryId": support.ACCOUNT},
                                                "ResponseMetadata": dict(support.OK)})
        real.create_repository(*CATALOG, "REPO")
        stub.add_client_error("describe_repositories", "RepositoryNotFoundException", "x", 400,
                              response_meta={"RetryAttempts": 0})
        self.assertIs(real._exists("repository", NAME), False)
        stub.add_response("describe_repositories", {"repositories": [], "ResponseMetadata": dict(support.OK)})
        self.assertIs(real._exists("repository", NAME), False)
        stub.add_response("describe_repositories", {"repositories": [{"repositoryName": NAME}],
                                                    "ResponseMetadata": dict(support.OK)})
        self.assertIs(real._exists("repository", NAME), True)
        stub.add_client_error("describe_repositories", "AccessDeniedException", "x", 400,
                              response_meta={"RetryAttempts": 0})
        self.assertIsNone(real._exists("repository", NAME))


class RunStopsOnCleanupFailureTests(support.OfflineCase):
    def test_a_failed_cleanup_stops_the_run_and_fails_it(self):
        ecr = support.ModelEcrClient()

        def stuck(**params):  # every repository survives its deletion
            ecr.calls.append(("delete_repository", params))
            return {"repository": {}, "ResponseMetadata": dict(support.OK)}
        ecr.delete_repository = stuck
        catalog = [sc for sc in scenarios.all_scenarios() if sc.id in ("SC-M04", "SC-M08", "SC-M09")]
        masker = rb.Masker(support.config())
        preimages = rb.BlobPreimages()
        with preimages.recording():
            rows, failed = harness.run_real_catalog(catalog, ecr=ecr, config=support.config(), preimages=preimages,
                                                    masker=masker, sleep=lambda s: None, clock=lambda: 0.0,
                                                    reread_delays=(0,))
        self.assertTrue(failed)
        self.assertEqual([row["class"] for row in rows], ["CONFORMS", "NOT_STARTED", "NOT_STARTED"])
        self.assertFalse(rows[0]["cleanup"]["complete"])
        self.assertEqual(harness.real_exit(rows, failed), harness.EXIT_CLEANUP)


if __name__ == "__main__":
    import unittest
    unittest.main()
