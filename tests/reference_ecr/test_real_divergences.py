"""Regression tests for the five real ECR divergences (KI-11 J2).

The hosted conformance run of KI-11 (phase 1) exercised the KI-07 reference model
against the REAL Amazon ECR API and found five behaviours where the model diverged
from the service (44 CONFORMS, 5 DIVERGES, 24 NOT_EXECUTED). The owner decided to
ADJUST the model to the documented and observed semantics of ECR, not to accept the
divergences as exceptions. This module pins each of the five corrections with a
directed regression test fed by the real recorded response.

One test per divergence. Each test:

  * states the semantics now modelled, with the documented source and the observed
    evidence (the fixture below carries the provenance: the run, the source file and
    its SHA-256);
  * drives the model through the public ``ECRClient`` surface and asserts the NEW,
    corrected outcome, which equals what hosted ECR did;
  * asserts the model NO LONGER exhibits the OLD, wrong behaviour, so a revert of the
    model correction fails this test (this is what makes it a regression test, not
    merely a restatement of the new behaviour).

The raw responses of the run are PRESERVED and never altered by this task; they are
the comparison base. The fixture copies only the observed facts each test needs,
each tagged with its origin. No network, no AWS SDK, no credentials.
"""
from __future__ import annotations

import json
import unittest

from tests.reference_ecr.model import DOCKER_MANIFEST_V2, ECRError, FakeWorld, Hypotheses
from tests.reference_ecr.test_reference_model import (
    ACCOUNT,
    OCI_MANIFEST,
    REGION,
    RUNTIME,
    Arranged,
    image_manifest,
    raised,
    sha256,
)

# -- provenance of the real evidence (preserved, not altered by this task) --------
#
# The five divergences were recorded by the KI-11 hosted conformance run below; the
# raw report is the comparison base and this task does not change it. Every observed
# fact a test asserts against is tagged here with its source file and that file's
# SHA-256 (from the run package's SHA256SUMS), so the fixture is traceable to the
# exact bytes it was taken from.
EVIDENCE = {
    "run": "42345720092",
    "window": "dev-v2-j1-20261107",
    "report_json": {
        "path": "factory-v2-ki11-ecr-model-conformance-r42345720092-a1/report.json",
        "sha256": "0abac1394b05598efd6333ecb84f433a0ef3915d2b3234202e78816e342a7af3",
    },
    "report_md": {
        "path": "factory-v2-ki11-ecr-model-conformance-r42345720092-a1/report.md",
        "sha256": "bc006895b3081e94bcb8571c965b014ebbe6a9e13c4f2def8a426d7c99d45b20",
    },
    "full_log": {
        "path": "full.log",
        "sha256": "af90422842db64ece9fc6d14ed8929baacf10076bbe27b6c276deda7eb4bab7f",
    },
}

# The observed outcome of each diverging scenario, copied verbatim from the recorded
# report (the ``note``/``verdict.actual`` fields of report.json). These are what the
# real service did; the model is corrected to match them.
OBSERVED = {
    # SC-M31 / SC-H-12: BatchGetImage of [r1, absent, r1] on an id that exists once.
    "SC-M31": "images=1, failures=1 (one answer per id in order)",
    # SC-M32: BatchGetImage with malformed ids.
    "SC-M32": "Raised(InvalidParameterException, 400)",
    # SC-M50: DescribeImages of an image tagged z-tag then a-tag.
    "SC-M50": "tags lexicographic: False (['z-tag', 'a-tag'])",
    # SC-H-29: re-push of the exact first-push bytes with a conflicting declared type.
    "SC-H-29": "repush of the SAME bytes with "
               "application/vnd.docker.distribution.manifest.v2+json -> "
               "Raised(ImageAlreadyExistsException); inventory single image kept: True",
}


class BatchGetImageCorrelatesByIdentifier(unittest.TestCase):
    """SC-M31 / SC-H-12: BatchGetImage answers each DISTINCT id once, by identifier.

    DOCUMENTED (API_BatchGetImage, ``images``): "a list of image objects
    corresponding to the image references in the request" — no order and no
    one-answer-per-position guarantee. OBSERVED (run 42345720092, SC-M31/SC-H-12):
    a request of [r1, absent, r1] on a tag that exists once returned 1 image and 1
    failure (see OBSERVED['SC-M31']), i.e. the repeated id was answered once and
    correlation was by identifier, not position. The former hypothesis H-12 (one
    answer per requested id, in request order, repeats included) is withdrawn.
    """

    def _repush_request(self):
        arranged = Arranged(FakeWorld())
        arranged.repo()
        arranged.manifest(RUNTIME, "only", tag="r1")
        return arranged.client

    def test_a_repeated_id_is_answered_once(self):
        client = self._repush_request()
        response = client.batch_get_image(
            repositoryName=RUNTIME, imageIds=[{"imageTag": "r1"}, {"imageTag": "absent"}, {"imageTag": "r1"}])
        # NEW, matching hosted ECR: one image (r1) and one failure (absent).
        self.assertEqual(len(response["images"]), 1)
        self.assertEqual(len(response["failures"]), 1)
        self.assertEqual(response["images"][0]["imageId"]["imageTag"], "r1")
        self.assertEqual(response["failures"][0]["imageId"], {"imageTag": "absent"})

    def test_model_no_longer_repeats_the_answer_for_a_repeated_id(self):
        # OLD behaviour (withdrawn H-12): the repeated r1 produced TWO images. A
        # revert to it would make this assertion fail.
        client = self._repush_request()
        response = client.batch_get_image(
            repositoryName=RUNTIME, imageIds=[{"imageTag": "r1"}, {"imageTag": "r1"}])
        tags = [image["imageId"]["imageTag"] for image in response["images"]]
        self.assertNotEqual(tags, ["r1", "r1"], "the repeated id must not be answered twice (SC-M31)")
        self.assertEqual(tags, ["r1"])


class BatchGetImageRejectsMalformedIdsWholeCall(unittest.TestCase):
    """SC-M32: a malformed imageId fails the WHOLE call, not per item.

    DOCUMENTED (API_BatchGetImage, Errors): InvalidParameterException (400) —
    "The specified parameter is invalid". OBSERVED (run 42345720092, SC-M32): a
    BatchGetImage carrying malformed ids raised InvalidParameterException for the
    whole call (see OBSERVED['SC-M32']); it did NOT return the documented per-item
    codes MissingDigestAndTag / InvalidImageDigest / InvalidImageTag. Those codes
    stay in the error table and remain injectable through ``fail_item``, but the
    request's own malformed input is a whole-call error.
    """

    def setUp(self):
        self.arranged = Arranged(FakeWorld())
        self.arranged.repo()
        self.arranged.manifest(RUNTIME, "only", tag="r1")
        self.client = self.arranged.client

    def test_each_malformed_id_shape_fails_the_whole_call(self):
        # Example is not a limit: all three malformed shapes, each alongside a valid id.
        for bad in ({}, {"imageDigest": "sha256:not-hex"}, {"imageTag": "t" * 301}):
            error = raised(self, lambda bad=bad: self.client.batch_get_image(
                repositoryName=RUNTIME, imageIds=[{"imageTag": "r1"}, bad]))
            self.assertEqual((error.code, error.status), ("InvalidParameterException", 400))

    def test_model_no_longer_returns_per_item_codes_for_malformed_input(self):
        # OLD behaviour: these malformed ids were reported as per-item failures with
        # MissingDigestAndTag / InvalidImageDigest / InvalidImageTag and a 200
        # response. A revert would return instead of raising, failing this test.
        with self.assertRaises(ECRError) as caught:
            self.client.batch_get_image(
                repositoryName=RUNTIME,
                imageIds=[{}, {"imageDigest": "sha256:not-hex"}, {"imageTag": "t" * 301}])
        self.assertEqual(caught.exception.code, "InvalidParameterException")

    def test_well_formed_lookup_misses_still_fail_per_item(self):
        # The whole-call rejection is only for MALFORMED shapes; a well-formed id
        # that simply misses is still a per-item ImageNotFound (200 response).
        response = self.client.batch_get_image(
            repositoryName=RUNTIME, imageIds=[{"imageTag": "r1"}, {"imageTag": "absent"}])
        self.assertEqual(len(response["images"]), 1)
        self.assertEqual(response["failures"][0]["failureCode"], "ImageNotFound")


class ImageTagsHaveNoGuaranteedOrder(unittest.TestCase):
    """SC-M50: imageTags are returned without a guaranteed order.

    DOCUMENTED (API_ImageDetail, ``imageTags``): "the list of tags associated with
    this image" — the API Reference states no order. OBSERVED (run 42345720092,
    SC-M50): an image tagged z-tag then a-tag was reported with tags in push order
    ['z-tag', 'a-tag'], which is NOT lexicographic (see OBSERVED['SC-M50']). The
    model makes no order guarantee; a consumer compares tags as a set.
    """

    def setUp(self):
        self.arranged = Arranged(FakeWorld())
        self.arranged.repo(mutability="MUTABLE")
        self.client = self.arranged.client

    def _two_tags(self):
        text, digest = self.arranged.manifest(RUNTIME, "only", tag="z-tag")
        self.client.put_image(repositoryName=RUNTIME, imageManifest=text, imageTag="a-tag")
        details = self.client.describe_images(repositoryName=RUNTIME, imageIds=[{"imageDigest": digest}])
        return details["imageDetails"][0]["imageTags"]

    def test_both_tags_are_present_as_a_set(self):
        self.assertEqual(set(self._two_tags()), {"z-tag", "a-tag"})

    def test_model_no_longer_sorts_the_tags_lexicographically(self):
        # OLD behaviour: tags_of returned sorted(...), so the result would be
        # ['a-tag', 'z-tag']. The corrected model follows push order ('z-tag' first),
        # matching the real ['z-tag', 'a-tag']; a revert to sorting fails this test.
        self.assertEqual(self._two_tags(), ["z-tag", "a-tag"])


class RepushOfSameBytesIsImageAlreadyExists(unittest.TestCase):
    """SC-H-29: re-push of the exact bytes with a conflicting declared type.

    DOCUMENTED (API_PutImage, Errors): ImageAlreadyExistsException — "The specified
    image has already been pushed, and there were no changes to the manifest or
    image tag after the last push." OBSERVED (run 42345720092, SC-H-29): a re-push
    of the exact first-push bytes (same digest), declaring a DIFFERENT
    imageManifestMediaType, was accepted as ImageAlreadyExistsException and left a
    single image of the first type (see OBSERVED['SC-H-29']). ECR decides "no
    change" by the stored bytes, not by the declared header, so the H-19 media-type
    conflict does not override an identical re-push.
    """

    def setUp(self):
        self.arranged = Arranged(FakeWorld())
        self.arranged.repo("plain", mutability="MUTABLE")
        self.client = self.arranged.client
        self.first_type = OCI_MANIFEST
        # The first push: an OCI manifest whose own mediaType is OCI_MANIFEST.
        self.text = image_manifest("only", media_type=OCI_MANIFEST)
        self.arranged.registry.seed_blobs("plain", *self._blobs(self.text))
        first = self.client.put_image(repositoryName="plain", imageManifest=self.text)
        self.digest = first["image"]["imageId"]["imageDigest"]

    @staticmethod
    def _blobs(text):
        document = json.loads(text)
        return [document["config"]["digest"]] + [layer["digest"] for layer in document["layers"]]

    def test_repush_with_conflicting_declared_type_is_already_exists(self):
        error = raised(self, lambda: self.client.put_image(
            repositoryName="plain", imageManifest=self.text, imageManifestMediaType=DOCKER_MANIFEST_V2))
        self.assertEqual((error.code, error.status), ("ImageAlreadyExistsException", 400))

    def test_the_stored_type_is_kept_and_no_second_image_is_minted(self):
        try:
            self.client.put_image(repositoryName="plain", imageManifest=self.text,
                                  imageManifestMediaType=DOCKER_MANIFEST_V2)
        except ECRError:
            pass
        details = self.client.describe_images(repositoryName="plain")["imageDetails"]
        self.assertEqual(len(details), 1)
        self.assertEqual(details[0]["imageDigest"], self.digest)
        self.assertEqual(details[0]["imageManifestMediaType"], self.first_type)

    def test_model_no_longer_rejects_the_identical_repush_with_invalid_parameter(self):
        # OLD behaviour: the H-19 media-type conflict raised InvalidParameterException
        # even for an identical re-push. A revert would raise that code instead of
        # ImageAlreadyExistsException, failing this test.
        with self.assertRaises(ECRError) as caught:
            self.client.put_image(repositoryName="plain", imageManifest=self.text,
                                  imageManifestMediaType=DOCKER_MANIFEST_V2)
        self.assertEqual(caught.exception.code, "ImageAlreadyExistsException")
        self.assertNotEqual(caught.exception.code, "InvalidParameterException")


if __name__ == "__main__":
    unittest.main()
