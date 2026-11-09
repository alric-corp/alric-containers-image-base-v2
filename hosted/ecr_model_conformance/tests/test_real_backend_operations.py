"""RealBackend operation by operation, with botocore.stub.Stubber on a real boto3 ECR client.

Each test states the exact request (the Stubber refuses any other parameter) and the answer, and
checks the outcome the scenario sees. The real-endpoint tests answer through ``before-send`` instead,
so botocore's endpoint, retry handler and JSON parser run for real (lesson 2: botocore 1.43.114).
"""
import os
from unittest import mock

import botocore.awsrequest
from botocore.exceptions import ConnectTimeoutError, EndpointConnectionError, ReadTimeoutError
from botocore.stub import Stubber

from hosted.ecr_model_conformance import backend as neutral
from hosted.ecr_model_conformance import images
from hosted.ecr_model_conformance import real_backend as rb
from hosted.ecr_model_conformance.tests import support

CATALOG_ACCOUNT, CATALOG_REGION = "111122223333", "us-east-1"
NAME = f"{support.PREFIX}{support.RUN_TOKEN}-s01-r01"   # the first catalog name of scenario 1
OTHER = f"{support.PREFIX}{support.RUN_TOKEN}-s01-r02"
DIGEST = "sha256:" + "a" * 64
REQUIRED = {"batch_get_image": {"imageIds": [{"imageTag": "stable"}]},
            "list_image_referrers": {"subjectId": {"imageDigest": DIGEST}},
            "batch_check_layer_availability": {"layerDigests": [DIGEST]},
            "put_image": {"imageManifest": "{}"}}


def meta(**extra):
    return dict(support.OK, **extra)


class _Body:
    def __init__(self, data):
        self._data = data

    def stream(self, **kwargs):
        yield self._data


def http(status, body):
    def answer(request, **kwargs):
        return botocore.awsrequest.AWSResponse(request.url, status, {"Content-Type": "application/x-amz-json-1.1",
                                                                     "x-amzn-RequestId": "example"}, _Body(body))
    return answer


class StubbedCase(support.OfflineCase):
    def setUp(self):
        super().setUp()
        self.ecr, self.sts = self.clients()
        self.stub = Stubber(self.ecr)
        self.stub.activate()
        self.addCleanup(self.stub.deactivate)
        self.real = self.backend(self.ecr)

    def created(self, name="REPO", mutability="MUTABLE"):
        self.stub.add_response("create_repository", {"repository": {"repositoryName": NAME}, "ResponseMetadata": meta()},
                               {"registryId": support.ACCOUNT, "repositoryName": NAME, "imageTagMutability": mutability})
        self.real.create_repository(CATALOG_ACCOUNT, CATALOG_REGION, name, mutability=mutability)


class ReadTests(StubbedCase):
    def test_each_read_carries_the_configured_registry_and_a_test_name_and_maps_the_answer_back(self):
        detail = {"registryId": support.ACCOUNT, "repositoryName": NAME, "imageDigest": DIGEST,
                  "imageTags": ["stable"], "imageManifestMediaType": images.OCI_INDEX}
        cases = (
            ("describe_images", {"imageIds": [{"imageTag": "stable"}]}, {"imageDetails": [detail]}),
            ("batch_get_image", {"imageIds": [{"imageDigest": DIGEST}]},
             {"images": [{"registryId": support.ACCOUNT, "repositoryName": NAME, "imageId": {"imageDigest": DIGEST},
                          "imageManifest": "{}"}], "failures": []}),
            ("list_image_referrers", {"subjectId": {"imageDigest": DIGEST}}, {"referrers": []}),
            ("batch_check_layer_availability", {"layerDigests": [DIGEST]},
             {"layers": [{"layerDigest": DIGEST, "layerAvailability": "AVAILABLE"}], "failures": []}),
        )
        for operation, params, answer in cases:
            with self.subTest(operation=operation):
                self.stub.add_response(operation, dict(answer, ResponseMetadata=meta()),
                                       dict(params, registryId=support.ACCOUNT, repositoryName=NAME))
                outcome = getattr(self.real, operation)(CATALOG_ACCOUNT, CATALOG_REGION, repositoryName="REPO",
                                                        **params)
                self.assertIsInstance(outcome, neutral.Returned)
                self.assertNotIn("ResponseMetadata", outcome.response)
                text = repr(outcome.response)
                self.assertNotIn(support.ACCOUNT, text)
                self.assertNotIn(NAME, text)
        details = self.real.calls
        self.assertEqual([call["operation"] for call in details],
                         ["DescribeImages", "BatchGetImage", "ListImageReferrers", "BatchCheckLayerAvailability"])
        # each call records the matrix action that authorizes it: ListImageReferrers by ecr:BatchGetImage
        self.assertEqual([call["action"] for call in details],
                         ["ecr:DescribeImages", "ecr:BatchGetImage", "ecr:BatchGetImage",
                          "ecr:BatchCheckLayerAvailability"])
        self.assertTrue(all(call["retry_attempts"] == 0 for call in details))
        self.stub.assert_no_pending_responses()

    def test_the_answer_is_mapped_back_to_the_catalog_addressing(self):
        repository = {"registryId": support.ACCOUNT, "repositoryName": NAME,
                      "repositoryArn": f"arn:aws:ecr:us-east-1:{support.ACCOUNT}:repository/{NAME}",
                      "repositoryUri": f"{support.ACCOUNT}.dkr.ecr.us-east-1.amazonaws.com/{NAME}"}
        self.stub.add_response("describe_repositories", {"repositories": [repository], "ResponseMetadata": meta()},
                               {"registryId": support.ACCOUNT, "repositoryNames": [NAME, OTHER]})
        outcome = self.real.describe_repositories(CATALOG_ACCOUNT, CATALOG_REGION, repositoryNames=["REPO", "plain"])
        self.assertEqual(outcome.response["repositories"][0], {
            "registryId": CATALOG_ACCOUNT, "repositoryName": "REPO",
            "repositoryArn": f"arn:aws:ecr:us-east-1:{CATALOG_ACCOUNT}:repository/REPO",
            "repositoryUri": f"{CATALOG_ACCOUNT}.dkr.ecr.us-east-1.amazonaws.com/REPO"})

    def test_a_digest_or_a_manifest_with_the_same_digits_is_not_rewritten(self):
        digest = "sha256:" + support.ACCOUNT + "b" * 52
        manifest = '{"note":"%s"}' % support.ACCOUNT
        self.stub.add_response("batch_get_image", {"images": [{"imageId": {"imageDigest": digest}, "imageManifest": manifest,
                                                               "registryId": support.ACCOUNT}], "failures": [],
                                                   "ResponseMetadata": meta()})
        outcome = self.real.batch_get_image(CATALOG_ACCOUNT, CATALOG_REGION, repositoryName="REPO",
                                            imageIds=[{"imageDigest": digest}])
        image = outcome.response["images"][0]
        self.assertEqual((image["imageId"]["imageDigest"], image["imageManifest"], image["registryId"]),
                         (digest, manifest, CATALOG_ACCOUNT))

    def test_registry_id_is_always_explicit_and_a_catalog_registry_id_is_translated(self):
        for given in ({}, {"registryId": CATALOG_ACCOUNT}):
            with self.subTest(given=given):
                self.stub.add_response("describe_images", {"imageDetails": [], "ResponseMetadata": meta()},
                                       {"registryId": support.ACCOUNT, "repositoryName": NAME})
                self.real.describe_images(CATALOG_ACCOUNT, CATALOG_REGION, repositoryName="REPO", **given)
        self.stub.assert_no_pending_responses()

    def test_documented_errors_are_raised_with_their_code_and_status(self):
        cases = (("describe_images", "ImageNotFoundException"), ("describe_images", "RepositoryNotFoundException"),
                 ("batch_get_image", "InvalidParameterException"), ("put_image", "ImageAlreadyExistsException"),
                 ("put_image", "LayersNotFoundException"), ("list_image_referrers", "ValidationException"),
                 ("batch_check_layer_availability", "RepositoryNotFoundException"),
                 ("describe_repositories", "RepositoryNotFoundException"))
        self.created()
        for operation, code in cases:
            with self.subTest(operation=operation, code=code):
                self.stub.add_client_error(operation, code, "documented", 400, response_meta={"RetryAttempts": 0})
                params = REQUIRED.get(operation, {})
                if operation == "describe_repositories":
                    outcome = self.real.describe_repositories(CATALOG_ACCOUNT, CATALOG_REGION, repositoryNames=["REPO"])
                else:
                    outcome = getattr(self.real, operation)(CATALOG_ACCOUNT, CATALOG_REGION, repositoryName="REPO",
                                                            **params)
                self.assertEqual(outcome, neutral.Raised(code, 400))
        self.assertEqual([e.kind for e in self.real.events], [])

    def test_answers_that_say_nothing_about_the_model_are_recorded_inconclusive(self):
        for code, status in (("AccessDeniedException", 400), ("ThrottlingException", 400), ("ServerException", 500),
                             ("LimitExceededException", 400), ("KmsException", 400), ("SomethingElse", 503),
                             ("UnrecognizedClientException", 403)):
            with self.subTest(code=code):
                real = self.backend(self.ecr)
                self.stub.add_client_error("describe_images", code, "x", status, response_meta={"RetryAttempts": 0})
                outcome = real.describe_images(CATALOG_ACCOUNT, CATALOG_REGION, repositoryName="REPO")
                self.assertEqual(outcome, neutral.Raised(code, status))
                self.assertEqual([e.kind for e in real.events], ["inconclusive"])

    def test_a_retried_answer_is_a_harness_error(self):
        self.stub.add_response("describe_images", {"imageDetails": [], "ResponseMetadata": meta(RetryAttempts=1)})
        self.real.describe_images(CATALOG_ACCOUNT, CATALOG_REGION, repositoryName="REPO")
        self.assertEqual([e.kind for e in self.real.events], ["harness_error"])

    def test_client_side_validation_is_a_harness_error_and_nothing_is_sent(self):
        self.stub.deactivate()  # Let the actual serializer validate, without a missing Stubber response.
        with mock.patch.object(self.ecr._endpoint, "_send") as send:
            with self.assertRaises(rb.HarnessFault):
                self.real.describe_images(CATALOG_ACCOUNT, CATALOG_REGION, repositoryName="REPO", maxResults=0)
            send.assert_not_called()
        self.assertEqual(self.real.calls[0]["outcome"], "not sent")
        self.assertEqual(self.real.calls[0]["code"], "ParamValidationError")


class NotExecutableTests(StubbedCase):
    def test_another_account_region_or_registry_and_the_arrangements_without_action_send_nothing(self):
        calls = (
            lambda b: b.describe_images("444455556666", CATALOG_REGION, repositoryName="REPO"),
            lambda b: b.describe_images(CATALOG_ACCOUNT, "sa-east-1", repositoryName="REPO"),
            lambda b: b.describe_images(CATALOG_ACCOUNT, CATALOG_REGION, repositoryName="REPO", registryId="444455556666"),
            lambda b: b.grant_account(CATALOG_ACCOUNT, CATALOG_REGION, "REPO", "444455556666"),
            lambda b: b.set_image_status(CATALOG_ACCOUNT, CATALOG_REGION, "REPO", DIGEST, "ARCHIVED"),
            lambda b: b.set_blob_availability(CATALOG_ACCOUNT, CATALOG_REGION, "REPO", DIGEST, "ARCHIVED"),
            lambda b: b.fail(CATALOG_ACCOUNT, CATALOG_REGION, "put_image", code="ServerException"),
            lambda b: b.fail_item(CATALOG_ACCOUNT, CATALOG_REGION, "batch_get_image", "ImageNotFound"),
            lambda b: b.create_repository("444455556666", CATALOG_REGION, "REPO"),
        )
        for index, call in enumerate(calls):
            with self.subTest(index=index):
                real = self.backend(self.ecr)
                with self.assertRaises(rb.NotExecutable):
                    call(real)
                self.assertEqual(real.calls, [])
                self.assertEqual([e.kind for e in real.events], ["not_executable"])
        self.stub.assert_no_pending_responses()

    def test_the_backend_never_forces_a_hypothesis_reading(self):
        self.assertFalse(self.real.supports_hypothesis_switch("translate_on_tag_read"))

    def test_an_operation_outside_the_matrix_is_refused_before_the_client(self):
        for operation in ("set_repository_policy", "update_image_storage_class", "get_authorization_token",
                          "delete_lifecycle_policy", "put_image_tag_mutability"):
            with self.subTest(operation=operation):
                with self.assertRaises(rb.HarnessFault):
                    self.real._call(operation, {"registryId": support.ACCOUNT})
        self.assertEqual(self.real.calls, [])

    def test_only_the_matrix_operations_are_ever_looked_up_on_the_client(self):
        looked_up = []

        class Recorder:
            def __getattr__(inner, name):
                looked_up.append(name)
                return getattr(self.ecr, name)

        real = self.backend(Recorder())
        reads = ("describe_images", "batch_get_image", "list_image_referrers", "batch_check_layer_availability")
        for operation in reads + ("describe_repositories", "create_repository"):
            self.stub.add_client_error(operation, "InvalidParameterException", "x", 400,
                                       response_meta={"RetryAttempts": 0})
        for name in reads:
            getattr(real, name)(CATALOG_ACCOUNT, CATALOG_REGION, repositoryName="REPO", **REQUIRED.get(name, {}))
        real.describe_repositories(CATALOG_ACCOUNT, CATALOG_REGION, repositoryNames=["REPO"])
        with self.assertRaises(rb.ArrangementRefused):
            real.create_repository(CATALOG_ACCOUNT, CATALOG_REGION, "REPO")
        self.assertTrue(set(looked_up) <= set(rb.OPERATION_ACTIONS), looked_up)


class WriteTests(StubbedCase):
    def test_a_write_to_a_repository_this_run_did_not_create_sends_nothing(self):
        with self.assertRaises(rb.HarnessFault):
            self.real.put_image(CATALOG_ACCOUNT, CATALOG_REGION, repositoryName="REPO", imageManifest="{}")
        with self.assertRaises(rb.HarnessFault):
            self.real.seed_blobs(CATALOG_ACCOUNT, CATALOG_REGION, "REPO", DIGEST)
        self.assertEqual(self.real.calls, [])

    def test_create_repository_sends_the_mutability_and_the_filters_and_records_the_repository(self):
        self.stub.add_response("create_repository", {"repository": {"repositoryName": NAME}, "ResponseMetadata": meta()},
                               {"registryId": support.ACCOUNT, "repositoryName": NAME,
                                "imageTagMutability": "IMMUTABLE_WITH_EXCLUSION",
                                "imageTagMutabilityExclusionFilters": [{"filterType": "WILDCARD", "filter": "stable"}]})
        self.assertIsNone(self.real.create_repository(CATALOG_ACCOUNT, CATALOG_REGION, "REPO",
                                                      mutability="IMMUTABLE_WITH_EXCLUSION",
                                                      exclusion_filters=("stable",)))
        self.assertEqual(self.real.ledger.created, [("repository", NAME)])

    def test_an_existing_test_repository_stops_the_run_and_is_never_recorded_or_touched(self):
        self.stub.add_client_error("create_repository", "RepositoryAlreadyExistsException", "exists", 400,
                                   response_meta={"RetryAttempts": 0})
        with self.assertRaises(rb.ArrangementRefused):
            self.real.create_repository(CATALOG_ACCOUNT, CATALOG_REGION, "REPO")
        self.assertTrue(self.real.stopped)
        self.assertEqual(self.real.ledger.created, [])
        with self.assertRaises(rb.RunStopped):
            self.real.describe_images(CATALOG_ACCOUNT, CATALOG_REGION, repositoryName="REPO")
        self.real.ledger.teardown()  # nothing recorded: nothing deleted, nothing re-read
        self.assertEqual(len(self.real.calls), 1)
        self.assertIn("stop", [e.kind for e in self.real.events])

    def test_a_refused_creation_is_an_observation_but_an_environment_refusal_is_inconclusive(self):
        self.stub.add_client_error("create_repository", "InvalidParameterException", "x", 400,
                                   response_meta={"RetryAttempts": 0})
        with self.assertRaises(rb.ArrangementRefused) as caught:
            self.real.create_repository(CATALOG_ACCOUNT, CATALOG_REGION, "x-IMMUTABLE_WITH_EXCLUSION",
                                        mutability="IMMUTABLE_WITH_EXCLUSION")
        self.assertEqual(caught.exception.code, "InvalidParameterException")
        self.assertEqual(self.real.events, [])
        real = self.backend(self.ecr)
        self.stub.add_client_error("create_repository", "AccessDeniedException", "x", 400,
                                   response_meta={"RetryAttempts": 0})
        with self.assertRaises(rb.ArrangementRefused):
            real.create_repository(CATALOG_ACCOUNT, CATALOG_REGION, "REPO")
        self.assertEqual([e.kind for e in real.events], ["inconclusive"])

    def test_put_image_records_the_image_before_the_request(self):
        self.created()
        manifest = images.build_images()["S"].text
        digest = images._digest(manifest)
        self.stub.add_client_error("put_image", "ServerException", "x", 500, response_meta={"RetryAttempts": 0})
        outcome = self.real.put_image(CATALOG_ACCOUNT, CATALOG_REGION, repositoryName="REPO", imageManifest=manifest)
        self.assertEqual(outcome, neutral.Raised("ServerException", 500))
        self.assertEqual(self.real.ledger.created, [("repository", NAME), ("image", f"{NAME}@{digest}")])

    def test_seed_blobs_uploads_exactly_the_recorded_bytes_of_each_digest(self):
        self.created()
        preimages = rb.BlobPreimages()
        with preimages.recording():
            digest = images._blob("seed-test")
        data = b"ki11-model-conformance-blob:seed-test"
        self.real._preimages = preimages
        upload_id = "00000000-0000-0000-0000-000000000001"
        target = {"registryId": support.ACCOUNT, "repositoryName": NAME}
        self.stub.add_response("initiate_layer_upload", {"uploadId": upload_id, "partSize": 10485760,
                                                         "ResponseMetadata": meta()}, dict(target))
        self.stub.add_response("upload_layer_part", {"lastByteReceived": len(data) - 1, "ResponseMetadata": meta()},
                               dict(target, uploadId=upload_id, partFirstByte=0, partLastByte=len(data) - 1,
                                    layerPartBlob=data))
        self.stub.add_response("complete_layer_upload", {"layerDigest": digest, "ResponseMetadata": meta()},
                               dict(target, uploadId=upload_id, layerDigests=[digest]))
        self.real.seed_blobs(CATALOG_ACCOUNT, CATALOG_REGION, "REPO", digest)
        # an existing layer is already there: tolerated, nothing else sent
        self.stub.add_response("initiate_layer_upload", {"uploadId": upload_id, "partSize": 1, "ResponseMetadata": meta()})
        self.stub.add_response("upload_layer_part", {"lastByteReceived": 1, "ResponseMetadata": meta()})
        self.stub.add_client_error("complete_layer_upload", "LayerAlreadyExistsException", "x", 400,
                                   response_meta={"RetryAttempts": 0})
        self.real.seed_blobs(CATALOG_ACCOUNT, CATALOG_REGION, "REPO", digest)
        self.stub.assert_no_pending_responses()
        self.assertEqual(self.real.events, [])

    def test_a_digest_without_recorded_bytes_or_a_refused_upload_is_never_hidden(self):
        self.created()
        with self.assertRaises(rb.HarnessFault):
            self.real.seed_blobs(CATALOG_ACCOUNT, CATALOG_REGION, "REPO", DIGEST)
        self.assertEqual(len(self.real.calls), 1)  # only the creation
        preimages = rb.BlobPreimages()
        with preimages.recording():
            digest = images._blob("refused")
        self.real._preimages = preimages
        self.stub.add_client_error("initiate_layer_upload", "KmsException", "x", 400, response_meta={"RetryAttempts": 0})
        with self.assertRaises(rb.ArrangementRefused):
            self.real.seed_blobs(CATALOG_ACCOUNT, CATALOG_REGION, "REPO", digest)
        self.assertIn("inconclusive", [e.kind for e in self.real.events])

    def test_recording_restores_the_catalog_derivation_and_refuses_another_one(self):
        original = images._blob
        preimages = rb.BlobPreimages()
        with preimages.recording():
            self.assertGreaterEqual(len(preimages), 10)  # the shared image set's blobs
        self.assertIs(images._blob, original)
        with mock.patch.object(images, "_blob", lambda label: "sha256:" + "0" * 64):
            other = rb.BlobPreimages()
            with other.recording():
                images._blob("x")
            self.assertEqual(len(other), 0)


class NoAnswerTests(support.OfflineCase):
    """Through the real endpoint: a before-send handler stands for the network."""

    def setUp(self):
        super().setUp()
        self.ecr, _ = self.clients()
        self.sent = []

    def answer_with(self, handler):
        def counted(request, **kwargs):
            self.sent.append(request.url)
            return handler(request, **kwargs)
        self.ecr.meta.events.register("before-send.ecr", counted)

    def test_a_timeout_or_a_connection_error_is_inconclusive_and_never_a_lost_response(self):
        for error in (ReadTimeoutError(endpoint_url="https://api.ecr.us-east-1.amazonaws.com"),
                      ConnectTimeoutError(endpoint_url="https://api.ecr.us-east-1.amazonaws.com"),
                      EndpointConnectionError(endpoint_url="https://api.ecr.us-east-1.amazonaws.com")):
            with self.subTest(error=type(error).__name__):
                self.ecr.meta.events.unregister("before-send.ecr", unique_id="ki11-raise")

                def raise_it(request, **kwargs):
                    self.sent.append(request.url)
                    raise error
                self.ecr.meta.events.register("before-send.ecr", raise_it, unique_id="ki11-raise")
                real = self.backend(self.ecr)
                before = len(self.sent)
                with self.assertRaises(rb.Inconclusive):
                    real.describe_images(CATALOG_ACCOUNT, CATALOG_REGION, repositoryName="REPO")
                self.assertEqual(len(self.sent) - before, 1)  # one request, not retried
                self.assertEqual([e.kind for e in real.events], ["inconclusive"])
                self.assertEqual(real.calls[0]["outcome"], "no answer")

    def test_an_error_body_is_parsed_by_botocore_into_code_and_status_with_one_request(self):
        self.answer_with(http(400, b'{"__type":"RepositoryNotFoundException","message":"none"}'))
        real = self.backend(self.ecr)
        outcome = real.describe_images(CATALOG_ACCOUNT, CATALOG_REGION, repositoryName="REPO")
        self.assertEqual(outcome, neutral.Raised("RepositoryNotFoundException", 400))
        self.assertEqual(real.calls[0]["retry_attempts"], 0)
        self.assertEqual(len(self.sent), 1)

    def test_a_server_error_is_not_retried_and_is_inconclusive(self):
        self.answer_with(http(500, b'{"__type":"ServerException","message":"busy"}'))
        real = self.backend(self.ecr)
        outcome = real.describe_images(CATALOG_ACCOUNT, CATALOG_REGION, repositoryName="REPO")
        self.assertEqual(outcome, neutral.Raised("ServerException", 500))
        self.assertEqual(len(self.sent), 1)
        self.assertEqual([e.kind for e in real.events], ["inconclusive"])

    def test_a_success_body_is_returned_with_retry_attempts_zero(self):
        self.answer_with(http(200, b'{"imageDetails":[]}'))
        real = self.backend(self.ecr)
        self.assertEqual(real.describe_images(CATALOG_ACCOUNT, CATALOG_REGION, repositoryName="REPO"),
                         neutral.Returned({"imageDetails": []}))
        self.assertEqual(real.calls[0]["retry_attempts"], 0)
        self.assertEqual(real.events, [])


class ClientTests(support.OfflineCase):
    def test_both_clients_are_regional_and_never_retry(self):
        ecr, sts = self.clients()
        for client, service in ((ecr, "ecr"), (sts, "sts")):
            with self.subTest(service=service):
                self.assertEqual(rb.client_problems(client, service, "us-east-1"), [])
                self.assertEqual(client.meta.config.retries, {"total_max_attempts": 1, "mode": "standard"})
        self.assertEqual(ecr.meta.endpoint_url, "https://api.ecr.us-east-1.amazonaws.com")
        self.assertEqual(sts.meta.endpoint_url, "https://sts.us-east-1.amazonaws.com")

    def test_a_configured_endpoint_in_the_environment_is_ignored(self):
        with mock.patch.dict(os.environ, {"AWS_ENDPOINT_URL": "https://example.invalid",
                                          "AWS_ENDPOINT_URL_ECR": "https://example.invalid",
                                          "AWS_ENDPOINT_URL_STS": "https://example.invalid"}):
            ecr, sts = self.clients()
        self.assertEqual(ecr.meta.endpoint_url, "https://api.ecr.us-east-1.amazonaws.com")
        self.assertEqual(sts.meta.endpoint_url, "https://sts.us-east-1.amazonaws.com")

    def test_a_region_whose_endpoint_is_not_the_expected_one_is_refused(self):
        with self.assertRaises(rb.HarnessFault):
            rb.new_clients(self.session("cn-north-1"), support.config(region="cn-north-1"))

    def test_a_run_creates_only_the_ecr_and_the_sts_clients(self):
        created = []
        session = self.session()
        original = session.client

        def recorded(service, *args, **kwargs):
            created.append(service)
            return original(service, *args, **kwargs)
        session.client = recorded
        rb.new_clients(session, support.config())
        self.assertEqual(created, ["ecr", "sts"])  # no S3 client: the evidence never goes to AWS

    def test_only_a_boto3_session_is_accepted(self):
        with self.assertRaises(TypeError):
            rb.new_clients(object(), support.config())

    def test_a_client_that_could_retry_or_is_for_another_service_or_region_is_refused(self):
        ecr, sts = self.clients()
        self.assertEqual(rb.client_problems(sts, "ecr", "us-east-1"),
                         ["the ecr client is for another service", "the ecr client endpoint is not the regional endpoint"])
        self.assertIn("the ecr client is in another region", rb.client_problems(ecr, "ecr", "us-west-2"))
        retrying = self.session().client("ecr", region_name="us-east-1")
        self.assertIn("the ecr client may retry", rb.client_problems(retrying, "ecr", "us-east-1"))


if __name__ == "__main__":
    import unittest
    unittest.main()
