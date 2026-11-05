"""F1 and F2 of the review of 6b6682d: ownership in the cleanup, and reads bound to named test repositories.

F1: a repository is deleted only when this run's CreateRepository was answered with success. A create with
no answer is never recorded or deleted, whatever the name looks like, and when it may have reached the
service the name is reported as a possible leftover (exit 3). F2: DescribeRepositories without names, or
paged, is refused before any request; every other read needs its repositoryName.
"""
import json
import pathlib
import tempfile

from botocore.exceptions import ClientError, ConnectTimeoutError, EndpointConnectionError, ReadTimeoutError
from botocore.stub import Stubber

from hosted.ecr_model_conformance import harness, scenarios
from hosted.ecr_model_conformance import real_backend as rb
from hosted.ecr_model_conformance.tests import support

CATALOG = (scenarios.ACCOUNT, scenarios.REGION)
NAME = f"{support.PREFIX}{support.RUN_TOKEN}-s01-r01"
ENDPOINT = "https://api.ecr.us-east-1.amazonaws.com"


class Ownership(support.OfflineCase):
    def run_case(self, ecr, ids=("SC-M04",)):
        catalog = [next(s for s in scenarios.all_scenarios() if s.id == ident) for ident in ids]
        preimages = rb.BlobPreimages()
        with preimages.recording():
            rows, failed = harness.run_real_catalog(
                catalog, ecr=ecr, config=support.config(), preimages=preimages,
                masker=rb.Masker(support.config()), sleep=lambda _: None, clock=lambda: 0.0, reread_delays=(0,))
        return rows, harness.real_exit(rows, failed)

    def preexisting(self, error):
        """A model whose first create hits a repository that already exists, and whose answer is lost."""
        ecr = support.ModelEcrClient()
        ecr._registry().create_repository(NAME)
        original, seen = ecr.create_repository, []

        def lost(**params):
            try:
                original(**params)
            except ClientError as refused:
                seen.append(refused.response["Error"]["Code"])
            raise error
        ecr.create_repository = lost
        return ecr, seen

    def deletes(self, ecr):
        return [params for operation, params in ecr.calls if operation in ("delete_repository", "batch_delete_image")]

    def test_a_lost_answer_never_adopts_a_repository_that_already_existed(self):
        ecr, seen = self.preexisting(ReadTimeoutError(endpoint_url=ENDPOINT))
        rows, code = self.run_case(ecr)
        self.assertEqual(seen, ["RepositoryAlreadyExistsException"])
        self.assertEqual(self.deletes(ecr), [])
        self.assertIn(NAME, ecr._registry()._repositories)
        cleanup = rows[0]["cleanup"]
        self.assertEqual((cleanup["recorded"], cleanup["created"], cleanup["complete"]), (0, [], False))
        self.assertEqual(cleanup["possible_leftovers"], [{"repository": "s01-r01", "reason": "CreateRepository had no answer"}])
        self.assertEqual(rows[0]["class"], harness.INCONCLUSIVE)
        self.assertIn("possible leftover: s01-r01", rows[0]["reason"])
        self.assertEqual(code, harness.EXIT_CLEANUP)

    def test_a_connection_that_was_never_made_deletes_nothing_and_leaves_no_possible_leftover(self):
        for error in (ConnectTimeoutError(endpoint_url=ENDPOINT), EndpointConnectionError(endpoint_url=ENDPOINT)):
            with self.subTest(error=type(error).__name__):
                ecr = support.ModelEcrClient()
                ecr._registry().create_repository(NAME)
                attempts = []

                def never_sent(**params):
                    attempts.append(params)
                    raise error
                ecr.create_repository = never_sent
                rows, code = self.run_case(ecr, ("SC-M04", "SC-M08"))
                self.assertEqual(len(attempts), 1)
                self.assertEqual(self.deletes(ecr), [])
                self.assertIn(NAME, ecr._registry()._repositories)
                self.assertEqual(rows[0]["class"], harness.INCONCLUSIVE)
                self.assertEqual(rows[0]["cleanup"]["possible_leftovers"], [])
                self.assertTrue(rows[0]["cleanup"]["complete"])
                self.assertEqual(rows[1]["class"], harness.NOT_STARTED)  # the run stops
                self.assertEqual(code, harness.EXIT_HARNESS)

    def test_every_other_failure_without_an_answer_may_have_reached_the_service(self):
        from botocore.exceptions import ConnectionClosedError
        for error in (ReadTimeoutError(endpoint_url=ENDPOINT), ConnectionClosedError(endpoint_url=ENDPOINT)):
            with self.subTest(error=type(error).__name__):
                ecr, _ = self.preexisting(error)
                rows, code = self.run_case(ecr)
                self.assertEqual(len(rows[0]["cleanup"]["possible_leftovers"]), 1)
                self.assertEqual(code, harness.EXIT_CLEANUP)

    def test_a_server_error_on_the_create_is_a_possible_leftover_and_a_client_error_is_not(self):
        for status, code, leftover in ((500, "ServerException", 1), (503, "ServiceUnavailableException", 1),
                                       (400, "InvalidParameterException", 0), (400, "AccessDeniedException", 0),
                                       (400, "ThrottlingException", 0)):
            with self.subTest(code=code):
                ecr = support.ModelEcrClient()

                def refused(**params):
                    raise support.client_error(code, status, "CreateRepository")
                ecr.create_repository = refused
                real = self.backend(ecr)
                with self.assertRaises(rb.ArrangementRefused):
                    real.create_repository(*CATALOG, "REPO")
                self.assertEqual(len(real.possible_leftovers), leftover)
                self.assertEqual(real.ledger.created, [])
                self.assertEqual(self.deletes(ecr), [])
                self.assertEqual(real.stopped, bool(leftover))

    def test_after_a_create_without_an_answer_nothing_is_recorded_and_the_run_is_stopped(self):
        ecr, _ = self.preexisting(ReadTimeoutError(endpoint_url=ENDPOINT))
        real = self.backend(ecr)
        with self.assertRaises(rb.Inconclusive) as caught:
            real.create_repository(*CATALOG, "REPO")
        self.assertTrue(caught.exception.may_have_reached)
        self.assertEqual((real.ledger.created, real._created, real.stopped), ([], set(), True))
        with self.assertRaises(rb.RunStopped):
            real.describe_images(*CATALOG, repositoryName="REPO")
        real._delete("repository", NAME)  # the hook refuses a name this run did not create
        self.assertEqual(self.deletes(ecr), [])
        self.assertIn("cleanup", [event.kind for event in real.events])

    def test_controls_a_collision_with_an_answer_is_preserved_and_a_confirmed_create_is_cleaned(self):
        ecr = support.ModelEcrClient()
        ecr._registry().create_repository(NAME)
        rows, code = self.run_case(ecr, ("SC-M04", "SC-M08"))
        self.assertIn(NAME, ecr._registry()._repositories)
        self.assertEqual([op for op, _ in ecr.calls], ["create_repository"])
        self.assertEqual((rows[0]["cleanup"]["recorded"], rows[1]["class"], code),
                         (0, harness.NOT_STARTED, harness.EXIT_HARNESS))
        ecr = support.ModelEcrClient()
        rows, code = self.run_case(ecr)
        self.assertFalse(ecr._registry()._repositories)
        self.assertEqual(rows[0]["cleanup"]["created"], ["s01-r01"])
        self.assertEqual(rows[0]["cleanup"]["created_confirmed_absent"], ["s01-r01"])
        self.assertEqual((rows[0]["cleanup"]["possible_leftovers"], code), ([], harness.EXIT_OK))

    def test_the_report_names_the_possible_leftover_by_alias_only(self):
        ecr = support.ModelEcrClient()
        original, first = ecr.create_repository, []

        def applied_then_lost(**params):
            original(**params)  # the service applied the create; the answer never arrives
            first.append(params["repositoryName"])
            raise ReadTimeoutError(endpoint_url=ENDPOINT)
        ecr.create_repository = applied_then_lost
        _, sts = self.clients()
        stub = Stubber(sts)
        stub.add_response("get_caller_identity", {"Account": support.ACCOUNT, "Arn": support.CALLER_ARN,
                                                  "UserId": "AROAEXAMPLE:x", "ResponseMetadata": dict(support.OK)})
        stub.activate()
        self.addCleanup(stub.deactivate)
        out = pathlib.Path(tempfile.mkdtemp()) / "report"
        code = harness.main(support.real_args(**{"--report-dir": str(out)}),
                            session_factory=lambda profile: self.session(),
                            clients_factory=lambda session, cfg: (ecr, sts), sleep=lambda s: None)
        self.assertEqual(code, harness.EXIT_CLEANUP)
        self.assertEqual(self.deletes(ecr), [])
        self.assertIn(first[0], ecr._registry()._repositories)  # left as it is: not deleted by this run
        report = json.loads((out / "report.json").read_text(encoding="utf-8"))
        self.assertEqual(len(report["possible_leftovers"]), 1)
        self.assertTrue(report["cleanup_failed"])
        self.assertEqual(report["counts"].get("INCONCLUSIVE"), 1)  # the scenario that created; the rest did not start
        self.assertNotIn("CONFORMS", report["counts"])
        markdown = (out / "report.md").read_text(encoding="utf-8")
        self.assertIn("Possible leftovers", markdown)
        for text in (markdown, json.dumps(report)):
            self.assertNotIn(first[0], text)
            self.assertNotIn(support.PREFIX + support.RUN_TOKEN, text)


class ReadsStayWithNamedTestRepositories(support.OfflineCase):
    def setUp(self):
        super().setUp()
        self.ecr, _ = self.clients()
        self.stub = Stubber(self.ecr)
        self.stub.activate()
        self.addCleanup(self.stub.deactivate)

    def test_describe_repositories_without_names_or_only_paged_is_refused_before_the_request(self):
        for params in ({}, {"nextToken": "opaque"}, {"repositoryNames": []}, {"repositoryNames": ()},
                       {"repositoryNames": None}, {"repositoryNames": "REPO"},
                       {"repositoryNames": ["REPO"], "nextToken": "opaque"},
                       {"repositoryNames": ["REPO"], "maxResults": 5}, {"maxResults": 5},
                       {"registryId": scenarios.ACCOUNT}):
            with self.subTest(params=params):
                real = self.backend(self.ecr)
                with self.assertRaises(rb.HarnessFault):
                    real.describe_repositories(*CATALOG, **params)
                self.assertEqual(real.calls, [])
                self.assertEqual([e.kind for e in real.events], ["harness_error"])
        self.stub.assert_no_pending_responses()

    def test_every_other_read_needs_its_repository_name(self):
        for method in ("describe_images", "batch_get_image", "list_image_referrers", "batch_check_layer_availability"):
            for params in ({}, {"repositoryName": ""}, {"repositoryName": None}, {"nextToken": "opaque"},
                           {"imageIds": [{"imageTag": "a"}]}):
                with self.subTest(method=method, params=params):
                    real = self.backend(self.ecr)
                    with self.assertRaises(rb.HarnessFault):
                        getattr(real, method)(*CATALOG, **params)
                    self.assertEqual(real.calls, [])

    def test_the_named_form_still_goes_out_under_the_prefix(self):
        self.stub.add_response("describe_repositories", {"repositories": [{"repositoryName": NAME}],
                                                         "ResponseMetadata": dict(support.OK)},
                               {"registryId": support.ACCOUNT, "repositoryNames": [NAME]})
        real = self.backend(self.ecr)
        answer = real.describe_repositories(*CATALOG, repositoryNames=["REPO"])
        self.assertEqual(answer.response["repositories"][0]["repositoryName"], "REPO")
        self.stub.assert_no_pending_responses()
