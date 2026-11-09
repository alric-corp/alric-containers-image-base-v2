"""Creation ownership with the pinned SDK parser, synthetic HTTP and an in-memory service.

Only the HTTP transport is replaced: invalid replies pass through botocore itself. A successful
test asserts the required product behavior, unlike the frozen review probes that asserted defects.
"""
import contextlib
import io
import json
import pathlib
import tempfile
from unittest import mock

from botocore.awsrequest import AWSResponse
from botocore.exceptions import BotoCoreError, ConnectTimeoutError
from botocore.parsers import ResponseParserError
from botocore.stub import Stubber

from hosted.ecr_model_conformance import harness, scenarios
from hosted.ecr_model_conformance import real_backend as rb
from hosted.ecr_model_conformance.tests import support

CATALOG = (scenarios.ACCOUNT, scenarios.REGION)
NAME = f"{support.PREFIX}{support.RUN_TOKEN}-s01-r01"


class RawBody:
    def __init__(self, body):
        self.body = body

    def stream(self, amt=None, decode_content=False):
        yield self.body


def confirmation(params, **changes):
    name = params["repositoryName"]
    repository = {"repositoryName": name, "registryId": support.ACCOUNT,
                  "repositoryArn": f"arn:aws:ecr:{support.REGION}:{support.ACCOUNT}:repository/{name}",
                  "repositoryUri": f"{support.ACCOUNT}.dkr.ecr.{support.REGION}.amazonaws.com/{name}"}
    repository.update(changes)
    return json.dumps({"repository": repository}).encode()


class CreationConfirmation(support.OfflineCase):
    def run_case(self, body, *, preexisting=False, applied=False, exported=False, status=200,
                 program_error=None, configure_sdk=None):
        sdk, sts = self.clients()
        if configure_sdk is not None:
            configure_sdk(sdk)
        model = support.ModelEcrClient()
        if preexisting:
            model._registry().create_repository(NAME)
        original, wire, answers = model.create_repository, [], []

        def transport(request):
            params = json.loads(request.body)
            wire.append(params)
            if applied:
                original(**params)
            content = body(params) if callable(body) else body
            return AWSResponse(request.url, status, {"content-type": "application/x-amz-json-1.1"}, RawBody(content))

        def first_create(**params):
            if wire:
                return original(**params)
            answer = sdk.create_repository(**params)
            answers.append(answer)
            if program_error is not None:
                raise program_error
            return answer

        model.create_repository = first_create
        with mock.patch.object(sdk._endpoint, "_send", side_effect=transport):
            if exported:
                with tempfile.TemporaryDirectory() as directory, Stubber(sts) as stub:
                    stub.add_response("get_caller_identity", {
                        "Account": support.ACCOUNT, "Arn": support.CALLER_ARN,
                        "UserId": "SYNTHETIC", "ResponseMetadata": dict(support.OK)}, {})
                    output = pathlib.Path(directory) / "report"
                    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                        code = harness.main(support.real_args(**{"--report-dir": str(output)}),
                                            session_factory=lambda _: self.session(),
                                            clients_factory=lambda *_: (model, sts), sleep=lambda _: None, clock=lambda: 0.0)
                    stub.assert_no_pending_responses()
                    document = json.loads((output / "report.json").read_text())
                    markdown = (output / "report.md").read_text()
                    rows, failed = document["scenarios"], document["cleanup_failed"]
                    self.assertEqual(code, document["exit"])
            else:
                document, markdown = None, None
                selected = [next(s for s in scenarios.all_scenarios() if s.id == ident)
                            for ident in ("SC-M04", "SC-M08")]
                preimages = rb.BlobPreimages()
                with preimages.recording():
                    rows, failed = harness.run_real_catalog(selected, ecr=model, config=support.config(),
                        preimages=preimages, masker=rb.Masker(support.config()), sleep=lambda _: None,
                        clock=lambda: 0.0, reread_delays=(0,))
                code = harness.real_exit(rows, failed)
        self.assertEqual(len(wire), 1)
        self.assertEqual(self.network_attempts, [])
        return dict(rows=rows, failed=failed, code=code, model=model, wire=wire,
                    answers=answers, document=document, markdown=markdown)

    def assert_unconfirmed(self, result, *, exists):
        rows = result["rows"]
        index = next(i for i, row in enumerate(rows) if "cleanup" in row)
        row = rows[index]
        self.assertEqual(row["class"], harness.INCONCLUSIVE)
        self.assertEqual({r["class"] for r in rows[index + 1:]}, {harness.NOT_STARTED})
        cleanup = row["cleanup"]
        self.assertEqual(cleanup["recorded"], 0)
        self.assertEqual(cleanup["created"], [])
        self.assertEqual(cleanup["created_confirmed_absent"], [])
        self.assertFalse(cleanup["complete"])
        self.assertEqual(len(cleanup["possible_leftovers"]), 1)
        self.assertTrue(result["failed"])
        self.assertEqual(result["code"], harness.EXIT_CLEANUP)
        self.assertFalse(any(op in ("delete_repository", "batch_delete_image", "describe_repositories")
                             for op, _ in result["model"].calls))
        name = result["wire"][0]["repositoryName"]
        self.assertEqual(name in result["model"]._registry()._repositories, exists)

    def test_html_and_empty_json_cannot_adopt_a_preexisting_repository(self):
        for body in (b"<html>synthetic gateway</html>", b"{}", b"", b'{"repository":null}',
                     b'{"repository":{}}', b'{"repository":{"repositoryName":null}}'):
            with self.subTest(body=body):
                self.assert_unconfirmed(self.run_case(body, preexisting=True), exists=True)

    def test_a_different_name_cannot_adopt_the_requested_repository(self):
        self.assert_unconfirmed(self.run_case(lambda p: confirmation(p, repositoryName="another-repository"),
                                              preexisting=True), exists=True)

    def test_every_returned_identity_must_match_before_catalog_translation(self):
        for key, value in (("registryId", scenarios.ACCOUNT),
                           ("registryId", 123),
                           ("repositoryArn", f"arn:aws:ecr:{support.REGION}:{scenarios.ACCOUNT}:repository/{NAME}"),
                           ("repositoryArn", f"arn:aws:ecr:us-west-2:{support.ACCOUNT}:repository/{NAME}"),
                           ("repositoryArn", f"arn:aws:ecr:{support.REGION}:{support.ACCOUNT}:repository/other"),
                           ("repositoryUri", f"{scenarios.ACCOUNT}.dkr.ecr.{support.REGION}.amazonaws.com/{NAME}"),
                           ("repositoryUri", f"{support.ACCOUNT}.dkr.ecr.us-west-2.amazonaws.com/{NAME}"),
                           ("repositoryUri", f"{support.ACCOUNT}.dkr.ecr.{support.REGION}.amazonaws.com/other")):
            with self.subTest(field=key, value=value):
                self.assert_unconfirmed(self.run_case(lambda p: confirmation(p, **{key: value}), preexisting=True),
                                        exists=True)

    def test_invalid_utf8_after_creation_is_not_a_pre_send_error(self):
        self.assert_unconfirmed(self.run_case(b"\xff", applied=True), exists=True)

    def test_invalid_timestamp_from_the_real_sdk_is_inconclusive_after_creation(self):
        result = self.run_case(lambda p: confirmation(p, createdAt="not-a-time"), applied=True, exported=True)
        self.assert_unconfirmed(result, exists=True)
        self.assertEqual(result["document"]["counts"][harness.INCONCLUSIVE], 1)
        self.assertNotIn(harness.HARNESS_ERROR, result["document"]["counts"])
        self.assertNotIn("not-a-time", json.dumps(result["document"]) + result["markdown"])

    def test_malformed_response_structures_from_the_real_sdk_are_inconclusive(self):
        for body in (b"null", b"[]", b'"synthetic"', b'{"repository":[]}'):
            with self.subTest(body=body):
                result = self.run_case(body, applied=True, exported=True)
                self.assert_unconfirmed(result, exists=True)
                self.assertEqual(result["document"]["counts"][harness.INCONCLUSIVE], 1)
                self.assertNotIn(harness.HARNESS_ERROR, result["document"]["counts"])

    def test_valid_timestamp_keeps_ownership_cleanup_and_absence_readback(self):
        result = self.run_case(lambda p: confirmation(p, createdAt=1735689600), applied=True)
        self.assertEqual(result["code"], harness.EXIT_OK)
        self.assertFalse(result["model"]._registry()._repositories)
        self.assertEqual(result["answers"][0]["repository"]["createdAt"].timestamp(), 1735689600)
        cleanup = result["rows"][0]["cleanup"]
        self.assertEqual(cleanup["created"], ["s01-r01"])
        self.assertEqual(cleanup["created_confirmed_absent"], ["s01-r01"])
        self.assertTrue(cleanup["complete"])

    def test_other_malformed_field_shapes_and_timestamp_range_are_response_failures(self):
        for changes in ({"imageTagMutabilityExclusionFilters": 3}, {"createdAt": 1e100}):
            with self.subTest(changes=changes):
                result = self.run_case(lambda p: confirmation(p, **changes), applied=True, exported=True)
                self.assert_unconfirmed(result, exists=True)
                self.assertNotIn(harness.HARNESS_ERROR, result["document"]["counts"])

    def test_unusable_error_response_after_possible_creation_is_inconclusive(self):
        result = self.run_case(b"null", status=500, applied=True, exported=True)
        self.assert_unconfirmed(result, exists=True)
        self.assertNotIn(harness.HARNESS_ERROR, result["document"]["counts"])

    def assert_program_error(self, result):
        rows = result["rows"]
        index = next(i for i, row in enumerate(rows) if "cleanup" in row)
        self.assertEqual(rows[index]["class"], harness.HARNESS_ERROR)
        self.assertEqual({r["class"] for r in rows[index + 1:]}, {harness.NOT_STARTED})
        self.assertEqual(rows[index]["cleanup"]["recorded"], 0)
        self.assertEqual(len(rows[index]["cleanup"]["possible_leftovers"]), 1)
        self.assertFalse(rows[index]["cleanup"]["complete"])
        self.assertTrue(result["failed"])
        self.assertEqual(result["code"], harness.EXIT_CLEANUP)
        self.assertIn(result["wire"][0]["repositoryName"], result["model"]._registry()._repositories)
        self.assertFalse(any(op == "delete_repository" for op, _ in result["model"].calls))
        self.assertNotIn(harness.INCONCLUSIVE, result["document"]["counts"])

    def test_program_errors_after_valid_sdk_decoding_remain_harness_errors(self):
        for error_type in (ValueError, AttributeError, TypeError, RuntimeError):
            with self.subTest(error=error_type.__name__):
                result = self.run_case(confirmation, applied=True, exported=True,
                                       program_error=error_type("synthetic program defect"))
                self.assertEqual(len(result["answers"]), 1)
                self.assert_program_error(result)

    def test_program_errors_in_response_hooks_are_not_decoder_errors(self):
        def fail(**kwargs):
            raise ValueError("synthetic response hook defect")

        for event in ("before-parse.ecr.CreateRepository", "after-call.ecr.CreateRepository"):
            with self.subTest(event=event):
                result = self.run_case(confirmation, applied=True, exported=True,
                                       configure_sdk=lambda sdk: sdk.meta.events.register(event, fail))
                self.assert_program_error(result)

    def test_custom_converter_error_inside_the_parser_remains_a_program_error(self):
        def fail(value):
            raise ValueError("synthetic converter defect")

        result = self.run_case(lambda p: confirmation(p, createdAt=1735689600), applied=True, exported=True,
            configure_sdk=lambda sdk: sdk._endpoint._response_parser_factory.set_parser_defaults(timestamp_parser=fail))
        self.assert_program_error(result)

    def _configure_converter(self, converter):
        def configure(sdk):
            self.assertEqual(rb.client_problems(sdk, "ecr", support.REGION), [])
            sdk._endpoint._response_parser_factory.set_parser_defaults(timestamp_parser=converter)
            self.assertEqual(rb.client_problems(sdk, "ecr", support.REGION), [])
        return configure

    def test_converter_introducing_invalid_input_to_native_sdk_is_a_program_error(self):
        from botocore import utils

        received, introduced = [], []

        def converter(value):
            received.append(value)
            introduced.append("not-a-time")
            return utils.parse_timestamp(introduced[-1])

        result = self.run_case(lambda p: confirmation(p, createdAt=1735689600), applied=True, exported=True,
                               configure_sdk=self._configure_converter(converter))
        self.assertEqual(received, [1735689600])
        self.assertEqual(introduced, ["not-a-time"])
        self.assertEqual(result["wire"][0]["registryId"], support.ACCOUNT)
        self.assertEqual(result["answers"], [])
        self.assert_program_error(result)
        self.assertNotIn("not-a-time", json.dumps(result["document"]) + result["markdown"])

    def test_converter_forwarding_invalid_response_input_keeps_the_remote_failure(self):
        from botocore import utils

        received = []

        def converter(value):
            received.append(value)
            return utils.parse_timestamp(value)

        result = self.run_case(lambda p: confirmation(p, createdAt="not-a-time"), applied=True, exported=True,
                               configure_sdk=self._configure_converter(converter))
        self.assertEqual(received, ["not-a-time"])
        self.assert_unconfirmed(result, exists=True)
        self.assertNotIn(harness.HARNESS_ERROR, result["document"]["counts"])
        self.assertNotIn("not-a-time", json.dumps(result["document"]) + result["markdown"])

    def test_converter_forwarding_valid_input_keeps_confirmation_and_absence_readback(self):
        from botocore import utils

        received = []

        def converter(value):
            received.append(value)
            return utils.parse_timestamp(value)

        result = self.run_case(lambda p: confirmation(p, createdAt=1735689600), applied=True,
                               configure_sdk=self._configure_converter(converter))
        self.assertEqual(received, [1735689600])
        self.assertEqual(result["code"], harness.EXIT_OK)
        self.assertFalse(result["failed"])
        self.assertFalse(result["model"]._registry()._repositories)
        cleanup = result["rows"][0]["cleanup"]
        self.assertEqual(cleanup["created"], ["s01-r01"])
        self.assertEqual(cleanup["created_confirmed_absent"], ["s01-r01"])
        self.assertTrue(cleanup["complete"])
        name = result["wire"][0]["repositoryName"]
        calls = result["model"].calls
        deletion = next(i for i, (op, params) in enumerate(calls)
                        if op == "delete_repository" and params["repositoryName"] == name)
        reread = next(i for i, (op, params) in enumerate(calls)
                      if i > deletion and op == "describe_repositories" and params["repositoryNames"] == [name])
        self.assertLess(deletion, reread)

    def test_the_public_report_stops_and_names_an_uncertain_creation_without_identifiers(self):
        for body in (b"\xff", b"{}", b"<html>synthetic</html>"):
            with self.subTest(body=body):
                result = self.run_case(body, applied=True, exported=True)
                self.assert_unconfirmed(result, exists=True)
                doc = result["document"]
                self.assertTrue(doc["cleanup_failed"])
                self.assertEqual(len(doc["possible_leftovers"]), 1)
                self.assertEqual(doc["counts"][harness.INCONCLUSIVE], 1)
                self.assertNotIn(harness.CONFORMS, doc["counts"])
                self.assertIn("Possible leftovers", result["markdown"])
                for text in (json.dumps(doc), result["markdown"]):
                    self.assertNotIn(result["wire"][0]["repositoryName"], text)
                    self.assertNotIn(support.ACCOUNT, text)
                    self.assertNotIn(support.ROLE_ARN, text)

    def test_matching_responses_allow_ownership_and_confirmed_cleanup(self):
        for body in (confirmation, lambda p: json.dumps({"repository": {"repositoryName": p["repositoryName"]}}).encode()):
            with self.subTest(body=body.__name__):
                result = self.run_case(body, applied=True)
                self.assertEqual(result["code"], harness.EXIT_OK)
                self.assertEqual([r["class"] for r in result["rows"]], [harness.CONFORMS, harness.CONFORMS])
                self.assertFalse(result["model"]._registry()._repositories)
                first = result["rows"][0]["cleanup"]
                self.assertTrue(first["complete"])
                self.assertEqual(first["created"], ["s01-r01"])
                self.assertEqual(first["created_confirmed_absent"], ["s01-r01"])
                calls = result["model"].calls
                deletion = next(i for i, (op, p) in enumerate(calls)
                                if op == "delete_repository" and p["repositoryName"] == NAME)
                reread = next(i for i, (op, p) in enumerate(calls)
                              if op == "describe_repositories" and p["repositoryNames"] == [NAME])
                self.assertLess(deletion, reread)

    def test_a_non_success_status_does_not_confirm_creation(self):
        self.assert_unconfirmed(self.run_case(confirmation, preexisting=True, status=202), exists=True)

    def test_malformed_decoded_answers_and_retry_metadata_are_not_confirmation(self):
        good = {"repository": {"repositoryName": NAME}, "ResponseMetadata": dict(support.OK)}
        values = [None, [], {}, {**good, "repository": []}, {**good, "repository": "not an object"},
                  {**good, "ResponseMetadata": None}, {**good, "ResponseMetadata": {}},
                  {**good, "ResponseMetadata": {"HTTPStatusCode": 200, "RetryAttempts": 1}},
                  {**good, "ResponseMetadata": {"HTTPStatusCode": 200.0, "RetryAttempts": 0}},
                  {**good, "ResponseMetadata": {"HTTPStatusCode": 200, "RetryAttempts": False}}]
        for answer in values:
            with self.subTest(answer=answer):
                ecr = support.ModelEcrClient()
                real = self.backend(ecr)
                with mock.patch.object(ecr, "create_repository", return_value=answer):
                    with self.assertRaises(rb.Inconclusive):
                        real.create_repository(*CATALOG, "REPO")
                self.assertTrue(real.stopped)
                self.assertEqual(real._created, set())
                self.assertEqual(real.ledger.created, [])
                self.assertEqual(len(real.possible_leftovers), 1)
                if isinstance(answer, dict) and answer.get("ResponseMetadata") == {"HTTPStatusCode": 200, "RetryAttempts": 1}:
                    klass, _ = harness.classify_real(None, None, rb.Inconclusive(), real)
                    self.assertEqual(klass, harness.HARNESS_ERROR)

    def test_known_parser_failure_is_inconclusive_without_echoing_the_response(self):
        ecr = support.ModelEcrClient()
        real = self.backend(ecr)
        with mock.patch.object(ecr, "create_repository", side_effect=ResponseParserError("synthetic-sensitive-body")):
            with self.assertRaises(rb.Inconclusive):
                real.create_repository(*CATALOG, "REPO")
        self.assertEqual(len(real.possible_leftovers), 1)
        self.assertNotIn("synthetic-sensitive-body", repr(real.events) + repr(real.calls) + repr(real.possible_leftovers))

    def test_client_validation_and_signing_failure_are_proven_before_transport(self):
        for signing in (False, True):
            with self.subTest(signing=signing):
                sdk, _ = self.clients()
                if signing:
                    sdk._request_signer._credentials = None
                real = self.backend(sdk)
                with mock.patch.object(sdk._endpoint, "_send") as send:
                    with self.assertRaises(rb.HarnessFault):
                        real.create_repository(*CATALOG, "REPO", mutability="MUTABLE" if signing else 123)
                    send.assert_not_called()
                self.assertEqual(real.calls[0]["outcome"], "not sent")
                self.assertEqual(real.ledger.created, [])
                self.assertEqual(real.possible_leftovers, [])

    def test_connect_timeout_does_not_invent_a_possible_effect(self):
        sdk, _ = self.clients()
        real = self.backend(sdk)
        with mock.patch.object(sdk._endpoint, "_send", side_effect=ConnectTimeoutError(endpoint_url="https://synthetic.invalid")):
            with self.assertRaises(rb.Inconclusive) as caught:
                real.create_repository(*CATALOG, "REPO")
        self.assertFalse(caught.exception.may_have_reached)
        self.assertEqual(real.ledger.created, [])
        self.assertEqual(real.possible_leftovers, [])
        self.assertTrue(real.stopped)

    def test_program_errors_propagate_without_becoming_remote_observations(self):
        for error in (RuntimeError("program defect"), ValueError("program defect"), TypeError("program defect")):
            with self.subTest(error=type(error).__name__):
                model = support.ModelEcrClient()
                real = self.backend(model)
                with mock.patch.object(model, "create_repository", side_effect=error):
                    with self.assertRaises(type(error)) as caught:
                        real.create_repository(*CATALOG, "REPO")
                self.assertIs(caught.exception, error)
                self.assertFalse(any(e.kind == "inconclusive" for e in real.events))
                self.assertEqual(real.ledger.created, [])
                self.assertEqual(len(real.possible_leftovers), 1)
                self.assertTrue(real.stopped)

    def test_an_unclassified_sdk_error_is_not_assumed_to_be_pre_send(self):
        model = support.ModelEcrClient()
        real = self.backend(model)
        with mock.patch.object(model, "create_repository", side_effect=BotoCoreError()):
            with self.assertRaises(BotoCoreError):
                real.create_repository(*CATALOG, "REPO")
        self.assertEqual(real.calls[0]["outcome"], "no confirmation")
        self.assertFalse(any(e.kind == "inconclusive" for e in real.events))
        self.assertEqual(len(real.possible_leftovers), 1)
        self.assertTrue(real.stopped)
