"""The identity binding (lesson 8): one GetCallerIdentity before any ECR request, compared with the configuration."""
import json
import tempfile

from botocore.exceptions import EndpointConnectionError
from botocore.stub import Stubber

from hosted.ecr_model_conformance import harness
from hosted.ecr_model_conformance import real_backend as rb
from hosted.ecr_model_conformance.tests import support


def caller(**changes):
    answer = {"Account": support.ACCOUNT, "Arn": support.CALLER_ARN, "UserId": "AROAEXAMPLEID:" + support.SESSION,
              "ResponseMetadata": dict(support.OK)}
    answer.update(changes)
    return answer


class VerifyIdentityTests(support.OfflineCase):
    def setUp(self):
        super().setUp()
        _, self.sts = self.clients()
        self.stub = Stubber(self.sts)
        self.stub.activate()
        self.addCleanup(self.stub.deactivate)

    def test_the_configured_role_session_is_accepted(self):
        self.stub.add_response("get_caller_identity", caller(), {})
        self.assertEqual(rb.verify_identity(self.sts, support.config()), [])
        self.stub.assert_no_pending_responses()

    def test_any_other_caller_is_refused_without_repeating_a_value(self):
        other_account = "444455556666"
        cases = {
            "another account": caller(Account=other_account,
                                      Arn=f"arn:aws:sts::{other_account}:assumed-role/{support.ROLE_NAME}/{support.SESSION}"),
            "another role": caller(Arn=f"arn:aws:sts::{support.ACCOUNT}:assumed-role/other-role/{support.SESSION}"),
            "another session": caller(Arn=f"arn:aws:sts::{support.ACCOUNT}:assumed-role/{support.ROLE_NAME}/other"),
            "an IAM user": caller(Arn=f"arn:aws:iam::{support.ACCOUNT}:user/someone"),
            "the role itself": caller(Arn=support.ROLE_ARN),
            "a retried answer": caller(ResponseMetadata={"HTTPStatusCode": 200, "RetryAttempts": 1}),
        }
        expected = {
            "another account": ["the caller account is not the configured account",
                                "the caller is not the configured role session"],
            "another role": ["the caller is not the configured role session"],
            "another session": ["the caller is not the configured role session"],
            "an IAM user": ["the caller is not the configured role session"],
            "the role itself": ["the caller is not the configured role session"],
            "a retried answer": ["GetCallerIdentity was retried"],
        }
        for label, answer in cases.items():
            with self.subTest(label=label):
                self.stub.add_response("get_caller_identity", answer, {})
                problems = rb.verify_identity(self.sts, support.config())
                self.assertEqual(problems, expected[label])
                for value in (support.ACCOUNT, other_account, support.ROLE_NAME, support.SESSION):
                    self.assertFalse(any(value in problem for problem in problems), problems)

    def test_a_refused_or_unanswered_identity_read_is_a_refusal(self):
        self.stub.add_client_error("get_caller_identity", "ExpiredTokenException", "x", 400)
        self.assertEqual(rb.verify_identity(self.sts, support.config()),
                         ["GetCallerIdentity was refused: ExpiredTokenException"])
        self.stub.deactivate()

        def unreachable(request, **kwargs):
            raise EndpointConnectionError(endpoint_url=request.url)
        self.sts.meta.events.register("before-send.sts", unreachable)
        self.assertEqual(rb.verify_identity(self.sts, support.config()),
                         ["GetCallerIdentity did not answer: EndpointConnectionError"])


class RealMainIdentityTests(support.OfflineCase):
    def run_main(self, identity_answer, *, existing_repository=False):
        ecr, sts = self.clients()
        ecr_stub, sts_stub = Stubber(ecr), Stubber(sts)
        ecr_stub.activate()
        sts_stub.activate()
        sent = []

        class Counted:  # every ECR operation the run looks up on the client
            def __getattr__(self, name):
                sent.append(name)
                return getattr(ecr, name)
        self.addCleanup(ecr_stub.deactivate)
        self.addCleanup(sts_stub.deactivate)
        sts_stub.add_response("get_caller_identity", identity_answer, {})
        if existing_repository:
            ecr_stub.add_client_error("create_repository", "RepositoryAlreadyExistsException", "synthetic collision", 400,
                                      response_meta={"RetryAttempts": 0})
        out = tempfile.mkdtemp() + "/report"
        code = harness.main(support.real_args(**{"--report-dir": out}), session_factory=lambda profile: self.session(),
                            clients_factory=lambda session, cfg: (Counted(), sts), sleep=lambda seconds: None)
        ecr_stub.assert_no_pending_responses()
        sts_stub.assert_no_pending_responses()
        with open(out + "/report.json", encoding="utf-8") as handle:
            report = json.load(handle)
        return code, report, sent

    def test_a_different_identity_stops_the_run_before_any_ecr_request(self):
        code, report, sent = self.run_main(caller(Arn=f"arn:aws:sts::{support.ACCOUNT}:assumed-role/other-role/x"))
        self.assertEqual(code, harness.EXIT_REFUSED)
        self.assertEqual(sent, [])
        self.assertEqual(report["scenarios"], [])
        self.assertEqual(report["binding"]["identity"], "refused: the caller is not the configured role session")
        self.assertEqual(report["iam_actions_used"], [rb.IDENTITY_ACTION])

    def test_the_configured_identity_is_recorded_as_verified(self):
        # After verified identity, an explicit creation collision stops the run (exit 4), without
        # relying on an unqueued Stubber call to stand for a service or pre-send failure.
        code, report, sent = self.run_main(caller(), existing_repository=True)
        self.assertEqual(report["binding"]["identity"], "verified: the configured account and role session")
        self.assertEqual(code, harness.EXIT_HARNESS)
        self.assertNotIn("CONFORMS", report["counts"])
        self.assertTrue(sent)


if __name__ == "__main__":
    import unittest
    unittest.main()
