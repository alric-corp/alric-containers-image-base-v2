"""The configuration guards of phase 1: account, role, session, region, prefix, run token, evidence.

Every refusal here happens before any client exists, so no request can leave.
"""
import unittest

from hosted.ecr_model_conformance import real_backend as rb
from hosted.ecr_model_conformance.tests import support


class ConfigurationTests(unittest.TestCase):
    def test_the_example_configuration_is_valid(self):
        self.assertEqual(support.config().problems(), [])
        self.assertEqual(support.config().role_name, support.ROLE_NAME)

    def test_every_missing_value_is_refused(self):
        for name in ("account", "role_arn", "session_name", "region", "prefix", "run_token", "evidence"):
            for empty in ("", None):
                with self.subTest(name=name, value=empty):
                    self.assertIn(f"{name} is missing", support.config(**{name: empty}).problems())

    def test_malformed_values_are_refused_without_repeating_them(self):
        cases = {
            "account": ("12345678901", "1234567890123", "77778888999a", " 777788889999"),
            "role_arn": ("arn:aws:iam::777788889999:role/path/name", "arn:aws:iam::777788889999:user/name",
                         "arn:aws-cn:iam::777788889999:role/name", "example-pipeline-role",
                         "arn:aws:iam::777788889999:role/" + "x" * 65),
            "session_name": ("a", "x" * 65, "has space", "slash/name"),
            "region": ("US-EAST-1", "us-east", "us-gov-west-1", "useast1", "us-east-1 "),
            "run_token": ("r0-a1", "r1-a0", "1-1", "r1", "r1-a1-x"),
            "evidence": ("s3", "S3://bucket/prefix", "artifact"),
        }
        for name, values in cases.items():
            for value in values:
                with self.subTest(name=name, value=value):
                    problems = support.config(**{name: value}).problems()
                    self.assertTrue(problems)
                    self.assertFalse(any(len(value.strip()) > 3 and value.strip() in p for p in problems), problems)

    def test_the_role_must_be_in_the_configured_account(self):
        problems = support.config(role_arn="arn:aws:iam::444455556666:role/example-pipeline-role").problems()
        self.assertEqual(problems, ["role_arn is not in the configured account"])


class PrefixTests(unittest.TestCase):
    def test_test_prefixes_that_hold_no_foundation_repository_are_accepted(self):
        for prefix in ("ki11-model-test-", "ki11/", "ki11-model/test-", "t1-", "distroless-v2-conformance-ki11-",
                       "image-ki11-", "distroless-v3-", "a" * 119 + "-"):
            with self.subTest(prefix=prefix):
                self.assertEqual(rb.prefix_problems(prefix), [])

    def test_a_prefix_under_which_a_foundation_repository_fits_is_refused(self):
        for prefix in ("image-", "image-base-", "image-base-go-", "image-base-go1-26-", "distroless-",
                       "distroless-v2-", "distroless-v2-conformance-"):
            with self.subTest(prefix=prefix):
                self.assertEqual(rb.prefix_problems(prefix), ["a foundation repository fits under the prefix"])

    def test_the_rule_is_exact_a_prefix_that_holds_no_foundation_name_is_not_refused_by_it(self):
        # No image-base-<artifact> name starts with "image-base/" and no foundation name starts with
        # "distroless-v2-conformance-ki11-": the rule refuses what fits, not what resembles.
        for prefix in ("image-base/", "distroless-v2-conformance-ki11-"):
            with self.subTest(prefix=prefix):
                self.assertEqual(rb.prefix_problems(prefix), [])

    def test_the_boundary_prefixes_of_each_foundation_name(self):
        # Every prefix of every foundation name that ends in a separator is refused (edge cases, lesson 3).
        for name in rb.FOUNDATION_NAMES + tuple(stem + "x" for stem in rb.FOUNDATION_STEMS):
            for cut in range(1, len(name) + 1):
                prefix = name[:cut]
                if not prefix.endswith(("-", "/")):
                    continue
                with self.subTest(prefix=prefix):
                    self.assertIn("a foundation repository fits under the prefix", rb.prefix_problems(prefix))

    def test_malformed_prefixes_are_refused(self):
        for prefix in ("ki11", "KI11-", "-ki11-", "ki11--", "ki11_", "ki11.", "ki11//", "/ki11-", "ki 11-",
                       "a" * 120 + "-", ""):
            with self.subTest(prefix=prefix):
                self.assertIn("prefix is malformed", rb.prefix_problems(prefix))

    def test_a_composed_repository_name_is_checked_before_any_call(self):
        self.assertEqual(rb.repository_name_problems("ki11-model-test-r7-a1-s01-r01", "ki11-model-test-"), [])
        self.assertEqual(rb.repository_name_problems("other-r7-a1-s01-r01", "ki11-model-test-"),
                         ["the repository name is outside the test prefix"])
        self.assertEqual(rb.repository_name_problems("ki11-model-test-" + "x" * 241, "ki11-model-test-"),
                         ["the repository name is not valid for ECR"])
        self.assertIn("the repository name is a foundation repository",
                      rb.repository_name_problems("image-base-go1-26", "image-base-"))
        self.assertIn("the repository name is a foundation repository",
                      rb.repository_name_problems("distroless-v2-conformance", "distroless-v2-"))


class EvidenceTests(unittest.TestCase):
    def test_each_accepted_destination_names_its_permission(self):
        self.assertEqual(rb.EVIDENCE_DESTINATIONS, {"github-artifact": (None, None)})
        self.assertEqual(rb.EVIDENCE_NOT_ACCEPTED["s3"][0], "s3:PutObject")
        self.assertNotIn("s3:PutObject", rb.OPERATION_ACTIONS.values())


if __name__ == "__main__":
    unittest.main()
