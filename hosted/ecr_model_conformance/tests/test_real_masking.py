"""The masking of ROTEIRO §7.4: no account ID, ARN, URI, role, session or production name in a log or report."""
import json
import pathlib
import tempfile

from hosted.ecr_model_conformance import harness
from hosted.ecr_model_conformance import real_backend as rb
from hosted.ecr_model_conformance.tests import support

TEST_NAME = f"{support.PREFIX}{support.RUN_TOKEN}-s04-r01"


class MaskerTests(support.OfflineCase):
    def setUp(self):
        super().setUp()
        self.masker = rb.Masker(support.config())
        self.masker.add_name(TEST_NAME, "<s04-r01>")

    def test_every_sensitive_value_is_replaced(self):
        text = " | ".join([
            support.ACCOUNT, support.ROLE_ARN, support.CALLER_ARN,
            f"arn:aws:ecr:us-east-1:{support.ACCOUNT}:repository/{TEST_NAME}",
            f"{support.ACCOUNT}.dkr.ecr.us-east-1.amazonaws.com/{TEST_NAME}",
            f"role {support.ROLE_NAME} session {support.SESSION}", TEST_NAME, "image-base-go1-26",
            "the catalog account 111122223333", "an ARN arn:aws-cn:iam::123456789012:role/x",
        ])
        masked = self.masker(text)
        self.assertEqual(self.masker.residue(masked), [])
        for value in (support.ACCOUNT, support.ROLE_NAME, support.SESSION, TEST_NAME, "image-base-go1",
                      "111122223333", "123456789012", "arn:aws:"):
            self.assertNotIn(value, masked)
        self.assertIn("<s04-r01>", masked)
        self.assertIn("************.dkr.ecr.us-east-1.amazonaws.com/<s04-r01>", masked)

    def test_digests_and_ordinary_numbers_are_kept(self):
        digest = "sha256:" + "123456789012" + "a" * 52
        text = f"{digest} took 1234567890 ms on run 12345678901"
        self.assertEqual(self.masker(text), text)

    def test_residue_names_what_would_leak(self):
        self.assertEqual(self.masker.residue(f"x {support.ACCOUNT} y"), ["account", "a 12-digit number"])
        self.assertEqual(self.masker.residue("arn:aws:iam::x"), ["an ARN"])
        self.assertEqual(self.masker.residue(TEST_NAME), ["a test repository name"])
        self.assertEqual(self.masker.residue("image-base-x"), ["a production repository name"])
        self.assertIn("role", self.masker.residue(support.ROLE_NAME))

    def test_a_report_with_a_residue_is_withheld(self):
        directory = pathlib.Path(tempfile.mkdtemp())

        class Leaky(rb.Masker):
            def __call__(self, text):
                return text  # a masking that does nothing

        problems = harness.write_real_report(directory, {"exit": 0, "counts": {}, "scenarios": [],
                                                         "account": support.ACCOUNT}, Leaky(support.config()))
        self.assertIn("account", problems)
        self.assertEqual(sorted(path.name for path in directory.iterdir()), ["report-withheld.txt"])
        self.assertNotIn(support.ACCOUNT, (directory / "report-withheld.txt").read_text())


class BackendMaskingTests(support.OfflineCase):
    def test_every_test_name_the_backend_sends_becomes_its_scenario_alias(self):
        real = self.backend(support.ModelEcrClient(), ordinal=4)
        first = real._real_name("REPO")
        second = real._real_name("plain")
        self.assertEqual((first, second), (TEST_NAME, TEST_NAME[:-2] + "02"))
        self.assertEqual(real._masker(f"{first} and {second}"), "<s04-r01> and <s04-r02>")
        self.assertEqual(real._masker.residue(first), ["a test repository name"])
        self.assertEqual(real._masker.residue(real._masker(first)), [])


class EndToEndMaskingTests(support.OfflineCase):
    def test_the_report_and_the_log_of_a_whole_run_carry_no_sensitive_value(self):
        import contextlib
        import io

        from botocore.stub import Stubber

        ecr = support.ModelEcrClient()
        _, sts = self.clients()
        stub = Stubber(sts)
        stub.add_response("get_caller_identity", {"Account": support.ACCOUNT, "Arn": support.CALLER_ARN,
                                                  "UserId": "AROAEXAMPLE:x", "ResponseMetadata": dict(support.OK)})
        stub.activate()
        self.addCleanup(stub.deactivate)
        out = pathlib.Path(tempfile.mkdtemp()) / "report"
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = harness.main(support.real_args(**{"--report-dir": str(out)}),
                                session_factory=lambda profile: self.session(),
                                clients_factory=lambda session, cfg: (ecr, sts), sleep=lambda s: None)
        self.assertEqual(code, harness.EXIT_OK)
        written = {path.name: path.read_text(encoding="utf-8") for path in out.iterdir()}
        self.assertEqual(sorted(written), ["report.json", "report.md"])
        real_names = {params["repositoryName"] for _, params in ecr.calls if "repositoryName" in params}
        self.assertTrue(real_names)
        for label, text in dict(written, stdout=stdout.getvalue(), stderr=stderr.getvalue()).items():
            for value in (support.ACCOUNT, support.ROLE_NAME, support.ROLE_ARN, support.SESSION, "arn:aws",
                          "image-base-", "111122223333", support.PREFIX + support.RUN_TOKEN, *real_names):
                with self.subTest(output=label, value=value):
                    self.assertNotIn(value, text)
        report = json.loads(written["report.json"])
        self.assertEqual(report["binding"]["account"], rb.ACCOUNT_MASK)


if __name__ == "__main__":
    import unittest
    unittest.main()
