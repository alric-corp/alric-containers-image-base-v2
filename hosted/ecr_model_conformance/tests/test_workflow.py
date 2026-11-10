"""Static checks of the dispatch workflow and the OIDC token helper (stdlib only; nothing runs on GitHub)."""
import io
import json
import os
import pathlib
import re
import stat
import subprocess
import tempfile
import unittest

from hosted.ecr_model_conformance import oidc_token
from hosted.ecr_model_conformance import real_backend as rb

ROOT = pathlib.Path(__file__).resolve().parents[3]
WORKFLOW = ROOT / ".github" / "workflows" / "ki11-ecr-model-conformance.yml"
CI = ROOT / ".github" / "workflows" / "ci.yml"
# The upload action of the KI-21 workflow (f99ffde, promote-dev.yml), the only action ci.yml does not use.
KI21_UPLOAD = "actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9"


def steps(text):
    """(name, body) of every step, in order, from the YAML text (two-space indentation of this file)."""
    found = re.split(r"\n      - name: ", text.split("\n    steps:\n", 1)[1])
    return [(chunk.split("\n", 1)[0], chunk) for chunk in found[1:]]


class WorkflowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.text = WORKFLOW.read_text(encoding="utf-8")
        cls.steps = steps(cls.text)

    def test_only_a_manual_dispatch_triggers_it(self):
        on = self.text.split("\non:\n", 1)[1].split("\npermissions:\n", 1)[0]
        triggers = re.findall(r"^  ([a-z_]+):", on, re.M)
        self.assertEqual(triggers, ["workflow_dispatch"])
        inputs = re.findall(r"^      ([a-z_]+):$", on, re.M)
        self.assertEqual(inputs, ["sha", "window"])
        self.assertLessEqual(len(inputs), 25)

    def test_permissions_are_contents_read_and_id_token_write_only(self):
        self.assertIn("\npermissions:\n  contents: read\n\n", self.text)
        after = self.text.split("\n    permissions:\n", 1)[1].splitlines()
        job = []
        for line in after:
            if not line.startswith("      "):
                break
            job.append(line.strip())
        self.assertEqual(job, ["contents: read", "id-token: write"])
        self.assertEqual(len(re.findall(r"^\s*permissions:", self.text, re.M)), 2)

    def test_no_environment_no_secret_and_no_cancellation_of_a_run_in_progress(self):
        self.assertIsNone(re.search(r"^\s*environment:", self.text, re.M))
        self.assertNotIn("secrets.", self.text)
        self.assertIn("      cancel-in-progress: false\n", self.text)

    def test_every_step_and_the_job_have_a_time_limit_and_the_job_limit_covers_them(self):
        job = int(re.search(r"^    timeout-minutes: (\d+)$", self.text, re.M).group(1))
        limits = []
        for name, body in self.steps:
            match = re.search(r"^        timeout-minutes: (\d+)$", body, re.M)
            self.assertIsNotNone(match, name)
            limits.append(int(match.group(1)))
        self.assertGreaterEqual(job, sum(limits))

    def test_every_action_is_pinned_by_full_sha_and_is_one_of_ci_or_ki21(self):
        used = set(re.findall(r"uses: (\S+)", self.text))
        allowed = set(re.findall(r"uses: (\S+)", CI.read_text(encoding="utf-8"))) | {KI21_UPLOAD}
        self.assertTrue(used)
        for action in used:
            with self.subTest(action=action):
                self.assertRegex(action, r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+@[0-9a-f]{40}$")
                self.assertIn(action, allowed)
        self.assertIn("persist-credentials: false", self.text)

    def test_the_repository_variables_are_read_in_one_step_before_any_token(self):
        names = [name for name, _ in self.steps]
        with_vars = [name for name, body in self.steps if "vars." in body]
        self.assertEqual(with_vars, ["Check the configuration"])
        # no variable anywhere else: not in the workflow or job env, not in another step
        self.assertEqual(self.text.count("vars."), dict(self.steps)["Check the configuration"].count("vars."))
        self.assertEqual(sorted(set(re.findall(r"vars\.([A-Z0-9_]+)", self.text))),
                         ["FACTORY_V2_DEV_ACCOUNT", "FACTORY_V2_DEV_ECR_TEST_PREFIX", "FACTORY_V2_DEV_ECR_TEST_REGION",
                          "FACTORY_V2_DEV_OPERATOR_ROLE_ARN"])
        token = [name for name, body in self.steps if "oidc_token.py" in body]
        self.assertEqual(token, ["Run the catalog against hosted ECR"])
        for before in ("Check the dispatch inputs", "Check the configuration", "Check the configuration and the catalog"):
            self.assertLess(names.index(before), names.index(token[0]))
        body = dict(self.steps)["Check the configuration"]
        self.assertIn('echo "::add-mask::${value}"', body)
        self.assertLess(body.index("::add-mask::"), body.index('> "$base/config/account"'))

    def test_the_harness_runs_with_a_clean_environment_and_the_token_is_removed(self):
        body = dict(self.steps)["Run the catalog against hosted ECR"]
        self.assertIn("env -i PATH=/usr/bin:/bin", body)
        self.assertIn('AWS_SHARED_CREDENTIALS_FILE="$base/identity/no-credentials"', body)
        self.assertIn("--backend real", body)
        self.assertIn('rm -f -- "$base/identity/oidc-token"', body)
        upload = dict(self.steps)["Upload the masked report (retention pending RD-09)"]
        self.assertIn("path: ${{ runner.temp }}/ki11/report/", upload)
        self.assertIn("if: always()", upload)

    def test_the_only_evidence_is_the_masked_report_as_an_artifact_and_nothing_goes_to_s3(self):
        uploads = [name for name, body in self.steps if "upload-artifact" in body]
        self.assertEqual(uploads, ["Upload the masked report (retention pending RD-09)"])
        upload = dict(self.steps)[uploads[0]]
        self.assertEqual(re.findall(r"^          path: (.+)$", upload, re.M), ["${{ runner.temp }}/ki11/report/"])
        self.assertIn("name: factory-v2-ki11-ecr-model-conformance-r${{ github.run_id }}-a${{ github.run_attempt }}", upload)
        retention = int(re.search(r"retention-days: (\d+)", upload).group(1))
        self.assertTrue(1 <= retention <= 90)  # the input's range, unless the repository settings change it
        run = dict(self.steps)["Run the catalog against hosted ECR"]
        self.assertIn('--report-dir "$base/report"', run)
        self.assertIsNone(re.search(r"\baws s3\b|s3://|s3:[A-Z]", self.text))

    def test_no_account_role_or_production_name_is_written(self):
        self.assertIsNone(re.search(r"(?<![0-9])[0-9]{12}(?![0-9])", self.text))
        self.assertIsNone(re.search(r"arn:aws:[a-z]+::[0-9]", self.text))
        self.assertNotIn("image-base-", self.text)

    def test_the_shell_checks_agree_with_the_harness_rules(self):
        body = dict(self.steps)["Check the configuration"]
        patterns = {
            "account": re.search(r'\[\[ "\$account" =~ (\S+) \]\]', body).group(1),
            "region": re.search(r'\[\[ "\$region" =~ (\S+) \]\]', body).group(1),
            "prefix": re.search(r'\[\[ "\$prefix" =~ (\S+) \]\]', body).group(1),
        }
        samples = {
            "account": ("777788889999", "12345678901", "77778888999a", "1234567890123"),
            "region": ("us-east-1", "eu-west-3", "US-EAST-1", "us-gov-west-1", "useast1"),
            "prefix": ("ki11-model-test-", "ki11/", "a.b_c-", "ki11", "KI11-", "-x-", "x--", "x__y-", "x_-"),
        }
        python = {"account": rb.ACCOUNT_PATTERN, "region": rb.REGION_PATTERN, "prefix": rb.PREFIX_PATTERN}
        for key, values in samples.items():
            for value in values:
                with self.subTest(key=key, value=value):
                    shell = subprocess.run(["bash", "-c", f'[[ "$1" =~ {patterns[key]} ]]', "-", value]).returncode == 0
                    self.assertEqual(shell, python[key].fullmatch(value) is not None)

    def test_the_oidc_token_stays_in_a_private_job_file_and_never_reaches_a_log_or_the_artifact(self):
        token_file = '$base/identity/oidc-token'
        users = [name for name, body in self.steps if token_file in body]
        self.assertEqual(users, ["Prepare the web identity profile", "Run the catalog against hosted ECR"])
        for name, body in self.steps:
            for line in body.splitlines():
                if token_file in line and not line.lstrip().startswith("#"):
                    # the file is only written (by the helper), pointed to by the profile, or removed
                    self.assertRegex(line, r'oidc_token\.py|web_identity_token_file = |rm -f -- ', (name, line))
        run = dict(self.steps)["Run the catalog against hosted ECR"]
        self.assertLess(run.index("umask 077"), run.index("oidc_token.py"))
        # The same rm is in two lines: the trap set before the token exists, and the explicit removal after the
        # command. Each is told by its whole line, never by the first occurrence of the text.
        lines = [line.strip() for line in run.splitlines()]
        trap = "trap 'rm -f -- \"$base/identity/oidc-token\"' EXIT"
        removal = 'rm -f -- "$base/identity/oidc-token"'
        self.assertEqual((lines.count(trap), lines.count(removal)), (1, 1))
        write = [index for index, line in enumerate(lines) if 'oidc_token.py' in line and token_file in line]
        command = [index for index, line in enumerate(lines) if "--profile factory-v2-dev-operator" in line]
        self.assertEqual((len(write), len(command)), (1, 1))
        self.assertLess(lines.index(trap), write[0])
        self.assertLess(command[0], lines.index(removal))
        for forbidden in ("set -x", "xtrace", "printenv", "ACTIONS_ID_TOKEN", "ACTIONS_RUNTIME_TOKEN", "cat \"$base/identity"):
            self.assertNotIn(forbidden, self.text)
        upload = dict(self.steps)["Upload the masked report (retention pending RD-09)"]
        self.assertNotIn("identity", upload.split("path:", 1)[1].split("\n", 1)[0])
        self.assertNotIn("secrets.", self.text)

    def test_nothing_promises_that_a_variable_or_add_mask_hides_what_the_runner_already_printed(self):
        roteiro = (ROOT / "hosted" / "ecr_model_conformance" / "ROTEIRO.md").read_text(encoding="utf-8")
        section = roteiro.split("### 7.4", 1)[1].split("### 7.5", 1)[0]
        for text in (self.text, section):
            self.assertIsNone(re.search(r"(?i)(antes de todo log|before (any|every) log|completely mask|fully mask)", text))
        # the workflow and the roteiro say the opposite, and no longer offer secrets as an alternative
        self.assertIn("does not hide what the runner has already printed", " ".join(self.text.split("\n# ")).replace("\n        # ", " "))
        self.assertIn("não promete isso", " ".join(section.split()))
        self.assertIsNone(re.search(r"(?i)secrets? (evitaria|would avoid)|a escolha é do owner", roteiro))
        self.assertIn("Eles não vão para secrets por causa do log", " ".join(section.split()))
        # the add-mask is registered only after the formats are checked (no line break reaches a log)
        body = dict(self.steps)["Check the configuration"]
        self.assertLess(body.index("is malformed"), body.index("::add-mask::"))


class OidcTokenTests(unittest.TestCase):
    TOKEN = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJyZXBvIn0.c2lnbmF0dXJl"
    ENVIRON = {"ACTIONS_ID_TOKEN_REQUEST_URL": "https://token.example.invalid/x?api-version=2",
               "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "request-token-example"}

    def answering(self, document):
        requests = []

        def urlopen(request, timeout):
            requests.append((request.full_url, dict(request.headers), timeout))
            return io.BytesIO(json.dumps(document).encode())
        return urlopen, requests

    def test_the_token_is_masked_first_and_written_to_a_new_private_file_without_newline(self):
        directory = tempfile.mkdtemp()
        path = os.path.join(directory, "oidc-token")
        urlopen, requests = self.answering({"value": self.TOKEN})
        out = io.StringIO()
        self.assertIsNone(oidc_token.main([path], self.ENVIRON, urlopen, out))
        self.assertEqual(out.getvalue(), f"::add-mask::{self.TOKEN}\n")
        with open(path, encoding="ascii") as handle:
            self.assertEqual(handle.read(), self.TOKEN)
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
        self.assertTrue(requests[0][0].endswith("&audience=sts.amazonaws.com"))
        self.assertEqual(requests[0][1]["Authorization"], "bearer request-token-example")

    def test_an_existing_file_or_link_is_never_overwritten(self):
        directory = tempfile.mkdtemp()
        existing = os.path.join(directory, "existing")
        with open(existing, "w") as handle:
            handle.write("kept")
        link = os.path.join(directory, "link")
        os.symlink(existing, link)
        for path in (existing, link):
            with self.subTest(path=os.path.basename(path)):
                urlopen, _ = self.answering({"value": self.TOKEN})
                message = oidc_token.main([path], self.ENVIRON, urlopen, io.StringIO())
                self.assertTrue(message.startswith("cannot create the token file: "))
        with open(existing) as handle:
            self.assertEqual(handle.read(), "kept")

    def test_failures_name_only_the_type_never_the_url_a_header_or_a_token(self):
        def broken(request, timeout):
            raise OSError("https://token.example.invalid/x request-token-example")
        message = oidc_token.main(["/nonexistent/x"], self.ENVIRON, broken, io.StringIO())
        self.assertEqual(message, "the OIDC token request failed: OSError")
        self.assertEqual(oidc_token.main(["/nonexistent/x"], {}, broken, io.StringIO()),
                         "the OIDC token request failed: KeyError")
        for document in ({}, {"value": 7}, {"value": "not-a-jwt"}, {"value": self.TOKEN + "\n::warning::x"}):
            with self.subTest(document=document):
                urlopen, _ = self.answering(document)
                out = io.StringIO()
                self.assertEqual(oidc_token.main(["/nonexistent/x"], self.ENVIRON, urlopen, out),
                                 "the OIDC token response has no usable token")
                self.assertEqual(out.getvalue(), "")
        self.assertEqual(oidc_token.main([], self.ENVIRON, broken, io.StringIO()), "usage: oidc_token.py <token file>")


if __name__ == "__main__":
    unittest.main()
