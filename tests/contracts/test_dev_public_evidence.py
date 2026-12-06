"""Exercise the public workflow steps and the existing reader using synthetic identifiers."""

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from tests.contracts.test_independent_read_dev_partial import arrange, collect, dump
from tests.contracts.test_promote_dev_workflow import load


ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "pipeline/scripts/dev_public_evidence.py"
ACCOUNT = "111122223333"
ROLE = "synthetic-public-test"
ROLE_ARN = f"arn:aws:iam::{ACCOUNT}:role/{ROLE}"
BUCKET = "synthetic-dev-records-test"
ROLE_ID = "AROATESTONLYSYNTHETIC00"
IDENTIFIERS = (ACCOUNT, ROLE_ARN, ROLE, BUCKET, ROLE_ID)
DETAIL = f"{ROLE_ARN}, source {BUCKET}, role {ROLE}, account {ACCOUNT}, principal {ROLE_ID}"
LABELS = ("1-inspect", "2-plan", "3-promote", "4-close")
CONFIG = dict(DEV_CONFIG_ACCOUNT=ACCOUNT, DEV_CONFIG_ROLE=ROLE_ARN, DEV_CONFIG_BUCKET=BUCKET)


def steps(workflow):
    doc = load((ROOT / ".github/workflows" / f"{workflow}.yml").read_text())
    return next(iter(doc["jobs"].values()))["steps"]


def file_bytes(directory):
    return {path.name: path.read_bytes() for path in sorted(directory.iterdir())}


class PublicEvidenceTests(unittest.TestCase):
    def setUp(self):
        home = tempfile.TemporaryDirectory()
        self.addCleanup(home.cleanup)
        self.temp = Path(home.name)
        self.base = self.temp / "factory-v2"
        self.public = self.base / "public"
        config = self.base / "config" / "dev.toml"
        config.parent.mkdir(parents=True)
        config.write_text(
            f'[environments.DEV]\naccount="{ACCOUNT}"\nrole_arn="{ROLE_ARN}"\n'
            f'[environments.DEV.records]\nbucket="{BUCKET}"\n'
        )
        binaries = self.temp / "bin"
        binaries.mkdir()
        (binaries / "python3").symlink_to(sys.executable)
        self.outputs = self.temp / "outputs"
        self.env = dict(os.environ, PATH=f"{binaries}:{os.environ['PATH']}",
                        RUNNER_TEMP=str(self.temp), GITHUB_WORKSPACE=str(ROOT), GITHUB_OUTPUT=str(self.outputs))

    def project(self, workflow):
        prepare = next(step for step in steps(workflow) if step.get("id") == "public_reports")
        return subprocess.run(["bash", "-c", prepare["run"]], env=self.env, capture_output=True)

    def assert_private(self, body):
        for identifier in IDENTIFIERS:
            self.assertNotIn(identifier.encode(), body)

    def assert_projected(self, workflow, source, blobs):
        source.mkdir()
        for name, body in blobs.items():
            (source / name).write_bytes(body)
        result = self.project(workflow)
        self.assertEqual(result.returncode, 0)
        self.assert_private(result.stdout + result.stderr)
        self.assertEqual(file_bytes(source), blobs)
        if workflow == "promote-dev":
            self.assertEqual(self.outputs.read_text(), f"path={self.public}/\n")
        public = file_bytes(self.public)
        self.assertEqual(public.keys(), blobs.keys())
        for body in public.values():
            self.assert_private(body)
        return public

    def test_register_publishes_redacted_failure_evidence_and_preserves_the_release_record(self):
        blobs = {
            "record.json": b'{ "release_id": "r100-a2", "digest": "sha256:' + b"a" * 64 + b'" }\n',
            "register.json": dump({"error": DETAIL, "account_as_number": int(ACCOUNT), "status": "BLOCKED"}),
            "register.exit": b"1\n",
            "register.stderr.txt": (DETAIL + "\n").encode(),
            "s3-records-preflight.json": b'{ "decision": "PASS" }\n',
        }
        # A JSON escape must not make an identifier invisible to redaction.
        blobs["register.json"] = blobs["register.json"].replace(BUCKET.encode(), b"\\u0073" + BUCKET[1:].encode())
        public = self.assert_projected("release-register-dev", self.base / "run", blobs)
        self.assertEqual(public["record.json"], blobs["record.json"])
        self.assertEqual(public["s3-records-preflight.json"], blobs["s3-records-preflight.json"])
        self.assertEqual(public["register.exit"], b"1\n")
        self.assertEqual(json.loads(public["register.json"])["status"], "BLOCKED")
        self.assertEqual(json.loads(public["register.json"])["account_as_number"], "<ACCOUNT>")
        self.assertIn(b"<ROLE-ID>", public["register.stderr.txt"])

    def test_promotion_public_bytes_are_accepted_by_the_existing_independent_reader(self):
        fixture = arrange()
        promotion = json.loads(fixture.blobs["3-promote.json"])
        closing = json.loads(fixture.blobs["4-close.json"])
        promotion["execution"]["units"][1]["reasons"] = [DETAIL]
        closing["diagnostic"] = DETAIL
        attestation = json.loads(fixture.blobs["attestation.json"])
        attestation["units"][1]["reasons"] = [DETAIL]
        blobs = {
            "1-inspect.json": dump({"note": DETAIL}), "2-plan.json": dump({"note": DETAIL}),
            "3-promote.json": dump(promotion), "4-close.json": dump(closing),
            "checks.jsonl": dump({"diagnostic": DETAIL}) + b"\n",
        }
        entries = {step["step"]: step for step in attestation["steps"]}
        attestation["steps"] = [
            dict(entries.get(label, {"step": label, "exit_code": 0, "report_check": 0}),
                 report_sha256=hashlib.sha256(blobs[label + ".json"]).hexdigest())
            for label in LABELS
        ]
        blobs["attestation.json"] = dump(attestation)
        public = self.assert_projected("promote-dev", self.base / "reports", blobs)
        for entry in json.loads(public["attestation.json"])["steps"]:
            self.assertEqual(entry["report_sha256"], hashlib.sha256(public[entry["step"] + ".json"]).hexdigest())
        receipt = promotion["execution"]["units"][0]["receipt"]
        self.assertEqual(json.loads(public["3-promote.json"])["execution"]["units"][0]["receipt"], receipt)
        fixture.blobs = public
        result = collect(fixture)
        self.assertTrue(result["complete"])
        self.assertTrue(result["collection"]["coherent"])
        self.assertEqual(result["promotion"]["attestation_result"], "PARTIAL")

    def test_incompatible_attestation_declines_the_entire_publication(self):
        reports = self.base / "reports"
        reports.mkdir()
        (reports / "3-promote.json").write_bytes(dump({"note": DETAIL}))
        (reports / "attestation.json").write_bytes(dump({"steps": [
            dict(step=name, report_sha256=None) for name in LABELS
        ]}))
        result = self.project("promote-dev")
        self.assertNotEqual(result.returncode, 0)
        self.assert_private(result.stdout + result.stderr)
        self.assertFalse(self.public.exists())
        self.assertFalse(self.outputs.exists())

    def test_no_partial_upload_if_an_operational_record_needs_redaction(self):
        source = self.base / "run"
        source.mkdir()
        (source / "register.json").write_bytes(dump({"note": DETAIL}))
        (source / "record.json").write_bytes(dump({"forbidden": BUCKET}))
        result = self.project("release-register-dev")
        self.assertNotEqual(result.returncode, 0)
        self.assert_private(result.stdout + result.stderr)
        self.assertFalse(self.public.exists())

    def test_duplicate_member_cannot_hide_an_identifier_in_the_original_bytes(self):
        source = self.base / "run"
        source.mkdir()
        (source / "register.json").write_text(f'{{"note":"{ROLE_ARN}","note":"safe"}}')
        result = self.project("release-register-dev")
        self.assertNotEqual(result.returncode, 0)
        self.assert_private(result.stdout + result.stderr)
        self.assertFalse(self.public.exists())

    def test_workflows_upload_only_after_the_public_projection(self):
        for workflow in ("release-register-dev", "promote-dev"):
            with self.subTest(workflow=workflow):
                prepare, upload = steps(workflow)[-2:]
                self.assertEqual(prepare["if"], "always()")
                self.assertEqual(prepare["id"], "public_reports")
                if workflow == "promote-dev":
                    self.assertEqual(upload["if"], "always()")
                    self.assertEqual(upload["with"]["path"], "${{ steps.public_reports.outputs.path }}")
                else:
                    self.assertEqual(upload["if"], "${{ always() && steps.public_reports.outcome == 'success' }}")
                    self.assertEqual(upload["with"]["path"], "${{ runner.temp }}/factory-v2/public/")
                for step in steps(workflow):
                    for name, expression in step.get("env", {}).items():
                        if isinstance(expression, str) and "vars.FACTORY_V2_DEV_" in expression:
                            self.assertEqual(name, "DEV_CONFIG_MATCHES")
                            self.assertEqual(expression.count(" == "), 3)
        register = next(step for step in steps("release-register-dev")
                        if step["name"] == "Register the Release create-once and read it back")
        self.assertNotIn('cat "$base/run/register.json"', register["run"])
        self.assertIn('echo "register-release: exit status', register["run"])

    def test_promotion_config_mismatch_is_refused_before_shared_preparation(self):
        guard = next(step for step in steps("promote-dev") if step["name"] == "Check the dispatch inputs")
        repository = guard["env"]["AUTHORIZED_REPOSITORY"]
        ref = guard["env"]["AUTHORIZED_REF"]
        workflow = guard["env"]["AUTHORIZED_WORKFLOW"]
        for matches, expected in (("true", 0), ("false", 1)):
            with self.subTest(matches=matches):
                env = dict(self.env, AUTHORIZED_REPOSITORY=repository, AUTHORIZED_REF=ref,
                           AUTHORIZED_WORKFLOW=workflow, GITHUB_REPOSITORY=repository, GITHUB_REF=ref,
                           GITHUB_WORKFLOW_REF=f"{repository}/{workflow}@{ref}",
                           GITHUB_EVENT_NAME="workflow_dispatch", DISPATCH_SHA="1" * 40,
                           GITHUB_SHA="1" * 40, DISPATCH_RELEASE="r101-a1", DISPATCH_WINDOW="window-test",
                           DISPATCH_CONFIG_SHA256="2" * 64, DISPATCH_RESUME="false",
                           DEV_CONFIG_MATCHES=matches)
                result = subprocess.run(["bash", "-c", guard["run"]], env=env, capture_output=True)
                self.assertEqual(result.returncode, expected)
                self.assertEqual(b"inputs accepted" in result.stdout, matches == "true")
                self.assert_private(result.stdout + result.stderr)

    def test_cycle_hands_only_the_three_values_to_python_without_a_log_line(self):
        step = next(step for step in steps("cycle-dev") if step["name"] == "Run the cycle")
        self.assertEqual(step["env"].keys(), CONFIG.keys() | {"GITHUB_TOKEN"})
        for name in CONFIG:
            self.assertEqual(step["env"][name], "${{ secrets." + name + " }}")

        workspace = self.temp / "checkout"
        scripts = workspace / "pipeline/scripts"
        scripts.mkdir(parents=True)
        for path in (SCRIPT, SCRIPT.with_name("aws_readonly_proof.py")):
            (scripts / path.name).symlink_to(path)
        (scripts / "cycle_runner.py").write_text(
            "import json, os\n"
            "from pathlib import Path\n"
            "payload = json.loads(os.environ['CYCLE_REPOSITORY_VARIABLES'])\n"
            "Path(os.environ['RUNNER_TEMP'], 'input.json').write_text(json.dumps(payload))\n"
        )
        (workspace / "pipeline/cycle-finops.json").write_text("{}\n")
        interpreter = self.temp / "cycle-dev-venv/bin/python"
        interpreter.parent.mkdir(parents=True)
        interpreter.symlink_to(sys.executable)
        env = dict(self.env, **CONFIG, DEV_CONFIG_UNRELATED="unrelated-value",
                   GITHUB_WORKSPACE=str(workspace), DISPATCH_SHA="1" * 40,
                   DISPATCH_UNITS="nodejs24", DISPATCH_DECISION="synthetic", DISPATCH_RESUME_RUN="123-a1")
        result = subprocess.run(["bash", "-c", step["run"]], env=env, capture_output=True)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stdout + result.stderr, b"")
        self.assertFalse((self.temp / "cycle-dev-config.json").exists())
        consumed = json.loads((self.temp / "input.json").read_bytes())
        self.assertEqual(consumed, {
            "FACTORY_V2_DEV_ACCOUNT": ACCOUNT, "FACTORY_V2_DEV_OPERATOR_ROLE_ARN": ROLE_ARN,
            "FACTORY_V2_DEV_RECORDS_BUCKET": BUCKET,
        })


if __name__ == "__main__":
    unittest.main()
