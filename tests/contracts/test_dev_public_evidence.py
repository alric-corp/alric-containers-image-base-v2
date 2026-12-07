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
            "Path(os.environ['RUNNER_TEMP'], 'names.json').write_text(json.dumps(\n"
            "    sorted(name for name in os.environ if name in ('DEV_CONFIG_ACCOUNT', 'DEV_CONFIG_ROLE', 'DEV_CONFIG_BUCKET'))))\n"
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
        # The runner must not inherit the three secret copies, only the reduced JSON.
        self.assertEqual(json.loads((self.temp / "names.json").read_bytes()), [])
        consumed = json.loads((self.temp / "input.json").read_bytes())
        self.assertEqual(consumed, {
            "FACTORY_V2_DEV_ACCOUNT": ACCOUNT, "FACTORY_V2_DEV_OPERATOR_ROLE_ARN": ROLE_ARN,
            "FACTORY_V2_DEV_RECORDS_BUCKET": BUCKET,
        })

    def run_script(self, *args, env=None):
        return subprocess.run([sys.executable, "-I", "-B", str(SCRIPT), *args], env=env or self.env,
                              capture_output=True)

    def publish_refused(self, kind, blobs, directory="run"):
        source = self.base / directory
        source.mkdir()
        for name, body in blobs.items():
            (source / name).write_bytes(body)
        result = self.run_script("publish", kind, str(source), str(self.public), str(self.base / "config" / "dev.toml"))
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stderr, b"DEV configuration or public evidence refused\n")
        self.assertEqual(result.stdout, b"")
        self.assertFalse(self.public.exists())

    def test_register_refuses_a_divergent_masked_configuration(self):
        step = next(step for step in steps("release-register-dev")
                    if step["name"] == "Prepare the configuration and the identity profile")
        values = dict(FACTORY_V2_DEV_ACCOUNT=ACCOUNT, FACTORY_V2_DEV_OPERATOR_ROLE_ARN=ROLE_ARN,
                      FACTORY_V2_DEV_RECORDS_BUCKET=BUCKET, GITHUB_RUN_ID="1", GITHUB_RUN_ATTEMPT="1")
        refused = subprocess.run(["bash", "-c", step["run"]], env=dict(self.env, **values, DEV_CONFIG_MATCHES="false"),
                                 capture_output=True)
        self.assertEqual(refused.returncode, 1)
        self.assertNotIn(b"::add-mask::", refused.stdout)
        accepted = subprocess.run(["bash", "-c", step["run"]], env=dict(self.env, **values, DEV_CONFIG_MATCHES="true"),
                                  capture_output=True)
        self.assertEqual(accepted.returncode, 0)
        # The role name is masked on its own line, as are the account, the ARN and the bucket.
        self.assertEqual(sorted(line for line in accepted.stdout.decode().splitlines() if line.startswith("::add-mask::")),
                         sorted("::add-mask::" + value for value in (ACCOUNT, ROLE_ARN, ROLE, BUCKET)))

    def test_json_keys_are_redacted_and_cannot_merge(self):
        source = self.base / "run"
        source.mkdir()
        (source / "register.json").write_bytes(dump({BUCKET: "a", "ok": "b"}))
        self.assertEqual(self.project("release-register-dev").returncode, 0)
        body = (self.public / "register.json").read_bytes()
        self.assert_private(body)
        self.assertIn(b"<BUCKET>", body)
        merged = self.base / "run2"
        merged.mkdir()
        (merged / "register.json").write_bytes(dump({f"x {BUCKET}": 1, f"x {ROLE_ARN}": 2, "x <BUCKET>": 3}))
        result = self.run_script("publish", "register", str(merged), str(self.base / "other"),
                                 str(self.base / "config" / "dev.toml"))
        self.assertEqual(result.returncode, 1)
        self.assertFalse((self.base / "other").exists())

    def test_a_file_outside_the_list_is_refused_whole(self):
        self.publish_refused("register", {"register.json": b"{}\n", "extra.txt": b"unlisted\n"})

    def test_a_digest_exemption_requires_the_whole_string_to_be_a_digest(self):
        digest = "a" * 64
        source = self.base / "run"
        source.mkdir()
        (source / "register.json").write_bytes(dump({
            "after": f"{digest} {ROLE_ARN}", "before": f"{ROLE_ARN} {digest}", "whole": digest,
            "prefixed": "sha256:" + digest, "sha1": "b" * 40,
        }))
        self.assertEqual(self.project("release-register-dev").returncode, 0)
        public = json.loads((self.public / "register.json").read_bytes())
        self.assert_private((self.public / "register.json").read_bytes())
        self.assertEqual((public["whole"], public["prefixed"], public["sha1"]), (digest, "sha256:" + digest, "b" * 40))

    def test_a_refusal_prints_only_the_fixed_phrase(self):
        fixed = b"DEV configuration or public evidence refused\n"
        missing = self.base / ("missing-" + ROLE) / "dev.toml"
        source = self.base / "run"
        source.mkdir()
        (source / "register.json").write_bytes(b"{}\n")
        result = self.run_script("publish", "register", str(source), str(self.public), str(missing))
        self.assertEqual((result.returncode, result.stdout, result.stderr), (1, b"", fixed))
        result = self.run_script("cycle-config", str(self.temp / "x" / ROLE / "out.json"), env=dict(self.env, **CONFIG))
        self.assertEqual((result.returncode, result.stdout, result.stderr), (1, b"", fixed))

    def test_the_cycle_config_is_private_and_never_overwrites(self):
        output = self.temp / "cycle-config.json"
        previous = os.umask(0)
        try:
            result = self.run_script("cycle-config", str(output), env=dict(self.env, **CONFIG))
        finally:
            os.umask(previous)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(output.stat().st_mode & 0o777, 0o600)
        again = self.run_script("cycle-config", str(output), env=dict(self.env, **CONFIG))
        self.assertEqual(again.returncode, 1)
        self.assertEqual(json.loads(output.read_bytes())["FACTORY_V2_DEV_ACCOUNT"], ACCOUNT)
        elsewhere = self.temp / "elsewhere.json"
        elsewhere.write_text("keep")
        link = self.temp / "link.json"
        link.symlink_to(elsewhere)
        self.assertEqual(self.run_script("cycle-config", str(link), env=dict(self.env, **CONFIG)).returncode, 1)
        self.assertEqual(elsewhere.read_text(), "keep")

    def test_a_remaining_identifier_shape_refuses_the_publication(self):
        # The redaction rules do not mask an access key id, so only the final check stops it.
        self.publish_refused("register", {"register.stderr.txt": b"key AKIAABCDEFGHIJKLMNOP seen\n"})


if __name__ == "__main__":
    unittest.main()
