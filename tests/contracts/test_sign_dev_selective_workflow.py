"""Execute sign-dev shell steps offline; cosign and GitHub transport are explicit fakes."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from distroless_factory.catalog.units import canonical_units
from tests.contracts.test_promote_dev_workflow import load
from build_tests import test_sign_selection as fixture

ROOT = Path(__file__).resolve().parents[2]
TEXT = (ROOT / ".github/workflows/sign-dev.yml").read_text()
DOC = load(TEXT)
STEPS = {step["name"]: step for step in DOC["jobs"]["sign"]["steps"]}
RESOLVE = "Resolve the unit from the catalog and check the dispatched digests"
BUILD = "Verify the build run and read its head_sha"
ARTIFACTS = "Bind the origin attempt and artifact identities"
PREPARE = "Validate every selected build member before signing"
SIGN = "Sign and attest each image by digest"
VERIFY = "Read back the signature and attestations by digest"
FINISH = "Record completion or partial signing for each unit"

FAKE_COSIGN = r"""import json,os,pathlib,sys
args=sys.argv[1:]
with open(os.environ["FAKE_CALLS"],"a") as f:f.write(json.dumps(args)+"\n")
verb=args[0]; target=next((arg for arg in args if "@sha256:" in arg), "")
if os.environ.get("FAKE_FAIL_MEMBER") and ("/image-base-"+os.environ["FAKE_FAIL_MEMBER"]+"@") in target and verb==os.environ.get("FAKE_FAIL_VERB","sign"):
 sys.exit(19)
if "--bundle" in args:
 path=pathlib.Path(args[args.index("--bundle")+1]);path.write_text(json.dumps({"synthetic_bundle":True,"target":target}))
print(json.dumps({"synthetic_result":True,"verb":verb}))
"""


class SelectiveWorkflowTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.workspace = self.root / "workspace"; self.workspace.mkdir()
        (self.workspace / "pipeline").mkdir()
        (self.workspace / "pipeline/scripts").symlink_to(ROOT / "pipeline/scripts", target_is_directory=True)
        self.runner = self.root / "runner"; self.runner.mkdir()
        self.units = list(canonical_units())[:3]
        self.selected = self.units[:2]
        self.members = [m for u in self.units for m in u.members]
        self.digests = fixture.fixtures(self.workspace, self.members)
        self.tools = self.root / "tools"; self.tools.mkdir()
        self.envfile = self.root / "github.env"; self.envfile.write_text("")
        self.calls = self.root / "calls.jsonl"; self.calls.write_text("")
        base = self.runner / "factory-v2"
        cli = base / "venv/bin/distroless-factory"; cli.parent.mkdir(parents=True)
        program = self.root / "cli.py"
        program.write_text("import sys\nsys.path.insert(0," + repr(str(ROOT / "src")) +
                           ")\nfrom distroless_factory.cli import main\nraise SystemExit(main())\n")
        self.executable(cli, "exec " + self.quote(sys.executable) + " -B " + self.quote(program) + ' "$@"')
        self.executable(self.runner / "cosign", "exec " + self.quote(sys.executable) + " -B " +
                        self.quote(self.root / "fake-cosign.py") + ' "$@"')
        (self.root / "fake-cosign.py").write_text(FAKE_COSIGN)
        (self.root / "run.json").write_text(json.dumps(fixture.run_document()))
        (self.root / "attempt.json").write_text(json.dumps(fixture.run_document()))
        context = fixture.ss.build_context(fixture.run_document(), fixture.REPO, "17")
        (self.root / "pages.json").write_text(json.dumps(fixture.artifact_pages(context)))
        (self.root / "fake-gh.py").write_text(
            "import pathlib,sys\np=sys.argv[-1]\n"
            "name='pages.json' if 'artifacts?' in p else 'attempt.json' if '/attempts/' in p else 'run.json'\n"
            "print((pathlib.Path(" + repr(str(self.root)) + ")/name).read_text())\n")
        self.executable(self.tools / "gh", "exec " + self.quote(sys.executable) + " -B " +
                        self.quote(self.root / "fake-gh.py") + ' "$@"')
        self.env = {k: v for k, v in os.environ.items()
                    if not k.startswith(("AWS_", "GITHUB_", "DISPATCH_", "BUILD_", "PYTHONPATH"))}
        selected_members = [m for u in self.selected for m in u.members]
        self.env.update(
            GITHUB_WORKSPACE=str(self.workspace), RUNNER_TEMP=str(self.runner),
            GITHUB_EVENT_NAME="workflow_dispatch", GITHUB_REF="refs/heads/develop",
            GITHUB_SHA=fixture.SIGN_SHA, DISPATCH_SHA=fixture.SIGN_SHA,
            DISPATCH_UNIT="", DISPATCH_UNITS=" ".join(u.unit_id for u in self.selected),
            DISPATCH_DIGESTS=" ".join(m + "=" + self.digests[m] for m in selected_members),
            BUILD_RUN="17", GITHUB_RUN_ID="29", GITHUB_RUN_ATTEMPT="2",
            GITHUB_REPOSITORY=fixture.REPO, GITHUB_ENV=str(self.envfile),
            GITHUB_STEP_SUMMARY=str(self.root / "summary.txt"), REGISTRY_ID="synthetic",
            FAKE_CALLS=str(self.calls), SIGN_JOB_STATUS="success",
            PATH=str(self.tools) + ":" + str(Path(sys.executable).parent) + ":/usr/bin:/bin",
            AWS_EC2_METADATA_DISABLED="true")

    @staticmethod
    def quote(value):
        return "'" + str(value).replace("'", "'\\''") + "'"

    def executable(self, path, command):
        path.write_text("#!/bin/sh\n" + command + "\n"); path.chmod(0o755)

    def run_step(self, name):
        done = subprocess.run(["/bin/bash", "-e", "-o", "pipefail", "-c", STEPS[name]["run"]],
                              cwd=self.workspace, env=self.env, capture_output=True, text=True, timeout=60)
        for line in self.envfile.read_text().splitlines():
            key, value = line.split("=", 1); self.env[key] = value
        return done

    def prepare(self):
        for name in ("Check the dispatch inputs", RESOLVE, BUILD, ARTIFACTS, PREPARE):
            done = self.run_step(name)
            self.assertEqual(done.returncode, 0, name + "\n" + done.stdout + done.stderr)

    def observed(self):
        return [json.loads(line) for line in self.calls.read_text().splitlines()]

    def test_origin_and_permissions_guards_and_pins_are_preserved(self):
        job = DOC["jobs"]["sign"]
        self.assertEqual(job["permissions"], {"contents": "read", "id-token": "write", "actions": "read"})
        self.assertEqual(job["concurrency"], {"group": "factory-v2-destination-DEV", "cancel-in-progress": False})
        self.assertEqual(DOC["env"]["COSIGN_VERSION"], "v3.1.3")
        self.assertIn('[ "$GITHUB_REF" = refs/heads/develop ]', STEPS["Check the dispatch inputs"]["run"])
        order = list(STEPS)
        self.assertLess(order.index(PREPARE), order.index("Configure AWS credentials by OIDC (external operator role)"))
        self.assertLess(order.index(PREPARE), order.index(SIGN))
        self.assertEqual(STEPS[VERIFY]["if"], "$" + "{{ !cancelled() }}")
        self.assertEqual(STEPS[FINISH]["if"], "$" + "{{ !cancelled() }}")

    def test_artifacts_use_verified_ids_from_correct_attempt_instead_of_fixed_suffix(self):
        self.prepare()
        self.assertEqual(self.env["BUILD_ATTEMPT"], "3")
        self.assertEqual(self.env["BUILD_COMMIT"], fixture.BUILD_SHA)
        for step, key in (("Download the SBOM from the build run", "SBOM_ARTIFACT_ID"),
                          ("Download the verified publication evidence", "PUBLISH_ARTIFACT_ID"),
                          ("Download the verified OCI layouts", "LAYOUT_ARTIFACT_ID")):
            args = STEPS[step]["with"]
            self.assertEqual(args["artifact-ids"], "$" + "{{ env." + key + " }}")
            self.assertNotIn("name", args)
            self.assertEqual(args["run-id"], "$" + "{{ inputs.build_run }}")
        self.assertNotIn("sbom-and-build-inputs-1", TEXT)
        member = self.selected[0].members[0]
        self.assertFalse((self.workspace / "build-sbom" / (member + ".oci/index.json")).exists())
        self.assertTrue((self.workspace / "build-layouts" / (member + ".oci/index.json")).is_file())

    def test_complete_selected_subset_only_signs_attests_and_reads_its_members(self):
        self.prepare()
        for name in (SIGN, VERIFY, FINISH):
            done = self.run_step(name); self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        selected = [m for u in self.selected for m in u.members]
        writes = [a for a in self.observed() if a[0] in ("sign", "attest")]
        self.assertEqual(len(writes), 5 * len(selected))
        for member in selected:
            self.assertEqual(sum("/image-base-" + member + "@" in a[-1] for a in writes), 5)
        for member in self.units[2].members:
            self.assertFalse(any("/image-base-" + member + "@" in a[-1] for a in self.observed()))
        result = fixture.ss.read(self.runner / "evidence/selection.json")
        self.assertTrue(result["complete"])
        self.assertEqual(set(result["units"]), {u.unit_id for u in self.selected})

    def test_single_unit_form_keeps_old_member_bundles_and_provenance(self):
        unit = self.units[0]
        self.env.update(DISPATCH_UNIT=unit.unit_id, DISPATCH_UNITS="",
                        DISPATCH_DIGESTS=" ".join(m + "=" + self.digests[m] for m in unit.members))
        self.prepare()
        for name in (SIGN, VERIFY, FINISH):
            done = self.run_step(name); self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        for member in unit.members:
            directory = self.runner / "evidence" / member
            self.assertTrue(all((directory / f).is_file() for f in fixture.ss.BUNDLES))
            self.assertEqual(fixture.ss.read(directory / "provenance.json"),
                             fixture.ss.build_provenance.build(fixture.REPO, fixture.BUILD_SHA,
                                                               "17", "29", fixture.ss.BUILD_WORKFLOW))
        self.assertEqual(sum(a[0] == "sign" for a in self.observed()), len(unit.members))

    def test_empty_selection_preserves_old_error_and_simultaneous_forms_fail(self):
        self.env.update(DISPATCH_UNIT="", DISPATCH_UNITS="")
        done = self.run_step("Check the dispatch inputs")
        self.assertEqual(done.returncode, 1)
        self.assertIn("::error::unit must be one unit id", done.stdout)
        self.env.update(DISPATCH_UNIT=self.units[0].unit_id,
                        DISPATCH_UNITS=" ".join(u.unit_id for u in self.selected))
        done = self.run_step("Check the dispatch inputs")
        self.assertEqual(done.returncode, 1)
        self.assertIn("unit and units are exclusive", done.stdout)
        self.assertEqual(self.observed(), [])

    def test_single_unit_missing_full_layout_is_refused_before_signing(self):
        unit = self.units[0]
        self.env.update(DISPATCH_UNIT=unit.unit_id, DISPATCH_UNITS="",
                        DISPATCH_DIGESTS=" ".join(m + "=" + self.digests[m] for m in unit.members))
        (self.workspace / "build-layouts").rename(self.workspace / "unavailable-layouts")
        for name in ("Check the dispatch inputs", RESOLVE, BUILD, ARTIFACTS):
            done = self.run_step(name)
            self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertNotEqual(self.run_step(PREPARE).returncode, 0)
        self.assertEqual(self.observed(), [])

    def test_missing_extra_and_partial_selected_digests_stop_before_signing(self):
        original = self.env["DISPATCH_DIGESTS"]
        outside = self.units[2].members[0]
        for value in (" ".join(original.split()[:-1]), original + " " + outside + "=" + self.digests[outside]):
            self.env["DISPATCH_DIGESTS"] = value
            self.assertNotEqual(self.run_step(RESOLVE).returncode, 0)
            self.assertEqual(self.observed(), [])

    def test_reversed_or_duplicate_units_are_refused(self):
        original = self.env["DISPATCH_UNITS"]
        for value in (" ".join(reversed(original.split())), original + " " + original.split()[0]):
            self.env["DISPATCH_UNITS"] = value
            self.assertNotEqual(self.run_step(RESOLVE).returncode, 0)

    def test_candidate_dispatch_and_candidate_build_are_both_refused(self):
        self.env["GITHUB_REF"] = "refs/heads/candidate"
        self.assertNotEqual(self.run_step("Check the dispatch inputs").returncode, 0)
        self.env["GITHUB_REF"] = "refs/heads/develop"
        self.assertEqual(self.run_step(RESOLVE).returncode, 0)
        run = fixture.run_document(); run["head_branch"] = "candidate"
        (self.root / "run.json").write_text(json.dumps(run))
        self.assertNotEqual(self.run_step(BUILD).returncode, 0)
        self.assertEqual(self.observed(), [])

    def test_mismatched_attempt_is_refused_before_download_or_signing(self):
        self.assertEqual(self.run_step(RESOLVE).returncode, 0)
        self.assertEqual(self.run_step(BUILD).returncode, 0)
        (self.root / "attempt.json").write_text(json.dumps(fixture.run_document(2)))
        self.assertNotEqual(self.run_step(ARTIFACTS).returncode, 0)
        self.assertEqual(self.observed(), [])

    def test_last_member_foreign_publication_is_refused_before_first_signature(self):
        self.assertEqual(self.run_step(RESOLVE).returncode, 0)
        self.assertEqual(self.run_step(BUILD).returncode, 0)
        self.assertEqual(self.run_step(ARTIFACTS).returncode, 0)
        member = self.selected[-1].members[-1]
        path = self.workspace / "build-publish" / (member + ".json")
        value = fixture.ss.read(path); value["repository"] = "image-base-" + self.units[2].members[0]
        fixture.ss.write(path, value)
        self.assertNotEqual(self.run_step(PREPARE).returncode, 0)
        self.assertEqual(self.observed(), [])

    def test_intermediate_sign_failure_retains_verified_first_unit_and_incomplete_second(self):
        self.prepare()
        self.env["FAKE_FAIL_MEMBER"] = self.selected[1].members[0]
        self.assertNotEqual(self.run_step(SIGN).returncode, 0)
        self.assertEqual(self.run_step(VERIFY).returncode, 0)
        self.env["SIGN_JOB_STATUS"] = "failure"
        self.assertNotEqual(self.run_step(FINISH).returncode, 0)
        first = fixture.ss.read(self.runner / "evidence/units" / (self.selected[0].unit_id + ".json"))
        second = fixture.ss.read(self.runner / "evidence/units" / (self.selected[1].unit_id + ".json"))
        self.assertEqual(first["state"], "COMPLETE")
        self.assertEqual(second["state"], "INCOMPLETE")
        self.assertNotIn("signing_run_reference", second)

    def test_readback_failure_never_produces_false_unit_success(self):
        self.prepare(); self.assertEqual(self.run_step(SIGN).returncode, 0)
        self.env.update(FAKE_FAIL_MEMBER=self.selected[1].members[0], FAKE_FAIL_VERB="verify")
        self.assertNotEqual(self.run_step(VERIFY).returncode, 0)
        self.env["SIGN_JOB_STATUS"] = "failure"
        self.assertNotEqual(self.run_step(FINISH).returncode, 0)
        first = fixture.ss.read(self.runner / "evidence/units" / (self.selected[0].unit_id + ".json"))
        self.assertEqual(first["state"], "COMPLETE")
        self.assertFalse(fixture.ss.read(self.runner / "evidence/selection.json")["complete"])


if __name__ == "__main__":
    unittest.main()
