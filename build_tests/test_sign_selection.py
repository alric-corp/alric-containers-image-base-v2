"""Offline selection/evidence controls; OCI, process and bundle data are synthetic."""
import copy
import hashlib
import importlib.util
import json
import os
import shutil
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

SCRIPTS = Path(__file__).resolve().parents[1] / "pipeline/scripts"
sys.path.insert(0, str(SCRIPTS))
spec = importlib.util.spec_from_file_location("sign_selection", SCRIPTS / "sign_selection.py")
ss = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ss)
REPO = "alric-corp/alric-containers-image-base-v2"
BUILD_SHA = "b" * 40
SIGN_SHA = "a" * 40
CATALOG = [("alpha", ("alpha", "alpha-dev")), ("beta", ("beta", "beta-dev")),
           ("gamma", ("gamma",))]


def ask(arguments):
    def entries(units):
        return [{"unit_id": u, "members": list(m)} for u, m in units]
    if arguments == ["list"]:
        return 0, {"schema_version": 1, "units": entries(CATALOG)}
    names = arguments[1:]
    chosen = [(u, m) for u, m in CATALOG if set(m) & set(names)]
    valid = bool(chosen) and sorted(names) == sorted(m for _, members in chosen for m in members)
    return (0 if valid else 1), {"schema_version": 1, "valid": valid, "units": entries(chosen),
                                 "artifacts": [m for _, members in chosen for m in members]}


def run_document(attempt=3):
    return {"id": 17, "run_attempt": attempt, "path": ss.BUILD_WORKFLOW,
            "head_sha": BUILD_SHA, "head_branch": "develop", "event": "workflow_dispatch",
            "status": "completed", "conclusion": "success",
            "repository": {"full_name": REPO}, "head_repository": {"full_name": REPO}}


def artifact_pages(context):
    return [{"total_count": 3, "artifacts": [
        {"id": 41 + i, "name": prefix + context["build_attempt"], "expired": False,
         "size_in_bytes": 123, "workflow_run": {"id": 17, "head_sha": BUILD_SHA,
                                               "head_branch": "develop"}}
    ]} for i, prefix in enumerate(("sbom-and-build-inputs-", "publish-evidence-", "oci-layouts-"))]


def layout_fixture(root, member):
    layout = Path(root) / (member + ".oci")
    blobs = layout / "blobs/sha256"
    blobs.mkdir(parents=True)
    def put(value, media):
        raw = json.dumps(value, sort_keys=True).encode()
        digest = "sha256:" + hashlib.sha256(raw).hexdigest()
        (blobs / digest[7:]).write_bytes(raw)
        return {"digest": digest, "size": len(raw), "mediaType": media}
    entries = []
    for arch in ("amd64", "arm64"):
        cfg = put({"architecture": arch, "os": "linux", "config": {"Labels": {"fixture": member}}},
                  "application/vnd.oci.image.config.v1+json")
        manifest = put({"config": cfg, "layers": []}, ss.oci_artifact.MANIFEST)
        entries.append({**manifest, "platform": {"os": "linux", "architecture": arch}})
    index = put({"schemaVersion": 2, "mediaType": ss.oci_artifact.INDEX, "manifests": entries},
                ss.oci_artifact.INDEX)
    (layout / "index.json").write_text(json.dumps({"manifests": [index]}))
    (layout / "oci-layout").write_text('{"imageLayoutVersion":"1.0.0"}')
    subjects = {"sbom-index.spdx.json": index["digest"],
                "sbom-x86_64.spdx.json": entries[0]["digest"],
                "sbom-aarch64.spdx.json": entries[1]["digest"]}
    (layout / "sbom").mkdir()
    for name, subject in subjects.items():
        identity = "SPDXRef-Package-sha256-" + subject[7:]
        value = {"spdxVersion": "SPDX-2.3", "documentDescribes": [identity],
                 "packages": [{"SPDXID": identity, "checksums": [
                     {"algorithm": "SHA256", "checksumValue": subject[7:]}]}]}
        (layout / "sbom" / name).write_text(json.dumps(value))
    verified = ss.oci_artifact.verify(layout, require_sbom=True)
    ss.write(layout / "validated-index.json", verified)
    return index["digest"]


def fixtures(root, members):
    root = Path(root)
    layouts, sboms, published = root / "build-layouts", root / "build-sbom", root / "build-publish"
    layouts.mkdir(); sboms.mkdir(); published.mkdir()
    digests = {}
    for member in members:
        digest = layout_fixture(layouts, member)
        staged = sboms / (member + ".oci")
        staged.mkdir()
        shutil.copy2(layouts / (member + ".oci/validated-index.json"), staged / "validated-index.json")
        shutil.copytree(layouts / (member + ".oci/sbom"), staged / "sbom")
        digests[member] = digest
        ss.write(published / (member + ".json"),
                 {"repository": "image-base-" + member, "expected_index_digest": digest,
                  "published_digest": digest, "read_back_digest": digest,
                  "read_back_matches": True, "image_tag_sent": False})
    return digests


class SelectionTests(unittest.TestCase):
    def pairs(self, members):
        return " ".join(m + "=sha256:" + str(i + 1) * 64 for i, m in enumerate(members))

    def test_single_unit_keeps_complete_member_order(self):
        result = ss.select(ask, "alpha", "", self.pairs(CATALOG[0][1]))
        self.assertEqual([u["unit"] for u in result["units"]], ["alpha"])
        self.assertEqual(list(result["units"][0]["members"]), ["alpha", "alpha-dev"])

    def test_full_and_proper_subsets_of_complete_units(self):
        for units in ("alpha beta", "alpha gamma", "alpha beta gamma"):
            names = [m for u, members in CATALOG if u in units.split() for m in members]
            value = ss.select(ask, "", units, self.pairs(names))
            self.assertEqual([u["unit"] for u in value["units"]], units.split())
            self.assertEqual([m for u in value["units"] for m in u["members"]], names)

    def test_missing_extra_repeated_and_partial_members_are_refused(self):
        good = self.pairs(CATALOG[0][1])
        for text in (good.split()[0], good + " beta=sha256:" + "3" * 64,
                     good + " " + good.split()[0], "alpha=sha256:" + "1" * 63):
            with self.subTest(text=text), self.assertRaises((ValueError, ss.catalog_unit.Refused)):
                ss.select(ask, "alpha", "", text)

    def test_bad_unit_selections_are_refused(self):
        for unit, units in (("", ""), ("alpha", "alpha beta"), ("", "alpha alpha"),
                            ("", "beta alpha"), ("", "alpha"), ("", "alpha-dev beta"),
                            ("", "alpha unknown"), ("unknown", ""), ("alpha-dev", "")):
            with self.subTest(unit=unit, units=units), self.assertRaises((ValueError, ss.catalog_unit.Refused)):
                ss.select(ask, unit, units, self.pairs(("alpha", "alpha-dev", "beta", "beta-dev")))


class BuildContextTests(unittest.TestCase):
    def test_build_head_is_not_signing_head_and_attempt_is_not_assumed_one(self):
        value = ss.build_context(run_document(7), REPO, "17")
        self.assertEqual(value["head_sha"], BUILD_SHA)
        self.assertNotEqual(value["head_sha"], SIGN_SHA)
        self.assertEqual(value["build_attempt"], "7")

    def test_foreign_run_workflow_branch_event_status_and_repository_are_refused(self):
        for key, value in (("id", 18), ("id", True), ("path", "other.yml"),
                           ("event", "push"), ("head_branch", "candidate"),
                           ("conclusion", "failure"), ("status", "in_progress"),
                           ("run_attempt", 0), ("run_attempt", True), ("head_sha", "bad"),
                           ("repository", {"full_name": "other/repo"}),
                           ("head_repository", {"full_name": "fork/repo"})):
            document = run_document(); document[key] = value
            with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                ss.build_context(document, REPO, "17")

    def test_artifacts_on_separate_pages_bind_ids_and_attempt(self):
        context = ss.build_context(run_document(), REPO, "17")
        result = ss.artifact_context(artifact_pages(context), context)
        self.assertEqual([a["id"] for a in result["artifacts"]], [41, 42, 43])
        self.assertEqual(result["build_attempt"], "3")

    def test_wrong_attempt_missing_duplicate_expired_or_foreign_artifacts_are_refused(self):
        context = ss.build_context(run_document(), REPO, "17")
        cases = []
        for key, value in (("name", "sbom-and-build-inputs-1"), ("expired", True),
                           ("id", True), ("size_in_bytes", 0),
                           ("workflow_run", {"id": 18, "head_sha": BUILD_SHA, "head_branch": "develop"}),
                           ("workflow_run", {"id": 17, "head_sha": SIGN_SHA, "head_branch": "develop"})):
            pages = artifact_pages(context); pages[0]["artifacts"][0][key] = value; cases.append(pages)
        cases += [[], artifact_pages(context)[:1], artifact_pages(context)[:2],
                  artifact_pages(context) + artifact_pages(context)[:1]]
        for key, value in (("expired", True), ("name", "oci-layouts-1")):
            pages = artifact_pages(context)
            pages[2]["artifacts"][0][key] = value
            cases.append(pages)
        for pages in cases:
            with self.subTest(pages=pages), self.assertRaises(ValueError):
                ss.artifact_context(pages, context)


class EvidenceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.digests = fixtures(self.root, [m for _, members in CATALOG for m in members])
        self.selected = ss.select(ask, "", "alpha beta",
                                  " ".join(m + "=" + self.digests[m]
                                           for _, members in CATALOG[:2] for m in members))
        self.context = ss.build_context(run_document(), REPO, "17")
        self.artifacts = ss.artifact_context(artifact_pages(self.context), self.context)
        for name, value in (("selected", self.selected), ("context", self.context), ("artifacts", self.artifacts)):
            ss.write(self.root / (name + ".json"), value)
        self.evidence = self.root / "evidence"
        self.plan = self.root / "plan.json"

    def prepare(self):
        ss.prepare(self.root / "selected.json", self.root / "context.json", self.root / "artifacts.json",
                   self.root / "build-layouts", self.root / "build-sbom", self.root / "build-publish", self.evidence,
                   self.plan, "29", "2")

    def signed_files(self, member):
        directory = self.evidence / member; directory.mkdir(exist_ok=True)
        for name in ss.BUNDLES:
            ss.write(directory / name, {"synthetic_bundle": True})
        value = ss.build_provenance.build(REPO, BUILD_SHA, "17", "29", ss.BUILD_WORKFLOW)
        ss.write(directory / "provenance.json", value)
        for name in ss.READBACKS:
            (directory / name).write_text('{"synthetic_verified":true}\n')

    def complete_member(self, member):
        ss.mark(self.plan, self.evidence, member, "SIGNING")
        self.signed_files(member)
        ss.mark(self.plan, self.evidence, member, "SIGNED")
        ss.mark(self.plan, self.evidence, member, "VERIFIED")

    def test_unselected_publications_are_allowed_but_never_get_unit_evidence(self):
        self.prepare()
        self.assertEqual(sorted(p.stem for p in (self.evidence / "units").iterdir()), ["alpha", "beta"])
        self.assertFalse((self.evidence / "gamma").exists())
        self.assertTrue(all(ss.read(p)["state"] == "PENDING"
                            for p in (self.evidence / "units").iterdir()))

    def test_real_staging_shape_uses_separate_layout_and_sbom_artifacts(self):
        staged = self.root / "build-sbom/alpha.oci"
        self.assertFalse((staged / "index.json").exists())
        self.assertFalse((staged / "blobs").exists())
        self.prepare()
        plan = ss.read(self.plan)
        self.assertEqual(plan["layouts"], str((self.root / "build-layouts").resolve()))
        self.assertEqual(plan["sboms"], str((self.root / "build-sbom").resolve()))

    def test_full_layout_missing_is_not_replaced_by_sbom_metadata(self):
        (self.root / "build-layouts/alpha.oci/index.json").unlink()
        with self.assertRaises((ValueError, OSError)):
            self.prepare()
        self.assertFalse(self.plan.exists())

    def test_complete_units_have_own_reference_and_member_readbacks(self):
        self.prepare()
        for member in ("alpha", "alpha-dev", "beta", "beta-dev"):
            self.complete_member(member)
        self.assertTrue(ss.finish(self.plan, self.evidence, "success"))
        for unit in ("alpha", "beta"):
            evidence = ss.read(ss.unit_path(self.evidence, unit))
            self.assertEqual(evidence["state"], "COMPLETE")
            self.assertEqual(evidence["signing_run_reference"], "https://github.com/" + REPO + "/actions/runs/29")
            self.assertTrue(all(len(m["read_back"]) == 5 for m in evidence["members"].values()))
        self.assertNotIn("gamma", ss.read(self.evidence / "selection.json")["units"])

    def test_middle_failure_preserves_complete_other_unit_and_never_claims_success(self):
        self.prepare()
        self.complete_member("alpha"); self.complete_member("alpha-dev")
        original = ss.read(ss.unit_path(self.evidence, "alpha"))
        ss.mark(self.plan, self.evidence, "beta", "SIGNING")
        self.assertFalse(ss.finish(self.plan, self.evidence, "failure"))
        self.assertEqual(ss.read(ss.unit_path(self.evidence, "alpha")), original)
        beta = ss.read(ss.unit_path(self.evidence, "beta"))
        self.assertEqual(beta["state"], "INCOMPLETE")
        self.assertNotIn("signing_run_reference", beta)
        self.assertFalse(ss.read(self.evidence / "selection.json")["complete"])

    def test_incomplete_signing_fails_even_if_caller_claims_success(self):
        self.prepare(); self.complete_member("alpha")
        self.assertEqual(ss.main(["finish", str(self.plan), str(self.evidence), "success"]), 1)
        self.assertFalse(ss.read(self.evidence / "selection.json")["complete"])

    def test_missing_member_in_last_unit_is_refused_before_any_plan_or_unit_receipt(self):
        (self.root / "build-publish/beta-dev.json").unlink()
        with self.assertRaises((ValueError, OSError)):
            self.prepare()
        self.assertFalse(self.plan.exists())
        self.assertFalse(self.evidence.exists())

    def test_publication_bound_to_member_and_every_digest_and_readback(self):
        path = self.root / "build-publish/alpha.json"
        original = ss.read(path)
        for key, value in (("repository", "image-base-beta"), ("published_digest", self.digests["beta"]),
                           ("expected_index_digest", self.digests["beta"]),
                           ("read_back_digest", self.digests["beta"]), ("read_back_matches", False),
                           ("read_back_matches", 1), ("image_tag_sent", True)):
            doc = {**original, key: value}; ss.write(path, doc)
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.prepare()
        ss.write(path, original)

    def test_swapped_digests_do_not_match_layout_or_publication(self):
        value = copy.deepcopy(self.selected)
        value["units"][0]["members"]["alpha"] = self.digests["beta"]
        ss.write(self.root / "selected.json", value)
        with self.assertRaises(ValueError):
            self.prepare()

    def test_foreign_attempt_context_is_refused(self):
        value = {**self.artifacts, "build_attempt": "1"}
        ss.write(self.root / "artifacts.json", value)
        with self.assertRaises(ValueError):
            self.prepare()

    def test_invalid_oci_config_or_sbom_is_refused(self):
        path = self.root / "build-sbom/alpha.oci/sbom/sbom-x86_64.spdx.json"
        original = ss.read(path)
        for value in ({"spdxVersion": "SPDX-2.3", "packages": []},
                      {**original, "name": "different-but-valid-SBOM"}):
            ss.write(path, value)
            with self.subTest(value=value), self.assertRaises(ValueError):
                self.prepare()
        ss.write(path, original)
        index = self.root / "build-sbom/alpha.oci/validated-index.json"
        value = ss.read(index); value["digest"] = self.digests["beta"]
        ss.write(index, value)
        with self.assertRaises(ValueError):
            self.prepare()

    def test_extra_unknown_publication_and_duplicate_json_are_refused(self):
        path = self.root / "build-publish/unknown.json"; ss.write(path, {})
        with self.assertRaises(ValueError): self.prepare()
        path.unlink()
        path = self.root / "build-publish/alpha.json"
        path.write_text('{"repository":"image-base-alpha","repository":"image-base-alpha"}')
        with self.assertRaises(ValueError): self.prepare()

    def test_changed_build_evidence_and_unselected_member_are_refused_before_signing(self):
        self.prepare()
        with self.assertRaises(ValueError):
            ss.mark(self.plan, self.evidence, "gamma", "SIGNING")
        path = self.root / "build-publish/alpha.json"
        value = ss.read(path); value["extra"] = "changed"; ss.write(path, value)
        with self.assertRaises(ValueError):
            ss.mark(self.plan, self.evidence, "alpha", "SIGNING")

    def test_provenance_must_use_the_build_commit(self):
        self.prepare(); ss.mark(self.plan, self.evidence, "alpha", "SIGNING"); self.signed_files("alpha")
        path = self.evidence / "alpha/provenance.json"
        value = ss.read(path); value["invocation"]["configSource"]["digest"]["sha1"] = SIGN_SHA
        ss.write(path, value)
        with self.assertRaises(ValueError):
            ss.mark(self.plan, self.evidence, "alpha", "SIGNED")

    def test_missing_bundle_readback_or_changed_bundle_cannot_complete(self):
        self.prepare(); ss.mark(self.plan, self.evidence, "alpha", "SIGNING")
        with self.assertRaises((ValueError, OSError)):
            ss.mark(self.plan, self.evidence, "alpha", "SIGNED")
        self.signed_files("alpha"); ss.mark(self.plan, self.evidence, "alpha", "SIGNED")
        path = self.evidence / "alpha" / ss.READBACKS[0]; path.write_text("")
        with self.assertRaises(ValueError):
            ss.mark(self.plan, self.evidence, "alpha", "VERIFIED")
        path.write_text("{}")
        ss.write(self.evidence / "alpha" / ss.BUNDLES[0], {"changed": True})
        with self.assertRaises(ValueError):
            ss.mark(self.plan, self.evidence, "alpha", "VERIFIED")

    def test_old_evidence_is_preserved_and_cannot_be_reused(self):
        self.prepare()
        with self.assertRaises(ValueError):
            self.prepare()

    def test_readback_requires_structured_output_and_accepts_envelope_streams(self):
        path = self.root / "readback.json"
        for raw in ("", "error decoding the payload", "null", "{}", "[]", "{", '{"a":1,"a":2}'):
            path.write_text(raw)
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                ss.read_back_output(path)
        for raw in ('[{"verified":true}]', '{"envelope":1}\n{"envelope":2}\n'):
            path.write_text(raw)
            ss.read_back_output(path)

    def test_finish_before_signing_records_not_processed_without_signature_reference(self):
        self.prepare(); self.assertFalse(ss.finish(self.plan, self.evidence, "failure"))
        unit = ss.read(ss.unit_path(self.evidence, "alpha"))
        self.assertEqual(unit["state"], "NOT_PROCESSED")
        self.assertNotIn("signing_run_reference", unit)

    def test_evidence_has_no_local_paths_credentials_or_absence_claims(self):
        self.prepare()
        unit = ss.read(ss.unit_path(self.evidence, "alpha"))
        text = json.dumps(unit)
        self.assertNotIn(self.tmp.name, text)
        self.assertNotIn("unsigned", text)
        self.assertNotIn("null", text)

    def preflight(self):
        out = self.root / "preflight.json"
        args = [str(self.root / (name + ".json")) for name in ("selected", "context", "artifacts")]
        args += [str(self.root / name) for name in ("build-layouts", "build-sbom", "build-publish")]
        return ss.main(["preflight", *args, str(out)]), out

    def test_preflight_cli_creates_only_report_without_signing_ids_or_receipts(self):
        before = set(self.root.rglob("*"))
        code, out = self.preflight()
        self.assertEqual(code, 0)
        self.assertEqual(set(self.root.rglob("*")) - before, {out})
        report = ss.read(out)
        self.assertEqual(report["validation"], "BUILD_EVIDENCE_VALIDATED")
        self.assertEqual(report["source"], self.context)
        self.assertEqual(report["artifact_context"], self.artifacts)
        for key in ("sign_run", "sign_attempt", "state", "signing_run_reference"):
            self.assertNotIn(key, json.dumps(report))
        self.assertFalse(self.evidence.exists())
        self.assertFalse(self.plan.exists())

    def test_preflight_and_prepare_share_identical_build_bindings(self):
        code, out = self.preflight(); self.assertEqual(code, 0)
        report = ss.read(out); report.pop("validation")
        self.prepare()
        plan = ss.read(self.plan); plan.pop("sign_run"); plan.pop("sign_attempt")
        self.assertEqual(report, plan)

    def test_preflight_preserves_existing_report_and_refuses_reuse(self):
        code, out = self.preflight(); self.assertEqual(code, 0)
        before = out.read_bytes()
        code, same_out = self.preflight()
        self.assertEqual(code, 1); self.assertEqual(same_out, out)
        self.assertEqual(out.read_bytes(), before)
        self.assertFalse(self.evidence.exists())

    def test_preflight_preserves_report_created_during_validation(self):
        validate = ss.validated_plan
        sentinel = b'{"another_preflight":true}\n'
        def interposed(*args, **kwargs):
            result = validate(*args, **kwargs)
            (self.root / "preflight.json").write_bytes(sentinel)
            return result
        with patch.object(ss, "validated_plan", side_effect=interposed):
            code, out = self.preflight()
        self.assertEqual(code, 1)
        self.assertEqual(out.read_bytes(), sentinel)
        self.assertFalse(self.evidence.exists())
        self.assertFalse(self.plan.exists())

    def test_preflight_refuses_missing_layout_and_mismatched_digest_without_output(self):
        layout = self.root / "build-layouts/alpha.oci"
        (layout / "index.json").unlink()
        code, out = self.preflight()
        self.assertEqual(code, 1); self.assertFalse(out.exists())
        shutil.rmtree(layout)
        layout_fixture(self.root / "build-layouts", "alpha")
        self.selected["units"][0]["members"]["alpha"] = "sha256:" + "f" * 64
        ss.write(self.root / "selected.json", self.selected)
        code, out = self.preflight()
        self.assertEqual(code, 1); self.assertFalse(out.exists())
        self.assertFalse(self.evidence.exists())

    def test_preflight_refuses_foreign_attempt_or_sbom_without_signing_side_effects(self):
        self.artifacts["build_attempt"] = "4"
        ss.write(self.root / "artifacts.json", self.artifacts)
        code, out = self.preflight()
        self.assertEqual(code, 1); self.assertFalse(out.exists())
        self.artifacts["build_attempt"] = self.context["build_attempt"]
        ss.write(self.root / "artifacts.json", self.artifacts)
        path = self.root / "build-sbom/alpha.oci/validated-index.json"
        value = ss.read(path); value["digest"] = "sha256:" + "f" * 64; ss.write(path, value)
        code, out = self.preflight()
        self.assertEqual(code, 1); self.assertFalse(out.exists())
        self.assertFalse(self.evidence.exists())
        self.assertFalse(self.plan.exists())


if __name__ == "__main__":
    unittest.main()
