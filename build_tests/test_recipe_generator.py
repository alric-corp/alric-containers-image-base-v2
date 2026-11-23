"""Unit, equivalence, adversarial, and mutation tests for pipeline/recipe_generator.

Run without network or AWS:
    <python> -I -B -m unittest discover -s build_tests -t build_tests -p 'test_recipe_generator.py' -v
"""
from __future__ import annotations

import copy
from dataclasses import replace
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from pipeline.recipe_generator import (
    GENERATOR_VERSION,
    ApprovedTemplate,
    ArchitectureArtifact,
    AuthorizedDependencies,
    CanonicalReleaseDefinition,
    CoverageMetadata,
    GateEnforcementPolicy,
    OriginIdentity,
    PinnedKeyAnchor,
    RecipeGenerationError,
    SignatureEvidence,
    canonical_json_bytes,
    evaluate_release,
    format_pins_text,
    generate_recipe,
    load_origins_policy,
    prepare_mechanical_pr_contract,
    resolve_node_release_from_evidence,
    run_bash_pins_checker,
    sha256_hex,
    verify_recipe_pins,
)
from pipeline.recipe_generator import crypto as rg_crypto

NODE24_RECIPE_PATH = ROOT / "pipeline" / "melange" / ("image-base-nodejs-" + "24.yaml")
NODE24_RELEASE_DIR = ROOT / "pipeline" / "release" / "nodejs24"
NODE24_V24_DIR = NODE24_RELEASE_DIR / "v24.22.3"
NODE24_FRAMEWORK_RUN = ROOT / "pipeline" / "frameworks" / "nodejs24.yaml"
NODE24_FRAMEWORK_DEV = ROOT / "pipeline" / "frameworks" / "nodejs24-dev.yaml"
NODE22_FRAMEWORK_RUN = ROOT / "pipeline" / "frameworks" / "nodejs22.yaml"
NODE22_FRAMEWORK_DEV = ROOT / "pipeline" / "frameworks" / "nodejs22-dev.yaml"


def _flip_hex(value: str) -> str:
    return value[:-1] + ("0" if value[-1] != "0" else "1")


def _definition_to_raw_dict(defn: CanonicalReleaseDefinition) -> dict:
    return {
        "family": defn.family,
        "unit": defn.unit,
        "upstream_version": defn.upstream_version,
        "epoch": defn.epoch,
        "allowed_official_urls": list(defn.allowed_official_urls),
        "architectures": {
            k: {
                "arch": v.arch,
                "melange_arch": v.melange_arch,
                "platform": v.platform,
                "tarball_name": v.tarball_name,
                "download_url": v.download_url,
                "tarball_sha256": v.tarball_sha256,
                "binary_sha256": v.binary_sha256,
                "redirect_chain": list(v.redirect_chain),
            }
            for k, v in defn.architectures.items()
        },
        "signature_evidence": {
            "required": defn.signature_evidence.required,
            "scheme": defn.signature_evidence.scheme,
            "signer_fingerprint": defn.signature_evidence.signer_fingerprint,
            "manifest_content": defn.signature_evidence.manifest_content,
            "manifest_sha256": defn.signature_evidence.manifest_sha256,
            "signature_content": defn.signature_evidence.signature_content,
            "signature_sha256": defn.signature_evidence.signature_sha256,
            "manifest_url": defn.signature_evidence.manifest_url,
            "signature_url": defn.signature_evidence.signature_url,
            "pinned_keys": [
                {
                    "fingerprint": k.fingerprint,
                    "file_sha256": k.file_sha256,
                    "filename": k.filename,
                    "armored_public_key": k.armored_public_key,
                }
                for k in defn.signature_evidence.pinned_keys
            ],
            "redirect_chain": list(defn.signature_evidence.redirect_chain),
        },
        "authorized_dependencies": {
            "provides": list(defn.authorized_dependencies.provides),
            "runtime": list(defn.authorized_dependencies.runtime),
            "build_packages": list(defn.authorized_dependencies.build_packages),
            "repositories": list(defn.authorized_dependencies.repositories),
            "keyring": list(defn.authorized_dependencies.keyring),
            "apko_dev_extra_packages": list(defn.authorized_dependencies.apko_dev_extra_packages),
        },
        "approved_template": {
            "template_id": defn.approved_template.template_id,
            "template_version": defn.approved_template.template_version,
            "melange_template_content": defn.approved_template.melange_template_content,
            "melange_template_sha256": defn.approved_template.melange_template_sha256,
            "apko_run_template_content": defn.approved_template.apko_run_template_content,
            "apko_run_template_sha256": defn.approved_template.apko_run_template_sha256,
            "apko_dev_template_content": defn.approved_template.apko_dev_template_content,
            "apko_dev_template_sha256": defn.approved_template.apko_dev_template_sha256,
        },
        "origin_identity": {
            "vendor": defn.origin_identity.vendor,
            "product": defn.origin_identity.product,
            "cpe_vendor": defn.origin_identity.cpe_vendor,
            "cpe_product": defn.origin_identity.cpe_product,
            "license": defn.origin_identity.license,
            "source_commit": defn.origin_identity.source_commit,
            "package_url": defn.origin_identity.package_url,
            "allowed_hosts": list(defn.origin_identity.allowed_hosts),
        },
        "coverage_metadata": {
            "required": defn.coverage_metadata.required,
            "assessment_present": defn.coverage_metadata.assessment_present,
            "assessment_sha256": defn.coverage_metadata.assessment_sha256,
            "scope": defn.coverage_metadata.scope,
            "subject_hashes": dict(defn.coverage_metadata.subject_hashes),
            "embedded_components": copy.deepcopy(defn.coverage_metadata.embedded_components),
            "baseline_components": copy.deepcopy(defn.coverage_metadata.baseline_components),
            "baseline_fixed_cves": list(defn.coverage_metadata.baseline_fixed_cves),
            "candidate_fixed_cves": list(defn.coverage_metadata.candidate_fixed_cves),
            "unfixed_known_cves": list(defn.coverage_metadata.unfixed_known_cves),
        },
        "gate_policy": {
            "trust_gate_required": defn.gate_policy.trust_gate_required,
            "scan_gate_required": defn.gate_policy.scan_gate_required,
            "d41_coverage_required": defn.gate_policy.d41_coverage_required,
            "d46_non_regression_required": defn.gate_policy.d46_non_regression_required,
        },
        "route_active": defn.route_active,
        "evidence_origin": defn.evidence_origin,
    }


class Node24EquivalenceAndDeterminismTests(unittest.TestCase):
    """Verify byte-for-byte reproduction of Node 24 recipes and deterministic outputs."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.base_def = resolve_node_release_from_evidence(repo_root=ROOT, unit="nodejs24")
        cls.original_recipe_bytes = NODE24_RECIPE_PATH.read_bytes()
        cls.original_recipe_text = NODE24_RECIPE_PATH.read_text(encoding="utf-8")
        cls.original_pins_text = (NODE24_V24_DIR / "PINS").read_text(encoding="utf-8")

    def test_byte_for_byte_equivalence_with_approved_node24_melange_recipe(self) -> None:
        result = generate_recipe(self.base_def)
        self.assertTrue(result.eligibility.eligible)
        self.assertEqual(result.eligibility.status, "ELIGIBLE")
        self.assertFalse(result.eligibility.refused)
        self.assertFalse(result.eligibility.hold_required)
        self.assertEqual(result.melange_recipe_text if hasattr(result, "melange_recipe_text") else result.melange_recipe_yaml, self.original_recipe_text)
        self.assertEqual(result.melange_recipe_bytes, self.original_recipe_bytes)
        self.assertEqual(
            result.yaml_sha256,
            hashlib.sha256(self.original_recipe_bytes).hexdigest(),
        )
        self.assertEqual(
            result.yaml_sha256,
            "48644910ef0c7b59a2e7a55bbffa5270b64b1644a64226f46bcb405eb80988f0",
        )

    def test_generated_pins_match_official_v24_22_3_pins_byte_for_byte(self) -> None:
        result = generate_recipe(self.base_def)
        self.assertIsNotNone(result.release_lock)
        assert result.release_lock is not None
        self.assertEqual(result.release_lock.pins_text, self.original_pins_text)
        self.assertEqual(
            result.release_lock.pins_sha256,
            sha256_hex(self.original_pins_text),
        )

    def test_generated_recipe_passes_python_and_bash_pins_checkers(self) -> None:
        result = generate_recipe(self.base_def)
        assert result.melange_recipe_yaml is not None
        assert result.release_lock is not None
        py_check = verify_recipe_pins(result.melange_recipe_yaml, result.release_lock.pins_text)
        self.assertTrue(py_check.passed, py_check.output)
        self.assertTrue(py_check.output.endswith("version 24.22.3\nRESULT PASS"))

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            recipe_file = tmp_path / "recipe.yaml"
            rel_dir = tmp_path / "v24.22.3"
            rel_dir.mkdir()
            recipe_file.write_text(result.melange_recipe_yaml, encoding="utf-8")
            (rel_dir / "PINS").write_text(result.release_lock.pins_text, encoding="utf-8")
            code, out = run_bash_pins_checker(
                NODE24_RELEASE_DIR / "check-recipe-pins.sh",
                recipe_file,
                rel_dir,
            )
            self.assertEqual(code, 0, out)
            self.assertEqual(out.strip(), py_check.output.strip())

    def test_same_input_produces_identical_bytes_across_runs_and_dict_input(self) -> None:
        res1 = generate_recipe(self.base_def)
        res2 = generate_recipe(self.base_def)
        raw_dict = _definition_to_raw_dict(self.base_def)
        res3 = generate_recipe(raw_dict)

        for other in (res2, res3):
            self.assertEqual(res1.melange_recipe_bytes, other.melange_recipe_bytes)
            self.assertEqual(res1.yaml_sha256, other.yaml_sha256)
            self.assertEqual(res1.apko_configs, other.apko_configs)
            self.assertEqual(res1.apko_sha256, other.apko_sha256)
            assert res1.release_lock is not None and other.release_lock is not None
            assert res1.provenance_report is not None and other.provenance_report is not None
            self.assertEqual(
                res1.release_lock.to_canonical_bytes(),
                other.release_lock.to_canonical_bytes(),
            )
            self.assertEqual(res1.release_lock.lock_sha256, other.release_lock.lock_sha256)
            self.assertEqual(
                res1.provenance_report.to_canonical_bytes(),
                other.provenance_report.to_canonical_bytes(),
            )
            self.assertEqual(
                res1.provenance_report.provenance_sha256,
                other.provenance_report.provenance_sha256,
            )

    def test_apko_standby_and_active_route_equivalence(self) -> None:
        # Standby mode (route_active=False): matches pipeline/frameworks/nodejs24.yaml & nodejs24-dev.yaml
        standby_res = generate_recipe(self.base_def)
        self.assertEqual(
            standby_res.apko_configs["nodejs24.yaml"],
            NODE24_FRAMEWORK_RUN.read_text(encoding="utf-8"),
        )
        self.assertEqual(
            standby_res.apko_configs["nodejs24-dev.yaml"],
            NODE24_FRAMEWORK_DEV.read_text(encoding="utf-8"),
        )

        # Active route mode (route_active=True): matches the approved nodejs22 pattern (D40)
        active_def = replace(self.base_def, route_active=True)
        active_res = generate_recipe(active_def)
        expected_active_run = (
            NODE22_FRAMEWORK_RUN.read_text(encoding="utf-8")
            .replace("nodejs22-dev.yaml", "nodejs24-dev.yaml")
            .replace("image-base-nodejs-22", "image-base-nodejs-" + "24")
        )
        expected_active_dev = (
            NODE22_FRAMEWORK_DEV.read_text(encoding="utf-8")
            .replace("nodejs22.yaml", "nodejs24.yaml")
            .replace("image-base-nodejs-22", "image-base-nodejs-" + "24")
        )
        self.assertEqual(active_res.apko_configs["nodejs24.yaml"], expected_active_run)
        self.assertEqual(active_res.apko_configs["nodejs24-dev.yaml"], expected_active_dev)


class AdversarialAndSecurityGateTests(unittest.TestCase):
    """Adversarial controls for all 10 criteria in Section 6 and security rules in Section 4."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.base_def = resolve_node_release_from_evidence(repo_root=ROOT, unit="nodejs24")

    def test_checksum_modification_is_refused(self) -> None:
        # 1. Alter amd64 tarball SHA-256
        amd64 = self.base_def.architectures["amd64"]
        bad_amd64 = replace(amd64, tarball_sha256=_flip_hex(amd64.tarball_sha256))
        bad_def = replace(
            self.base_def,
            architectures={**self.base_def.architectures, "amd64": bad_amd64},
        )
        with self.assertRaises(RecipeGenerationError) as ctx:
            generate_recipe(bad_def)
        self.assertEqual(ctx.exception.code, "CHECKSUM_MISMATCH")

        # 2. Alter arm64 tarball SHA-256
        arm64 = self.base_def.architectures["arm64"]
        bad_arm64 = replace(arm64, tarball_sha256=_flip_hex(arm64.tarball_sha256))
        bad_def_arm = replace(
            self.base_def,
            architectures={**self.base_def.architectures, "arm64": bad_arm64},
        )
        res = evaluate_release(bad_def_arm)
        self.assertFalse(res.eligibility.eligible)
        self.assertTrue(res.eligibility.refused)
        self.assertEqual(res.eligibility.reason_code, "CHECKSUM_MISMATCH")

        # 3. Malformed binary SHA-256
        bad_bin = replace(amd64, binary_sha256="not-a-sha256")
        with self.assertRaises(RecipeGenerationError) as ctx_bin:
            generate_recipe(
                replace(self.base_def, architectures={**self.base_def.architectures, "amd64": bad_bin})
            )
        self.assertEqual(ctx_bin.exception.code, "INVALID_CHECKSUM")

        # 4. Declared manifest_sha256 differs from manifest_content
        bad_sig = replace(
            self.base_def.signature_evidence,
            manifest_sha256=_flip_hex(self.base_def.signature_evidence.manifest_sha256 or ""),
        )
        with self.assertRaises(RecipeGenerationError) as ctx_m:
            generate_recipe(replace(self.base_def, signature_evidence=bad_sig))
        self.assertEqual(ctx_m.exception.code, "CHECKSUM_MISMATCH")

    def test_unauthorized_urls_and_redirects_are_refused(self) -> None:
        amd64 = self.base_def.architectures["amd64"]
        bad_urls = [
            "http://nodejs.org/dist/v24.22.3/node-v24.22.3-linux-x64.tar.xz",
            "https://unofficial-builds.nodejs.org/download/release/v24.22.3/node-v24.22.3-linux-x64.tar.xz",
            "https://evil.example.com/dist/v24.22.3/node-v24.22.3-linux-x64.tar.xz",
            "https://user:pass@nodejs.org/dist/v24.22.3/node-v24.22.3-linux-x64.tar.xz",
            "https://nodejs.org:8443/dist/v24.22.3/node-v24.22.3-linux-x64.tar.xz",
            "https://nodejs.org/dist/v24.22.3/node-v24.22.3-linux-x64.tar.xz?token=1",
            "https://nodejs.org/dist/v24.22.3/node-v24.22.3-linux-x64.tar.xz#frag",
            "https://nodejs.org/dist/v24.22.3/../v24.22.3/node-v24.22.3-linux-x64.tar.xz",
            "https://nodejs.org/dist/v24.22.3/node-v24.22.3-linux-x64-musl.tar.xz",
            "https://nodejs.org/dist/v24.22.3/node-v24.22.3-linux-x64.tar.gz",
        ]
        for bad_url in bad_urls:
            with self.subTest(url=bad_url):
                mut_art = replace(amd64, download_url=bad_url)
                mut_def = replace(
                    self.base_def,
                    architectures={**self.base_def.architectures, "amd64": mut_art},
                )
                with self.assertRaises(RecipeGenerationError) as ctx:
                    generate_recipe(mut_def)
                self.assertEqual(ctx.exception.code, "UNAUTHORIZED_URL")

        # Unauthorized redirect hops
        bad_redirects = [
            ("https://mirror.evil.example/dist/v24.22.3/node-v24.22.3-linux-x64.tar.xz", amd64.download_url),
            ("http://nodejs.org/dist/v24.22.3/node-v24.22.3-linux-x64.tar.xz", amd64.download_url),
            ("https://user:pass@nodejs.org/dist/v24.22.3/node-v24.22.3-linux-x64.tar.xz", amd64.download_url),
            ("https://nodejs.org:8443/dist/v24.22.3/node-v24.22.3-linux-x64.tar.xz", amd64.download_url),
            ("https://nodejs.org/dist/v24.22.3/node-v24.22.3-linux-x64.tar.xz?q=1", amd64.download_url),
            ("https://nodejs.org/dist/v24.22.3/../v24.22.3/node-v24.22.3-linux-x64.tar.xz", amd64.download_url),
            ("https://nodejs.org/other/node-v24.22.3-linux-x64.tar.xz", amd64.download_url),
            ("https://nodejs.org/dist/v24.22.3/other.tar.xz",),
        ]
        for chain in bad_redirects:
            with self.subTest(redirect_chain=chain):
                mut_art = replace(amd64, redirect_chain=chain)
                mut_def = replace(
                    self.base_def,
                    architectures={**self.base_def.architectures, "amd64": mut_art},
                )
                with self.assertRaises(RecipeGenerationError) as ctx_red:
                    generate_recipe(mut_def)
                self.assertEqual(ctx_red.exception.code, "UNAUTHORIZED_REDIRECT")

    def test_missing_architecture_applies_hold_and_refuses(self) -> None:
        # Remove arm64 from definition
        only_amd64 = {"amd64": self.base_def.architectures["amd64"]}
        res_arm = evaluate_release(replace(self.base_def, architectures=only_amd64))
        self.assertFalse(res_arm.eligibility.eligible)
        self.assertTrue(res_arm.eligibility.refused)
        self.assertTrue(res_arm.eligibility.hold_required)
        self.assertEqual(res_arm.eligibility.status, "HOLD")
        self.assertEqual(res_arm.eligibility.reason_code, "MISSING_ARCHITECTURE_HOLD")

        # Remove amd64 from definition
        only_arm64 = {"arm64": self.base_def.architectures["arm64"]}
        res_amd = evaluate_release(replace(self.base_def, architectures=only_arm64))
        self.assertFalse(res_amd.eligibility.eligible)
        self.assertTrue(res_amd.eligibility.refused)
        self.assertEqual(res_amd.eligibility.status, "HOLD")
        self.assertEqual(res_amd.eligibility.reason_code, "MISSING_ARCHITECTURE_HOLD")

        # Extra unsupported architecture riscv64
        extra_arch = {
            **self.base_def.architectures,
            "riscv64": self.base_def.architectures["amd64"],
        }
        with self.assertRaises(RecipeGenerationError) as ctx_extra:
            generate_recipe(replace(self.base_def, architectures=extra_arch))
        self.assertEqual(ctx_extra.exception.code, "UNSUPPORTED_ARCHITECTURE")

    def test_invalid_or_missing_signature_is_refused_or_held(self) -> None:
        sig = self.base_def.signature_evidence
        assert sig.manifest_content is not None
        assert sig.signature_content is not None

        # 1. Tampered detached signature bytes -> REFUSED (INVALID_SIGNATURE)
        tampered_sig_bytes = (
            sig.signature_content[:-3]
            + bytes([sig.signature_content[-3] ^ 0x01])
            + sig.signature_content[-2:]
        )
        bad_sig = replace(
            sig,
            signature_content=tampered_sig_bytes,
            signature_sha256=sha256_hex(tampered_sig_bytes),
        )
        with self.assertRaises(RecipeGenerationError) as ctx_sig:
            generate_recipe(replace(self.base_def, signature_evidence=bad_sig))
        self.assertEqual(ctx_sig.exception.code, "INVALID_SIGNATURE")

        # 2. Tampered manifest content with original signature -> REFUSED (INVALID_SIGNATURE)
        tampered_manifest = sig.manifest_content.replace(b"linux-arm64.tar.xz", b"linux-arm64.tar.gz", 1)
        bad_man = replace(
            sig,
            manifest_content=tampered_manifest,
            manifest_sha256=sha256_hex(tampered_manifest),
        )
        with self.assertRaises(RecipeGenerationError) as ctx_man:
            generate_recipe(replace(self.base_def, signature_evidence=bad_man))
        self.assertEqual(ctx_man.exception.code, "INVALID_SIGNATURE")

        # 3. Wrong pinned signer fingerprint -> REFUSED (INVALID_SIGNATURE)
        other_signer = next(
            k.fingerprint for k in sig.pinned_keys if k.fingerprint != sig.signer_fingerprint
        )
        with self.assertRaises(RecipeGenerationError) as ctx_other:
            generate_recipe(
                replace(self.base_def, signature_evidence=replace(sig, signer_fingerprint=other_signer))
            )
        self.assertEqual(ctx_other.exception.code, "INVALID_SIGNATURE")

        # 4. Unpinned signer fingerprint -> REFUSED (INVALID_SIGNATURE)
        with self.assertRaises(RecipeGenerationError) as ctx_unpinned:
            generate_recipe(
                replace(self.base_def, signature_evidence=replace(sig, signer_fingerprint="A" * 40))
            )
        self.assertEqual(ctx_unpinned.exception.code, "INVALID_SIGNATURE")

        # 5. Tampered pinned key file hash -> REFUSED (INVALID_KEY_ANCHOR)
        first_key = sig.pinned_keys[0]
        bad_key = replace(first_key, file_sha256=_flip_hex(first_key.file_sha256))
        with self.assertRaises(RecipeGenerationError) as ctx_key:
            generate_recipe(
                replace(
                    self.base_def,
                    signature_evidence=replace(sig, pinned_keys=(bad_key, *sig.pinned_keys[1:])),
                )
            )
        self.assertEqual(ctx_key.exception.code, "INVALID_KEY_ANCHOR")

        # 5b. Key file hash matches armored content, but declared fingerprint differs from primary key
        second_key = sig.pinned_keys[1]
        swapped_key = PinnedKeyAnchor(
            fingerprint=second_key.fingerprint,
            file_sha256=first_key.file_sha256,
            filename=f"{second_key.fingerprint}.asc",
            armored_public_key=first_key.armored_public_key,
        )
        with self.assertRaises(RecipeGenerationError) as ctx_fpr:
            generate_recipe(
                replace(
                    self.base_def,
                    signature_evidence=replace(sig, pinned_keys=(first_key, swapped_key, *sig.pinned_keys[2:])),
                )
            )
        self.assertEqual(ctx_fpr.exception.code, "INVALID_KEY_ANCHOR")

        # 5c. Direct validate_pinned_keyring_and_signature with empty pinned_keys -> HOLD
        with self.assertRaises(RecipeGenerationError) as ctx_empty_keys:
            rg_crypto.validate_pinned_keyring_and_signature(
                pinned_keys=(),
                signer_fingerprint=sig.signer_fingerprint or "",
                manifest_bytes=sig.manifest_content,
                signature_bytes=sig.signature_content,
            )
        self.assertEqual(ctx_empty_keys.exception.code, "SIGNATURE_UNPROVABLE_HOLD")
        self.assertEqual(ctx_empty_keys.exception.status, "HOLD")

        # 6. Missing signature content when mandatory -> HOLD (SIGNATURE_UNPROVABLE_HOLD)
        missing_sig = replace(sig, signature_content=None, signature_sha256=None)
        res_hold = evaluate_release(replace(self.base_def, signature_evidence=missing_sig))
        self.assertFalse(res_hold.eligibility.eligible)
        self.assertTrue(res_hold.eligibility.refused)
        self.assertTrue(res_hold.eligibility.hold_required)
        self.assertEqual(res_hold.eligibility.status, "HOLD")
        self.assertEqual(res_hold.eligibility.reason_code, "SIGNATURE_UNPROVABLE_HOLD")

    def test_unknown_fields_and_ai_payloads_are_refused(self) -> None:
        raw = _definition_to_raw_dict(self.base_def)

        # 1. Unknown top-level field
        raw_unknown = {**raw, "unexpected_field": "value"}
        with self.assertRaises(RecipeGenerationError) as ctx_top:
            generate_recipe(raw_unknown)
        self.assertEqual(ctx_top.exception.code, "UNKNOWN_FIELD")

        # 2. Unknown nested field in each sub-structure
        for section in (
            "signature_evidence",
            "authorized_dependencies",
            "approved_template",
            "origin_identity",
            "coverage_metadata",
            "gate_policy",
        ):
            with self.subTest(section=section):
                mut = copy.deepcopy(raw)
                mut[section]["unknown_sub_field"] = 123
                with self.assertRaises(RecipeGenerationError) as ctx_sub:
                    generate_recipe(mut)
                self.assertEqual(ctx_sub.exception.code, "UNKNOWN_FIELD")

        # 3. Unknown field in architecture artifact
        mut_arch = copy.deepcopy(raw)
        mut_arch["architectures"]["amd64"]["extra_key"] = "x"
        with self.assertRaises(RecipeGenerationError) as ctx_arch:
            generate_recipe(mut_arch)
        self.assertEqual(ctx_arch.exception.code, "UNKNOWN_FIELD")

        # 4. AI / arbitrary code fields or untrusted evidence_origin
        for bad_key in ("ai_generated", "llm_output", "raw_yaml", "raw_shell"):
            with self.subTest(forbidden_key=bad_key):
                mut_ai = {**raw, bad_key: "true"}
                with self.assertRaises(RecipeGenerationError) as ctx_ai:
                    generate_recipe(mut_ai)
                self.assertEqual(ctx_ai.exception.code, "UNTRUSTED_AI_INPUT")

        for bad_origin in ("ai", "llm", "chatgpt", "claude", "gemini", "unverified"):
            with self.subTest(evidence_origin=bad_origin):
                mut_orig = {**raw, "evidence_origin": bad_origin}
                with self.assertRaises(RecipeGenerationError) as ctx_orig:
                    generate_recipe(mut_orig)
                self.assertEqual(ctx_orig.exception.code, "UNTRUSTED_AI_INPUT")

    def test_unpredicted_dependencies_are_refused(self) -> None:
        deps = self.base_def.authorized_dependencies
        bad_dep_cases = [
            replace(deps, runtime=("ca-certificates-bundle", "curl")),
            replace(deps, runtime=()),
            replace(deps, provides=("nodejs",)),
            replace(deps, build_packages=("busybox", "bash")),
            replace(deps, repositories=("https://evil.example.com/os",)),
            replace(deps, keyring=("keys/untrusted.rsa.pub",)),
            replace(deps, apko_dev_extra_packages=("npm", "busybox", "git")),
        ]
        for idx, bad_deps in enumerate(bad_dep_cases):
            with self.subTest(case=idx):
                with self.assertRaises(RecipeGenerationError) as ctx:
                    generate_recipe(replace(self.base_def, authorized_dependencies=bad_deps))
                self.assertEqual(ctx.exception.code, "UNAUTHORIZED_DEPENDENCY")

    def test_template_change_produces_new_identity_and_unverified_hash_is_refused(self) -> None:
        tmpl = self.base_def.approved_template
        original_id = tmpl.template_identity

        # Changing template version or adding a comment changes template_identity
        modified_content = "# Reviewed template v1.1\n" + tmpl.melange_template_content
        tmpl_v2 = replace(
            tmpl,
            template_version="1.1.0",
            melange_template_content=modified_content,
            melange_template_sha256=sha256_hex(modified_content),
        )
        self.assertNotEqual(original_id, tmpl_v2.template_identity)

        res1 = generate_recipe(self.base_def)
        res2 = generate_recipe(replace(self.base_def, approved_template=tmpl_v2))
        assert res1.release_lock is not None and res2.release_lock is not None
        self.assertNotEqual(res1.release_lock.template_identity, res2.release_lock.template_identity)
        self.assertNotEqual(res1.release_lock.lock_sha256, res2.release_lock.lock_sha256)

        # Mismatched template sha256 is refused
        bad_tmpl = replace(tmpl, melange_template_content=modified_content)
        with self.assertRaises(RecipeGenerationError) as ctx:
            generate_recipe(replace(self.base_def, approved_template=bad_tmpl))
        self.assertEqual(ctx.exception.code, "TEMPLATE_HASH_MISMATCH")

    def test_missing_or_divergent_coverage_evaluation_applies_hold(self) -> None:
        cov = self.base_def.coverage_metadata

        # 1. Coverage assessment absent
        no_cov = replace(cov, assessment_present=False, assessment_sha256=None)
        res1 = evaluate_release(replace(self.base_def, coverage_metadata=no_cov))
        self.assertFalse(res1.eligibility.eligible)
        self.assertTrue(res1.eligibility.hold_required)
        self.assertEqual(res1.eligibility.status, "HOLD")
        self.assertEqual(res1.eligibility.reason_code, "COVERAGE_REQUIRED_HOLD")

        # 2. Coverage subject hash diverges from pinned binary hash
        bad_subjects = {**cov.subject_hashes, "amd64": _flip_hex(cov.subject_hashes["amd64"])}
        res2 = evaluate_release(
            replace(self.base_def, coverage_metadata=replace(cov, subject_hashes=bad_subjects))
        )
        self.assertEqual(res2.eligibility.status, "HOLD")
        self.assertEqual(res2.eligibility.reason_code, "COVERAGE_REQUIRED_HOLD")

        # 3. Embedded component inventory changed vs baseline (D41.2) without new assessment
        changed_baseline = copy.deepcopy(cov.embedded_components)
        changed_baseline["amd64"]["openssl"] = "3.5.8"
        res3 = evaluate_release(
            replace(
                self.base_def,
                coverage_metadata=replace(cov, baseline_components=changed_baseline),
            )
        )
        self.assertEqual(res3.eligibility.status, "HOLD")
        self.assertEqual(res3.eligibility.reason_code, "COVERAGE_REQUIRED_HOLD")

        # 4. D46 CVE regression applies HOLD
        regressed_cov = replace(
            cov,
            baseline_fixed_cves=("CVE-2026-11111", "CVE-2026-22222"),
            candidate_fixed_cves=("CVE-2026-11111",),
        )
        res4 = evaluate_release(replace(self.base_def, coverage_metadata=regressed_cov))
        self.assertEqual(res4.eligibility.status, "HOLD")
        self.assertEqual(res4.eligibility.reason_code, "CVE_REGRESSION_D46_HOLD")

    def test_gate_bypass_attempts_are_refused(self) -> None:
        for field_name in (
            "trust_gate_required",
            "scan_gate_required",
            "d41_coverage_required",
            "d46_non_regression_required",
        ):
            with self.subTest(gate=field_name):
                bad_gates = replace(self.base_def.gate_policy, **{field_name: False})
                with self.assertRaises(RecipeGenerationError) as ctx:
                    generate_recipe(replace(self.base_def, gate_policy=bad_gates))
                self.assertEqual(ctx.exception.code, "GATE_BYPASS_REFUSED")

    def test_malformed_inputs_raise_controlled_error(self) -> None:
        malformed_cases = [
            "not-a-dict",
            123,
            None,
            {},
            {**_definition_to_raw_dict(self.base_def), "upstream_version": 24223},
            {**_definition_to_raw_dict(self.base_def), "upstream_version": "24.22"},
            {**_definition_to_raw_dict(self.base_def), "upstream_version": "22.23.5"},
            {**_definition_to_raw_dict(self.base_def), "epoch": "0"},
            {**_definition_to_raw_dict(self.base_def), "epoch": -1},
            {**_definition_to_raw_dict(self.base_def), "route_active": "false"},
            {**_definition_to_raw_dict(self.base_def), "allowed_official_urls": "https://nodejs.org"},
        ]
        for idx, payload in enumerate(malformed_cases):
            with self.subTest(case=idx):
                with self.assertRaises(RecipeGenerationError) as ctx:
                    generate_recipe(payload)  # type: ignore[arg-type]
                self.assertIn(ctx.exception.code, ("MALFORMED_INPUT", "INVALID_VERSION"))


class MechanicalPrContractAndCliTests(unittest.TestCase):
    """Tests for the #218 / #179 integration contract and D21 72-hour independence."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.base_def = resolve_node_release_from_evidence(repo_root=ROOT, unit="nodejs24")

    def test_contract_payload_for_218_and_d21_independence(self) -> None:
        contract = prepare_mechanical_pr_contract(self.base_def)
        self.assertEqual(contract["contract"], "factory-recipe-generator-d19-v1")
        self.assertEqual(contract["generator_version"], GENERATOR_VERSION)
        self.assertTrue(contract["d21_window_independent"])
        self.assertTrue(contract["eligibility"]["eligible"])
        self.assertEqual(contract["eligibility"]["status"], "ELIGIBLE")
        self.assertTrue(contract["pins_verification"]["passed"])
        self.assertEqual(
            [a["path"] for a in contract["artifacts"]],
            [
                "pipeline/melange/image-base-nodejs-" + "24.yaml",
                "pipeline/release/nodejs24/v24.22.3/PINS",
            ],
        )

        # When route_active=True, Apko framework files are also included in contract artifacts
        active_contract = prepare_mechanical_pr_contract(replace(self.base_def, route_active=True))
        self.assertEqual(
            [a["path"] for a in active_contract["artifacts"]],
            [
                "pipeline/melange/image-base-nodejs-" + "24.yaml",
                "pipeline/release/nodejs24/v24.22.3/PINS",
                "pipeline/frameworks/nodejs24-dev.yaml",
                "pipeline/frameworks/nodejs24.yaml",
            ],
        )

        # On HOLD (e.g. missing coverage), contract reports HOLD and emits 0 artifacts
        hold_contract = prepare_mechanical_pr_contract(
            replace(
                self.base_def,
                coverage_metadata=replace(self.base_def.coverage_metadata, assessment_present=False),
            )
        )
        self.assertFalse(hold_contract["eligibility"]["eligible"])
        self.assertEqual(hold_contract["eligibility"]["status"], "HOLD")
        self.assertEqual(hold_contract["artifacts"], [])
        self.assertIsNone(hold_contract["release_lock"])

    def test_cli_formats_exit_zero_and_produce_deterministic_output(self) -> None:
        for fmt in ("yaml", "contract-json", "lock-json", "provenance-json"):
            with self.subTest(format=fmt):
                proc = subprocess.run(
                    [
                        sys.executable,
                        "-I",
                        "-B",
                        str(ROOT / "pipeline" / "recipe_generator" / "cli.py"),
                        "--repo-root",
                        str(ROOT),
                        "--unit",
                        "nodejs24",
                        "--format",
                        fmt,
                    ],
                    capture_output=True,
                    text=True,
                    timeout=30,
                    check=False,
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)
                if fmt == "yaml":
                    self.assertEqual(proc.stdout, NODE24_RECIPE_PATH.read_text(encoding="utf-8"))
                else:
                    parsed = json.loads(proc.stdout)
                    self.assertEqual(parsed["unit"], "nodejs24")


class MutationKillingTests(unittest.TestCase):
    """Mutation tests verifying that security gates and pin verifier rules cannot be weakened."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.recipe_text = NODE24_RECIPE_PATH.read_text(encoding="utf-8")
        cls.pins_text = (NODE24_V24_DIR / "PINS").read_text(encoding="utf-8")

    def test_all_28_pins_checker_mutations_are_killed(self) -> None:
        version = "24.22.3"
        signer = "5BE8A3F6C8A5C01D106C0AD820B1A390B168D356"
        x64 = "4f2b175a6d53a5c617a80dba2676238a0688cef28c6da4eba35c7d844e66fcfb"
        arm64 = "6e51a2ada00f0011cc266f65d98922b403d7ad88f809ca2aa615a5fe1ce6e86c"
        amd64_node = "a7ec1b37e6ff9d187e4198c5b6df9a4eb1c74dd31804fb3bac55cc4ceca1ac01"
        arm64_node = "8f9c2a55879e9705cb285b6cdd649d95df642c6720f052cb30f300d2677da99f"
        uri = "uri: https://nodejs.org/dist/v${{package.version}}/node-v${{package.version}}-linux-"
        arm64_block = (
            f"  - if: ${{{{build.arch}}}} == 'aarch64'\n    uses: fetch\n    with:\n      {uri}arm64.tar.xz\n"
            f"      expected-sha256: {arm64}\n      purl-name: node\n"
            "      purl-version: ${{package.version}}\n\n"
        )
        arm64_line = f"tarball node-v{version}-linux-arm64.tar.xz {arm64}\n"

        cases = [
            ("tarball", (f"expected-sha256: {x64}", f"expected-sha256: {_flip_hex(x64)}"), None),
            ("tarball", None, (f"linux-arm64.tar.xz {arm64}", f"linux-arm64.tar.xz {_flip_hex(arm64)}")),
            ("binary", (f"x86_64) expected={amd64_node} ;;", f"x86_64) expected={_flip_hex(amd64_node)} ;;"), None),
            ("binary", None, (f"binary aarch64 {arm64_node}", f"binary aarch64 {_flip_hex(arm64_node)}")),
            ("binary", ("        *) echo", f"        x86_64) expected={amd64_node} ;;\n        *) echo"), None),
            ("fetch", (arm64_block, ""), None),
            ("fetch", (arm64_block, arm64_block + arm64_block), None),
            ("fetch", (arm64_block, arm64_block + arm64_block.replace("'aarch64'", "'riscv64'")), None),
            ("fetch", (arm64_block, arm64_block.replace("'aarch64'", "'x86_64'")), None),
            (
                "fetch",
                (
                    arm64_block,
                    arm64_block.replace("    uses: fetch\n", "    uses: patch\n")
                    + "  - name: extra\n    uses: fetch\n\n",
                ),
                None,
            ),
            ("uri", (uri + "arm64.tar.xz", uri + "arm64-musl.tar.xz"), None),
            ("uri", (uri + "x64", uri.replace("nodejs.org", "unofficial-builds.nodejs.org") + "x64"), None),
            ("uri", (uri + "arm64", uri.replace("https://", "http://") + "arm64"), None),
            ("uri", (uri + "x64.tar.xz", uri + "x64.tar.gz"), None),
            ("version", (f'version: "{version}"', 'version: "24.0.0"'), None),
            ("url", (f"  url: https://nodejs.org/dist/v{version}/", "  url: https://example.invalid/"), None),
            ("pins", None, (arm64_line, arm64_line + arm64_line)),
            ("pins", None, (f"version {version}\n", f"version {version}\nversion {version}\n")),
            ("pins", None, (f"signer {signer}\n", f"signer {signer}\nsigner {signer}\n")),
            ("pins", None, (f"version {version}\n", f"version {version}\nkey {signer}\n")),
            ("pins", None, (f"version {version}\n", "version 24.22\n")),
            ("pins", None, (f"signer {signer}\n", f"signer {signer.lower()}\n")),
            ("pins", None, (f"binary x86_64 {amd64_node}", f"binary x86_64 {amd64_node[:-1]}")),
            ("pins", None, (arm64_line, "")),
            ("pins", None, (arm64_line, arm64_line + arm64_line.replace("linux-arm64", "headers"))),
            ("pins", None, (f"binary aarch64 {arm64_node}\n", "")),
            ("pins", None, (arm64_line, arm64_line.replace("linux-arm64", "linux-ppc64le"))),
            ("pins", None, (f"binary aarch64 {arm64_node}", f"binary riscv64 {arm64_node}")),
        ]

        for idx, (expected_code, recipe_edit, pins_edit) in enumerate(cases):
            with self.subTest(mutant=idx, code=expected_code):
                r_text = self.recipe_text
                p_text = self.pins_text
                if recipe_edit is not None:
                    r_text = r_text.replace(recipe_edit[0], recipe_edit[1])
                if pins_edit is not None:
                    p_text = p_text.replace(pins_edit[0], pins_edit[1])
                res = verify_recipe_pins(r_text, p_text)
                self.assertFalse(res.passed, f"Mutant {idx} survived: {res.output}")
                self.assertEqual(res.code, expected_code)

    def test_openpgp_malleable_and_subkey_signature_mutations_are_killed(self) -> None:
        base_def = resolve_node_release_from_evidence(repo_root=ROOT, unit="nodejs24")
        sig_ev = base_def.signature_evidence
        assert sig_ev.manifest_content is not None
        assert sig_ev.signature_content is not None
        signer_key = next(
            k.armored_public_key
            for k in sig_ev.pinned_keys
            if k.fingerprint == sig_ev.signer_fingerprint
        )
        pkt_list = [p for p in rg_crypto.packets(sig_ev.signature_content) if p[0] == 2]
        self.assertEqual(len(pkt_list), 1)
        parsed_sig = rg_crypto.parse_v4_signature(pkt_list[0][1])
        _, algo, key_mat = rg_crypto.extract_primary_key(signer_key)
        digest = rg_crypto.compute_signed_digest(sig_ev.manifest_content, parsed_sig)
        self.assertTrue(
            rg_crypto.verify_public_key_signature(
                algo, key_mat, parsed_sig["hash"], digest, parsed_sig["material"]
            )
        )
        # Malleable signature (s + L for Ed25519, material + n for RSA) must be rejected for both algorithms
        s_val = int.from_bytes(parsed_sig["material"][32:], "little") + rg_crypto._L
        malleable_ed = parsed_sig["material"][:32] + s_val.to_bytes(32, "little")
        self.assertFalse(
            rg_crypto.verify_public_key_signature(
                algo, key_mat, parsed_sig["hash"], digest, malleable_ed
            )
        )

        # Also test RSA malleable signature rejection using a pinned RSA key self-certification
        for anchor in sig_ev.pinned_keys:
            _, k_algo, k_mat = rg_crypto.extract_primary_key(anchor.armored_public_key)
            if k_algo == 1:
                pkts = list(rg_crypto.packets(rg_crypto.dearmor(anchor.armored_public_key)))
                key_body = pkts[0][1]
                uid = next(b for kind, b in pkts[1:] if kind == 13)
                sig_body = next(b for kind, b in pkts[1:] if kind == 2)
                rsa_sig = rg_crypto.parse_v4_signature(sig_body)
                rsa_digest = rg_crypto.compute_signed_digest(
                    b"\x99"
                    + len(key_body).to_bytes(2, "big")
                    + key_body
                    + b"\xb4"
                    + len(uid).to_bytes(4, "big")
                    + uid,
                    rsa_sig,
                )
                self.assertTrue(
                    rg_crypto.verify_public_key_signature(
                        1, k_mat, rsa_sig["hash"], rsa_digest, rsa_sig["material"]
                    )
                )
                self.assertFalse(
                    rg_crypto.verify_public_key_signature(
                        1, k_mat, rsa_sig["hash"], rsa_digest, rsa_sig["material"] + k_mat[0]
                    )
                )
                break


if __name__ == "__main__":
    unittest.main()
