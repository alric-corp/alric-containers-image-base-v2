"""Contract tests for the deterministic Melange and Apko recipe generator (#255, #214, #217).

Verifies offline that the generator reproduces pipeline/melange/image-base-nodejs-24.yaml byte-for-byte from
the versioned official evidence in pipeline/release/nodejs24/, with trust (keys, verifier, templates, approved
evidence) read from a trust commit and never from the candidate. The trust commit is a temporary git
repository made from this checkout. The signature is verified by the repository's GnuPG verifier (gpg,
gpgv); without them these tests are skipped locally and fail in CI (CI=true).
"""
from __future__ import annotations

import base64
from dataclasses import replace
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from pipeline.recipe_generator import (
    RecipeGenerationError,
    evaluate_release,
    generate_recipe,
    load_trust_policy,
    prepare_mechanical_pr_contract,
    resolve_node_release_from_evidence,
    verify_recipe_pins,
)

HAVE_GNUPG = all(shutil.which(tool) for tool in ("bash", "gpg", "gpgv", "sha256sum"))
requires_gnupg = unittest.skipUnless(
    HAVE_GNUPG or os.environ.get("CI") == "true",
    "GnuPG (gpg and gpgv) is not installed here; CI runs these tests",
)
RECIPE = ROOT / "pipeline" / "melange" / ("image-base-nodejs-" + "24.yaml")
NON_REGRESSION = "pipeline/release/nodejs24/coverage/non-regression.json"


def _trust_commit(tmp: Path, extra: dict[str, bytes]) -> tuple[Path, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update({"GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull,
                "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid",
                "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.invalid"})
    for top in ("pipeline/recipe_generator", "pipeline/release/nodejs24"):
        for path in sorted((ROOT / top).rglob("*")):
            if path.is_file() and "__pycache__" not in path.parts and path.suffix != ".pyc":
                target = tmp / path.relative_to(ROOT)
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(path.read_bytes())
                shutil.copymode(path, target)  # the execute bit too, as a git checkout of the same commit
    for rel, data in extra.items():
        (tmp / rel).write_bytes(data)
    for args in (["init", "-q"], ["add", "-A"], ["commit", "-q", "--no-gpg-sign", "-m", "trust"]):
        subprocess.run(["git", "-C", str(tmp), *args], env=env, check=True, capture_output=True)
    commit = subprocess.run(["git", "-C", str(tmp), "rev-parse", "HEAD"], env=env, check=True,
                            capture_output=True, text=True).stdout.strip()
    return tmp, commit


def _test_only_d46() -> bytes:
    binaries = {}
    pins = ROOT / "pipeline" / "release" / "nodejs24" / "v24.22.3" / "PINS"
    for line in pins.read_text(encoding="utf-8").splitlines():
        fields = line.split()
        if fields and fields[0] == "binary":
            binaries[{"x86_64": "amd64", "aarch64": "arm64"}[fields[1]]] = fields[2]
    apk = {arch: {"checksum": "Q1" + base64.b64encode(hashlib.sha1(b"test-nodejs-24").digest()).decode(),
                  "index_sha256": hashlib.sha256(arch.encode()).hexdigest()} for arch in ("x86_64", "aarch64")}
    return (json.dumps({
        "schema_version": 2, "unit": "nodejs24", "upstream_version": "24.22.3", "subjects": binaries,
        "algorithm": {"name": "d46_non_regression", "version": "test"},
        "sources_manifest_sha256": hashlib.sha256(b"test sources manifest").hexdigest(),
        "baseline": {"packages": [{"name": "nodejs-24", "version": "24.22.3-r2", "origin": "nodejs-24",
                                   "apkindex": apk}],
                     "fixed_cves": [], "empty_reason": "TEST-ONLY: no Wolfi fix is asserted in this fixture"},
        "candidate_fixed_cves": [], "unfixed_known_cves": [],
    }, indent=2, sort_keys=True) + "\n").encode()


class RecipeGeneratorNode24ContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._tmp = tempfile.TemporaryDirectory(prefix="recipe-generator-contract-")
        base = Path(cls._tmp.name)
        (base / "real").mkdir()
        (base / "ok").mkdir()
        cls.real_repo, cls.real_commit = _trust_commit(base / "real", {})
        cls.trust_real = load_trust_policy(git_dir=cls.real_repo, trust_commit=cls.real_commit)
        cls.definition = resolve_node_release_from_evidence(repo_root=ROOT, trust=cls.trust_real)
        # TEST-ONLY D46 evidence, to reach the ELIGIBLE path; it does not assess the real release.
        cls.ok_repo, cls.ok_commit = _trust_commit(base / "ok", {NON_REGRESSION: _test_only_d46()})
        cls.trust_ok = load_trust_policy(git_dir=cls.ok_repo, trust_commit=cls.ok_commit)
        cls.definition_ok = resolve_node_release_from_evidence(repo_root=cls.ok_repo, trust=cls.trust_ok)
        cls.original_recipe = RECIPE.read_bytes()

    @classmethod
    def tearDownClass(cls) -> None:
        cls._tmp.cleanup()

    @requires_gnupg
    def test_deterministic_reproduction_of_approved_node24_recipe(self) -> None:
        result = generate_recipe(self.definition_ok, trust=self.trust_ok, candidate_root=self.ok_repo)
        self.assertTrue(result.eligibility.eligible, result.eligibility.detail)
        self.assertEqual(result.eligibility.status, "ELIGIBLE")
        self.assertEqual(result.melange_recipe_bytes, self.original_recipe)
        self.assertEqual(result.yaml_sha256, hashlib.sha256(self.original_recipe).hexdigest())
        assert result.melange_recipe_yaml is not None
        assert result.release_lock is not None
        check = verify_recipe_pins(result.melange_recipe_yaml, result.release_lock.pins_text)
        self.assertTrue(check.passed, check.output)
        # The checkout as it is: same bytes, HOLD by the real D46 evidence of nodejs24 (#271), which holds the
        # Wolfi fixes the official 24.22.3 does not prove.
        real = generate_recipe(self.definition, trust=self.trust_real, candidate_root=ROOT)
        self.assertEqual(real.melange_recipe_bytes, self.original_recipe)
        self.assertEqual(real.eligibility.status, "HOLD")
        self.assertEqual(real.eligibility.reason_code, "CVE_REGRESSION_D46_HOLD")
        held = json.loads((ROOT / NON_REGRESSION).read_text(encoding="utf-8"))["unfixed_known_cves"]
        self.assertTrue(held)
        self.assertIn(str(sorted(held)), real.eligibility.detail)

    @requires_gnupg
    def test_hold_and_refusal_contracts_for_218_consumer(self) -> None:
        contract = prepare_mechanical_pr_contract(self.definition_ok, trust=self.trust_ok,
                                                  candidate_root=self.ok_repo)
        self.assertTrue(contract["eligibility"]["eligible"])
        self.assertTrue(contract["d21_window_independent"])
        self.assertEqual(contract["trust_commit"], self.ok_commit)
        self.assertFalse(contract["eligibility"]["gates_verified"]["TRUST"])
        self.assertFalse(contract["eligibility"]["gates_verified"]["SCAN"])
        self.assertEqual(contract["trust_binding"], "CALLER_ASSERTED")

        # Missing coverage -> HOLD, no artifacts.
        no_cov = replace(self.definition_ok, coverage_metadata=replace(
            self.definition_ok.coverage_metadata, assessment_sha256=None))
        hold_res = evaluate_release(no_cov, trust=self.trust_ok, candidate_root=self.ok_repo)
        self.assertFalse(hold_res.eligibility.eligible)
        self.assertEqual(hold_res.eligibility.status, "HOLD")
        self.assertTrue(hold_res.eligibility.hold_required)
        hold_contract = prepare_mechanical_pr_contract(no_cov, trust=self.trust_ok, candidate_root=self.ok_repo)
        self.assertEqual(hold_contract["artifacts"], [])

        # Gate bypass -> REFUSED.
        with self.assertRaises(RecipeGenerationError) as ctx:
            generate_recipe(
                replace(self.definition_ok, gate_policy=replace(self.definition_ok.gate_policy,
                                                                trust_gate_required=False)),
                trust=self.trust_ok, candidate_root=self.ok_repo,
            )
        self.assertEqual(ctx.exception.code, "GATE_BYPASS_REFUSED")


if __name__ == "__main__":
    unittest.main()
