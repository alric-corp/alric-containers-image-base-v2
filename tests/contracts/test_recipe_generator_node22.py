"""Contract tests of the Node 22 family of the deterministic recipe generator (#255, D60 §2).

Verifies offline that the generator reproduces, byte for byte, the production recipes of the active nodejs22
route (pipeline/melange/image-base-nodejs-22.yaml, pipeline/frameworks/nodejs22.yaml and nodejs22-dev.yaml)
from the versioned official evidence in pipeline/release/nodejs22/, with trust read from a trust commit made
from this checkout. Generating the artifacts is separate from authorizing their use: without approved D46
evidence for nodejs22 the result is HOLD and the contract carries no artifact. The signature is verified by the
repository's GnuPG verifier (gpg, gpgv); without them these tests are skipped locally and fail in CI (CI=true).
"""
from __future__ import annotations

import base64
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
    generate_recipe,
    load_trust_policy,
    prepare_mechanical_pr_contract,
    resolve_node_release_from_evidence,
    verify_recipe_pins,
)
from pipeline.recipe_generator import renderer

HAVE_GNUPG = all(shutil.which(tool) for tool in ("bash", "gpg", "gpgv", "sha256sum"))
requires_gnupg = unittest.skipUnless(
    HAVE_GNUPG or os.environ.get("CI") == "true",
    "GnuPG (gpg and gpgv) is not installed here; CI runs these tests",
)
UNIT = "nodejs22"
VERSION = "22.23.5"
RECIPE = ROOT / "pipeline" / "melange" / "image-base-nodejs-22.yaml"
FRAMEWORKS = {name: ROOT / "pipeline" / "frameworks" / name for name in ("nodejs22.yaml", "nodejs22-dev.yaml")}
ORIGINS = "pipeline/recipe_generator/origins.json"
TEMPLATE_22 = "pipeline/recipe_generator/templates/nodejs22.melange.yaml.tmpl"
TEMPLATE_24 = "pipeline/recipe_generator/templates/nodejs.melange.yaml.tmpl"
NON_REGRESSION = "pipeline/release/nodejs22/coverage/non-regression.json"


def _trust_commit(tmp: Path, extra: dict[str, bytes]) -> tuple[Path, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update({"GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull,
                "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid",
                "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.invalid"})
    for top in ("pipeline/recipe_generator", "pipeline/release/nodejs22"):
        for path in sorted((ROOT / top).rglob("*")):
            if path.is_file() and "__pycache__" not in path.parts and path.suffix != ".pyc":
                target = tmp / path.relative_to(ROOT)
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(path.read_bytes())
                shutil.copymode(path, target)  # the execute bit too, as a git checkout of the same commit
    for rel, data in extra.items():
        (tmp / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp / rel).write_bytes(data)
    for args in (["init", "-q"], ["add", "-A"], ["commit", "-q", "--no-gpg-sign", "-m", "trust"]):
        subprocess.run(["git", "-C", str(tmp), *args], env=env, check=True, capture_output=True)
    commit = subprocess.run(["git", "-C", str(tmp), "rev-parse", "HEAD"], env=env, check=True,
                            capture_output=True, text=True).stdout.strip()
    return tmp, commit


def _pins_binaries() -> dict[str, str]:
    binaries = {}
    pins = ROOT / "pipeline" / "release" / UNIT / f"v{VERSION}" / "PINS"
    for line in pins.read_text(encoding="utf-8").splitlines():
        fields = line.split()
        if fields and fields[0] == "binary":
            binaries[{"x86_64": "amd64", "aarch64": "arm64"}[fields[1]]] = fields[2]
    return binaries


def _test_only_d46() -> bytes:
    apk = {arch: {"checksum": "Q1" + base64.b64encode(hashlib.sha1(b"test-nodejs-22").digest()).decode(),
                  "index_sha256": hashlib.sha256(arch.encode()).hexdigest()} for arch in ("x86_64", "aarch64")}
    return (json.dumps({
        "schema_version": 2, "unit": UNIT, "upstream_version": VERSION, "subjects": _pins_binaries(),
        "algorithm": {"name": "d46_non_regression", "version": "test"},
        "sources_manifest_sha256": hashlib.sha256(b"test sources manifest").hexdigest(),
        "baseline": {"packages": [{"name": "nodejs-22", "version": "22.23.5-r0", "origin": "nodejs-22",
                                   "apkindex": apk}],
                     "fixed_cves": [], "empty_reason": "TEST-ONLY: no Wolfi fix is asserted in this fixture"},
        "candidate_fixed_cves": [], "unfixed_known_cves": [],
    }, indent=2, sort_keys=True) + "\n").encode()


def _origins_with(change) -> bytes:
    doc = json.loads((ROOT / ORIGINS).read_text(encoding="utf-8"))
    change(doc["families"]["nodejs"]["units"][UNIT])
    return (json.dumps(doc, indent=2) + "\n").encode()


class RecipeGeneratorNode22ContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._tmp = tempfile.TemporaryDirectory(prefix="recipe-generator-node22-")
        cls.base = Path(cls._tmp.name)
        cls.real_repo, cls.real_commit = cls.commit("real", {})
        # TEST-ONLY D46 evidence, to reach the ELIGIBLE path; it does not assess the real release.
        cls.ok_repo, cls.ok_commit = cls.commit("ok", {NON_REGRESSION: _test_only_d46()})

    @classmethod
    def commit(cls, name: str, extra: dict[str, bytes]) -> tuple[Path, str]:
        (cls.base / name).mkdir()
        return _trust_commit(cls.base / name, extra)

    @classmethod
    def tearDownClass(cls) -> None:
        cls._tmp.cleanup()

    def definition(self, repo: Path, commit: str, route_active: bool = True):
        trust = load_trust_policy(git_dir=repo, trust_commit=commit, unit=UNIT)
        return trust, resolve_node_release_from_evidence(repo_root=repo, trust=trust, unit=UNIT, version=VERSION,
                                                         route_active=route_active)

    @requires_gnupg
    def test_the_v3_contract_carries_exactly_the_documented_gates(self) -> None:
        # Single P3 reservation of #255 (7178406469), PR B: the gate set of §5.1, written out.
        trust, definition = self.definition(self.ok_repo, self.ok_commit)
        gates = prepare_mechanical_pr_contract(definition, trust=trust, candidate_root=self.ok_repo)["eligibility"]["gates"]
        downstream = ("BINARY_HASHES", "BUILD_FETCH", "D41_VERDICT", "SCAN", "TRUST", "TRUST_BINDING")
        checked = ("CANDIDATE_TREE", "ORIGIN_URLS", "ARCHITECTURES", "DEPENDENCIES", "SIGNATURE", "CHECKSUMS",
                   "TEMPLATES", "PINS_CHECK", "D41_EVIDENCE", "D46_NON_REGRESSION")
        self.assertEqual(gates, {"TRUST_ROOT": "DECLARED", "GENERATOR_CODE": "DECLARED",
                                 **{name: "PASS" for name in checked}, "ACQUISITION_PATH": "NOT_OBSERVED",
                                 **{name: "REQUIRED_DOWNSTREAM" for name in downstream}})

    @requires_gnupg
    def test_the_production_recipes_of_the_active_route_are_reproduced_byte_for_byte(self) -> None:
        trust, definition = self.definition(self.ok_repo, self.ok_commit)
        result = generate_recipe(definition, trust=trust, candidate_root=self.ok_repo)
        self.assertEqual(result.eligibility.status, "ELIGIBLE", result.eligibility.detail)
        self.assertEqual(result.melange_recipe_bytes, RECIPE.read_bytes())
        self.assertEqual(result.yaml_sha256, hashlib.sha256(RECIPE.read_bytes()).hexdigest())
        self.assertEqual(result.apko_configs, {name: path.read_text(encoding="utf-8") for name, path in FRAMEWORKS.items()})
        check = verify_recipe_pins(result.melange_recipe_yaml, result.release_lock.pins_text)
        self.assertTrue(check.passed, check.output)
        contract = prepare_mechanical_pr_contract(definition, trust=trust, candidate_root=self.ok_repo)
        self.assertEqual(contract["unit"], UNIT)
        self.assertEqual([a["path"] for a in contract["artifacts"]], [
            "pipeline/melange/image-base-nodejs-22.yaml", f"pipeline/release/{UNIT}/v{VERSION}/PINS",
            "pipeline/frameworks/nodejs22-dev.yaml", "pipeline/frameworks/nodejs22.yaml",
        ])
        self.assertEqual((trust.templates.template_id, trust.templates.template_version),
                         ("nodejs-official-binary-active", "1.0.0"))
        self.assertEqual(contract["template_identity"], trust.templates.template_identity)

    @requires_gnupg
    def test_the_real_tree_generates_but_holds_on_the_d46_regression(self) -> None:
        trust, definition = self.definition(self.real_repo, self.real_commit)
        result = generate_recipe(definition, trust=trust, candidate_root=ROOT)
        self.assertEqual(result.melange_recipe_bytes, RECIPE.read_bytes())  # generated...
        self.assertEqual((result.eligibility.status, result.eligibility.reason_code),
                         ("HOLD", "CVE_REGRESSION_D46_HOLD"))  # ...but D46 holds its use
        held = {k: v for k, v in result.eligibility.gates.items() if v != "PASS"}
        self.assertEqual(held, {"D46_NON_REGRESSION": "HOLD", "ACQUISITION_PATH": "NOT_OBSERVED",
                                "TRUST_ROOT": "DECLARED", "GENERATOR_CODE": "DECLARED",
                                **{k: v for k, v in held.items() if v == "REQUIRED_DOWNSTREAM"}})
        self.assertIn("TRUST_BINDING", result.eligibility.downstream_gates_required)
        contract = prepare_mechanical_pr_contract(definition, trust=trust, candidate_root=ROOT)
        self.assertEqual((contract["eligibility"]["status"], contract["artifacts"], contract["release_lock"]),
                         ("HOLD", [], None))

    @requires_gnupg
    def test_a_template_naming_a_runtime_dependency_the_unit_does_not_authorize_fails_closed(self) -> None:
        template = (ROOT / TEMPLATE_24).read_bytes()

        def use_the_node24_template(unit: dict) -> None:
            unit["approved_templates"]["melange"] = {"path": TEMPLATE_24, "sha256": hashlib.sha256(template).hexdigest()}
        repo, commit = self.commit("tmpl24", {NON_REGRESSION: _test_only_d46(), ORIGINS: _origins_with(use_the_node24_template)})
        trust, definition = self.definition(repo, commit)
        with self.assertRaises(RecipeGenerationError) as ctx:
            generate_recipe(definition, trust=trust, candidate_root=repo)
        self.assertEqual(ctx.exception.code, "TEMPLATE_ERROR")
        self.assertIn("undeclared placeholder(s): ['runtime_dependency']", str(ctx.exception))

    @requires_gnupg
    def test_more_than_one_runtime_dependency_fails_closed(self) -> None:
        def two(unit: dict) -> None:
            unit["authorized_runtime_dependencies"] = ["ca-certificates-bundle", "tzdata"]
        repo, commit = self.commit("two", {NON_REGRESSION: _test_only_d46(), ORIGINS: _origins_with(two)})
        trust, definition = self.definition(repo, commit)
        with self.assertRaises(RecipeGenerationError) as ctx:
            generate_recipe(definition, trust=trust, candidate_root=repo)
        self.assertEqual(ctx.exception.code, "TEMPLATE_ERROR")
        self.assertIn("at most one runtime dependency", str(ctx.exception))

    def test_only_descriptive_placeholders_may_be_left_out(self) -> None:
        values = {"unit": "u", "major": "22", "wolfi_package": "w", "version": "1.2.3"}
        render = renderer._render_strict_template
        self.assertEqual(render("v={{version}}", values, optional=renderer._DESCRIPTIVE_PLACEHOLDERS), "v=1.2.3")
        for missing in ("version",):
            with self.subTest(missing=missing), self.assertRaises(RecipeGenerationError) as ctx:
                render("u={{unit}}", values, optional=renderer._DESCRIPTIVE_PLACEHOLDERS)
            self.assertIn("missing required placeholder(s): ['version']", str(ctx.exception))
        with self.assertRaises(RecipeGenerationError):  # without the optional set, every placeholder is required
            render("v={{version}}", values)
        self.assertEqual(renderer._DESCRIPTIVE_PLACEHOLDERS, frozenset({"unit", "major", "wolfi_package"}))
        template = (ROOT / TEMPLATE_22).read_text(encoding="utf-8")
        for value in ("22.23.5", "cdeb8670", "2f822d54", "image-base-nodejs-22", "nodejs.org/dist/v22"):
            self.assertNotIn(value, template)  # every release value comes from the evidence, none from the template

    def test_the_registry_binds_the_node22_trust_anchors(self) -> None:
        unit = json.loads((ROOT / ORIGINS).read_text(encoding="utf-8"))["families"]["nodejs"]["units"][UNIT]
        sha = lambda rel: hashlib.sha256((ROOT / rel).read_bytes()).hexdigest()  # noqa: E731
        self.assertEqual(unit["trust_anchors"]["pinned_file_sha256"], sha("pipeline/release/nodejs22/keys/PINNED"))
        pinned = [l.split()[0] for l in (ROOT / "pipeline/release/nodejs22/keys/PINNED").read_text().splitlines()
                  if l and not l.startswith("#")]
        self.assertEqual(unit["trust_anchors"]["fingerprints"], pinned)
        self.assertEqual(unit["signature_verifier"]["sha256"], sha(unit["signature_verifier"]["path"]))
        for key in ("melange", "apko_run", "apko_dev"):
            self.assertEqual(unit["approved_templates"][key]["sha256"], sha(unit["approved_templates"][key]["path"]))
        self.assertEqual(unit["authorized_runtime_dependencies"], [])
        self.assertEqual(unit["approved_evidence"], {
            "assessment_path": "pipeline/release/nodejs22/coverage/assessment.json", "non_regression_path": NON_REGRESSION})
        self.assertTrue((ROOT / NON_REGRESSION).is_file())  # the D46 evidence of nodejs22 (#255): it holds


if __name__ == "__main__":
    unittest.main()
