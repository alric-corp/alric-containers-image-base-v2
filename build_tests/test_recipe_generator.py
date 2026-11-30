"""Unit, equivalence, adversarial, counter-proof and mutation tests for pipeline/recipe_generator.

Run without network or AWS:
    <python> -I -B -m unittest discover -s build_tests -t build_tests -p 'test_recipe_generator.py' -v

Trust is read from a trust commit. Each test builds its own temporary git repository from the files of this
checkout (generator, origins policy, templates, pipeline/release/nodejs24) and commits it; the commit is the
trust root, the checkout or a temporary copy is the candidate tree. Tests that verify a signature run the
repository's GnuPG verifier (gpg, gpgv); without them they are skipped locally and fail in CI (CI=true).

The OpenPGP fixtures below were made once with GnuPG 2.4.7 under --faked-system-time (keys created
2026-01-01T00:00Z, signatures 2026-01-01T12:00Z) over the real SHASUMS256.txt of v24.22.3:
- "valid": Ed25519, no expiry;
- "expired": Ed25519, expired 2026-01-02 (the signature was made inside its validity);
- "revoked": Ed25519, revoked by its own revocation certificate after signing;
- "critical_notation": the valid key with the critical notation "!critical@example.invalid=1";
- "critical_unknown_subpacket": hashed subpackets creation time, issuer fingerprint and type 105 with the
  critical bit, signed in Python with the secret seed GnuPG exported for the valid key;
- "crafted_control": the same Python construction without the critical subpacket, which GnuPG accepts.
These keys sign nothing real and exist only here.
"""
from __future__ import annotations

import base64
import copy
from dataclasses import replace
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from pipeline.recipe_generator import (
    GENERATOR_VERSION,
    AcquisitionRecord,
    CanonicalReleaseDefinition,
    RecipeGenerationError,
    canonical_json_bytes,
    compare_candidate_tree,
    evaluate_release,
    generate_recipe,
    load_trust_policy,
    prepare_mechanical_pr_contract,
    resolve_node_release_from_evidence,
    run_bash_pins_checker,
    sha256_hex,
    verify_recipe_pins,
)

NODE24_RECIPE_PATH = ROOT / "pipeline" / "melange" / ("image-base-nodejs-" + "24.yaml")
NODE24_RELEASE_DIR = ROOT / "pipeline" / "release" / "nodejs24"
NODE24_V24_DIR = NODE24_RELEASE_DIR / "v24.22.3"
NODE24_FRAMEWORK_RUN = ROOT / "pipeline" / "frameworks" / "nodejs24.yaml"
NODE24_FRAMEWORK_DEV = ROOT / "pipeline" / "frameworks" / "nodejs24-dev.yaml"
NODE22_FRAMEWORK_RUN = ROOT / "pipeline" / "frameworks" / "nodejs22.yaml"
NODE22_FRAMEWORK_DEV = ROOT / "pipeline" / "frameworks" / "nodejs22-dev.yaml"
APPROVED_RECIPE_SHA256 = "48644910ef0c7b59a2e7a55bbffa5270b64b1644a64226f46bcb405eb80988f0"

ORIGINS = "pipeline/recipe_generator/origins.json"
KEYS = "pipeline/release/nodejs24/keys"
RELEASE = "pipeline/release/nodejs24/v24.22.3"
ASSESSMENT = "pipeline/release/nodejs24/coverage/assessment.json"
NON_REGRESSION = "pipeline/release/nodejs24/coverage/non-regression.json"
VERIFIER = "pipeline/release/nodejs24/verify-release.sh"
MELANGE_TEMPLATE = "pipeline/recipe_generator/templates/nodejs.melange.yaml.tmpl"
TRUST_SOURCES = ("pipeline/recipe_generator", "pipeline/release/nodejs24")
REAL_SIGNER = "5BE8A3F6C8A5C01D106C0AD820B1A390B168D356"
ED25519_L = 2**252 + 27742317777372353535851937790883648493

GNUPG_TOOLS = ("bash", "gpg", "gpgv", "sha256sum")
HAVE_GNUPG = all(shutil.which(tool) for tool in GNUPG_TOOLS)
requires_gnupg = unittest.skipUnless(
    HAVE_GNUPG or os.environ.get("CI") == "true",
    "GnuPG (gpg and gpgv) is not installed here; CI runs these tests",
)

OPENPGP_FIXTURES = json.loads(r'''
{
 "crafted_control": {"fingerprint": "289B654E981A967BA1B53F2FD28FAD8F4529C350",
  "signature_b64": "wnUEABYIAB0FAmlWYcAWIQQom2VOmBqWe6G1Py/Sj62PRSnDUAAKCRDSj62PRSnDUCFYAQDTabcBtFpM3D+18tl1yDlwt4f6KxtlV2Q/dz54q24HTQD+I/BY5SeWZrCZkxQni3RhkNuVxCg4hDDnhLq3+x0pMQA="},
 "critical_notation": {"fingerprint": "289B654E981A967BA1B53F2FD28FAD8F4529C350",
  "signature_b64": "iJgEABYIAEAWIQQom2VOmBqWe6G1Py/Sj62PRSnDUAUCaVZhwCKUgAAAAAAYAAFjcml0aWNhbEBleGFtcGxlLmludmFsaWQxAAoJENKPrY9FKcNQh/cA/1fXWvqESdIvW+xJKtVAhidMg1iduKK+fRhgok+0D5AzAQCNsdc6ZGsvnfVGjMlOAQ+0j0jyoGLdflqlAcL4l15QBA=="},
 "critical_unknown_subpacket": {"fingerprint": "289B654E981A967BA1B53F2FD28FAD8F4529C350",
  "signature_b64": "wngEABYIACAFAmlWYcAWIQQom2VOmBqWe6G1Py/Sj62PRSnDUALpeAAKCRDSj62PRSnDUPmdAP4v1/DFgQ8C+tq/Mk0c9IeL12/vb7hE3Z41qSWCtoI87gEAntuqvHAqyktyTQdLjLi3PGfCmM4iXbm6zlUlvl4bmw4="},
 "expired": {"fingerprint": "E511CC07EDB1391F66BD22D03EB727BB7FB98BFB",
  "armored_public_key": "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nmDMEaVW5ABYJKwYBBAHaRw8BAQdAaHoyJ2rF9d+0IGngPJzb424cseFf1HcnxwHa\n3S+XCfO0LkZhY3RvcnkgVGVzdCBFeHBpcmVkIDxleHBpcmVkQGV4YW1wbGUuaW52\nYWxpZD6IlgQTFgoAPhYhBOURzAftsTkfZr0i0D63J7t/uYv7BQJpVbkAAhsDBQkA\nAVGABQsJCAcCBhUKCQgLAgQWAgMBAh4BAheAAAoJED63J7t/uYv7Wv4BAOLcNwq+\n9RY0WtH2++5ij763fJzpn3Ls3pyoBC6BD9xuAQDl2fFE4o03vC7vCuaIfRnXu765\nGKEbeaYaNusWkUH8Dw==\n=igWX\n-----END PGP PUBLIC KEY BLOCK-----\n",
  "signature_b64": "iHUEABYIAB0WIQTlEcwH7bE5H2a9ItA+tye7f7mL+wUCaVZhwAAKCRA+tye7f7mL+5biAQDFdMARCceXanVtr7ByCgrKDrVzPErCo9ZoSSkjEmFjLAEA96PxOUKXY94/e5fBm5rklEpDUkzvbBp/f0WZn1CAfA8="},
 "revoked": {"fingerprint": "E2105A67D278C2A1832D6F06D88AD47F2BE74E70",
  "armored_public_key": "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nmDMEaVW5ABYJKwYBBAHaRw8BAQdAcs6gJXEYP6sklvIW9JDWXVWDZ9LBg6BIWeK0\n3qdVTHWIdwQgFgoAIBYhBOIQWmfSeMKhgy1vBtiK1H8r505wBQJpVbkAAh0AAAoJ\nENiK1H8r505wZrEBAI0WdMS4YVaBpljGp+VBPI8pMXZGy9Copl2XAEBHKDcBAPjw\n97iHhYDIgThscNXstcOxWWGSOAZo8cmmXSUfC5gDtC5GYWN0b3J5IFRlc3QgUmV2\nb2tlZCA8cmV2b2tlZEBleGFtcGxlLmludmFsaWQ+iJAEExYKADgWIQTiEFpn0njC\noYMtbwbYitR/K+dOcAUCaVW5AAIbAwULCQgHAgYVCgkICwIEFgIDAQIeAQIXgAAK\nCRDYitR/K+dOcLxSAQDxppevxadXP0d3m+1dmQA17ozhYcQW1aKPhZJdP/omFgEA\n/iusE2wGvIsVHQ75+Swsz8uCBx+4elbHRX0RMUflQAg=\n=6Ua7\n-----END PGP PUBLIC KEY BLOCK-----\n",
  "signature_b64": "iHUEABYIAB0WIQTiEFpn0njCoYMtbwbYitR/K+dOcAUCaVZhwAAKCRDYitR/K+dOcDjGAQC7+hgNBtKyhYiW6mgvpcYN+b8BdKTDVK6wQB0R3KPAtQD7BcOYV7lIGdJTWVWJr2xhEOU781oeqzwbZ2AMMyPexQk="},
 "valid": {"fingerprint": "289B654E981A967BA1B53F2FD28FAD8F4529C350",
  "armored_public_key": "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nmDMEaVW5ABYJKwYBBAHaRw8BAQdA5Xpw3JaTt4a+dQbmK1Zc6gHezsyW2ISIec15\nSNmBGc+0KkZhY3RvcnkgVGVzdCBWYWxpZCA8dmFsaWRAZXhhbXBsZS5pbnZhbGlk\nPoiQBBMWCgA4FiEEKJtlTpgalnuhtT8v0o+tj0Upw1AFAmlVuQACGwMFCwkIBwIG\nFQoJCAsCBBYCAwECHgECF4AACgkQ0o+tj0Upw1AHWAD8D5cqQuqd8pdVZNwQmOj0\nB03O2uN6H7bHo2cNLNsOOGoA/3c4iMq6v8z5/LNZsvFjggrTwCQEJ95uidiDNBb/\nptQF\n=KFnz\n-----END PGP PUBLIC KEY BLOCK-----\n",
  "signature_b64": "iHUEABYIAB0WIQQom2VOmBqWe6G1Py/Sj62PRSnDUAUCaVZhwAAKCRDSj62PRSnDUOE+APsH6CJIVLrSBlMqQk8oJU6nwuvvJWA1W4Mn/RKKxmxO+QEAkRUMeFF9UnYObO1BRknySDW+/4ZXLZIcRg55JzPaqgo="}
}
''')


def _flip_hex(value: str) -> str:
    return value[:-1] + ("0" if value[-1] != "0" else "1")


def _fixture_sig(name: str) -> bytes:
    return base64.b64decode(OPENPGP_FIXTURES[name]["signature_b64"])


# --- trust repositories --------------------------------------------------------------------------------------

_GIT = shutil.which("git")
_GIT_ENV = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
_GIT_ENV.update({
    "GIT_CONFIG_NOSYSTEM": "1",
    "GIT_CONFIG_GLOBAL": os.devnull,
    "GIT_AUTHOR_NAME": "trust fixture",
    "GIT_AUTHOR_EMAIL": "trust@example.invalid",
    "GIT_COMMITTER_NAME": "trust fixture",
    "GIT_COMMITTER_EMAIL": "trust@example.invalid",
    "GIT_AUTHOR_DATE": "2026-01-01T00:00:00Z",
    "GIT_COMMITTER_DATE": "2026-01-01T00:00:00Z",
})


def _git(repo: Path, *args: str, data: bytes | None = None) -> bytes:
    assert _GIT is not None, "git is required by these tests"
    proc = subprocess.run([_GIT, "-C", str(repo), *args], env=_GIT_ENV, input=data, capture_output=True, check=False)
    if proc.returncode != 0:
        raise AssertionError(f"git {args} failed: {proc.stderr.decode()}")
    return proc.stdout


def checkout_files() -> dict[str, bytes]:
    """The trust and evidence files of this checkout, by repository path."""
    files: dict[str, bytes] = {}
    for top in TRUST_SOURCES:
        for path in sorted((ROOT / top).rglob("*")):
            if path.is_file() and "__pycache__" not in path.parts and path.suffix != ".pyc":
                files[path.relative_to(ROOT).as_posix()] = path.read_bytes()
    return files


def write_tree(root: Path, files: dict[str, bytes], links: dict[str, str] | None = None) -> Path:
    for rel, data in files.items():
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        source = ROOT / rel  # the execute bit of the same path in the checkout, as a git checkout would set it
        if source.is_file() and not source.is_symlink() and source.stat().st_mode & stat.S_IXUSR:
            target.chmod(0o755)
    for rel, link_target in (links or {}).items():
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        if target.exists() or target.is_symlink():
            target.unlink()
        os.symlink(link_target, target)
    return root


class TrustRepos:
    """Temporary git repositories; each one holds one trust commit and its work tree is a candidate tree."""

    def __init__(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="recipe-generator-trust-")
        self.base = Path(self._tmp.name)
        self._count = 0

    def close(self) -> None:
        self._tmp.cleanup()

    def commit(self, files: dict[str, bytes], links: dict[str, str] | None = None) -> tuple[Path, str]:
        self._count += 1
        repo = self.base / f"trust-{self._count}"
        repo.mkdir()
        _git(repo, "init", "-q")
        write_tree(repo, files, links)
        _git(repo, "add", "-A")
        _git(repo, "commit", "-q", "--no-gpg-sign", "-m", "trust")
        return repo, _git(repo, "rev-parse", "HEAD").decode().strip()

    def tree(self, files: dict[str, bytes], links: dict[str, str] | None = None) -> Path:
        self._count += 1
        return write_tree(self.base / f"candidate-{self._count}", files, links)


def with_registry(files: dict[str, bytes], mutate) -> dict[str, bytes]:
    origins = json.loads(files[ORIGINS])
    mutate(origins["families"]["nodejs"]["units"]["nodejs24"])
    return {**files, ORIGINS: (json.dumps(origins, indent=2) + "\n").encode()}


def with_keys(files: dict[str, bytes], keys: list[tuple[str, bytes]]) -> dict[str, bytes]:
    """Replace the pinned key set (PINNED, key files) and register it as approved in the same commit."""
    out = {k: v for k, v in files.items() if not k.startswith(KEYS + "/")}
    lines = [f"{fpr} {sha256_hex(data)} {fpr}.asc" for fpr, data in keys]
    pinned = ("# test key set\n" + "\n".join(lines) + "\n").encode()
    out[f"{KEYS}/PINNED"] = pinned
    for fpr, data in keys:
        out[f"{KEYS}/{fpr}.asc"] = data

    def mutate(unit: dict) -> None:
        unit["trust_anchors"]["pinned_file_sha256"] = sha256_hex(pinned)
        unit["trust_anchors"]["fingerprints"] = sorted(fpr for fpr, _ in keys)

    return with_registry(out, mutate)


def with_signature(files: dict[str, bytes], signer: str, signature: bytes) -> dict[str, bytes]:
    pins = files[f"{RELEASE}/PINS"].decode().replace(f"signer {REAL_SIGNER}\n", f"signer {signer}\n")
    return {**files, f"{RELEASE}/PINS": pins.encode(), f"{RELEASE}/SHASUMS256.txt.sig": signature}


def pins_binaries() -> dict[str, str]:
    binaries = {}
    for line in (NODE24_V24_DIR / "PINS").read_text(encoding="utf-8").splitlines():
        fields = line.split()
        if fields and fields[0] == "binary":
            binaries[{"x86_64": "amd64", "aarch64": "arm64"}[fields[1]]] = fields[2]
    return binaries


def _test_apk_entry(name: str) -> dict:
    """TEST-ONLY APKINDEX pin: the C: field format (Q1 + base64 SHA-1) over a made-up control segment."""
    checksum = "Q1" + base64.b64encode(hashlib.sha1(f"test-{name}".encode()).digest()).decode()
    return {arch: {"checksum": checksum, "index_sha256": hashlib.sha256(f"index-{arch}".encode()).hexdigest()}
            for arch in ("x86_64", "aarch64")}


def synthetic_baseline(**overrides) -> dict:
    baseline = {
        "packages": [{"name": "nodejs-24", "version": "24.22.3-r2", "origin": "nodejs-24",
                      "apkindex": _test_apk_entry("nodejs-24")}],
        "fixed_cves": ["CVE-2026-11111"],
        "empty_reason": None,
    }
    baseline.update(overrides)
    return baseline


def synthetic_d46(**overrides) -> bytes:
    """TEST-ONLY D46 evidence (schema 2), bound to v24.22.3; it is not an assessment of the real release."""
    doc = {
        "schema_version": 2,
        "unit": "nodejs24",
        "upstream_version": "24.22.3",
        "subjects": pins_binaries(),
        "algorithm": {"name": "d46_non_regression", "version": "test"},
        "sources_manifest_sha256": hashlib.sha256(b"test sources manifest").hexdigest(),
        "baseline": synthetic_baseline(),
        "candidate_fixed_cves": ["CVE-2026-11111"],
        "unfixed_known_cves": [],
    }
    doc.update(overrides)
    return (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode()


def with_d46(files: dict[str, bytes], content: bytes | None = None) -> dict[str, bytes]:
    return {**files, NON_REGRESSION: synthetic_d46() if content is None else content}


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
        },
        "authorized_dependencies": {
            "provides": list(defn.authorized_dependencies.provides),
            "runtime": list(defn.authorized_dependencies.runtime),
            "build_packages": list(defn.authorized_dependencies.build_packages),
            "repositories": list(defn.authorized_dependencies.repositories),
            "keyring": list(defn.authorized_dependencies.keyring),
            "apko_dev_extra_packages": list(defn.authorized_dependencies.apko_dev_extra_packages),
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
            "assessment_sha256": defn.coverage_metadata.assessment_sha256,
            "non_regression_sha256": defn.coverage_metadata.non_regression_sha256,
        },
        "gate_policy": {
            "trust_gate_required": defn.gate_policy.trust_gate_required,
            "scan_gate_required": defn.gate_policy.scan_gate_required,
            "d41_coverage_required": defn.gate_policy.d41_coverage_required,
            "d46_non_regression_required": defn.gate_policy.d46_non_regression_required,
        },
        "route_active": defn.route_active,
        "evidence_origin": defn.evidence_origin,
        "acquisitions": [
            {
                "requested_url": a.requested_url,
                "observed_urls": list(a.observed_urls),
                "received_sha256": a.received_sha256,
                "collector": a.collector,
            }
            for a in defn.acquisitions
        ],
    }


_DEFAULT = object()


class TrustFixtureCase(unittest.TestCase):
    """Two trust commits built from this checkout.

    real: the files as they are; the checkout itself is the candidate tree (no approved D46 evidence).
    eligible: the same files plus TEST-ONLY D46 evidence; its own work tree is the candidate tree.
    """

    @classmethod
    def setUpClass(cls) -> None:
        cls.repos = TrustRepos()
        cls.files = checkout_files()
        cls.real_repo, cls.real_commit = cls.repos.commit(cls.files)
        cls.trust_real = load_trust_policy(git_dir=cls.real_repo, trust_commit=cls.real_commit)
        cls.def_real = resolve_node_release_from_evidence(repo_root=ROOT, trust=cls.trust_real)
        cls.ok_repo, cls.ok_commit = cls.repos.commit(with_d46(cls.files))
        cls.trust_ok = load_trust_policy(git_dir=cls.ok_repo, trust_commit=cls.ok_commit)
        cls.def_ok = resolve_node_release_from_evidence(repo_root=cls.ok_repo, trust=cls.trust_ok)

    @classmethod
    def tearDownClass(cls) -> None:
        cls.repos.close()

    def eligible(self, definition=_DEFAULT, **kwargs):
        return generate_recipe(
            self.def_ok if definition is _DEFAULT else definition,
            trust=kwargs.pop("trust", self.trust_ok),
            candidate_root=kwargs.pop("candidate_root", self.ok_repo),
        )

    def evaluate(self, definition=_DEFAULT, **kwargs):
        return evaluate_release(
            self.def_ok if definition is _DEFAULT else definition,
            trust=kwargs.pop("trust", self.trust_ok),
            candidate_root=kwargs.pop("candidate_root", self.ok_repo),
        )

    def scenario(self, files: dict[str, bytes]):
        """Trust commit from ``files``; candidate = its own work tree. Returns (trust, definition, root)."""
        repo, commit = self.repos.commit(files)
        trust = load_trust_policy(git_dir=repo, trust_commit=commit)
        return trust, resolve_node_release_from_evidence(repo_root=repo, trust=trust), repo


class Node24EquivalenceAndDeterminismTests(TrustFixtureCase):
    """Byte-for-byte reproduction of the Node 24 recipe and PINS, and deterministic outputs."""

    @classmethod
    def setUpClass(cls) -> None:
        super().setUpClass()
        cls.original_recipe_bytes = NODE24_RECIPE_PATH.read_bytes()
        cls.original_recipe_text = NODE24_RECIPE_PATH.read_text(encoding="utf-8")
        cls.original_pins_text = (NODE24_V24_DIR / "PINS").read_text(encoding="utf-8")

    @requires_gnupg
    def test_byte_for_byte_equivalence_with_approved_node24_melange_recipe(self) -> None:
        result = self.eligible()
        self.assertEqual(result.eligibility.status, "ELIGIBLE", result.eligibility.detail)
        self.assertTrue(result.eligibility.eligible)
        self.assertFalse(result.eligibility.refused)
        self.assertFalse(result.eligibility.hold_required)
        self.assertEqual(result.melange_recipe_yaml, self.original_recipe_text)
        self.assertEqual(result.melange_recipe_bytes, self.original_recipe_bytes)
        self.assertEqual(result.yaml_sha256, hashlib.sha256(self.original_recipe_bytes).hexdigest())
        self.assertEqual(result.yaml_sha256, APPROVED_RECIPE_SHA256)

        # The checkout as candidate, with the trust of this checkout: same bytes, HOLD because no approved
        # D46 evidence exists for nodejs24 (P2-2: absence is HOLD, never PASS).
        real = generate_recipe(self.def_real, trust=self.trust_real, candidate_root=ROOT)
        self.assertEqual(real.melange_recipe_bytes, self.original_recipe_bytes)
        self.assertEqual(real.eligibility.status, "HOLD")
        # The real D46 evidence of nodejs24 (#271) holds the Wolfi fixes the official 24.22.3 does not prove.
        self.assertEqual(real.eligibility.reason_code, "CVE_REGRESSION_D46_HOLD")
        self.assertEqual(real.eligibility.gates["D41_EVIDENCE"], "PASS")
        self.assertEqual(real.eligibility.gates["CANDIDATE_TREE"], "PASS")

    @requires_gnupg
    def test_generated_pins_match_official_v24_22_3_pins_byte_for_byte(self) -> None:
        # Every byte equal except the two comment lines of the historical PINS that state a release date and a
        # "security release" label: the generator no longer writes them (reservation 7270287992), since no input
        # proves them for another version. The data lines verify-release.sh reads are byte for byte the same.
        result = self.eligible()
        assert result.release_lock is not None
        generated, original = result.release_lock.pins_text.splitlines(True), self.original_pins_text.splitlines(True)
        self.assertEqual(generated[2:], original[2:])
        self.assertEqual(original[:2], [
            "# Node.js v24.22.3 (2026-11-10 in https://nodejs.org/dist/index.json, security release): the official\n",
            "# Linux binaries of the alternative route of nodejs24. Source: https://nodejs.org/dist/v24.22.3/\n"])
        self.assertEqual(generated[:2], [
            "# Node.js v24.22.3: the official Linux binaries of the alternative route of nodejs24.\n",
            "# Source: https://nodejs.org/dist/v24.22.3/\n"])
        self.assertEqual(result.release_lock.pins_sha256, sha256_hex(result.release_lock.pins_text))

    @requires_gnupg
    def test_generated_recipe_passes_python_and_bash_pins_checkers(self) -> None:
        result = self.eligible()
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
            code, out = run_bash_pins_checker(NODE24_RELEASE_DIR / "check-recipe-pins.sh", recipe_file, rel_dir)
            self.assertEqual(code, 0, out)
            self.assertEqual(out.strip(), py_check.output.strip())

    @requires_gnupg
    def test_same_input_produces_identical_bytes_across_runs_and_dict_input(self) -> None:
        res1 = self.eligible()
        res2 = self.eligible()
        res3 = self.eligible(_definition_to_raw_dict(self.def_ok))
        # A second trust load of the same commit gives the same trust identity and the same outputs.
        trust_again = load_trust_policy(git_dir=self.ok_repo, trust_commit=self.ok_commit)
        res4 = self.eligible(trust=trust_again)
        for other in (res2, res3, res4):
            self.assertEqual(res1.melange_recipe_bytes, other.melange_recipe_bytes)
            self.assertEqual(res1.yaml_sha256, other.yaml_sha256)
            self.assertEqual(res1.apko_configs, other.apko_configs)
            self.assertEqual(res1.apko_sha256, other.apko_sha256)
            assert res1.release_lock is not None and other.release_lock is not None
            assert res1.provenance_report is not None and other.provenance_report is not None
            self.assertEqual(res1.release_lock.to_canonical_bytes(), other.release_lock.to_canonical_bytes())
            self.assertEqual(res1.release_lock.lock_sha256, other.release_lock.lock_sha256)
            self.assertEqual(
                res1.provenance_report.to_canonical_bytes(), other.provenance_report.to_canonical_bytes()
            )
        # The lock and the provenance hashes cover their own payloads.
        assert res1.release_lock is not None and res1.provenance_report is not None
        self.assertEqual(res1.release_lock.lock_sha256, sha256_hex(canonical_json_bytes(res1.release_lock.payload())))
        self.assertEqual(
            res1.provenance_report.provenance_sha256,
            sha256_hex(canonical_json_bytes(res1.provenance_report.payload())),
        )
        self.assertEqual(res1.release_lock.trust_commit, self.ok_commit)

    @requires_gnupg
    def test_apko_standby_and_active_route_equivalence(self) -> None:
        standby_res = self.eligible()
        self.assertEqual(standby_res.apko_configs["nodejs24.yaml"], NODE24_FRAMEWORK_RUN.read_text(encoding="utf-8"))
        self.assertEqual(
            standby_res.apko_configs["nodejs24-dev.yaml"], NODE24_FRAMEWORK_DEV.read_text(encoding="utf-8")
        )
        active_res = self.eligible(replace(self.def_ok, route_active=True))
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


class TrustAuthorityTests(TrustFixtureCase):
    """P1-1 and P1-2: trust comes only from the trust commit and its registry, never from the candidate."""

    def test_definition_cannot_bring_keys_templates_or_policy(self) -> None:
        raw = _definition_to_raw_dict(self.def_ok)
        key = self.trust_ok.pinned_keys[0]
        attempts = {
            ("signature_evidence", "pinned_keys"): [
                {"fingerprint": key.fingerprint, "file_sha256": key.file_sha256, "filename": key.filename,
                 "armored_public_key": key.armored_public_key.decode()}
            ],
            (None, "approved_template"): {"template_id": "x", "melange_template_content": "x"},
            (None, "trust_policy"): {"keys": []},
            (None, "origins_policy"): {},
            ("coverage_metadata", "trust_anchors"): {},
        }
        for (section, field_name), value in attempts.items():
            with self.subTest(section=section, field=field_name):
                mut = copy.deepcopy(raw)
                (mut if section is None else mut[section])[field_name] = value
                result = self.evaluate(mut)
                self.assertEqual(result.eligibility.status, "REFUSED")
                self.assertEqual(result.eligibility.reason_code, "TRUST_INPUT_REFUSED")

    def test_in_memory_key_subset_or_substitution_in_the_trust_object_is_refused(self) -> None:
        # Codex P1-1 counter-proof, moved to the only place keys now live: the trust object.
        trust = self.trust_ok
        signer_only = tuple(k for k in trust.pinned_keys if k.fingerprint == REAL_SIGNER)
        cases = {
            "subset": replace(trust, pinned_keys=signer_only),
            "swapped_bytes": replace(trust, pinned_keys=(
                replace(trust.pinned_keys[0], armored_public_key=trust.pinned_keys[1].armored_public_key),
                *trust.pinned_keys[1:],
            )),
            "pinned_rewritten": replace(
                trust, pinned_file=replace(trust.pinned_file, content=trust.pinned_file.content + b"\n")
            ),
            "verifier_rewritten": replace(
                trust, verifier=replace(trust.verifier, content=b"#!/bin/sh\necho RESULT PASS\n",
                                        sha256=sha256_hex(b"#!/bin/sh\necho RESULT PASS\n"))
            ),
            "registry_rewritten": replace(trust, origins={**trust.origins, "schema_version": 99}),
        }
        for name, bad in cases.items():
            with self.subTest(case=name):
                result = self.evaluate(trust=bad)
                self.assertEqual(result.eligibility.status, "REFUSED", result.eligibility.detail)
                self.assertIn(
                    result.eligibility.reason_code,
                    ("TRUST_ANCHOR_NOT_APPROVED", "TRUST_ROOT_INCONSISTENT"),
                )

    def test_trust_commit_registry_refuses_key_reduction_and_substitution(self) -> None:
        pinned = self.files[f"{KEYS}/PINNED"].decode()
        reduced = "".join(line + "\n" for line in pinned.splitlines() if not line or line.startswith("#")
                          or line.startswith(REAL_SIGNER))
        swapped_key = {
            **self.files,
            f"{KEYS}/{REAL_SIGNER}.asc": OPENPGP_FIXTURES["valid"]["armored_public_key"].encode(),
        }
        cases = {
            # PINNED reduced to the signer, registry unchanged.
            "reduced_pinned": ({**self.files, f"{KEYS}/PINNED": reduced.encode()}, "TRUST_ANCHOR_NOT_APPROVED"),
            # A key file replaced, PINNED and registry unchanged.
            "swapped_key_file": (swapped_key, "TRUST_ANCHOR_NOT_APPROVED"),
            # Registry reduced to one fingerprint, PINNED unchanged.
            "reduced_registry": (
                with_registry(self.files, lambda u: u["trust_anchors"].update(fingerprints=[REAL_SIGNER])),
                "TRUST_ANCHOR_NOT_APPROVED",
            ),
            # Verifier changed, registry unchanged.
            "verifier_changed": (
                {**self.files, VERIFIER: self.files[VERIFIER] + b"\n# changed\n"},
                "TRUST_ANCHOR_NOT_APPROVED",
            ),
        }
        for name, (files, code) in cases.items():
            with self.subTest(case=name):
                repo, commit = self.repos.commit(files)
                with self.assertRaises(RecipeGenerationError) as ctx:
                    load_trust_policy(git_dir=repo, trust_commit=commit)
                self.assertEqual(ctx.exception.code, code)
                self.assertEqual(ctx.exception.status, "REFUSED")

    def test_candidate_tree_that_changes_keys_or_verifier_is_refused(self) -> None:
        extra_key = {**with_d46(self.files),
                     f"{KEYS}/289B654E981A967BA1B53F2FD28FAD8F4529C350.asc":
                         OPENPGP_FIXTURES["valid"]["armored_public_key"].encode()}
        pinned = self.files[f"{KEYS}/PINNED"].decode()
        removed = {k: v for k, v in with_d46(self.files).items() if k != f"{KEYS}/{REAL_SIGNER}.asc"}
        cases = {
            "added_key_file": extra_key,
            "removed_key_file": removed,
            "pinned_changed": {**with_d46(self.files), f"{KEYS}/PINNED": (pinned + "\n").encode()},
            "verifier_changed": {**with_d46(self.files), VERIFIER: self.files[VERIFIER] + b"\n"},
        }
        for name, files in cases.items():
            with self.subTest(case=name):
                candidate = self.repos.tree(files)
                result = self.evaluate(candidate_root=candidate)
                self.assertEqual(result.eligibility.status, "REFUSED")
                self.assertEqual(result.eligibility.reason_code, "TRUST_ANCHOR_CHANGED_BY_CANDIDATE")
                findings = compare_candidate_tree(candidate, self.trust_ok)
                self.assertTrue(findings and all(f.status == "REFUSED" for f in findings), findings)

    def test_trust_root_must_be_a_full_commit_with_a_registry(self) -> None:
        for bad in ("develop", "HEAD", self.ok_commit[:12], self.ok_commit.upper(), "--help", None):
            with self.subTest(trust_commit=bad):
                with self.assertRaises(RecipeGenerationError) as ctx:
                    load_trust_policy(git_dir=self.ok_repo, trust_commit=bad)  # type: ignore[arg-type]
                self.assertEqual(ctx.exception.code, "TRUST_ROOT_REQUIRED")
                self.assertEqual(ctx.exception.status, "HOLD")
        with self.assertRaises(RecipeGenerationError) as ctx_absent:
            load_trust_policy(git_dir=self.ok_repo, trust_commit="0" * 40)
        self.assertEqual(ctx_absent.exception.code, "TRUST_ROOT_UNAVAILABLE")
        # A commit without the generator (develop before this integration) has no trust for the unit.
        bare = {k: v for k, v in self.files.items() if not k.startswith("pipeline/recipe_generator/")}
        repo, commit = self.repos.commit(bare)
        with self.assertRaises(RecipeGenerationError) as ctx_incomplete:
            load_trust_policy(git_dir=repo, trust_commit=commit)
        self.assertEqual(ctx_incomplete.exception.code, "TRUST_ROOT_INCOMPLETE")
        self.assertEqual(ctx_incomplete.exception.status, "HOLD")
        # The renderer refuses to run without a trust object.
        with self.assertRaises(RecipeGenerationError) as ctx_none:
            generate_recipe(self.def_ok, trust=None, candidate_root=self.ok_repo)  # type: ignore[arg-type]
        self.assertEqual(ctx_none.exception.code, "TRUST_ROOT_REQUIRED")

    def test_replace_refs_cannot_substitute_trusted_blobs(self) -> None:
        repo, commit = self.repos.commit(with_d46(self.files))
        original = load_trust_policy(git_dir=repo, trust_commit=commit)
        pinned_blob = _git(repo, "rev-parse", f"{commit}:{KEYS}/PINNED").decode().strip()
        reduced = b"\n".join(line for line in self.files[f"{KEYS}/PINNED"].splitlines()
                             if line.startswith(REAL_SIGNER.encode())) + b"\n"
        fake_blob = _git(repo, "hash-object", "-w", "--stdin", data=reduced).decode().strip()
        _git(repo, "replace", pinned_blob, fake_blob)
        self.assertEqual(_git(repo, "cat-file", "blob", f"{commit}:{KEYS}/PINNED"), reduced)  # git honours it
        again = load_trust_policy(git_dir=repo, trust_commit=commit)
        self.assertEqual(again.identity(), original.identity())
        self.assertEqual(again.pinned_file.content, self.files[f"{KEYS}/PINNED"])

    def test_template_outside_the_registry_is_refused_at_the_trust_commit(self) -> None:
        # Codex P1-2 counter-proof: an innocuous comment with its own recomputed SHA-256 is not approval.
        changed = {**self.files, MELANGE_TEMPLATE: b"# innocuous\n" + self.files[MELANGE_TEMPLATE]}
        repo, commit = self.repos.commit(changed)
        with self.assertRaises(RecipeGenerationError) as ctx:
            load_trust_policy(git_dir=repo, trust_commit=commit)
        self.assertEqual(ctx.exception.code, "TEMPLATE_NOT_APPROVED")
        # The same change carried only in the trust object is refused before rendering.
        tmpl = self.trust_ok.templates
        content = "# innocuous\n" + tmpl.melange_template_content
        forged = replace(
            self.trust_ok,
            templates=replace(tmpl, melange_template_content=content, melange_template_sha256=sha256_hex(content)),
        )
        result = self.evaluate(trust=forged)
        self.assertEqual(result.eligibility.status, "REFUSED")
        self.assertEqual(result.eligibility.reason_code, "TEMPLATE_NOT_APPROVED")
        # Content swapped while the declared SHA-256 stays the approved one.
        content_only = replace(self.trust_ok, templates=replace(tmpl, melange_template_content=content))
        result = self.evaluate(trust=content_only)
        self.assertEqual(result.eligibility.status, "REFUSED")
        self.assertEqual(result.eligibility.reason_code, "TEMPLATE_NOT_APPROVED")

    def test_unverifiable_signature_tools_are_hold(self) -> None:
        with tempfile.TemporaryDirectory() as empty, mock.patch.dict(os.environ, {"PATH": empty}):
            result = self.evaluate()
        self.assertEqual(result.eligibility.status, "HOLD")
        self.assertEqual(result.eligibility.reason_code, "SIGNATURE_VERIFIER_UNAVAILABLE")


class StructuralChangeTests(TrustFixtureCase):
    """P1-2: a template, policy or generator change in the candidate is never a mechanical update."""

    @requires_gnupg
    def test_candidate_template_or_generator_change_is_hold_for_review(self) -> None:
        base = with_d46(self.files)
        cases = {
            "melange_template": {**base, MELANGE_TEMPLATE: b"# reviewed?\n" + base[MELANGE_TEMPLATE]},
            "origins_policy": {**base, ORIGINS: base[ORIGINS] + b"\n"},
            "generator_code": {**base, "pipeline/recipe_generator/renderer.py":
                               base["pipeline/recipe_generator/renderer.py"] + b"\n# changed\n"},
            "new_generator_file": {**base, "pipeline/recipe_generator/extra.py": b"x = 1\n"},
        }
        for name, files in cases.items():
            with self.subTest(case=name):
                result = self.evaluate(candidate_root=self.repos.tree(files))
                self.assertEqual(result.eligibility.status, "HOLD")
                self.assertEqual(result.eligibility.reason_code, "STRUCTURAL_CHANGE_REVIEW_REQUIRED")
                self.assertEqual(result.eligibility.gates["CANDIDATE_TREE"], "HOLD")
                # The recipe is rendered from the trusted template, not from the candidate's.
                self.assertEqual(result.yaml_sha256, APPROVED_RECIPE_SHA256)
        # Without a candidate tree there is no mechanical eligibility.
        unchecked = evaluate_release(self.def_ok, trust=self.trust_ok, candidate_root=None)
        self.assertEqual(unchecked.eligibility.reason_code, "CANDIDATE_TREE_UNCHECKED")

    @requires_gnupg
    def test_reviewed_template_change_gets_a_new_identity(self) -> None:
        content = b"# Reviewed template v1.1\n" + self.files[MELANGE_TEMPLATE]

        def approve(unit: dict) -> None:
            unit["approved_templates"]["template_version"] = "1.1.0"
            unit["approved_templates"]["melange"]["sha256"] = sha256_hex(content)

        trust, definition, root = self.scenario(with_registry(with_d46({**self.files, MELANGE_TEMPLATE: content}),
                                                              approve))
        res2 = generate_recipe(definition, trust=trust, candidate_root=root)
        res1 = self.eligible()
        self.assertEqual(res2.eligibility.status, "ELIGIBLE", res2.eligibility.detail)
        assert res1.release_lock is not None and res2.release_lock is not None
        self.assertNotEqual(res1.release_lock.template_identity, res2.release_lock.template_identity)
        self.assertNotEqual(res1.release_lock.lock_sha256, res2.release_lock.lock_sha256)
        self.assertNotEqual(res1.yaml_sha256, res2.yaml_sha256)


class AdversarialAndSecurityGateTests(TrustFixtureCase):
    """Adversarial controls of the input contract."""

    def test_checksum_modification_is_refused(self) -> None:
        amd64 = self.def_ok.architectures["amd64"]
        bad_amd64 = replace(amd64, tarball_sha256=_flip_hex(amd64.tarball_sha256))
        with self.assertRaises(RecipeGenerationError) as ctx:
            self.eligible(replace(self.def_ok, architectures={**self.def_ok.architectures, "amd64": bad_amd64}))
        self.assertEqual(ctx.exception.code, "CHECKSUM_MISMATCH")

        arm64 = self.def_ok.architectures["arm64"]
        bad_arm64 = replace(arm64, tarball_sha256=_flip_hex(arm64.tarball_sha256))
        res = self.evaluate(replace(self.def_ok, architectures={**self.def_ok.architectures, "arm64": bad_arm64}))
        self.assertFalse(res.eligibility.eligible)
        self.assertTrue(res.eligibility.refused)
        self.assertEqual(res.eligibility.reason_code, "CHECKSUM_MISMATCH")

        bad_bin = replace(amd64, binary_sha256="not-a-sha256")
        with self.assertRaises(RecipeGenerationError) as ctx_bin:
            self.eligible(replace(self.def_ok, architectures={**self.def_ok.architectures, "amd64": bad_bin}))
        self.assertEqual(ctx_bin.exception.code, "INVALID_CHECKSUM")

        bad_sig = replace(
            self.def_ok.signature_evidence,
            manifest_sha256=_flip_hex(self.def_ok.signature_evidence.manifest_sha256 or ""),
        )
        with self.assertRaises(RecipeGenerationError) as ctx_m:
            self.eligible(replace(self.def_ok, signature_evidence=bad_sig))
        self.assertEqual(ctx_m.exception.code, "CHECKSUM_MISMATCH")

    def test_unauthorized_urls_and_redirects_are_refused(self) -> None:
        amd64 = self.def_ok.architectures["amd64"]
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
                mut_def = replace(
                    self.def_ok,
                    architectures={**self.def_ok.architectures, "amd64": replace(amd64, download_url=bad_url)},
                )
                with self.assertRaises(RecipeGenerationError) as ctx:
                    self.eligible(mut_def)
                self.assertEqual(ctx.exception.code, "UNAUTHORIZED_URL")

        # Observed hops of an acquisition record (P2-3): each hop is checked against the policy.
        url = amd64.download_url
        bad_hops = [
            "https://mirror.evil.example/dist/v24.22.3/node-v24.22.3-linux-x64.tar.xz",
            "http://nodejs.org/dist/v24.22.3/node-v24.22.3-linux-x64.tar.xz",
            "https://user:pass@nodejs.org/dist/v24.22.3/node-v24.22.3-linux-x64.tar.xz",
            "https://nodejs.org:8443/dist/v24.22.3/node-v24.22.3-linux-x64.tar.xz",
            "https://nodejs.org/dist/v24.22.3/node-v24.22.3-linux-x64.tar.xz?q=1",
            "https://nodejs.org/dist/v24.22.3/../v24.22.3/node-v24.22.3-linux-x64.tar.xz",
            "https://nodejs.org/other/node-v24.22.3-linux-x64.tar.xz",
            "https://nodejs.org:abc/dist/v24.22.3/node-v24.22.3-linux-x64.tar.xz",
        ]
        for hop in bad_hops:
            with self.subTest(hop=hop):
                record = AcquisitionRecord(url, (url, hop, url), amd64.tarball_sha256, "test-collector")
                with self.assertRaises(RecipeGenerationError) as ctx_red:
                    self.eligible(replace(self.def_ok, acquisitions=(record,)))
                self.assertEqual(ctx_red.exception.code, "UNAUTHORIZED_REDIRECT")
        final_elsewhere = AcquisitionRecord(
            url, (url, "https://nodejs.org/dist/v24.22.3/other.tar.xz"), amd64.tarball_sha256, "test-collector"
        )
        with self.assertRaises(RecipeGenerationError) as ctx_final:
            self.eligible(replace(self.def_ok, acquisitions=(final_elsewhere,)))
        self.assertEqual(ctx_final.exception.code, "UNAUTHORIZED_REDIRECT")

    def test_missing_architecture_applies_hold_and_refuses(self) -> None:
        for only in ("amd64", "arm64"):
            with self.subTest(only=only):
                res = self.evaluate(replace(self.def_ok, architectures={only: self.def_ok.architectures[only]}))
                self.assertFalse(res.eligibility.eligible)
                self.assertTrue(res.eligibility.refused)
                self.assertTrue(res.eligibility.hold_required)
                self.assertEqual(res.eligibility.status, "HOLD")
                self.assertEqual(res.eligibility.reason_code, "MISSING_ARCHITECTURE_HOLD")
        extra_arch = {**self.def_ok.architectures, "riscv64": self.def_ok.architectures["amd64"]}
        with self.assertRaises(RecipeGenerationError) as ctx_extra:
            self.eligible(replace(self.def_ok, architectures=extra_arch))
        self.assertEqual(ctx_extra.exception.code, "UNSUPPORTED_ARCHITECTURE")

    @requires_gnupg
    def test_invalid_or_missing_signature_is_refused_or_held(self) -> None:
        sig = self.def_ok.signature_evidence
        assert sig.manifest_content is not None and sig.signature_content is not None

        def refused(definition, verifier_code: str) -> None:
            with self.assertRaises(RecipeGenerationError) as ctx:
                self.eligible(definition)
            self.assertEqual(ctx.exception.code, "INVALID_SIGNATURE")
            self.assertTrue(ctx.exception.message.startswith(f"[{verifier_code}]"), ctx.exception.message)

        tampered_sig = sig.signature_content[:-3] + bytes([sig.signature_content[-3] ^ 0x01]) + sig.signature_content[-2:]
        refused(replace(self.def_ok, signature_evidence=replace(sig, signature_content=tampered_sig,
                                                                 signature_sha256=sha256_hex(tampered_sig))),
                "bad-signature")
        # A manifest line that is not one of ours changes: our checksums still match, the signature does not.
        first_line = sig.manifest_content.splitlines(keepends=True)[0]
        tampered_manifest = sig.manifest_content.replace(first_line, b"0" * 64 + first_line[64:], 1)
        self.assertNotEqual(tampered_manifest, sig.manifest_content)
        refused(replace(self.def_ok, signature_evidence=replace(sig, manifest_content=tampered_manifest,
                                                                 manifest_sha256=sha256_hex(tampered_manifest))),
                "bad-signature")
        other_pinned = next(k.fingerprint for k in self.trust_ok.pinned_keys if k.fingerprint != REAL_SIGNER)
        refused(replace(self.def_ok, signature_evidence=replace(sig, signer_fingerprint=other_pinned)),
                "signer-mismatch")
        refused(replace(self.def_ok, signature_evidence=replace(sig, signer_fingerprint="A" * 40)),
                "signer-not-pinned")

        missing_sig = replace(sig, signature_content=None, signature_sha256=None)
        res_hold = self.evaluate(replace(self.def_ok, signature_evidence=missing_sig))
        self.assertFalse(res_hold.eligibility.eligible)
        self.assertTrue(res_hold.eligibility.hold_required)
        self.assertEqual(res_hold.eligibility.status, "HOLD")
        self.assertEqual(res_hold.eligibility.reason_code, "SIGNATURE_UNPROVABLE_HOLD")

    def test_unknown_fields_and_ai_payloads_are_refused(self) -> None:
        raw = _definition_to_raw_dict(self.def_ok)
        with self.assertRaises(RecipeGenerationError) as ctx_top:
            self.eligible({**raw, "unexpected_field": "value"})
        self.assertEqual(ctx_top.exception.code, "UNKNOWN_FIELD")
        for section in ("signature_evidence", "authorized_dependencies", "origin_identity",
                        "coverage_metadata", "gate_policy"):
            with self.subTest(section=section):
                mut = copy.deepcopy(raw)
                mut[section]["unknown_sub_field"] = 123
                with self.assertRaises(RecipeGenerationError) as ctx_sub:
                    self.eligible(mut)
                self.assertEqual(ctx_sub.exception.code, "UNKNOWN_FIELD")
        mut_arch = copy.deepcopy(raw)
        mut_arch["architectures"]["amd64"]["redirect_chain"] = []
        with self.assertRaises(RecipeGenerationError) as ctx_arch:
            self.eligible(mut_arch)
        self.assertEqual(ctx_arch.exception.code, "UNKNOWN_FIELD")
        # Fields the previous candidate accepted and this one no longer does.
        for section, old_field in (("coverage_metadata", "subject_hashes"), ("coverage_metadata", "baseline_fixed_cves"),
                                   ("signature_evidence", "redirect_chain")):
            with self.subTest(old_field=old_field):
                mut_old = copy.deepcopy(raw)
                mut_old[section][old_field] = []
                with self.assertRaises(RecipeGenerationError) as ctx_old:
                    self.eligible(mut_old)
                self.assertEqual(ctx_old.exception.code, "UNKNOWN_FIELD")
        for bad_key in ("ai_generated", "llm_output", "raw_yaml", "raw_shell"):
            with self.subTest(forbidden_key=bad_key):
                with self.assertRaises(RecipeGenerationError) as ctx_ai:
                    self.eligible({**raw, bad_key: "true"})
                self.assertEqual(ctx_ai.exception.code, "UNTRUSTED_AI_INPUT")
        for bad_origin in ("ai", "llm", "chatgpt", "claude", "gemini", "unverified"):
            with self.subTest(evidence_origin=bad_origin):
                with self.assertRaises(RecipeGenerationError) as ctx_orig:
                    self.eligible({**raw, "evidence_origin": bad_origin})
                self.assertEqual(ctx_orig.exception.code, "UNTRUSTED_AI_INPUT")

    def test_unpredicted_dependencies_are_refused(self) -> None:
        deps = self.def_ok.authorized_dependencies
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
                    self.eligible(replace(self.def_ok, authorized_dependencies=bad_deps))
                self.assertEqual(ctx.exception.code, "UNAUTHORIZED_DEPENDENCY")

    @requires_gnupg
    def test_template_change_produces_new_identity_and_unverified_hash_is_refused(self) -> None:
        # Kept from the first candidate; the template now lives in the trust commit (see TrustAuthorityTests
        # and StructuralChangeTests for the full set).
        content = b"# changed without approval\n" + self.files[MELANGE_TEMPLATE]
        repo, commit = self.repos.commit({**self.files, MELANGE_TEMPLATE: content})
        with self.assertRaises(RecipeGenerationError) as ctx:
            load_trust_policy(git_dir=repo, trust_commit=commit)
        self.assertEqual(ctx.exception.code, "TEMPLATE_NOT_APPROVED")
        identity = self.trust_ok.templates.template_identity
        self.assertEqual(self.eligible().release_lock.template_identity, identity)  # type: ignore[union-attr]
        self.assertNotEqual(replace(self.trust_ok.templates, template_version="1.1.0").template_identity, identity)

    @requires_gnupg
    def test_missing_or_divergent_coverage_evaluation_applies_hold(self) -> None:
        cov = self.def_ok.coverage_metadata

        def hold(result, code: str, gate: str) -> None:
            self.assertEqual(result.eligibility.status, "HOLD", result.eligibility.detail)
            self.assertTrue(result.eligibility.hold_required)
            self.assertEqual(result.eligibility.reason_code, code)
            self.assertEqual(result.eligibility.gates[gate], "HOLD")

        # Codex P2-2 counter-proof: a made-up assessment SHA-256 is not the approved assessment.
        hold(self.evaluate(replace(self.def_ok, coverage_metadata=replace(cov, assessment_sha256="0" * 64))),
             "D41_ASSESSMENT_NOT_APPROVED", "D41_EVIDENCE")
        hold(self.evaluate(replace(self.def_ok, coverage_metadata=replace(cov, assessment_sha256=None))),
             "D41_ASSESSMENT_ABSENT", "D41_EVIDENCE")
        hold(self.evaluate(replace(self.def_ok, coverage_metadata=replace(cov, required=False))),
             "COVERAGE_REQUIRED_HOLD", "D41_EVIDENCE")

        # Trust commit without approved assessment; approved assessment bound to another bin/node.
        no_baseline = {k: v for k, v in with_d46(self.files).items() if k != ASSESSMENT}
        trust, definition, root = self.scenario(no_baseline)
        hold(generate_recipe(definition, trust=trust, candidate_root=root), "D41_BASELINE_ABSENT", "D41_EVIDENCE")
        amd64_bin = pins_binaries()["amd64"]
        other_subject = with_d46(self.files)
        other_subject[ASSESSMENT] = other_subject[ASSESSMENT].replace(amd64_bin.encode(), _flip_hex(amd64_bin).encode())
        trust, definition, root = self.scenario(other_subject)
        hold(generate_recipe(definition, trust=trust, candidate_root=root), "D41_SUBJECT_MISMATCH", "D41_EVIDENCE")

        # D46: absent, not approved, bound elsewhere, regression.
        trust, definition, root = self.scenario({k: v for k, v in self.files.items() if k != NON_REGRESSION})
        hold(generate_recipe(definition, trust=trust, candidate_root=root), "D46_EVIDENCE_ABSENT", "D46_NON_REGRESSION")
        hold(self.evaluate(replace(self.def_ok, coverage_metadata=replace(cov, non_regression_sha256="1" * 64))),
             "D46_EVIDENCE_NOT_APPROVED", "D46_NON_REGRESSION")
        for name, content, code in (
            ("other_version", synthetic_d46(upstream_version="24.22.2"), "D46_EVIDENCE_NOT_BOUND"),
            ("other_subject", synthetic_d46(subjects={**pins_binaries(), "arm64": "0" * 64}), "D46_EVIDENCE_NOT_BOUND"),
            ("regression", synthetic_d46(candidate_fixed_cves=[]), "CVE_REGRESSION_D46_HOLD"),
            ("unfixed", synthetic_d46(unfixed_known_cves=["CVE-2026-11111"]), "CVE_REGRESSION_D46_HOLD"),
            ("malformed", b"{\"schema_version\": 1}\n", "D46_EVIDENCE_MALFORMED"),
            ("duplicate_key", b"{\"unit\": \"a\", \"unit\": \"b\"}\n", "D46_EVIDENCE_MALFORMED"),
        ):
            with self.subTest(d46=name):
                trust, definition, root = self.scenario(with_d46(self.files, content))
                hold(generate_recipe(definition, trust=trust, candidate_root=root), code, "D46_NON_REGRESSION")

    def test_gate_bypass_attempts_are_refused(self) -> None:
        for field_name in ("trust_gate_required", "scan_gate_required", "d41_coverage_required",
                           "d46_non_regression_required"):
            with self.subTest(gate=field_name):
                bad_gates = replace(self.def_ok.gate_policy, **{field_name: False})
                with self.assertRaises(RecipeGenerationError) as ctx:
                    self.eligible(replace(self.def_ok, gate_policy=bad_gates))
                self.assertEqual(ctx.exception.code, "GATE_BYPASS_REFUSED")

    def test_malformed_inputs_raise_controlled_error(self) -> None:
        raw = _definition_to_raw_dict(self.def_ok)
        malformed_cases = [
            "not-a-dict",
            123,
            None,
            {},
            {**raw, "upstream_version": 24223},
            {**raw, "upstream_version": "24.22"},
            {**raw, "upstream_version": "22.23.5"},
            {**raw, "epoch": "0"},
            {**raw, "epoch": -1},
            {**raw, "route_active": "false"},
            {**raw, "allowed_official_urls": "https://nodejs.org"},
            {**raw, "acquisitions": "https://nodejs.org"},
        ]
        for idx, payload in enumerate(malformed_cases):
            with self.subTest(case=idx):
                with self.assertRaises(RecipeGenerationError) as ctx:
                    self.eligible(payload)  # type: ignore[arg-type]
                self.assertIn(ctx.exception.code, ("MALFORMED_INPUT", "INVALID_VERSION"))
        # The version that selects the release directory cannot leave the unit's directory.
        # "v24.22.3/../v24.22.3" exists on disk: only the format rule stops it, not a missing PINS.
        for bad_version in ("v24.22.3/../v24.22.3", "v/../../keys", "../v24.22.3", "24.22", "v24.22.3/..",
                            "24.22.3 "):
            with self.subTest(version=bad_version):
                with self.assertRaises(RecipeGenerationError) as ctx_version:
                    resolve_node_release_from_evidence(repo_root=self.ok_repo, trust=self.trust_ok,
                                                       version=bad_version)
                self.assertEqual(ctx_version.exception.code, "MALFORMED_INPUT")
                self.assertIn("is not x.y.z", ctx_version.exception.message)
        self.assertEqual(
            resolve_node_release_from_evidence(repo_root=self.ok_repo, trust=self.trust_ok,
                                               version="24.22.3").upstream_version,
            "24.22.3",
        )

    def test_malformed_urls_are_structured_refusals(self) -> None:
        # Codex P3: urlsplit/port errors become UNAUTHORIZED_URL, in generate_recipe and in the contract.
        amd64 = self.def_ok.architectures["amd64"]
        for bad_url in ("https://nodejs.org:abc/dist/v24.22.3/node-v24.22.3-linux-x64.tar.xz",
                        "https://[::1/dist/v24.22.3/node-v24.22.3-linux-x64.tar.xz",
                        "https://nodejs.org:99999/dist/v24.22.3/node-v24.22.3-linux-x64.tar.xz"):
            with self.subTest(url=bad_url):
                mut = replace(self.def_ok, architectures={**self.def_ok.architectures,
                                                          "amd64": replace(amd64, download_url=bad_url)})
                result = self.evaluate(mut)
                self.assertEqual(result.eligibility.status, "REFUSED")
                self.assertEqual(result.eligibility.reason_code, "UNAUTHORIZED_URL")
                contract = prepare_mechanical_pr_contract(mut, trust=self.trust_ok, candidate_root=self.ok_repo)
                self.assertEqual(contract["eligibility"]["reason_code"], "UNAUTHORIZED_URL")
                self.assertEqual(contract["artifacts"], [])
        bad_package = replace(self.def_ok, origin_identity=replace(self.def_ok.origin_identity,
                                                                   package_url="https://nodejs.org:x/dist/"))
        self.assertEqual(self.evaluate(bad_package).eligibility.reason_code, "UNAUTHORIZED_URL")


class AcquisitionPathTests(TrustFixtureCase):
    """P2-3: the authorized URL is not the observed path; a record is bound to the verified bytes."""

    def records(self) -> tuple[AcquisitionRecord, ...]:
        sig = self.def_ok.signature_evidence
        digests = {
            sig.manifest_url: sha256_hex(sig.manifest_content or b""),
            sig.signature_url: sha256_hex(sig.signature_content or b""),
        }
        for art in self.def_ok.architectures.values():
            digests[art.download_url] = art.tarball_sha256
        return tuple(AcquisitionRecord(url, (url,), sha, "test-collector") for url, sha in sorted(digests.items()))

    @requires_gnupg
    def test_declared_urls_are_not_reported_as_an_observed_path(self) -> None:
        result = self.eligible()
        assert result.provenance_report is not None
        self.assertEqual(result.eligibility.gates["ORIGIN_URLS"], "PASS")
        self.assertEqual(result.eligibility.gates["ACQUISITION_PATH"], "NOT_OBSERVED")
        self.assertFalse(result.eligibility.gates_verified["ACQUISITION_PATH"])
        self.assertEqual(len(result.provenance_report.acquisition), 4)
        self.assertTrue(all(v == {"status": "NOT_OBSERVED"} for v in result.provenance_report.acquisition.values()))

    @requires_gnupg
    def test_recorded_acquisition_is_bound_to_the_verified_bytes(self) -> None:
        records = self.records()
        result = self.eligible(replace(self.def_ok, acquisitions=records))
        assert result.provenance_report is not None
        self.assertEqual(result.eligibility.gates["ACQUISITION_PATH"], "RECORDED_BY_COLLECTOR")
        self.assertFalse(result.eligibility.gates_verified["ACQUISITION_PATH"])
        self.assertTrue(all(v["status"] == "RECORDED_BY_COLLECTOR"
                            for v in result.provenance_report.acquisition.values()))
        partial = self.eligible(replace(self.def_ok, acquisitions=records[:1]))
        self.assertEqual(partial.eligibility.gates["ACQUISITION_PATH"], "NOT_OBSERVED")

        wrong_bytes = replace(records[0], received_sha256=_flip_hex(records[0].received_sha256))
        with self.assertRaises(RecipeGenerationError) as ctx_bytes:
            self.eligible(replace(self.def_ok, acquisitions=(wrong_bytes,)))
        self.assertEqual(ctx_bytes.exception.code, "CHECKSUM_MISMATCH")
        package = self.def_ok.origin_identity.package_url
        with self.assertRaises(RecipeGenerationError) as ctx_pkg:
            self.eligible(replace(self.def_ok, acquisitions=(
                AcquisitionRecord(package, (package,), "0" * 64, "test-collector"),)))
        self.assertEqual(ctx_pkg.exception.code, "UNAUTHORIZED_URL")
        with self.assertRaises(RecipeGenerationError) as ctx_dup:
            self.eligible(replace(self.def_ok, acquisitions=(records[0], records[0])))
        self.assertEqual(ctx_dup.exception.code, "MALFORMED_INPUT")
        not_first = replace(records[0], observed_urls=(records[1].requested_url, records[0].requested_url))
        with self.assertRaises(RecipeGenerationError) as ctx_first:
            self.eligible(replace(self.def_ok, acquisitions=(not_first,)))
        self.assertEqual(ctx_first.exception.code, "MALFORMED_INPUT")


class GnuPGCounterProofTests(TrustFixtureCase):
    """P2-1: the repository's GnuPG verifier, run from the trust commit, against independent fixtures."""

    def signed_by(self, fixture: str, keys: list[str]):
        files = with_keys(with_d46(self.files), [
            (OPENPGP_FIXTURES[k]["fingerprint"], OPENPGP_FIXTURES[k]["armored_public_key"].encode()) for k in keys
        ])
        files = with_signature(files, OPENPGP_FIXTURES[fixture]["fingerprint"], _fixture_sig(fixture))
        trust, definition, root = self.scenario(files)
        return evaluate_release(definition, trust=trust, candidate_root=root)

    def assert_rejected(self, result, verifier_code: str) -> None:
        self.assertEqual(result.eligibility.status, "REFUSED", result.eligibility.detail)
        self.assertEqual(result.eligibility.reason_code, "INVALID_SIGNATURE")
        self.assertTrue(result.eligibility.detail.startswith(f"[{verifier_code}]"), result.eligibility.detail)

    @requires_gnupg
    def test_valid_test_key_and_control_signature_pass(self) -> None:
        for fixture in ("valid", "crafted_control"):
            with self.subTest(fixture=fixture):
                result = self.signed_by(fixture, ["valid"])
                self.assertEqual(result.eligibility.status, "ELIGIBLE", result.eligibility.detail)
                assert result.provenance_report is not None
                self.assertEqual(result.provenance_report.verified_signer, OPENPGP_FIXTURES["valid"]["fingerprint"])

    @requires_gnupg
    def test_expired_key_is_refused(self) -> None:
        # Codex P2-1 counter-proof: GnuPG reports EXPKEYSIG with VALIDSIG; the verifier refuses.
        self.assert_rejected(self.signed_by("expired", ["valid", "expired"]), "signature-not-acceptable")

    @requires_gnupg
    def test_revoked_key_is_refused(self) -> None:
        self.assert_rejected(self.signed_by("revoked", ["valid", "revoked"]), "signature-not-acceptable")

    @requires_gnupg
    def test_unknown_critical_subpacket_and_notation_are_refused(self) -> None:
        for fixture in ("critical_unknown_subpacket", "critical_notation"):
            with self.subTest(fixture=fixture):
                self.assert_rejected(self.signed_by(fixture, ["valid"]), "bad-signature")
                # Mechanism: GnuPG itself names the critical bit as the reason.
                stderr = self.gpg_verify_stderr(fixture)
                self.assertIn("unknown critical bit", stderr)

    @requires_gnupg
    def test_key_outside_the_pinned_set_is_refused(self) -> None:
        # Signed by the valid test key, which the trust commit does not pin.
        self.assert_rejected(self.signed_by("valid", ["expired"]), "signer-not-pinned")

    def gpg_verify_stderr(self, fixture: str) -> str:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "g"
            home.mkdir(mode=0o700)
            env = {"PATH": os.environ.get("PATH", ""), "GNUPGHOME": str(home), "LC_ALL": "C", "HOME": tmp}
            key = Path(tmp) / "k.asc"
            key.write_text(OPENPGP_FIXTURES["valid"]["armored_public_key"])
            sig = Path(tmp) / "s.sig"
            sig.write_bytes(_fixture_sig(fixture))
            subprocess.run(["gpg", "--batch", "--quiet", "--import", str(key)], env=env, capture_output=True,
                           check=True)
            proc = subprocess.run(["gpg", "--batch", "--verify", str(sig), str(NODE24_V24_DIR / "SHASUMS256.txt")],
                                  env=env, capture_output=True, text=True, check=False)
            self.assertNotEqual(proc.returncode, 0)
            return proc.stderr


class MechanicalPrContractAndCliTests(TrustFixtureCase):
    """Tests for the #218 / #179 integration contract and D21 72-hour independence."""

    @requires_gnupg
    def test_contract_payload_for_218_and_d21_independence(self) -> None:
        contract = prepare_mechanical_pr_contract(self.def_ok, trust=self.trust_ok, candidate_root=self.ok_repo)
        self.assertEqual((contract["contract"], contract["schema_version"]), ("factory-recipe-generator-d19-v3", 3))
        # v3: the trust binding is declared, never verified by the generator; the #218 wrapper must bind it.
        self.assertEqual((contract["eligibility"]["gates"]["TRUST_ROOT"], contract["eligibility"]["gates"]["GENERATOR_CODE"]),
                         ("DECLARED", "DECLARED"))
        self.assertFalse(contract["eligibility"]["gates_verified"]["TRUST_ROOT"])
        self.assertFalse(contract["eligibility"]["gates_verified"]["GENERATOR_CODE"])
        self.assertIn("TRUST_BINDING", contract["eligibility"]["downstream_gates_required"])
        self.assertEqual(contract["generator_version"], GENERATOR_VERSION)
        self.assertTrue(contract["d21_window_independent"])
        self.assertTrue(contract["candidate_tree_checked"])
        self.assertEqual(contract["trust_commit"], self.ok_commit)
        self.assertTrue(contract["eligibility"]["eligible"])
        self.assertEqual(contract["eligibility"]["status"], "ELIGIBLE")
        self.assertTrue(contract["pins_verification"]["passed"])
        self.assertEqual(
            [a["path"] for a in contract["artifacts"]],
            ["pipeline/melange/image-base-nodejs-" + "24.yaml", "pipeline/release/nodejs24/v24.22.3/PINS"],
        )
        # Codex P2-2: TRUST, SCAN and the D41 verdict are pending downstream, never verified here.
        eligibility = contract["eligibility"]
        for gate in ("TRUST", "SCAN", "D41_VERDICT", "BINARY_HASHES", "BUILD_FETCH"):
            with self.subTest(gate=gate):
                self.assertFalse(eligibility["gates_verified"][gate])
                self.assertEqual(eligibility["gates"][gate], "REQUIRED_DOWNSTREAM")
                self.assertEqual(contract["provenance_report"]["gates"][gate], "REQUIRED_DOWNSTREAM")
                self.assertIn(gate, eligibility["downstream_gates_required"])
        self.assertIn("PINS of the candidate", contract["provenance_report"]["hash_sources"]["binary_sha256"])
        trust_root = contract["provenance_report"]["trust_root"]
        self.assertEqual(trust_root["trust_commit"], self.ok_commit)
        self.assertEqual(len(trust_root["key_fingerprints"]), 8)
        self.assertEqual(trust_root["verifier"]["path"], VERIFIER)

        active_contract = prepare_mechanical_pr_contract(
            replace(self.def_ok, route_active=True), trust=self.trust_ok, candidate_root=self.ok_repo
        )
        self.assertEqual(
            [a["path"] for a in active_contract["artifacts"]],
            [
                "pipeline/melange/image-base-nodejs-" + "24.yaml",
                "pipeline/release/nodejs24/v24.22.3/PINS",
                "pipeline/frameworks/nodejs24-dev.yaml",
                "pipeline/frameworks/nodejs24.yaml",
            ],
        )
        hold_contract = prepare_mechanical_pr_contract(self.def_real, trust=self.trust_real, candidate_root=ROOT)
        self.assertFalse(hold_contract["eligibility"]["eligible"])
        self.assertEqual(hold_contract["eligibility"]["status"], "HOLD")
        self.assertEqual(hold_contract["eligibility"]["reason_code"], "CVE_REGRESSION_D46_HOLD")
        self.assertEqual(hold_contract["artifacts"], [])
        self.assertIsNone(hold_contract["release_lock"])

    @requires_gnupg
    def test_cli_formats_exit_zero_and_produce_deterministic_output(self) -> None:
        def run(root: Path, repo: Path, commit: str | None, fmt: str) -> subprocess.CompletedProcess[str]:
            args = [sys.executable, "-I", "-B", str(ROOT / "pipeline" / "recipe_generator" / "cli.py"),
                    "--repo-root", str(root), "--trust-git-dir", str(repo), "--unit", "nodejs24", "--format", fmt]
            if commit is not None:
                args += ["--trust-commit", commit]
            return subprocess.run(args, capture_output=True, text=True, timeout=120, check=False)

        for fmt in ("yaml", "contract-json", "lock-json", "provenance-json"):
            with self.subTest(format=fmt):
                proc = run(self.ok_repo, self.ok_repo, self.ok_commit, fmt)
                self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                if fmt == "yaml":
                    self.assertEqual(proc.stdout, NODE24_RECIPE_PATH.read_text(encoding="utf-8"))
                else:
                    parsed = json.loads(proc.stdout)
                    self.assertEqual(parsed["unit"], "nodejs24")
                    self.assertEqual(run(self.ok_repo, self.ok_repo, self.ok_commit, fmt).stdout, proc.stdout)
        held = run(ROOT, self.real_repo, self.real_commit, "yaml")
        self.assertEqual(held.returncode, 1)
        # P3-5: in HOLD no recipe is printed, only the eligibility.
        self.assertEqual(json.loads(held.stdout)["status"], "HOLD")
        self.assertNotIn("package:", held.stdout)
        no_trust = run(ROOT, self.real_repo, None, "contract-json")
        self.assertEqual(no_trust.returncode, 1)
        self.assertEqual(json.loads(no_trust.stdout)["reason_code"], "TRUST_ROOT_REQUIRED")


class CodexRound2Tests(TrustFixtureCase):
    """Findings of REVIEW_RESULT 7123095214 (Codex) on 4299a684, each with the reviewer's counter-proof."""

    def run_cli(self, root: Path, repo: Path, commit: str, *extra: str) -> subprocess.CompletedProcess[str]:
        args = [sys.executable, "-I", "-B", str(ROOT / "pipeline" / "recipe_generator" / "cli.py"),
                "--repo-root", str(root), "--trust-git-dir", str(repo), "--trust-commit", commit,
                "--unit", "nodejs24", "--format", "contract-json", *extra]
        return subprocess.run(args, capture_output=True, text=True, timeout=120, check=False)

    @requires_gnupg
    def test_contract_says_the_trust_binding_is_only_asserted_by_the_caller(self) -> None:
        contract = prepare_mechanical_pr_contract(self.def_ok, trust=self.trust_ok, candidate_root=self.ok_repo)
        self.assertEqual(contract["eligibility"]["status"], "ELIGIBLE")
        self.assertEqual(contract["trust_binding"], "CALLER_ASSERTED")
        self.assertEqual(contract["provenance_report"]["trust_root"]["binding"], "CALLER_ASSERTED")
        held = prepare_mechanical_pr_contract(self.def_real, trust=self.trust_real, candidate_root=ROOT)
        self.assertEqual(held["trust_binding"], "CALLER_ASSERTED")

    @requires_gnupg
    def test_running_code_that_differs_from_the_trust_commit_is_hold(self) -> None:
        # Codex P1-1 counter-proof: a local trust commit with an innocuous comment only in its renderer, and the
        # original module run against it. Before: exit 0, ELIGIBLE, TRUST_ROOT and CANDIDATE_TREE PASS.
        renderer = "pipeline/recipe_generator/renderer.py"
        repo, commit = self.repos.commit(with_d46({**self.files, renderer: self.files[renderer] + b"\n# innocuous\n"}))
        proc = self.run_cli(repo, repo, commit)
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        eligibility = json.loads(proc.stdout)["eligibility"]
        self.assertEqual(eligibility["status"], "HOLD")
        self.assertEqual(eligibility["reason_code"], "GENERATOR_CODE_NOT_FROM_TRUST")
        self.assertEqual(eligibility["gates"]["GENERATOR_CODE"], "HOLD")
        self.assertEqual(eligibility["gates"]["CANDIDATE_TREE"], "PASS")
        self.assertIn(renderer, eligibility["detail"])
        # The same commit without the comment: the code that runs is the code of the trust commit.
        repo_ok, commit_ok = self.repos.commit(with_d46(self.files))
        ok = self.run_cli(repo_ok, repo_ok, commit_ok)
        self.assertEqual(ok.returncode, 0, ok.stdout + ok.stderr)
        self.assertEqual(json.loads(ok.stdout)["eligibility"]["gates"]["GENERATOR_CODE"], "DECLARED")

    @requires_gnupg
    def test_d46_baseline_must_identify_the_wolfi_packages_in_use(self) -> None:
        pkg = synthetic_baseline()["packages"][0]
        one_arch = {**pkg, "apkindex": {"x86_64": pkg["apkindex"]["x86_64"]}}
        bad_checksum = {**pkg, "apkindex": {**pkg["apkindex"], "aarch64": {**pkg["apkindex"]["aarch64"],
                                                                            "checksum": "sha1:abc"}}}
        v1 = json.dumps({"schema_version": 1, "unit": "nodejs24", "upstream_version": "24.22.3",
                         "subjects": pins_binaries(), "baseline": {"package": "", "version": "", "fixed_cves": []},
                         "candidate_fixed_cves": [], "unfixed_known_cves": []}).encode()
        cases = {
            # Codex P2-1 counter-proof: baseline without identity and empty lists. Before: ELIGIBLE, D46 PASS.
            "empty_identity": (synthetic_d46(baseline=synthetic_baseline(
                packages=[{**pkg, "name": "", "version": ""}], fixed_cves=[]), candidate_fixed_cves=[]),
                "D46_BASELINE_UNIDENTIFIED"),
            "schema_1_empty_identity": (v1, "D46_EVIDENCE_MALFORMED"),
            "no_package": (synthetic_d46(baseline=synthetic_baseline(packages=[])), "D46_BASELINE_UNIDENTIFIED"),
            "other_unit_package": (synthetic_d46(baseline=synthetic_baseline(
                packages=[{**pkg, "name": "nodejs-22", "origin": "nodejs-22"}])), "D46_BASELINE_UNIDENTIFIED"),
            "version_without_release": (synthetic_d46(baseline=synthetic_baseline(
                packages=[{**pkg, "version": "24.22.3"}])), "D46_BASELINE_UNIDENTIFIED"),
            "apkindex_one_arch": (synthetic_d46(baseline=synthetic_baseline(packages=[one_arch])),
                                  "D46_BASELINE_UNIDENTIFIED"),
            "apkindex_bad_checksum": (synthetic_d46(baseline=synthetic_baseline(packages=[bad_checksum])),
                                      "D46_BASELINE_UNIDENTIFIED"),
            "package_twice": (synthetic_d46(baseline=synthetic_baseline(packages=[pkg, pkg])),
                              "D46_BASELINE_UNIDENTIFIED"),
            "empty_without_reason": (synthetic_d46(baseline=synthetic_baseline(fixed_cves=[]),
                                                   candidate_fixed_cves=[]), "D46_BASELINE_UNIDENTIFIED"),
            "reason_with_fixes": (synthetic_d46(baseline=synthetic_baseline(empty_reason="none")),
                                  "D46_EVIDENCE_MALFORMED"),
            "other_algorithm": (synthetic_d46(algorithm={"name": "manual", "version": "1"}), "D46_EVIDENCE_MALFORMED"),
            "no_sources_manifest": (synthetic_d46(sources_manifest_sha256="none"), "D46_EVIDENCE_MALFORMED"),
        }
        for name, (content, code) in cases.items():
            with self.subTest(case=name):
                trust, definition, root = self.scenario(with_d46(self.files, content))
                result = generate_recipe(definition, trust=trust, candidate_root=root)
                self.assertEqual(result.eligibility.status, "HOLD", result.eligibility.detail)
                self.assertEqual(result.eligibility.reason_code, code)
                self.assertEqual(result.eligibility.gates["D46_NON_REGRESSION"], "HOLD")
        # A baseline with really no fix is accepted only with an explicit reason.
        explicit = synthetic_d46(baseline=synthetic_baseline(
            fixed_cves=[], empty_reason="secdb lists no fix for these packages at the versions in use"),
            candidate_fixed_cves=[])
        trust, definition, root = self.scenario(with_d46(self.files, explicit))
        self.assertEqual(generate_recipe(definition, trust=trust, candidate_root=root).eligibility.status, "ELIGIBLE")

    def test_requested_directory_and_pins_versions_must_agree(self) -> None:
        # Codex P2-2 counter-proof: v24.22.3 copied whole to v24.22.4. Before: --version 24.22.4 gave exit 0
        # and a contract for 24.22.3.
        files = with_d46(self.files)
        copied = {k.replace("/v24.22.3/", "/v24.22.4/"): v for k, v in files.items() if "/v24.22.3/" in k}
        root = self.repos.tree({**files, **copied})
        for version in ("24.22.4", "v24.22.4", None):
            with self.subTest(version=version):
                with self.assertRaises(RecipeGenerationError) as ctx:
                    resolve_node_release_from_evidence(repo_root=root, trust=self.trust_ok, version=version)
                self.assertEqual(ctx.exception.code, "VERSION_MISMATCH")
                self.assertIn("v24.22.4", ctx.exception.message)
        self.assertEqual(
            resolve_node_release_from_evidence(repo_root=root, trust=self.trust_ok, version="24.22.3").upstream_version,
            "24.22.3",
        )
        proc = self.run_cli(root, self.ok_repo, self.ok_commit, "--version", "24.22.4")
        self.assertEqual(proc.returncode, 1)
        self.assertEqual(json.loads(proc.stdout)["reason_code"], "VERSION_MISMATCH")

    def test_candidate_evidence_behind_a_symbolic_link_is_refused(self) -> None:
        # Codex P2-3 counter-proof: the official manifest moved out of the candidate root and linked back.
        files = with_d46(self.files)
        outside = self.repos.tree({"SHASUMS256.txt": files[f"{RELEASE}/SHASUMS256.txt"]})
        release_files = {k: v for k, v in files.items() if k.startswith(RELEASE + "/")}
        real_release = self.repos.tree(release_files) / RELEASE
        cases = {
            "manifest_outside": ({k: v for k, v in files.items() if k != f"{RELEASE}/SHASUMS256.txt"},
                                 {f"{RELEASE}/SHASUMS256.txt": str(outside / "SHASUMS256.txt")}),
            "pins_inside_link": ({**{k: v for k, v in files.items() if k != f"{RELEASE}/PINS"},
                                  "pipeline/elsewhere/PINS": files[f"{RELEASE}/PINS"]},
                                 {f"{RELEASE}/PINS": "../../../elsewhere/PINS"}),
            "release_dir_link": ({k: v for k, v in files.items() if not k.startswith(RELEASE + "/")},
                                 {RELEASE: str(real_release)}),
            "assessment_link": ({k: v for k, v in files.items() if k != ASSESSMENT},
                                {ASSESSMENT: str(ROOT / ASSESSMENT)}),
        }
        for name, (tree_files, links) in cases.items():
            with self.subTest(case=name):
                root = self.repos.tree(tree_files, links)
                with self.assertRaises(RecipeGenerationError) as ctx:
                    resolve_node_release_from_evidence(repo_root=root, trust=self.trust_ok, version="24.22.3")
                if name == "release_dir_link":  # the automatic selection refuses it too
                    with self.assertRaises(RecipeGenerationError) as ctx_auto:
                        resolve_node_release_from_evidence(repo_root=root, trust=self.trust_ok)
                    self.assertEqual(ctx_auto.exception.code, "CANDIDATE_PATH_REFUSED")
                self.assertEqual(ctx.exception.code, "CANDIDATE_PATH_REFUSED", ctx.exception.message)
        # Trust paths of the candidate tree: a link is a finding, and its target is never read.
        key = f"{KEYS}/{REAL_SIGNER}.asc"
        linked_key = self.repos.tree({k: v for k, v in files.items() if k != key}, {key: str(ROOT / key)})
        findings = compare_candidate_tree(linked_key, self.trust_ok)
        self.assertEqual([(f.path, f.status) for f in findings], [(key, "REFUSED")])
        self.assertIn("not a regular in-tree file", findings[0].detail)
        result = evaluate_release(self.def_ok, trust=self.trust_ok, candidate_root=linked_key)
        self.assertEqual(result.eligibility.reason_code, "TRUST_ANCHOR_CHANGED_BY_CANDIDATE")
        module = "pipeline/recipe_generator/pins_checker.py"
        linked_code = self.repos.tree({k: v for k, v in files.items() if k != module}, {module: str(ROOT / module)})
        findings = compare_candidate_tree(linked_code, self.trust_ok)
        self.assertEqual([(f.path, f.status) for f in findings], [(module, "HOLD")])
        linked_dir = self.repos.tree({k: v for k, v in files.items() if not k.startswith(KEYS + "/")},
                                     {KEYS: str(ROOT / KEYS)})
        findings = compare_candidate_tree(linked_dir, self.trust_ok)
        self.assertEqual([(f.path, f.status) for f in findings][0], (KEYS, "REFUSED"))
        nested = self.repos.tree(files, {f"{KEYS}/extra": str(ROOT / KEYS)})
        findings = compare_candidate_tree(nested, self.trust_ok)
        self.assertEqual([(f.path, f.status) for f in findings], [(f"{KEYS}/extra", "REFUSED")])

    def test_trust_commit_paths_must_be_regular_files(self) -> None:
        # P2-3, trust side: a symbolic link committed in place of a trust file (git mode 120000).
        for rel in (f"{KEYS}/PINNED", VERIFIER, MELANGE_TEMPLATE, "pipeline/recipe_generator/models.py"):
            with self.subTest(path=rel):
                repo, commit = self.repos.commit({k: v for k, v in self.files.items() if k != rel},
                                                 links={rel: "elsewhere"})
                self.assertIn(b"120000", _git(repo, "ls-tree", commit, "--", rel))
                with self.assertRaises(RecipeGenerationError) as ctx:
                    load_trust_policy(git_dir=repo, trust_commit=commit)
                self.assertEqual(ctx.exception.code, "TRUST_ROOT_INCONSISTENT")
                self.assertIn("not a regular file", ctx.exception.message)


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

    @requires_gnupg
    def test_openpgp_malleable_and_subkey_signature_mutations_are_killed(self) -> None:
        """Signature-byte mutations of the real manifest signature, judged by the GnuPG verifier.

        Killed: a bit flip in the signature, a truncated signature and a signature appended twice.
        Not killed, and stated here on purpose: the Ed25519 S+L variant. GnuPG 2.4 accepts it; it signs the
        same manifest bytes with the same key, so the signed content and the signer do not change. The lock
        does not change either; the provenance keeps the SHA-256 of the signature bytes received as a
        receipt, where a substituted signature stays visible.
        """
        repos = TrustRepos()
        try:
            files = with_d46(checkout_files())
            repo, commit = repos.commit(files)
            trust = load_trust_policy(git_dir=repo, trust_commit=commit)
            definition = resolve_node_release_from_evidence(repo_root=repo, trust=trust)
            sig = definition.signature_evidence
            assert sig.signature_content is not None
            real = sig.signature_content
            killed = {
                "bit_flip": real[:-3] + bytes([real[-3] ^ 0x01]) + real[-2:],
                "truncated": real[:-1],
                "doubled": real + real,
            }
            for name, bad in killed.items():
                with self.subTest(mutation=name):
                    result = evaluate_release(
                        replace(definition, signature_evidence=replace(sig, signature_content=bad,
                                                                       signature_sha256=sha256_hex(bad))),
                        trust=trust, candidate_root=repo,
                    )
                    self.assertEqual(result.eligibility.reason_code, "INVALID_SIGNATURE", result.eligibility.detail)
            malleated = _malleate_ed25519(real)
            self.assertNotEqual(malleated, real)
            accepted = evaluate_release(
                replace(definition, signature_evidence=replace(sig, signature_content=malleated,
                                                               signature_sha256=sha256_hex(malleated))),
                trust=trust, candidate_root=repo,
            )
            self.assertEqual(accepted.eligibility.status, "ELIGIBLE", accepted.eligibility.detail)
            original = evaluate_release(definition, trust=trust, candidate_root=repo)
            assert accepted.release_lock is not None and original.release_lock is not None
            self.assertEqual(accepted.release_lock.signer_fingerprint, original.release_lock.signer_fingerprint)
            self.assertEqual(accepted.release_lock.manifest_sha256, original.release_lock.manifest_sha256)
            # P3 of 7123095214: the signature hash is a receipt in the provenance, not part of the lock.
            self.assertEqual(accepted.release_lock.lock_sha256, original.release_lock.lock_sha256)
            assert accepted.provenance_report is not None and original.provenance_report is not None
            self.assertNotEqual(accepted.provenance_report.signature_receipt_sha256,
                                original.provenance_report.signature_receipt_sha256)
            self.assertEqual(accepted.yaml_sha256, original.yaml_sha256)
        finally:
            repos.close()


def _malleate_ed25519(packet: bytes) -> bytes:
    """The S+L variant of a one-packet EdDSA (legacy) detached signature: same R, S replaced by S + L."""
    tag = packet[0]
    if tag & 0x40:
        length, start = packet[1], 2
    else:
        width = 1 << (tag & 3)
        length, start = int.from_bytes(packet[1:1 + width], "big"), 1 + width
    body = packet[start:start + length]
    offset = 6 + struct.unpack(">H", body[4:6])[0]
    offset += 2 + struct.unpack(">H", body[offset:offset + 2])[0] + 2
    head = body[:offset]
    r_bits = struct.unpack(">H", body[offset:offset + 2])[0]
    r_end = offset + 2 + (r_bits + 7) // 8
    s_bits = struct.unpack(">H", body[r_end:r_end + 2])[0]
    s_native = body[r_end + 2:r_end + 2 + (s_bits + 7) // 8].rjust(32, b"\0")
    new_native = (int.from_bytes(s_native, "little") + ED25519_L).to_bytes(32, "little")
    new_int = int.from_bytes(new_native, "big")
    new_mpi = struct.pack(">H", new_int.bit_length()) + new_int.to_bytes((new_int.bit_length() + 7) // 8, "big")
    new_body = body[:r_end] + new_mpi
    assert body[:offset] == head and len(new_body) < 192
    return bytes([0xC2, len(new_body)]) + new_body


class P3SingleRoundTests(TrustFixtureCase):
    """The single P3 round of #257 (receipt 7151682593, INICIO 7156473908) and the D41 binding by hash."""

    RELEASE = "pipeline/release/nodejs24"

    @requires_gnupg
    def test_v3_contract_lock_and_provenance(self) -> None:
        result = self.eligible()
        self.assertEqual((result.release_lock.schema_version, result.provenance_report.schema_version), (3, 3))
        self.assertEqual(result.eligibility.gates["TRUST_ROOT"], "DECLARED")
        self.assertNotIn("TRUST_ROOT", [k for k, v in result.eligibility.gates_verified.items() if v])
        self.assertIn("TRUST_BINDING", result.eligibility.downstream_gates_required)

    @requires_gnupg
    def test_d46_schema_version_must_be_the_integer_2(self) -> None:
        for value in (2.0, True, "2"):
            with self.subTest(schema_version=value):
                trust, definition, root = self.scenario(with_d46(self.files, synthetic_d46(schema_version=value)))
                result = generate_recipe(definition, trust=trust, candidate_root=root)
                self.assertEqual(result.eligibility.reason_code, "D46_EVIDENCE_MALFORMED")

    @requires_gnupg
    def test_epoch_must_be_a_bounded_integer(self) -> None:
        for epoch in (-1, 100, True):
            with self.subTest(epoch=epoch), self.assertRaises(RecipeGenerationError) as ctx:
                self.eligible(replace(self.def_ok, epoch=epoch))
            self.assertEqual(ctx.exception.code, "MALFORMED_INPUT")
        self.assertEqual(self.eligible(replace(self.def_ok, epoch=99)).eligibility.status, "ELIGIBLE")

    @requires_gnupg
    def test_a_signature_created_in_the_future_is_refused(self) -> None:
        from pipeline.recipe_generator import crypto
        with mock.patch.object(crypto.time, "time", return_value=0):
            with self.assertRaises(RecipeGenerationError) as ctx:
                self.eligible()
        self.assertEqual(ctx.exception.code, "INVALID_SIGNATURE")
        self.assertIn("[signature-in-future]", str(ctx.exception))
        with mock.patch.object(crypto, "signature_creation_times", return_value=None):
            with self.assertRaises(RecipeGenerationError) as ctx:
                self.eligible()
        self.assertIn("[signature-time]", str(ctx.exception))

    @requires_gnupg
    def test_gnupg_tools_that_do_not_start_are_hold_not_a_rejected_signature(self) -> None:
        from pipeline.recipe_generator import crypto
        with tempfile.TemporaryDirectory() as name:
            for tool in ("gpg", "gpgv"):
                fake = Path(name) / tool
                fake.write_text("#!/bin/sh\necho 'error while loading shared libraries' >&2\nexit 127\n")
                fake.chmod(0o755)
            self.assertEqual(crypto.unstartable_verifier_tools({"PATH": name}), ["gpg", "gpgv"])
        with mock.patch.object(crypto, "unstartable_verifier_tools", return_value=["gpgv"]):
            result = self.evaluate()
        self.assertEqual((result.eligibility.status, result.eligibility.reason_code),
                         ("HOLD", "SIGNATURE_VERIFIER_UNAVAILABLE"))

    @requires_gnupg
    def test_release_helpers_changed_by_the_candidate_are_a_structural_change(self) -> None:
        files = with_d46(self.files)
        cases = {
            "derive_changed": {**files, f"{self.RELEASE}/derive-binary-hash.sh": files[f"{self.RELEASE}/derive-binary-hash.sh"] + b"\n"},
            "pins_checker_changed": {**files, f"{self.RELEASE}/check-recipe-pins.sh": b"#!/bin/sh\nexit 0\n"},
            "readme_changed": {**files, f"{self.RELEASE}/README.md": files[f"{self.RELEASE}/README.md"] + b"x"},
            "helper_added": {**files, f"{self.RELEASE}/extra.sh": b"#!/bin/sh\n"},
            "helper_removed": {k: v for k, v in files.items() if k != f"{self.RELEASE}/check-recipe-pins.sh"},
        }
        for name, tree_files in cases.items():
            with self.subTest(case=name):
                candidate = self.repos.tree(tree_files)
                findings = compare_candidate_tree(candidate, self.trust_ok)
                self.assertTrue(findings and all(f.code == "STRUCTURAL_CHANGE_REVIEW_REQUIRED" and f.status == "HOLD"
                                                 for f in findings), findings)
                result = self.evaluate(candidate_root=candidate)
                self.assertEqual((result.eligibility.status, result.eligibility.reason_code),
                                 ("HOLD", "STRUCTURAL_CHANGE_REVIEW_REQUIRED"))
        self.assertIn(f"{self.RELEASE}/check-recipe-pins.sh", dict(self.trust_ok.release_files))
        self.assertNotIn(VERIFIER, dict(self.trust_ok.release_files))  # an anchor of its own

    def test_the_verifier_as_a_link_or_a_fifo_is_refused(self) -> None:
        files = with_d46(self.files)
        linked = self.repos.tree({k: v for k, v in files.items() if k != VERIFIER}, {VERIFIER: str(ROOT / VERIFIER)})
        fifo = self.repos.tree({k: v for k, v in files.items() if k != VERIFIER})
        os.mkfifo(fifo / VERIFIER)
        for name, candidate in (("link", linked), ("fifo", fifo)):
            with self.subTest(case=name):
                findings = compare_candidate_tree(candidate, self.trust_ok)
                self.assertEqual([(f.path, f.code, f.status) for f in findings],
                                 [(VERIFIER, "TRUST_ANCHOR_CHANGED_BY_CANDIDATE", "REFUSED")])

    def test_running_bytecode_must_be_the_compiled_trusted_source(self) -> None:
        import importlib.util as iu
        import py_compile
        from pipeline.recipe_generator import renderer
        with tempfile.TemporaryDirectory() as name:
            pkg = Path(name)
            (pkg / "mod.py").write_text("VALUE = 1\n")
            cache = Path(iu.cache_from_source(str(pkg / "mod.py")))
            py_compile.compile(str(pkg / "mod.py"), cfile=str(cache), doraise=True)
            self.assertEqual(renderer._bytecode_divergence(pkg), [])
            (pkg / "evil.py").write_text("VALUE = 2\n")  # a forged .pyc: other code under the name of mod
            py_compile.compile(str(pkg / "evil.py"), cfile=str(cache), doraise=True,
                               invalidation_mode=py_compile.PycInvalidationMode.UNCHECKED_HASH)
            (pkg / "evil.py").unlink()
            self.assertEqual(renderer._bytecode_divergence(pkg), [f"pipeline/recipe_generator/__pycache__/{cache.name}"])
            py_compile.compile(str(pkg / "mod.py"), cfile=str(cache), doraise=True)
            (cache.parent / "notes.txt").write_text("x")
            (cache.parent / "mod.cpython-11.pyc").write_bytes(b"other interpreter")  # never loaded here: skipped
            self.assertEqual(renderer._bytecode_divergence(pkg), ["pipeline/recipe_generator/__pycache__/notes.txt"])

    def test_an_extra_python_file_in_the_running_package_diverges(self) -> None:
        from pipeline.recipe_generator import renderer
        package = Path(renderer.__file__).resolve().parent
        with tempfile.TemporaryDirectory() as name:
            copy_dir = Path(name) / "recipe_generator"
            shutil.copytree(package, copy_dir, ignore=shutil.ignore_patterns("__pycache__"))
            (copy_dir / "extra.py").write_text("")
            (copy_dir / "__pycache__").mkdir()
            (copy_dir / "__pycache__" / "notes.txt").write_text("x")
            with mock.patch.object(renderer, "__file__", str(copy_dir / "renderer.py")):
                self.assertEqual(renderer._running_code_divergence(self.trust_ok),
                                 ["pipeline/recipe_generator/__pycache__/notes.txt", "pipeline/recipe_generator/extra.py"])

    @requires_gnupg
    def test_d41_binds_the_subject_by_the_exact_hash_of_the_candidate_bin_node(self) -> None:
        doc = json.loads(self.files[ASSESSMENT])
        other = copy.deepcopy(doc["subjects"][0])
        other.update(node_sha256="0" * 64, version="24.22.2")

        def scenario_with(subjects):
            changed = {**doc, "subjects": subjects}
            return self.scenario(with_d46({**self.files, ASSESSMENT: (json.dumps(changed, indent=2) + "\n").encode()}))

        trust, definition, root = scenario_with(doc["subjects"] + [other])  # a subject of another version: fine
        self.assertEqual(generate_recipe(definition, trust=trust, candidate_root=root).eligibility.gates["D41_EVIDENCE"],
                         "PASS")
        stated = [dict(s, version="24.22.3") for s in doc["subjects"]]
        trust, definition, root = scenario_with(stated)
        self.assertEqual(generate_recipe(definition, trust=trust, candidate_root=root).eligibility.gates["D41_EVIDENCE"],
                         "PASS")
        for name, subjects in (("wrong_version", [dict(s, version="24.22.2") for s in doc["subjects"]]),
                               ("twice", doc["subjects"] + [copy.deepcopy(doc["subjects"][0])]),
                               ("only_other", [other, doc["subjects"][1]])):
            with self.subTest(case=name):
                trust, definition, root = scenario_with(subjects)
                result = generate_recipe(definition, trust=trust, candidate_root=root)
                self.assertEqual(result.eligibility.reason_code, "D41_SUBJECT_MISMATCH")


# The exact gate set of the v3 contract of an ELIGIBLE release (documented in §5.1 of
# docs/engineering/gerador-deterministico-receitas.md); written out, never derived from the constants.
V3_GATES_ELIGIBLE = {
    "TRUST_ROOT": "DECLARED", "GENERATOR_CODE": "DECLARED", "CANDIDATE_TREE": "PASS", "ORIGIN_URLS": "PASS",
    "ARCHITECTURES": "PASS", "DEPENDENCIES": "PASS", "SIGNATURE": "PASS", "CHECKSUMS": "PASS", "TEMPLATES": "PASS",
    "PINS_CHECK": "PASS", "D41_EVIDENCE": "PASS", "D46_NON_REGRESSION": "PASS",
    "ACQUISITION_PATH": "NOT_OBSERVED",
    "BINARY_HASHES": "REQUIRED_DOWNSTREAM", "BUILD_FETCH": "REQUIRED_DOWNSTREAM", "D41_VERDICT": "REQUIRED_DOWNSTREAM",
    "SCAN": "REQUIRED_DOWNSTREAM", "TRUST": "REQUIRED_DOWNSTREAM", "TRUST_BINDING": "REQUIRED_DOWNSTREAM",
}


class P3SingleReservationTests(TrustFixtureCase):
    """PR B of the single P3 reservation of #255 (7178406469): the P3 of #291 on the generator."""

    RELEASE = "pipeline/release/nodejs24"

    @requires_gnupg
    def test_the_v3_contract_carries_exactly_the_documented_gates(self) -> None:
        contract = prepare_mechanical_pr_contract(self.def_ok, trust=self.trust_ok, candidate_root=self.ok_repo)
        eligibility = contract["eligibility"]
        self.assertEqual(eligibility["gates"], V3_GATES_ELIGIBLE)
        self.assertEqual(eligibility["gates_verified"], {k: v == "PASS" for k, v in V3_GATES_ELIGIBLE.items()})
        self.assertEqual(eligibility["downstream_gates_required"],
                         sorted(k for k, v in V3_GATES_ELIGIBLE.items() if v == "REQUIRED_DOWNSTREAM"))
        # A HOLD keeps the same names: only the states change.
        held = prepare_mechanical_pr_contract(self.def_real, trust=self.trust_real, candidate_root=ROOT)
        self.assertEqual(set(held["eligibility"]["gates"]), set(V3_GATES_ELIGIBLE))

    @requires_gnupg
    def test_in_hold_no_format_prints_a_recipe_a_lock_or_a_provenance_report(self) -> None:
        result = self.evaluate(self.def_real, trust=self.trust_real, candidate_root=ROOT)
        self.assertEqual(result.eligibility.status, "HOLD")
        self.assertIsNotNone(result.release_lock)  # the HOLD comes after the lock was computed
        for fmt in ("yaml", "lock-json", "provenance-json"):
            with self.subTest(format=fmt):
                proc = subprocess.run(
                    [sys.executable, "-I", "-B", str(ROOT / "pipeline" / "recipe_generator" / "cli.py"),
                     "--repo-root", str(ROOT), "--trust-git-dir", str(self.real_repo), "--trust-commit",
                     self.real_commit, "--unit", "nodejs24", "--format", fmt],
                    capture_output=True, text=True, timeout=120, check=False)
                self.assertEqual(proc.returncode, 1, proc.stderr)
                self.assertEqual(json.loads(proc.stdout), result.eligibility.to_dict())
                for marker in ("lock_sha256", "provenance_sha256", "package:"):
                    self.assertNotIn(marker, proc.stdout)

    def test_the_execute_bit_of_the_release_scripts_is_compared(self) -> None:
        modes = dict(self.trust_ok.release_modes)
        self.assertEqual({p: modes[p] for p in (f"{self.RELEASE}/derive-binary-hash.sh", f"{self.RELEASE}/check-recipe-pins.sh",
                                                 f"{self.RELEASE}/README.md", VERIFIER)},
                         {f"{self.RELEASE}/derive-binary-hash.sh": True, f"{self.RELEASE}/check-recipe-pins.sh": True,
                          f"{self.RELEASE}/README.md": False, VERIFIER: True})
        files = with_d46(self.files)
        self.assertEqual(compare_candidate_tree(self.repos.tree(files), self.trust_ok), [])
        cases = {
            "helper loses x": (f"{self.RELEASE}/derive-binary-hash.sh", 0o644, "STRUCTURAL_CHANGE_REVIEW_REQUIRED", "HOLD"),
            "readme gains x": (f"{self.RELEASE}/README.md", 0o755, "STRUCTURAL_CHANGE_REVIEW_REQUIRED", "HOLD"),
            "verifier loses x": (VERIFIER, 0o644, "TRUST_ANCHOR_CHANGED_BY_CANDIDATE", "REFUSED"),
        }
        for name, (path, mode, code, status) in cases.items():
            with self.subTest(case=name):
                candidate = self.repos.tree(files)
                (candidate / path).chmod(mode)
                findings = compare_candidate_tree(candidate, self.trust_ok)
                self.assertEqual([(f.path, f.code, f.status, f.detail) for f in findings],
                                 [(path, code, status, "execute bit changed by the candidate")])
        # Another permission bit than the owner's execute bit is no change of what git records.
        candidate = self.repos.tree(files)
        (candidate / f"{self.RELEASE}/README.md").chmod(0o600)
        self.assertEqual(compare_candidate_tree(candidate, self.trust_ok), [])

    def test_extension_modules_and_sourceless_bytecode_in_the_running_package_diverge(self) -> None:
        import importlib.machinery as machinery
        from pipeline.recipe_generator import renderer
        package = Path(renderer.__file__).resolve().parent
        with tempfile.TemporaryDirectory() as name:
            copy_dir = Path(name) / "recipe_generator"
            shutil.copytree(package, copy_dir, ignore=shutil.ignore_patterns("__pycache__"))
            with mock.patch.object(renderer, "__file__", str(copy_dir / "renderer.py")):
                self.assertEqual(renderer._running_code_divergence(self.trust_ok), [])
                extension = "models" + machinery.EXTENSION_SUFFIXES[0]  # would be imported before models.py
                (copy_dir / extension).write_bytes(b"\x7fELF")
                (copy_dir / "zz.abi3.so").write_bytes(b"\x7fELF")
                (copy_dir / "helper.pyc").write_bytes(b"sourceless bytecode")
                (copy_dir / "templates" / "notes.txt").write_text("not loadable: not compared")
                self.assertEqual(renderer._running_code_divergence(self.trust_ok), sorted(
                    f"pipeline/recipe_generator/{n}" for n in (extension, "zz.abi3.so", "helper.pyc")))


class ProducerInterfaceTests(TrustFixtureCase):
    """The generator's side of the Node producer of #255 (reservation 7270287992): the PINS comment, the CLI
    --acquisitions and the verifier's --latest mode."""

    def records(self) -> list[dict]:
        sig = self.def_ok.signature_evidence
        digests = {sig.manifest_url: sha256_hex(sig.manifest_content or b""),
                   sig.signature_url: sha256_hex(sig.signature_content or b"")}
        for art in self.def_ok.architectures.values():
            digests[art.download_url] = art.tarball_sha256
        return [{"requested_url": url, "observed_urls": [url], "received_sha256": sha,
                 "collector": "tools/wolfi_monitor/fetch.Collector test"} for url, sha in sorted(digests.items())]

    def run_cli(self, *extra: str) -> subprocess.CompletedProcess[str]:
        args = [sys.executable, "-I", "-B", str(ROOT / "pipeline" / "recipe_generator" / "cli.py"),
                "--repo-root", str(self.ok_repo), "--trust-git-dir", str(self.ok_repo), "--trust-commit", self.ok_commit,
                "--unit", "nodejs24", "--format", "contract-json", *extra]
        return subprocess.run(args, capture_output=True, text=True, timeout=120, check=False)

    def test_the_pins_comment_claims_no_release_date_and_no_label(self) -> None:
        from pipeline.recipe_generator.pins_checker import format_pins_text
        text = format_pins_text(version="24.99.1", signer="A" * 40, x64_tarball_sha256="1" * 64,
                                arm64_tarball_sha256="2" * 64, x86_64_binary_sha256="3" * 64,
                                aarch64_binary_sha256="4" * 64, unit="nodejs24")
        comments = [line for line in text.splitlines() if line.startswith("#")]
        self.assertEqual(comments[:2], ["# Node.js v24.99.1: the official Linux binaries of the alternative route of nodejs24.",
                                        "# Source: https://nodejs.org/dist/v24.99.1/"])
        for claim in ("2026-11-10", "security release", "index.json"):
            self.assertNotIn(claim, text)  # no input of the generator carries a date or a security label
        self.assertEqual([line for line in text.splitlines() if not line.startswith("#")], [
            "version 24.99.1", f"signer {'A' * 40}", f"tarball node-v24.99.1-linux-x64.tar.xz {'1' * 64}",
            f"tarball node-v24.99.1-linux-arm64.tar.xz {'2' * 64}", f"binary x86_64 {'3' * 64}",
            f"binary aarch64 {'4' * 64}"])

    @requires_gnupg
    def test_the_cli_reads_the_producer_acquisitions(self) -> None:
        records = self.records()
        self.assertEqual(len(records), 4)  # manifest, signature and the two tarballs; the index is never one
        with tempfile.TemporaryDirectory() as name:
            full, partial, malformed, extra = (Path(name) / n for n in ("full.json", "partial.json", "bad.json", "extra.json"))
            full.write_text(json.dumps(records))
            partial.write_text(json.dumps(records[:3]))
            malformed.write_text(json.dumps({"records": records}))
            extra.write_text(json.dumps([{**records[0], "verified": True}]))
            gates = lambda proc: json.loads(proc.stdout)["eligibility"]["gates"]["ACQUISITION_PATH"]  # noqa: E731
            self.assertEqual(gates(self.run_cli()), "NOT_OBSERVED")  # without the option, nothing changes
            recorded = json.loads(self.run_cli("--acquisitions", str(full)).stdout)["eligibility"]
            self.assertEqual((recorded["gates"]["ACQUISITION_PATH"], recorded["gates_verified"]["ACQUISITION_PATH"]),
                             ("RECORDED_BY_COLLECTOR", False))
            self.assertEqual(gates(self.run_cli("--acquisitions", str(partial))), "NOT_OBSERVED")
            for bad, code in ((malformed, "MALFORMED_INPUT"), (extra, "UNKNOWN_FIELD"),
                              (Path(name) / "absent.json", "MALFORMED_INPUT")):
                with self.subTest(file=bad.name):
                    proc = self.run_cli("--acquisitions", str(bad))
                    self.assertEqual((proc.returncode, json.loads(proc.stdout)["reason_code"]), (1, code))

    @requires_gnupg
    def test_the_latest_mode_discovers_the_pinned_signer_before_any_pins(self) -> None:
        from pipeline.recipe_generator.crypto import verify_manifest_signature
        sig = self.def_ok.signature_evidence
        found = verify_manifest_signature(trust=self.trust_ok, pins_text=None, manifest_bytes=sig.manifest_content,
                                          signature_bytes=sig.signature_content, latest=True)
        self.assertEqual(found.signer, sig.signer_fingerprint)
        with self.assertRaises(RecipeGenerationError) as ctx:
            verify_manifest_signature(trust=self.trust_ok, pins_text=None, manifest_bytes=sig.manifest_content + b"x",
                                      signature_bytes=sig.signature_content, latest=True)
        self.assertIn("[bad-signature]", ctx.exception.message)
        for pins_text, latest in ((None, False), ("version 1.2.3\n", True)):
            with self.subTest(pins=pins_text is not None, latest=latest), self.assertRaises(ValueError):
                verify_manifest_signature(trust=self.trust_ok, pins_text=pins_text, manifest_bytes=sig.manifest_content,
                                          signature_bytes=sig.signature_content, latest=latest)

if __name__ == "__main__":
    unittest.main()
