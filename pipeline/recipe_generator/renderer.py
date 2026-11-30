"""Deterministic Melange and Apko recipe generator and security gate evaluator.

Inputs: a candidate ``CanonicalReleaseDefinition`` (release data and evidence, never trust) and a
``TrustPolicy`` loaded from a trust commit (``resolver.load_trust_policy``). Enforces:
- trust only from the trust policy, checked again here against its own registry: pinned key set, key
  files, signature verifier and templates; a definition that brings trust material is refused;
- candidate-tree comparison: a candidate that changes keys or verifier is refused, one that changes
  templates, policy or generator code needs its own review (HOLD), never a mechanical update;
- deterministic rendering: identical inputs and generator version produce identical output bytes;
- fail-closed rejection of unknown fields, AI-generated or unverified inputs and YAML/shell injection;
- HTTPS origin validation of the declared URLs against the trusted policy, separate from the acquisition
  path, which is only reported as recorded by a collector or not observed;
- mandatory dual-architecture evidence (amd64/x86_64 and arm64/aarch64), HOLD if either is absent;
- the detached OpenPGP signature verified by the unit's GnuPG verifier taken from the trust commit;
- tarball checksums against the verified signed manifest;
- D41 evidence: the coverage assessment must be the approved one (bytes of the trust commit) and bound to
  the bin/node hashes of the release; D46: approved non-regression evidence bound to the same release;
  absent, unapproved or divergent evidence is HOLD;
- TRUST, SCAN, the D41 verdict, the bin/node hashes and the build fetch are reported as required
  downstream, never as verified here.
"""
from __future__ import annotations

import importlib.machinery
import importlib.util
import json
import marshal
from pathlib import Path
import re
import sys
from typing import Any
from urllib.parse import urlsplit

from .crypto import SignatureVerification, verify_manifest_signature
from .models import (
    DOWNSTREAM_GATES,
    ELIGIBILITY_GATES,
    GATE_DOWNSTREAM,
    GATE_HOLD,
    GATE_NOT_OBSERVED,
    DECLARED_GATES,
    GATE_DECLARED,
    GATE_PASS,
    GATE_RECORDED,
    GENERATOR_VERSION,
    CanonicalReleaseDefinition,
    EligibilityResult,
    GenerationResult,
    ProvenanceReport,
    RecipeGenerationError,
    ReleaseLock,
    TrustPolicy,
    canonical_json_bytes,
    sha256_hex,
)
from .pins_checker import format_pins_text, verify_recipe_pins
from .resolver import PACKAGE_REPO_DIR, compare_candidate_tree, parse_pinned_file

_SEMVER_RE = re.compile(r"\A(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\Z")
_SHA256_RE = re.compile(r"\A[0-9a-f]{64}\Z")
_COMMIT_RE = re.compile(r"\A[0-9a-f]{40}\Z")
_CVE_RE = re.compile(r"\ACVE-[0-9]{4}-[0-9]{4,}\Z")
_PLACEHOLDER_RE = re.compile(r"\{\{([a-z0-9_]+)\}\}")
# Placeholders that only name the unit in comments and descriptions: an approved template may leave them out
# (the Node 22 recipe names neither its unit nor Wolfi's package). Every placeholder that carries a version, a
# hash, a URL, a dependency, a repository or a key stays mandatory.
_DESCRIPTIVE_PLACEHOLDERS = frozenset({"unit", "major", "wolfi_package"})
# Declared bound of the package epoch (P3-4): the recipes use 0; a rebuild of the same version adds one.
MAX_EPOCH = 99
_FORBIDDEN_SHELL_CHARS_RE = re.compile(r"[;&|`$\n\r\x00]")


def _validate_https_url(
    url: str,
    *,
    allowed_hosts: tuple[str, ...],
    expected_exact: str | None = None,
    context: str,
) -> None:
    if not isinstance(url, str) or not url or _FORBIDDEN_SHELL_CHARS_RE.search(url):
        raise RecipeGenerationError(
            "UNAUTHORIZED_URL",
            f"{context}: malformed or unsafe URL '{url}'",
        )
    try:
        parsed = urlsplit(url)
        port = parsed.port
        hostname = parsed.hostname
    except ValueError as exc:
        raise RecipeGenerationError(
            "UNAUTHORIZED_URL",
            f"{context}: URL '{url}' cannot be parsed ({exc})",
        ) from exc
    if parsed.scheme != "https":
        raise RecipeGenerationError(
            "UNAUTHORIZED_URL",
            f"{context}: URL '{url}' must use https scheme",
        )
    if parsed.username or parsed.password or port is not None or "@" in parsed.netloc:
        raise RecipeGenerationError(
            "UNAUTHORIZED_URL",
            f"{context}: URL '{url}' must not contain credentials or explicit port",
        )
    if parsed.query or parsed.fragment or "?" in url or "#" in url:
        raise RecipeGenerationError(
            "UNAUTHORIZED_URL",
            f"{context}: URL '{url}' must not contain query string or fragment",
        )
    if not hostname:
        raise RecipeGenerationError(
            "UNAUTHORIZED_URL",
            f"{context}: URL '{url}' has invalid host authority",
        )
    if hostname not in allowed_hosts or parsed.netloc != hostname:
        raise RecipeGenerationError(
            "UNAUTHORIZED_URL",
            f"{context}: host '{parsed.netloc}' is not in authorized hosts {list(allowed_hosts)}",
        )
    lower_path = parsed.path.lower()
    if ".." in lower_path or "%2e" in lower_path or "//" in parsed.path:
        raise RecipeGenerationError(
            "UNAUTHORIZED_URL",
            f"{context}: URL '{url}' contains forbidden path traversal or double slash",
        )
    if expected_exact is not None and url != expected_exact:
        raise RecipeGenerationError(
            "UNAUTHORIZED_URL",
            f"{context}: URL '{url}' does not match authorized canonical URL '{expected_exact}'",
        )


def _validate_hop(hop: str, *, allowed_hosts: tuple[str, ...], path_prefix: str, context: str) -> None:
    try:
        _validate_https_url(hop, allowed_hosts=allowed_hosts, expected_exact=None, context=context)
    except RecipeGenerationError as exc:
        raise RecipeGenerationError(
            "UNAUTHORIZED_REDIRECT",
            f"{context}: hop '{hop}' points to an unauthorized destination ({exc.message})",
        ) from exc
    if not urlsplit(hop).path.startswith(path_prefix):
        raise RecipeGenerationError(
            "UNAUTHORIZED_REDIRECT",
            f"{context}: hop '{hop}' leaves the authorized {path_prefix} prefix",
        )


def check_observed_path(
    requested_url: str,
    observed_urls,
    *,
    allowed_hosts: tuple[str, ...],
    path_prefix: str,
    context: str,
) -> None:
    """The acquisition path rule (step 10), shared with the release producer of #255 so that the producer never
    records a path this step refuses: the observed URLs start with the requested one, every hop is an
    authorized https URL under ``path_prefix`` (no query, fragment, port or credentials), and the last hop is
    the requested, canonical URL."""
    if not observed_urls or observed_urls[0] != requested_url:
        raise RecipeGenerationError(
            "MALFORMED_INPUT",
            f"{context}: observed_urls must start with the requested URL",
        )
    for hop_idx, hop in enumerate(observed_urls):
        _validate_hop(hop, allowed_hosts=allowed_hosts, path_prefix=path_prefix,
                      context=f"{context}.observed_urls[{hop_idx}]")
    if observed_urls[-1] != requested_url:
        raise RecipeGenerationError(
            "UNAUTHORIZED_REDIRECT",
            f"{context}: final hop '{observed_urls[-1]}' differs from canonical URL "
            f"'{requested_url}'",
        )


def check_release_version(version, *, unit: str, major: str) -> str:
    """A canonical x.y.z of the unit's major line (step 3), shared with the release producer of #255, which
    applies it before building any URL."""
    if not isinstance(version, str) or not _SEMVER_RE.fullmatch(version):
        raise RecipeGenerationError(
            "INVALID_VERSION",
            f"upstream_version '{version}' is not a canonical x.y.z semantic version",
        )
    if not version.startswith(f"{major}."):
        raise RecipeGenerationError(
            "INVALID_VERSION",
            f"upstream_version '{version}' does not belong to unit '{unit}' (major {major})",
        )
    return version


def _parse_manifest_checksums(manifest_bytes: bytes) -> dict[str, str]:
    try:
        text = manifest_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise RecipeGenerationError(
            "MALFORMED_INPUT",
            "manifest_content is not valid UTF-8",
        ) from exc

    entries: dict[str, str] = {}
    for line in text.splitlines():
        if not line.strip():
            continue
        parts = line.split()
        if len(parts) != 2:
            raise RecipeGenerationError(
                "MALFORMED_INPUT",
                f"malformed line in SHASUMS256.txt: '{line}'",
            )
        sha, filename = parts
        if not _SHA256_RE.fullmatch(sha):
            raise RecipeGenerationError(
                "MALFORMED_INPUT",
                f"invalid SHA-256 '{sha}' in SHASUMS256.txt for '{filename}'",
            )
        if filename in entries:
            raise RecipeGenerationError(
                "MALFORMED_INPUT",
                f"duplicate filename '{filename}' in SHASUMS256.txt",
            )
        entries[filename] = sha
    if not entries:
        raise RecipeGenerationError(
            "MALFORMED_INPUT",
            "SHASUMS256.txt contains no checksum entries",
        )
    return entries


def _render_strict_template(
    template_text: str, variables: dict[str, str], optional: frozenset[str] = frozenset()
) -> str:
    found_placeholders = set(_PLACEHOLDER_RE.findall(template_text))
    expected_placeholders = set(variables.keys())
    unknown_in_template = found_placeholders - expected_placeholders
    if unknown_in_template:
        raise RecipeGenerationError(
            "TEMPLATE_ERROR",
            f"template references undeclared placeholder(s): {sorted(unknown_in_template)}",
        )
    unused_variables = expected_placeholders - found_placeholders - optional
    if unused_variables:
        raise RecipeGenerationError(
            "TEMPLATE_ERROR",
            f"template is missing required placeholder(s): {sorted(unused_variables)}",
        )
    return _PLACEHOLDER_RE.sub(lambda m: variables[m.group(1)], template_text)


def _validate_apko_strict_subset(apko_yaml: str, filename: str) -> None:
    """Validate that rendered Apko YAML conforms to the strict route_select.py subset (#216 P2-1)."""
    if apko_yaml.startswith("﻿"):
        raise RecipeGenerationError("APKO_SCHEMA_ERROR", f"{filename}: BOM is forbidden")
    if "\t" in apko_yaml or "\r" in apko_yaml:
        raise RecipeGenerationError("APKO_SCHEMA_ERROR", f"{filename}: tabs or CR are forbidden")
    in_contents = False
    in_packages = False
    in_env = False
    for raw_line in apko_yaml.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if not raw_line.startswith(" "):
            in_contents = False
            in_packages = False
            in_env = False
            if raw_line.startswith("include: "):
                target = raw_line.removeprefix("include: ")
                if not re.fullmatch(r"distroless/[a-z0-9_-]+\.yaml", target):
                    raise RecipeGenerationError(
                        "APKO_SCHEMA_ERROR", f"{filename}: invalid include '{target}'"
                    )
            elif raw_line == "contents:":
                in_contents = True
            elif raw_line == "environment:":
                in_env = True
            else:
                raise RecipeGenerationError(
                    "APKO_SCHEMA_ERROR",
                    f"{filename}: unauthorized top-level line '{raw_line}'",
                )
        elif in_contents:
            if raw_line == "  packages:":
                in_packages = True
            elif in_packages and raw_line.startswith("    - "):
                token = raw_line.removeprefix("    - ")
                if not re.fullmatch(r"[a-z0-9][a-z0-9._+-]*(=[0-9a-zA-Z._+-]+)?", token):
                    raise RecipeGenerationError(
                        "APKO_SCHEMA_ERROR",
                        f"{filename}: invalid package token '{token}'",
                    )
            else:
                raise RecipeGenerationError(
                    "APKO_SCHEMA_ERROR",
                    f"{filename}: invalid line under contents '{raw_line}'",
                )
        elif in_env:
            if not re.fullmatch(r"  [A-Z][A-Z0-9_]*: [-a-zA-Z0-9_./=:]+", raw_line):
                raise RecipeGenerationError(
                    "APKO_SCHEMA_ERROR",
                    f"{filename}: invalid line under environment '{raw_line}'",
                )
        else:
            raise RecipeGenerationError(
                "APKO_SCHEMA_ERROR",
                f"{filename}: unexpected indented line '{raw_line}'",
            )


def _check_trust_policy(trust: TrustPolicy) -> tuple[dict[str, Any], dict[str, Any]]:
    """Check again, before any use, that every trusted blob agrees with the registry of the trust commit."""
    if not isinstance(trust, TrustPolicy):
        raise RecipeGenerationError(
            "TRUST_ROOT_REQUIRED",
            "a TrustPolicy loaded from the trust commit is required",
            status="HOLD",
        )
    if not _COMMIT_RE.fullmatch(trust.trust_commit):
        raise RecipeGenerationError("TRUST_ROOT_INCONSISTENT", "trust_commit is not a full commit SHA")

    def blob_ok(blob: Any) -> bool:
        return sha256_hex(blob.content) == blob.sha256

    if not blob_ok(trust.origins_blob):
        raise RecipeGenerationError("TRUST_ROOT_INCONSISTENT", "origins policy bytes differ from their SHA-256")
    try:
        reparsed = json.loads(trust.origins_blob.content.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RecipeGenerationError("TRUST_ROOT_INCONSISTENT", "origins policy is not JSON") from exc
    if reparsed != trust.origins:
        raise RecipeGenerationError(
            "TRUST_ROOT_INCONSISTENT",
            "the origins policy in use differs from the one of the trust commit",
        )
    try:
        family_policy = trust.origins["families"][trust.family]
        unit_policy = family_policy["units"][trust.unit]
        anchors = unit_policy["trust_anchors"]
        verifier_entry = unit_policy["signature_verifier"]
        templates_entry = unit_policy["approved_templates"]
    except (KeyError, TypeError) as exc:
        raise RecipeGenerationError(
            "TRUST_ROOT_INCOMPLETE",
            f"the trust commit has no complete registry for '{trust.unit}'",
            status="HOLD",
        ) from exc

    # Keys: PINNED approved by the registry, exactly the registered fingerprints, every key file approved.
    if not blob_ok(trust.pinned_file) or trust.pinned_file.sha256 != anchors.get("pinned_file_sha256"):
        raise RecipeGenerationError("TRUST_ANCHOR_NOT_APPROVED", "keys/PINNED is not the approved one")
    entries = {fpr: (sha, name) for fpr, sha, name in parse_pinned_file(trust.pinned_file.content)}
    registry = anchors.get("fingerprints")
    if not isinstance(registry, list) or sorted(entries) != sorted(registry):
        raise RecipeGenerationError(
            "TRUST_ANCHOR_NOT_APPROVED",
            "keys/PINNED does not list exactly the approved fingerprints",
        )
    in_use = sorted(anchor.fingerprint for anchor in trust.pinned_keys)
    if in_use != sorted(entries):
        raise RecipeGenerationError(
            "TRUST_ANCHOR_NOT_APPROVED",
            f"the key set in use {in_use} is not the pinned set {sorted(entries)}",
        )
    for anchor in trust.pinned_keys:
        sha, name = entries[anchor.fingerprint]
        if (
            anchor.file_sha256 != sha
            or anchor.filename != name
            or sha256_hex(anchor.armored_public_key) != sha
        ):
            raise RecipeGenerationError(
                "TRUST_ANCHOR_NOT_APPROVED",
                f"key file of {anchor.fingerprint} is not the one approved by keys/PINNED",
            )

    if (
        not blob_ok(trust.verifier)
        or trust.verifier.path != verifier_entry.get("path")
        or trust.verifier.sha256 != verifier_entry.get("sha256")
    ):
        raise RecipeGenerationError("TRUST_ANCHOR_NOT_APPROVED", "signature verifier is not the approved one")

    # Templates: identity and hash of each role as registered; contents equal to the trusted blobs.
    tmpl = trust.templates
    roles = (
        ("melange", tmpl.melange_template_content, tmpl.melange_template_sha256),
        ("apko_run", tmpl.apko_run_template_content, tmpl.apko_run_template_sha256),
        ("apko_dev", tmpl.apko_dev_template_content, tmpl.apko_dev_template_sha256),
    )
    if (
        tmpl.template_id != templates_entry.get("template_id")
        or tmpl.template_version != templates_entry.get("template_version")
        or len(trust.template_blobs) != len(roles)
    ):
        raise RecipeGenerationError("TEMPLATE_NOT_APPROVED", "template identity differs from the registry")
    for (role, content, declared_sha), blob in zip(roles, trust.template_blobs):
        entry = templates_entry.get(role) or {}
        if (
            content is None
            or not blob_ok(blob)
            or blob.path != entry.get("path")
            or blob.sha256 != entry.get("sha256")
            or declared_sha != blob.sha256
            or sha256_hex(content) != blob.sha256
        ):
            raise RecipeGenerationError(
                "TEMPLATE_NOT_APPROVED",
                f"{role} template is not the one approved by the trust commit",
            )
    for evidence in (trust.approved_assessment, trust.approved_non_regression):
        if evidence is not None and not blob_ok(evidence):
            raise RecipeGenerationError("TRUST_ROOT_INCONSISTENT", f"{evidence.path} differs from its SHA-256")
    return family_policy, unit_policy


def _closed_json(content: bytes, what: str, code: str) -> Any:
    def unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        keys = [k for k, _ in pairs]
        if len(set(keys)) != len(keys):
            raise ValueError("duplicate key")
        return dict(pairs)

    try:
        return json.loads(content.decode("utf-8"), object_pairs_hook=unique)
    except (UnicodeDecodeError, ValueError) as exc:
        raise _Hold(code, f"{what} is not valid JSON: {exc}") from exc


class _Hold(Exception):
    def __init__(self, code: str, detail: str) -> None:
        super().__init__(detail)
        self.code = code
        self.detail = detail


def _d41_evidence(
    definition: CanonicalReleaseDefinition,
    trust: TrustPolicy,
    family_policy: dict[str, Any],
    required_archs: tuple[str, ...],
) -> str:
    """D41 evidence: the approved assessment, bound to the bin/node of both architectures. Returns its SHA."""
    cov = definition.coverage_metadata
    if bool(family_policy["coverage_required"]) and not cov.required:
        raise _Hold("COVERAGE_REQUIRED_HOLD", "D41 coverage is required by the trusted policy; it cannot be disabled")
    approved = trust.approved_assessment
    if approved is None:
        raise _Hold("D41_BASELINE_ABSENT", "the trust commit has no approved D41 coverage assessment")
    if cov.assessment_sha256 is None:
        raise _Hold("D41_ASSESSMENT_ABSENT", "the candidate brings no D41 coverage assessment")
    if cov.assessment_sha256 != approved.sha256:
        raise _Hold(
            "D41_ASSESSMENT_NOT_APPROVED",
            f"candidate assessment {cov.assessment_sha256} is not the approved one {approved.sha256}; "
            "a new or changed assessment needs its own review",
        )
    doc = _closed_json(approved.content, "approved assessment", "D41_ASSESSMENT_MALFORMED")
    if not isinstance(doc, dict) or not isinstance(doc.get("subjects"), list):
        raise _Hold("D41_ASSESSMENT_MALFORMED", "approved assessment has no subjects list")
    if doc.get("scope") != family_policy["coverage_scope"]:
        raise _Hold(
            "D41_SCOPE_MISMATCH",
            f"approved assessment scope '{doc.get('scope')}' is not '{family_policy['coverage_scope']}'",
        )
    by_arch: dict[str, list[dict[str, Any]]] = {}
    for subject in doc["subjects"]:
        if isinstance(subject, dict) and isinstance(subject.get("architecture"), str):
            by_arch.setdefault(subject["architecture"], []).append(subject)
    for arch in required_archs:
        # D41 by hash (7151443314, 7151527210 §3): the assessment may hold subjects of other versions; exactly one
        # subject per architecture must be the bin/node of the candidate PINS, and its version, when stated, must
        # be the candidate's. No subject is accepted without the exact hash.
        expected = definition.architectures[arch].binary_sha256
        subjects = [s for s in by_arch.get(arch, []) if s.get("node_sha256") == expected]
        if len(subjects) != 1:
            raise _Hold(
                "D41_SUBJECT_MISMATCH",
                f"approved assessment does not have exactly one {arch} subject for bin/node {expected}",
            )
        if "version" in subjects[0] and subjects[0]["version"] != definition.upstream_version:
            raise _Hold(
                "D41_SUBJECT_MISMATCH",
                f"the {arch} subject for bin/node {expected} is of version {subjects[0]['version']!r}, "
                f"not {definition.upstream_version}",
            )
        inventory = subjects[0].get("inventory")
        if not isinstance(inventory, dict) or not inventory:
            raise _Hold("D41_INVENTORY_ABSENT", f"approved assessment has no inventory for {arch}")
    return approved.sha256


_WOLFI_NAME_RE = re.compile(r"\A[a-z0-9][a-z0-9._+-]*\Z")
_WOLFI_VERSION_RE = re.compile(r"\A[0-9][0-9A-Za-z._]*-r[0-9]+\Z")
_APK_CHECKSUM_RE = re.compile(r"\AQ1[A-Za-z0-9+/]{27}=\Z")
D46_ALGORITHM = "d46_non_regression"


def _d46_baseline(baseline: Any, unit_policy: dict[str, Any], melange_archs: tuple[str, ...]) -> set[str]:
    """Identity of the Wolfi side (P2-1 of 7123095214): every package named, versioned and pinned to its
    APKINDEX entry per architecture; the first is the unit's own Wolfi package. Returns the fixed CVEs."""
    if not isinstance(baseline, dict) or set(baseline) != {"packages", "fixed_cves", "empty_reason"}:
        raise _Hold("D46_EVIDENCE_MALFORMED", "D46 baseline must have exactly packages, fixed_cves, empty_reason")
    packages = baseline["packages"]
    if not isinstance(packages, list) or not packages:
        raise _Hold("D46_BASELINE_UNIDENTIFIED", "D46 baseline names no Wolfi package in use")
    names = []
    for idx, pkg in enumerate(packages):
        if not isinstance(pkg, dict) or set(pkg) != {"name", "version", "origin", "apkindex"}:
            raise _Hold("D46_BASELINE_UNIDENTIFIED", f"baseline package {idx} must have name, version, origin, apkindex")
        if not (isinstance(pkg["name"], str) and _WOLFI_NAME_RE.fullmatch(pkg["name"])
                and isinstance(pkg["origin"], str) and _WOLFI_NAME_RE.fullmatch(pkg["origin"])
                and isinstance(pkg["version"], str) and _WOLFI_VERSION_RE.fullmatch(pkg["version"])):
            raise _Hold("D46_BASELINE_UNIDENTIFIED", f"baseline package {idx} has no valid name, origin or version")
        index = pkg["apkindex"]
        if not isinstance(index, dict) or set(index) != set(melange_archs) or any(
            not isinstance(entry, dict) or set(entry) != {"checksum", "index_sha256"}
            or not isinstance(entry["checksum"], str) or not _APK_CHECKSUM_RE.fullmatch(entry["checksum"])
            or not isinstance(entry["index_sha256"], str) or not _SHA256_RE.fullmatch(entry["index_sha256"])
            for entry in index.values()
        ):
            raise _Hold("D46_BASELINE_UNIDENTIFIED",
                        f"baseline package {pkg['name']} is not pinned to its APKINDEX entry on {list(melange_archs)}")
        names.append(pkg["name"])
    if len(set(names)) != len(names):
        raise _Hold("D46_BASELINE_UNIDENTIFIED", "baseline lists a package twice")
    own = f"{unit_policy['wolfi_package_prefix']}-{unit_policy['major']}"
    if names[0] != own:
        raise _Hold("D46_BASELINE_UNIDENTIFIED", f"baseline starts with {names[0]}, not the unit's Wolfi package {own}")
    fixed = baseline["fixed_cves"]
    if not isinstance(fixed, list) or any(not isinstance(c, str) or not _CVE_RE.fullmatch(c) for c in fixed):
        raise _Hold("D46_EVIDENCE_MALFORMED", "D46 CVE lists must hold CVE identifiers only")
    reason = baseline["empty_reason"]
    if not fixed and not (isinstance(reason, str) and reason.strip()):
        raise _Hold("D46_BASELINE_UNIDENTIFIED", "an empty list of Wolfi fixes needs an explicit empty_reason")
    if fixed and reason is not None:
        raise _Hold("D46_EVIDENCE_MALFORMED", "empty_reason must be null when the baseline has fixes")
    return set(fixed)


def _d46_evidence(
    definition: CanonicalReleaseDefinition,
    trust: TrustPolicy,
    required_archs: tuple[str, ...],
    unit_policy: dict[str, Any],
) -> str:
    """D46: approved non-regression evidence bound to this release and to the Wolfi packages in use."""
    approved = trust.approved_non_regression
    if approved is None:
        raise _Hold(
            "D46_EVIDENCE_ABSENT",
            "the trust commit has no approved D46 non-regression evidence for this unit",
        )
    if definition.coverage_metadata.non_regression_sha256 != approved.sha256:
        raise _Hold(
            "D46_EVIDENCE_NOT_APPROVED",
            "the candidate's D46 evidence is absent or not the approved one",
        )
    doc = _closed_json(approved.content, "approved D46 evidence", "D46_EVIDENCE_MALFORMED")
    expected_keys = {"schema_version", "unit", "upstream_version", "subjects", "algorithm",
                     "sources_manifest_sha256", "baseline", "candidate_fixed_cves", "unfixed_known_cves"}
    if (not isinstance(doc, dict) or set(doc) != expected_keys or type(doc.get("schema_version")) is not int
            or doc["schema_version"] != 2):
        raise _Hold("D46_EVIDENCE_MALFORMED", f"D46 evidence (schema 2) must have exactly {sorted(expected_keys)}")
    algorithm = doc["algorithm"]
    if (not isinstance(algorithm, dict) or set(algorithm) != {"name", "version"}
            or algorithm["name"] != D46_ALGORITHM or not isinstance(algorithm["version"], str)
            or not algorithm["version"].strip()):
        raise _Hold("D46_EVIDENCE_MALFORMED", f"D46 evidence must name the {D46_ALGORITHM} algorithm and its version")
    if not isinstance(doc["sources_manifest_sha256"], str) or not _SHA256_RE.fullmatch(doc["sources_manifest_sha256"]):
        raise _Hold("D46_EVIDENCE_MALFORMED", "D46 evidence must carry the SHA-256 of its sources manifest")
    expected_subjects = {arch: definition.architectures[arch].binary_sha256 for arch in required_archs}
    if (
        doc["unit"] != definition.unit
        or doc["upstream_version"] != definition.upstream_version
        or doc["subjects"] != expected_subjects
    ):
        raise _Hold("D46_EVIDENCE_NOT_BOUND", "D46 evidence is not bound to this unit, version and bin/node hashes")
    melange_archs = tuple(trust.origins["architecture_mapping"][a]["melange_arch"] for a in required_archs)
    baseline_cves = _d46_baseline(doc["baseline"], unit_policy, melange_archs)
    lists = (doc["candidate_fixed_cves"], doc["unfixed_known_cves"])
    for cves in lists:
        if not isinstance(cves, list) or any(not isinstance(c, str) or not _CVE_RE.fullmatch(c) for c in cves):
            raise _Hold("D46_EVIDENCE_MALFORMED", "D46 CVE lists must hold CVE identifiers only")
    candidate_cves, unfixed_cves = (set(cves) for cves in lists)
    regressed = (baseline_cves - candidate_cves) | (baseline_cves & unfixed_cves)
    if regressed:
        raise _Hold(
            "CVE_REGRESSION_D46_HOLD",
            f"D46 non-regression failure: candidate version loses CVE fix(es) {sorted(regressed)}",
        )
    return approved.sha256


def _running_code_divergence(trust: TrustPolicy) -> list[str]:
    """Generator Python files whose bytes differ between the code running now and the trust commit.

    Templates and the origins policy are read from the trust commit, so only executable code is compared.
    It shows which code ran; it is no binding of the trust commit itself, which stays with the caller.
    """
    package_dir = Path(__file__).resolve().parent
    running = {
        f"{PACKAGE_REPO_DIR}/{path.relative_to(package_dir).as_posix()}": sha256_hex(path.read_bytes())
        for path in sorted(package_dir.rglob("*.py"))
        if "__pycache__" not in path.parts
    }
    trusted = {path: digest for path, digest in trust.package_files if path.endswith(".py")}
    diverging = {path for path in set(running) | set(trusted) if running.get(path) != trusted.get(path)}
    # Anything else the import system may load from the package (P3 of #291): sourceless bytecode outside
    # __pycache__ and extension modules (.so, .abi3.so, .pyd), which win over a .py of the same name.
    loadable = tuple(s for s in importlib.machinery.all_suffixes() if s != ".py")
    running_other = {
        f"{PACKAGE_REPO_DIR}/{path.relative_to(package_dir).as_posix()}": (
            None if path.is_symlink() or not path.is_file() else sha256_hex(path.read_bytes()))
        for path in sorted(package_dir.rglob("*"))
        if "__pycache__" not in path.parts and path.name.endswith(loadable)
    }
    trusted_other = {path: digest for path, digest in trust.package_files if path.endswith(loadable)}
    diverging |= {path for path in set(running_other) | set(trusted_other)
                  if running_other.get(path) is None or running_other.get(path) != trusted_other.get(path)}
    diverging |= set(_bytecode_divergence(package_dir))
    return sorted(diverging)


def _bytecode_divergence(package_dir: Path) -> list[str]:
    """Bytecode the interpreter may load instead of the sources (P3-2): every file under a __pycache__ of the
    running package must be a .pyc of this interpreter's cache tag whose code equals the compiled source next
    to it; a .pyc of another tag is never loaded here and is skipped. Anything else is a divergence."""
    found: list[str] = []
    tag = sys.implementation.cache_tag
    for cache in sorted(p for p in package_dir.rglob("__pycache__")):
        rel_cache = f"{PACKAGE_REPO_DIR}/{cache.relative_to(package_dir).as_posix()}"
        if cache.is_symlink() or not cache.is_dir():
            found.append(rel_cache)
            continue
        for entry in sorted(cache.iterdir()):
            rel = f"{rel_cache}/{entry.name}"
            parts = entry.name.split(".")
            if entry.is_symlink() or not entry.is_file() or parts[-1] != "pyc" or len(parts) not in (3, 4):
                found.append(rel)
                continue
            if parts[1] != tag:
                continue
            source = cache.parent / f"{parts[0]}.py"
            optimize = {"opt-1": 1, "opt-2": 2}.get(parts[2], 0) if len(parts) == 4 else 0
            if len(parts) == 4 and parts[2] not in ("opt-1", "opt-2"):
                found.append(rel)
                continue
            try:
                data = entry.read_bytes()
                loaded = marshal.loads(data[16:]) if data[:4] == importlib.util.MAGIC_NUMBER else None
                compiled = compile(source.read_bytes(), str(source), "exec", dont_inherit=True, optimize=optimize)
            except (OSError, ValueError, EOFError, TypeError, SyntaxError):
                loaded, compiled = None, False
            if loaded is None or loaded != compiled:
                found.append(rel)
    return found


def generate_recipe(
    definition: CanonicalReleaseDefinition | dict[str, Any],
    *,
    trust: TrustPolicy,
    candidate_root: Path | None = None,
) -> GenerationResult:
    """Validate a definition against the trust policy and deterministically render Melange and Apko.

    Raises RecipeGenerationError when the release cannot be rendered or is refused. Evidence gates that
    stop eligibility without stopping rendering (candidate tree, D41 evidence, D46) yield a result with
    status HOLD, whose recipe is for inspection only.
    """
    if isinstance(definition, dict):
        definition = CanonicalReleaseDefinition.from_dict(definition)
    elif not isinstance(definition, CanonicalReleaseDefinition):
        raise RecipeGenerationError(
            "MALFORMED_INPUT",
            f"expected CanonicalReleaseDefinition or dict, got {type(definition).__name__}",
        )
    if type(definition.epoch) is not int or not 0 <= definition.epoch <= MAX_EPOCH:
        raise RecipeGenerationError(
            "MALFORMED_INPUT", f"epoch must be an integer from 0 to {MAX_EPOCH}, got {definition.epoch!r}"
        )

    family_policy, unit_policy = _check_trust_policy(trust)
    if definition.family != trust.family or definition.unit != trust.unit:
        raise RecipeGenerationError(
            "TRUST_SCOPE_MISMATCH",
            f"definition {definition.family}/{definition.unit} is not covered by the trust policy of "
            f"{trust.family}/{trust.unit}",
        )
    origins = trust.origins
    gates: dict[str, str] = {name: GATE_DOWNSTREAM for name in DOWNSTREAM_GATES}
    gates["TRUST_ROOT"] = GATE_DECLARED
    divergent = _running_code_divergence(trust)
    if divergent:
        gates["GENERATOR_CODE"] = GATE_HOLD
        holds_code = ("GENERATOR_CODE", "GENERATOR_CODE_NOT_FROM_TRUST",
                      f"the running generator differs from the trust commit in {divergent}")
    else:
        gates["GENERATOR_CODE"] = GATE_DECLARED
        holds_code = None
    holds: list[tuple[str, str, str]] = [] if holds_code is None else [holds_code]  # (gate, code, detail)

    # 1. Gate enforcement check: never allow bypassing TRUST, SCAN, D41, or D46.
    gate_policy = definition.gate_policy
    if not (
        gate_policy.trust_gate_required
        and gate_policy.scan_gate_required
        and gate_policy.d41_coverage_required
        and gate_policy.d46_non_regression_required
    ):
        raise RecipeGenerationError(
            "GATE_BYPASS_REFUSED",
            "recipe generation cannot disable or bypass TRUST, SCAN, D41 coverage, or D46 non-regression gates",
        )

    # 2. Candidate tree: trust paths must be byte-equal to the trust commit.
    if candidate_root is None:
        gates["CANDIDATE_TREE"] = GATE_HOLD
        holds.append((
            "CANDIDATE_TREE",
            "CANDIDATE_TREE_UNCHECKED",
            "no candidate tree was compared with the trust commit",
        ))
    else:
        findings = compare_candidate_tree(Path(candidate_root), trust)
        refused = [f for f in findings if f.status == "REFUSED"]
        if refused:
            raise RecipeGenerationError(
                refused[0].code,
                "; ".join(f"{f.path}: {f.detail}" for f in refused),
            )
        if findings:
            gates["CANDIDATE_TREE"] = GATE_HOLD
            holds.append((
                "CANDIDATE_TREE",
                findings[0].code,
                "; ".join(f"{f.path}: {f.detail}" for f in findings),
            ))
        else:
            gates["CANDIDATE_TREE"] = GATE_PASS

    # 3. Version and epoch validation.
    major = unit_policy["major"]
    version = check_release_version(definition.upstream_version, unit=definition.unit, major=major)
    if definition.epoch < 0:
        raise RecipeGenerationError(
            "MALFORMED_INPUT",
            f"epoch must be non-negative, got {definition.epoch}",
        )

    # 4. Origin identity validation against the trusted policy.
    allowed_hosts = tuple(family_policy["allowed_hosts"])
    origin = definition.origin_identity
    if (
        origin.vendor != family_policy["vendor"]
        or origin.product != family_policy["product"]
        or origin.cpe_vendor != family_policy["cpe_vendor"]
        or origin.cpe_product != family_policy["cpe_product"]
        or origin.license != family_policy["license"]
        or origin.source_commit != unit_policy["source_commit"]
        or tuple(origin.allowed_hosts) != allowed_hosts
    ):
        raise RecipeGenerationError(
            "ORIGIN_IDENTITY_MISMATCH",
            "origin_identity diverges from pinned family/unit trust anchor metadata",
        )
    expected_pkg_url = family_policy["package_url_template"].format(version=version)
    _validate_https_url(
        origin.package_url,
        allowed_hosts=allowed_hosts,
        expected_exact=expected_pkg_url,
        context="origin_identity.package_url",
    )

    # 5. Architecture completeness and mapping validation.
    required_archs = tuple(origins["required_architectures"])
    arch_mapping = origins["architecture_mapping"]
    platform_by_arch = family_policy["platform_by_arch"]

    provided_archs = set(definition.architectures.keys())
    missing_archs = set(required_archs) - provided_archs
    if missing_archs:
        raise RecipeGenerationError(
            "MISSING_ARCHITECTURE_HOLD",
            f"official artifact is missing for required architecture(s): {sorted(missing_archs)}",
            status="HOLD",
            hold_required=True,
        )
    extra_archs = provided_archs - set(required_archs)
    if extra_archs:
        raise RecipeGenerationError(
            "UNSUPPORTED_ARCHITECTURE",
            f"unsupported architecture(s) in release definition: {sorted(extra_archs)}",
        )

    expected_manifest_url = family_policy["manifest_url_template"].format(version=version)
    expected_sig_url = family_policy["signature_url_template"].format(version=version)
    expected_allowed_urls: list[str] = [expected_pkg_url, expected_manifest_url, expected_sig_url]

    for arch_key in required_archs:
        art = definition.architectures[arch_key]
        expected_melange_arch = arch_mapping[arch_key]["melange_arch"]
        expected_platform = platform_by_arch[arch_key]
        expected_tarball = family_policy["tarball_filename_template"].format(
            version=version, platform=expected_platform
        )
        expected_download_url = family_policy["tarball_url_template"].format(
            version=version, platform=expected_platform
        )
        expected_allowed_urls.append(expected_download_url)

        if art.arch != arch_key or art.melange_arch != expected_melange_arch or art.platform != expected_platform:
            raise RecipeGenerationError(
                "MALFORMED_ARCHITECTURE",
                f"architecture mapping mismatch for '{arch_key}'",
            )
        if art.tarball_name != expected_tarball:
            raise RecipeGenerationError(
                "UNAUTHORIZED_URL",
                f"tarball_name '{art.tarball_name}' is not the official glibc tarball '{expected_tarball}'",
            )
        _validate_https_url(
            art.download_url,
            allowed_hosts=allowed_hosts,
            expected_exact=expected_download_url,
            context=f"architectures[{arch_key}].download_url",
        )
        if not _SHA256_RE.fullmatch(art.tarball_sha256):
            raise RecipeGenerationError(
                "INVALID_CHECKSUM",
                f"architectures[{arch_key}].tarball_sha256 '{art.tarball_sha256}' is not a valid SHA-256",
            )
        if not _SHA256_RE.fullmatch(art.binary_sha256):
            raise RecipeGenerationError(
                "INVALID_CHECKSUM",
                f"architectures[{arch_key}].binary_sha256 '{art.binary_sha256}' is not a valid SHA-256",
            )

    # 6. Declared official URLs: each must be one the trusted policy authorizes for this release.
    if not definition.allowed_official_urls:
        raise RecipeGenerationError(
            "UNAUTHORIZED_URL",
            "allowed_official_urls must not be empty",
        )
    allowed_set = set(expected_allowed_urls)
    for idx, url in enumerate(definition.allowed_official_urls):
        _validate_https_url(
            url,
            allowed_hosts=allowed_hosts,
            expected_exact=None,
            context=f"allowed_official_urls[{idx}]",
        )
        if url not in allowed_set:
            raise RecipeGenerationError(
                "UNAUTHORIZED_URL",
                f"allowed_official_urls[{idx}] '{url}' is not an authorized URL for {definition.unit} v{version}",
            )
    gates["ORIGIN_URLS"] = GATE_PASS
    gates["ARCHITECTURES"] = GATE_PASS

    # 7. Authorized dependencies validation.
    deps = definition.authorized_dependencies
    expected_deps = {
        "provides": tuple(unit_policy["authorized_provides"]),
        "runtime dependencies": tuple(unit_policy["authorized_runtime_dependencies"]),
        "build packages": tuple(unit_policy["authorized_build_packages"]),
        "repositories": (family_policy["wolfi_repository"],),
        "keyring": (family_policy["wolfi_keyring"],),
        "apko dev extra packages": tuple(unit_policy["authorized_apko_dev_extra_packages"]),
    }
    actual_deps = {
        "provides": deps.provides,
        "runtime dependencies": deps.runtime,
        "build packages": deps.build_packages,
        "repositories": deps.repositories,
        "keyring": deps.keyring,
        "apko dev extra packages": deps.apko_dev_extra_packages,
    }
    for name, expected in expected_deps.items():
        if actual_deps[name] != expected:
            raise RecipeGenerationError(
                "UNAUTHORIZED_DEPENDENCY",
                f"unauthorized {name} {list(actual_deps[name])}; expected {list(expected)}",
            )
    gates["DEPENDENCIES"] = GATE_PASS

    # 8. Signature evidence presence and declared URLs.
    sig_ev = definition.signature_evidence
    if bool(family_policy["signature_required"]) and not sig_ev.required:
        raise RecipeGenerationError(
            "SIGNATURE_UNPROVABLE_HOLD",
            f"family '{definition.family}' requires signature verification; disabling it is forbidden",
            status="HOLD",
            hold_required=True,
        )
    if sig_ev.scheme != family_policy["signature_scheme"]:
        raise RecipeGenerationError(
            "INVALID_SIGNATURE",
            f"unexpected signature scheme '{sig_ev.scheme}', expected '{family_policy['signature_scheme']}'",
        )
    for declared, expected, context in (
        (sig_ev.manifest_url, expected_manifest_url, "signature_evidence.manifest_url"),
        (sig_ev.signature_url, expected_sig_url, "signature_evidence.signature_url"),
    ):
        if declared is not None:
            _validate_https_url(declared, allowed_hosts=allowed_hosts, expected_exact=expected, context=context)

    if not sig_ev.manifest_content or not sig_ev.signature_content or not sig_ev.signer_fingerprint:
        raise RecipeGenerationError(
            "SIGNATURE_UNPROVABLE_HOLD",
            "mandatory signature evidence (manifest, detached signature or signer) is absent",
            status="HOLD",
            hold_required=True,
        )
    actual_manifest_sha = sha256_hex(sig_ev.manifest_content)
    if sig_ev.manifest_sha256 is not None and sig_ev.manifest_sha256 != actual_manifest_sha:
        raise RecipeGenerationError(
            "CHECKSUM_MISMATCH",
            f"manifest_sha256 mismatch: declared {sig_ev.manifest_sha256}, actual {actual_manifest_sha}",
        )
    actual_sig_sha = sha256_hex(sig_ev.signature_content)
    if sig_ev.signature_sha256 is not None and sig_ev.signature_sha256 != actual_sig_sha:
        raise RecipeGenerationError(
            "INVALID_SIGNATURE",
            f"signature_sha256 mismatch: declared {sig_ev.signature_sha256}, actual {actual_sig_sha}",
        )

    amd64_art = definition.architectures["amd64"]
    arm64_art = definition.architectures["arm64"]
    pins_text = format_pins_text(
        version=version,
        signer=sig_ev.signer_fingerprint,
        x64_tarball_sha256=amd64_art.tarball_sha256,
        arm64_tarball_sha256=arm64_art.tarball_sha256,
        x86_64_binary_sha256=amd64_art.binary_sha256,
        aarch64_binary_sha256=arm64_art.binary_sha256,
        unit=definition.unit,
    )

    # 9. Checksums against the manifest; the manifest itself is accepted only after step 11 verifies it.
    manifest_entries = _parse_manifest_checksums(sig_ev.manifest_content)
    verified_digests: dict[str, str] = {
        expected_manifest_url: actual_manifest_sha,
        expected_sig_url: actual_sig_sha,
    }
    for arch_key in required_archs:
        art = definition.architectures[arch_key]
        if art.tarball_name not in manifest_entries:
            raise RecipeGenerationError(
                "MISSING_ARCHITECTURE_HOLD",
                f"signed manifest does not contain tarball '{art.tarball_name}' for architecture '{arch_key}'",
                status="HOLD",
                hold_required=True,
            )
        manifest_tar_sha = manifest_entries[art.tarball_name]
        if art.tarball_sha256 != manifest_tar_sha:
            raise RecipeGenerationError(
                "CHECKSUM_MISMATCH",
                f"tarball checksum mismatch for {art.tarball_name}: definition {art.tarball_sha256}, "
                f"signed manifest {manifest_tar_sha}",
            )
        verified_digests[art.download_url] = manifest_tar_sha

    # 10. Acquisition path: what a collector observed, bound to the verified bytes. Never a proof.
    path_prefix = family_policy.get("redirect_path_prefix", "/dist/v")
    acquisition: dict[str, Any] = {url: {"status": GATE_NOT_OBSERVED} for url in sorted(verified_digests)}
    seen_requests: set[str] = set()
    for idx, record in enumerate(definition.acquisitions):
        context = f"acquisitions[{idx}]"
        _validate_https_url(record.requested_url, allowed_hosts=allowed_hosts, context=f"{context}.requested_url")
        if record.requested_url not in verified_digests:
            raise RecipeGenerationError(
                "UNAUTHORIZED_URL",
                f"{context}: '{record.requested_url}' is not an artifact URL of this release",
            )
        if record.requested_url in seen_requests:
            raise RecipeGenerationError("MALFORMED_INPUT", f"{context}: duplicate record for {record.requested_url}")
        seen_requests.add(record.requested_url)
        check_observed_path(record.requested_url, record.observed_urls, allowed_hosts=allowed_hosts,
                            path_prefix=path_prefix, context=context)
        if not _SHA256_RE.fullmatch(record.received_sha256):
            raise RecipeGenerationError("MALFORMED_INPUT", f"{context}: received_sha256 is not a SHA-256")
        if record.received_sha256 != verified_digests[record.requested_url]:
            raise RecipeGenerationError(
                "CHECKSUM_MISMATCH",
                f"{context}: bytes received from {record.requested_url} ({record.received_sha256}) are not the "
                f"verified ones ({verified_digests[record.requested_url]})",
            )
        acquisition[record.requested_url] = {
            "collector": record.collector,
            "observed_urls": list(record.observed_urls),
            "received_sha256": record.received_sha256,
            "status": GATE_RECORDED,
        }
    gates["ACQUISITION_PATH"] = (
        GATE_RECORDED
        if all(entry["status"] == GATE_RECORDED for entry in acquisition.values())
        else GATE_NOT_OBSERVED
    )

    # 11. Detached signature by the trusted GnuPG verifier, over the PINS this run will emit. Only now do
    # the manifest checksums of step 9 and the digests of step 10 count as verified.
    verification: SignatureVerification = verify_manifest_signature(
        trust=trust,
        pins_text=pins_text,
        manifest_bytes=sig_ev.manifest_content,
        signature_bytes=sig_ev.signature_content,
    )
    if verification.signer != sig_ev.signer_fingerprint:
        raise RecipeGenerationError(
            "INVALID_SIGNATURE",
            f"verified signer {verification.signer} is not the declared {sig_ev.signer_fingerprint}",
        )
    verified_signer = verification.signer
    gates["SIGNATURE"] = GATE_PASS
    gates["CHECKSUMS"] = GATE_PASS

    # 12. D41 evidence and D46 non-regression: approved evidence bound to this release, else HOLD.
    coverage_sha = definition.coverage_metadata.assessment_sha256 or ""
    for gate_name, check in (
        ("D41_EVIDENCE", lambda: _d41_evidence(definition, trust, family_policy, required_archs)),
        ("D46_NON_REGRESSION", lambda: _d46_evidence(definition, trust, required_archs, unit_policy)),
    ):
        try:
            approved_sha = check()
        except _Hold as hold:
            gates[gate_name] = GATE_HOLD
            holds.append((gate_name, hold.code, hold.detail))
        else:
            gates[gate_name] = GATE_PASS
            if gate_name == "D41_EVIDENCE":
                coverage_sha = approved_sha

    # 13. Deterministic Melange rendering from the approved template.
    tmpl = trust.templates
    template_identity = tmpl.template_identity
    gates["TEMPLATES"] = GATE_PASS
    package_name = f"{unit_policy['package_prefix']}-{major}"
    wolfi_package = f"{unit_policy['wolfi_package_prefix']}-{major}"

    if len(deps.runtime) > 1:
        raise RecipeGenerationError(
            "TEMPLATE_ERROR",
            f"the Melange template renders at most one runtime dependency; {definition.unit} authorizes "
            f"{list(deps.runtime)}",
        )
    melange_vars = {
        "unit": definition.unit,
        "major": major,
        "wolfi_package": wolfi_package,
        "version": version,
        "package_name": package_name,
        "epoch": str(definition.epoch),
        "package_url": origin.package_url,
        "license": origin.license,
        "cpe_vendor": origin.cpe_vendor,
        "cpe_product": origin.cpe_product,
        "provides_entry": deps.provides[0],
        "wolfi_repository": deps.repositories[0],
        "wolfi_keyring": deps.keyring[0],
        "build_package": deps.build_packages[0],
        "x86_64_fetch_uri": family_policy["melange_fetch_uri_template"].replace(
            "{platform}", amd64_art.platform
        ),
        "x86_64_tarball_sha256": amd64_art.tarball_sha256,
        "aarch64_fetch_uri": family_policy["melange_fetch_uri_template"].replace(
            "{platform}", arm64_art.platform
        ),
        "aarch64_tarball_sha256": arm64_art.tarball_sha256,
        "x86_64_binary_sha256": amd64_art.binary_sha256,
        "aarch64_binary_sha256": arm64_art.binary_sha256,
    }
    if deps.runtime:
        # Offered only when the unit authorizes one: a template that names it for a unit without runtime
        # dependencies fails closed (undeclared placeholder).
        melange_vars["runtime_dependency"] = deps.runtime[0]

    melange_yaml = _render_strict_template(
        tmpl.melange_template_content, melange_vars, optional=_DESCRIPTIVE_PLACEHOLDERS
    )
    melange_bytes = melange_yaml.encode("utf-8")
    melange_sha256 = sha256_hex(melange_bytes)

    # Verify rendered Melange YAML against canonical PINS before accepting.
    pins_check = verify_recipe_pins(melange_yaml, pins_text)
    if not pins_check.passed:
        raise RecipeGenerationError(
            "PINS_VERIFICATION_FAILED",
            f"rendered recipe failed PINS verification ({pins_check.code}): {pins_check.reason}",
        )
    gates["PINS_CHECK"] = GATE_PASS

    # 14. Deterministic Apko rendering from the approved templates.
    apko_configs: dict[str, str] = {}
    apko_sha256: dict[str, str] = {}
    selected_pkg = package_name if definition.route_active else wolfi_package
    if definition.route_active:
        env_block = (
            "\nenvironment:\n"
            "  # O consumidor pode alterar a seleção de CAs ao sobrescrever NODE_OPTIONS.\n"
            "  NODE_OPTIONS: --use-openssl-ca\n"
        )
    else:
        env_block = ""

    run_name = f"{definition.unit}.yaml"
    run_yaml = _render_strict_template(
        tmpl.apko_run_template_content or "",
        {
            "unit": definition.unit,
            "apko_include": unit_policy["apko_include"],
            "selected_package": selected_pkg,
            "environment_block": env_block,
        },
    )
    _validate_apko_strict_subset(run_yaml, run_name)
    apko_configs[run_name] = run_yaml
    apko_sha256[run_name] = sha256_hex(run_yaml)

    dev_name = f"{definition.unit}-dev.yaml"
    dev_yaml = _render_strict_template(
        tmpl.apko_dev_template_content or "",
        {
            "unit": definition.unit,
            "apko_include": unit_policy["apko_include"],
            "selected_package": selected_pkg,
            "dev_package_npm": deps.apko_dev_extra_packages[0],
            "dev_package_busybox": deps.apko_dev_extra_packages[1],
            "environment_block": env_block,
        },
    )
    _validate_apko_strict_subset(dev_yaml, dev_name)
    apko_configs[dev_name] = dev_yaml
    apko_sha256[dev_name] = sha256_hex(dev_yaml)

    # 15. Eligibility from the gates: every eligibility gate must be PASS (DECLARED for DECLARED_GATES).
    missing_gates = [name for name in ELIGIBILITY_GATES if name not in gates]
    if missing_gates:
        raise RecipeGenerationError("INTERNAL_GATE_ERROR", f"gates not evaluated: {missing_gates}")
    hold_order = {name: idx for idx, name in enumerate(ELIGIBILITY_GATES)}
    holds.sort(key=lambda item: hold_order[item[0]])
    eligible = not holds and all(
        gates[name] == GATE_PASS or (name in DECLARED_GATES and gates[name] == GATE_DECLARED)
        for name in ELIGIBILITY_GATES
    )
    downstream = tuple(sorted(name for name, state in gates.items() if state == GATE_DOWNSTREAM))
    if eligible:
        eligibility = EligibilityResult(
            eligible=True,
            status="ELIGIBLE",
            refused=False,
            hold_required=False,
            reason_code="ELIGIBLE",
            detail=(
                f"Release {definition.unit} v{version} is eligible for a mechanical PR: trust commit "
                f"{trust.trust_commit}, signature verified by GnuPG, approved D41/D46 evidence bound to the "
                f"release. Still required downstream: {', '.join(downstream)}."
            ),
            gates_verified={name: state == GATE_PASS for name, state in gates.items()},
            gates=dict(gates),
            downstream_gates_required=downstream,
        )
    else:
        eligibility = EligibilityResult(
            eligible=False,
            status="HOLD",
            refused=True,
            hold_required=True,
            reason_code=holds[0][1],
            detail="; ".join(f"{gate} {code}: {detail}" for gate, code, detail in holds),
            gates_verified={name: state == GATE_PASS for name, state in gates.items()},
            gates=dict(gates),
            downstream_gates_required=downstream,
        )

    # 16. Immutable ReleaseLock and ProvenanceReport.
    arch_lock = {
        arch_key: {
            "melange_arch": definition.architectures[arch_key].melange_arch,
            "platform": definition.architectures[arch_key].platform,
            "tarball_name": definition.architectures[arch_key].tarball_name,
            "download_url": definition.architectures[arch_key].download_url,
            "tarball_sha256": definition.architectures[arch_key].tarball_sha256,
            "binary_sha256": definition.architectures[arch_key].binary_sha256,
        }
        for arch_key in required_archs
    }
    pins_sha256 = sha256_hex(pins_text)
    lock_fields: dict[str, Any] = {
        "schema_version": 3,
        "generator_version": GENERATOR_VERSION,
        "family": definition.family,
        "unit": definition.unit,
        "package_name": package_name,
        "upstream_version": version,
        "epoch": definition.epoch,
        "template_identity": template_identity,
        "trust_commit": trust.trust_commit,
        "signer_fingerprint": verified_signer,
        "manifest_sha256": actual_manifest_sha,
        "coverage_assessment_sha256": coverage_sha,
        "architectures": arch_lock,
        "melange_yaml_sha256": melange_sha256,
        "apko_yaml_sha256": apko_sha256,
        "pins_sha256": pins_sha256,
    }
    unsigned_lock = ReleaseLock(**lock_fields, pins_text=pins_text, lock_sha256="")
    release_lock = ReleaseLock(
        **lock_fields,
        pins_text=pins_text,
        lock_sha256=sha256_hex(canonical_json_bytes(unsigned_lock.payload())),
    )

    output_hashes = {
        f"pipeline/melange/{package_name}.yaml": melange_sha256,
        f"pipeline/release/{definition.unit}/v{version}/PINS": pins_sha256,
    }
    for name, digest in sorted(apko_sha256.items()):
        output_hashes[f"pipeline/frameworks/{name}"] = digest

    origin_dict = {
        "allowed_hosts": list(origin.allowed_hosts),
        "cpe_product": origin.cpe_product,
        "cpe_vendor": origin.cpe_vendor,
        "license": origin.license,
        "package_url": origin.package_url,
        "product": origin.product,
        "source_commit": origin.source_commit,
        "vendor": origin.vendor,
    }
    hash_sources = {
        "binary_sha256": "PINS of the candidate (derive-binary-hash.sh); not rederived here; the recipe "
                         "checks bin/node at build",
        "manifest_sha256": "computed here over the manifest bytes whose signature was verified",
        "tarball_sha256": f"signed manifest SHASUMS256.txt, signer {verified_signer}, verified by GnuPG",
    }
    prov_fields: dict[str, Any] = {
        "schema_version": 3,
        "generator_version": GENERATOR_VERSION,
        "family": definition.family,
        "unit": definition.unit,
        "upstream_version": version,
        "origin_identity": origin_dict,
        "trust_root": trust.identity(),
        "template_identity": template_identity,
        "verified_signer": verified_signer,
        "signature_verifier": verification.to_dict(),
        "manifest_sha256": actual_manifest_sha,
        # A receipt of the signature bytes received, not an identity of the release (P3 of 7123095214).
        "signature_receipt_sha256": actual_sig_sha,
        "coverage_assessment_sha256": coverage_sha,
        "architectures_verified": required_archs,
        "hash_sources": hash_sources,
        "acquisition": acquisition,
        "d21_window_independent": True,
        "gates": dict(gates),
        "output_hashes": output_hashes,
    }
    unsigned_prov = ProvenanceReport(**prov_fields, provenance_sha256="")
    provenance_report = ProvenanceReport(
        **prov_fields,
        provenance_sha256=sha256_hex(canonical_json_bytes(unsigned_prov.payload())),
    )

    return GenerationResult(
        eligibility=eligibility,
        melange_recipe_yaml=melange_yaml,
        melange_recipe_bytes=melange_bytes,
        yaml_sha256=melange_sha256,
        apko_configs=apko_configs,
        apko_sha256=apko_sha256,
        release_lock=release_lock,
        provenance_report=provenance_report,
    )


def _refusal(status: str, code: str, detail: str, hold_required: bool) -> GenerationResult:
    eligibility = EligibilityResult(
        eligible=False,
        status=status,
        refused=True,
        hold_required=hold_required,
        reason_code=code,
        detail=detail,
        gates_verified={},
    )
    return GenerationResult(
        eligibility=eligibility,
        melange_recipe_yaml=None,
        melange_recipe_bytes=None,
        yaml_sha256=None,
        apko_configs={},
        apko_sha256={},
        release_lock=None,
        provenance_report=None,
    )


def evaluate_release(
    definition: CanonicalReleaseDefinition | dict[str, Any],
    *,
    trust: TrustPolicy,
    candidate_root: Path | None = None,
) -> GenerationResult:
    """Non-throwing wrapper around generate_recipe: every failure comes back as a structured result."""
    try:
        return generate_recipe(definition, trust=trust, candidate_root=candidate_root)
    except RecipeGenerationError as exc:
        return _refusal(exc.status, exc.code, exc.message, exc.hold_required)
    except (ValueError, TypeError, KeyError, AttributeError, UnicodeError) as exc:
        return _refusal("REFUSED", "MALFORMED_INPUT", f"input could not be evaluated: {exc!r}", False)
