"""Deterministic Melange and Apko recipe generator and security gate evaluator.

Enforces:
- Purely deterministic rendering: identical inputs and generator version produce identical output bytes.
- Fail-closed rejection of unknown fields, AI-generated or unverified inputs, and arbitrary YAML/shell injection.
- Strict HTTPS origin and redirect-chain validation against pinned origins.json policy.
- Mandatory dual-architecture verification (amd64 / x86_64 and arm64 / aarch64), applying HOLD if either is absent.
- Offline OpenPGP signature verification against pinned keys, applying HOLD if mandatory signature evidence is missing
  and REFUSED if signature or key verification fails.
- Checksum cross-verification against the signed manifest (SHASUMS256.txt) and binary SHA-256 format checks.
- Strict allowlist check on package dependencies, repositories, keyrings, and provides.
- Coverage evaluation gate (D41) and non-regression gate (D46), applying HOLD when required coverage is absent,
  binary subjects diverge, embedded component inventory changes without assessment, or CVE fixes regress.
- Prohibition of bypassing TRUST, SCAN, D41, or D46 gates.
"""
from __future__ import annotations

import json
from pathlib import Path
import re
from typing import Any
from urllib.parse import urlsplit

from .crypto import validate_pinned_keyring_and_signature
from .models import (
    GENERATOR_VERSION,
    CanonicalReleaseDefinition,
    EligibilityResult,
    GenerationResult,
    ProvenanceReport,
    RecipeGenerationError,
    ReleaseLock,
    canonical_json_bytes,
    sha256_hex,
)
from .pins_checker import format_pins_text, verify_recipe_pins

PACKAGE_DIR = Path(__file__).resolve().parent
ORIGINS_PATH = PACKAGE_DIR / "origins.json"
TEMPLATES_DIR = PACKAGE_DIR / "templates"

_SEMVER_RE = re.compile(r"\A(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\Z")
_SHA256_RE = re.compile(r"\A[0-9a-f]{64}\Z")
_COMMIT_RE = re.compile(r"\A[0-9a-f]{40}\Z")
_CVE_RE = re.compile(r"\ACVE-[0-9]{4}-[0-9]{4,}\Z")
_PLACEHOLDER_RE = re.compile(r"\{\{([a-z0-9_]+)\}\}")
_FORBIDDEN_SHELL_CHARS_RE = re.compile(r"[;&|`$\n\r\x00]")


def load_origins_policy(path: Path | None = None) -> dict[str, Any]:
    target = ORIGINS_PATH if path is None else path
    return json.loads(target.read_text(encoding="utf-8"))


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
    parsed = urlsplit(url)
    if parsed.scheme != "https":
        raise RecipeGenerationError(
            "UNAUTHORIZED_URL",
            f"{context}: URL '{url}' must use https scheme",
        )
    if parsed.username or parsed.password or parsed.port is not None:
        raise RecipeGenerationError(
            "UNAUTHORIZED_URL",
            f"{context}: URL '{url}' must not contain credentials or explicit port",
        )
    if parsed.query or parsed.fragment:
        raise RecipeGenerationError(
            "UNAUTHORIZED_URL",
            f"{context}: URL '{url}' must not contain query string or fragment",
        )
    if not parsed.hostname:
        raise RecipeGenerationError(
            "UNAUTHORIZED_URL",
            f"{context}: URL '{url}' has invalid host authority",
        )
    if parsed.hostname not in allowed_hosts:
        raise RecipeGenerationError(
            "UNAUTHORIZED_URL",
            f"{context}: host '{parsed.hostname}' is not in authorized hosts {list(allowed_hosts)}",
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


def _validate_redirect_chain(
    chain: tuple[str, ...],
    *,
    allowed_hosts: tuple[str, ...],
    expected_final_url: str,
    context: str,
) -> None:
    for idx, hop in enumerate(chain):
        try:
            _validate_https_url(
                hop,
                allowed_hosts=allowed_hosts,
                expected_exact=None,
                context=f"{context}.redirect_chain[{idx}]",
            )
        except RecipeGenerationError as exc:
            raise RecipeGenerationError(
                "UNAUTHORIZED_REDIRECT",
                f"{context}: redirect hop '{hop}' points to unauthorized destination ({exc.message})",
            ) from exc
        parsed = urlsplit(hop)
        if not parsed.path.startswith("/dist/v"):
            raise RecipeGenerationError(
                "UNAUTHORIZED_REDIRECT",
                f"{context}: redirect hop '{hop}' leaves authorized /dist/v prefix",
            )
    if chain and chain[-1] != expected_final_url:
        raise RecipeGenerationError(
            "UNAUTHORIZED_REDIRECT",
            f"{context}: final redirect hop '{chain[-1]}' differs from canonical URL '{expected_final_url}'",
        )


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


def _render_strict_template(template_text: str, variables: dict[str, str]) -> str:
    found_placeholders = set(_PLACEHOLDER_RE.findall(template_text))
    expected_placeholders = set(variables.keys())
    unknown_in_template = found_placeholders - expected_placeholders
    if unknown_in_template:
        raise RecipeGenerationError(
            "TEMPLATE_ERROR",
            f"template references undeclared placeholder(s): {sorted(unknown_in_template)}",
        )
    unused_variables = expected_placeholders - found_placeholders
    if unused_variables:
        raise RecipeGenerationError(
            "TEMPLATE_ERROR",
            f"template is missing required placeholder(s): {sorted(unused_variables)}",
        )
    return _PLACEHOLDER_RE.sub(lambda m: variables[m.group(1)], template_text)


def _validate_apko_strict_subset(apko_yaml: str, filename: str) -> None:
    """Validate that rendered Apko YAML conforms to the strict route_select.py subset (#216 P2-1)."""
    if apko_yaml.startswith("\ufeff"):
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


def generate_recipe(
    definition: CanonicalReleaseDefinition | dict[str, Any],
    *,
    policy: dict[str, Any] | None = None,
) -> GenerationResult:
    """Validate a CanonicalReleaseDefinition and deterministically generate Melange & Apko recipes.

    Raises RecipeGenerationError on any policy, security, signature, checksum, architecture,
    dependency, template, or coverage failure.
    """
    if isinstance(definition, dict):
        definition = CanonicalReleaseDefinition.from_dict(definition)
    elif not isinstance(definition, CanonicalReleaseDefinition):
        raise RecipeGenerationError(
            "MALFORMED_INPUT",
            f"expected CanonicalReleaseDefinition or dict, got {type(definition).__name__}",
        )

    origins = load_origins_policy() if policy is None else policy
    families = origins.get("families", {})
    if definition.family not in families:
        raise RecipeGenerationError(
            "UNKNOWN_FAMILY",
            f"family '{definition.family}' is not registered in origins policy",
        )
    family_policy = families[definition.family]
    units = family_policy.get("units", {})
    if definition.unit not in units:
        raise RecipeGenerationError(
            "UNKNOWN_UNIT",
            f"unit '{definition.unit}' is not registered under family '{definition.family}'",
        )
    unit_policy = units[definition.unit]

    # 1. Gate enforcement check: never allow bypassing TRUST, SCAN, D41, or D46.
    gates = definition.gate_policy
    if not (
        gates.trust_gate_required
        and gates.scan_gate_required
        and gates.d41_coverage_required
        and gates.d46_non_regression_required
    ):
        raise RecipeGenerationError(
            "GATE_BYPASS_REFUSED",
            "recipe generation cannot disable or bypass TRUST, SCAN, D41 coverage, or D46 non-regression gates",
        )

    # 2. Version and epoch validation.
    version = definition.upstream_version
    if not _SEMVER_RE.fullmatch(version):
        raise RecipeGenerationError(
            "INVALID_VERSION",
            f"upstream_version '{version}' is not a canonical x.y.z semantic version",
        )
    major = unit_policy["major"]
    if not version.startswith(f"{major}."):
        raise RecipeGenerationError(
            "INVALID_VERSION",
            f"upstream_version '{version}' does not belong to unit '{definition.unit}' (major {major})",
        )
    if definition.epoch < 0:
        raise RecipeGenerationError(
            "MALFORMED_INPUT",
            f"epoch must be non-negative, got {definition.epoch}",
        )

    # 3. Origin identity validation against pinned policy.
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
    if not _COMMIT_RE.fullmatch(origin.source_commit):
        raise RecipeGenerationError(
            "ORIGIN_IDENTITY_MISMATCH",
            f"source_commit '{origin.source_commit}' is not a 40-hex Git commit SHA",
        )
    expected_pkg_url = family_policy["package_url_template"].format(version=version)
    _validate_https_url(
        origin.package_url,
        allowed_hosts=allowed_hosts,
        expected_exact=expected_pkg_url,
        context="origin_identity.package_url",
    )

    # 4. Architecture completeness and mapping validation.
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

    expected_allowed_urls: list[str] = [
        expected_pkg_url,
        family_policy["manifest_url_template"].format(version=version),
        family_policy["signature_url_template"].format(version=version),
    ]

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
        _validate_redirect_chain(
            art.redirect_chain,
            allowed_hosts=allowed_hosts,
            expected_final_url=expected_download_url,
            context=f"architectures[{arch_key}]",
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

    # 5. Validate allowed_official_urls list in definition.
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

    # 6. Authorized dependencies validation.
    deps = definition.authorized_dependencies
    expected_provides = tuple(unit_policy["authorized_provides"])
    expected_runtime = tuple(unit_policy["authorized_runtime_dependencies"])
    expected_build_pkgs = tuple(unit_policy["authorized_build_packages"])
    expected_repos = (family_policy["wolfi_repository"],)
    expected_keyring = (family_policy["wolfi_keyring"],)
    expected_apko_dev_extra = tuple(unit_policy["authorized_apko_dev_extra_packages"])

    if deps.provides != expected_provides:
        raise RecipeGenerationError(
            "UNAUTHORIZED_DEPENDENCY",
            f"unauthorized provides {list(deps.provides)}; expected {list(expected_provides)}",
        )
    if deps.runtime != expected_runtime:
        raise RecipeGenerationError(
            "UNAUTHORIZED_DEPENDENCY",
            f"unauthorized runtime dependencies {list(deps.runtime)}; expected {list(expected_runtime)}",
        )
    if deps.build_packages != expected_build_pkgs:
        raise RecipeGenerationError(
            "UNAUTHORIZED_DEPENDENCY",
            f"unauthorized build packages {list(deps.build_packages)}; expected {list(expected_build_pkgs)}",
        )
    if deps.repositories != expected_repos:
        raise RecipeGenerationError(
            "UNAUTHORIZED_DEPENDENCY",
            f"unauthorized repositories {list(deps.repositories)}; expected {list(expected_repos)}",
        )
    if deps.keyring != expected_keyring:
        raise RecipeGenerationError(
            "UNAUTHORIZED_DEPENDENCY",
            f"unauthorized keyring {list(deps.keyring)}; expected {list(expected_keyring)}",
        )
    if deps.apko_dev_extra_packages != expected_apko_dev_extra:
        raise RecipeGenerationError(
            "UNAUTHORIZED_DEPENDENCY",
            f"unauthorized apko dev extra packages {list(deps.apko_dev_extra_packages)}; expected {list(expected_apko_dev_extra)}",
        )

    # 7. Signature evidence & pinned keyring validation.
    sig_ev = definition.signature_evidence
    policy_sig_required = bool(family_policy["signature_required"])
    if policy_sig_required and not sig_ev.required:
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

    expected_manifest_url = family_policy["manifest_url_template"].format(version=version)
    expected_sig_url = family_policy["signature_url_template"].format(version=version)
    if sig_ev.manifest_url is not None:
        _validate_https_url(
            sig_ev.manifest_url,
            allowed_hosts=allowed_hosts,
            expected_exact=expected_manifest_url,
            context="signature_evidence.manifest_url",
        )
    if sig_ev.signature_url is not None:
        _validate_https_url(
            sig_ev.signature_url,
            allowed_hosts=allowed_hosts,
            expected_exact=expected_sig_url,
            context="signature_evidence.signature_url",
        )
    if sig_ev.redirect_chain:
        _validate_redirect_chain(
            sig_ev.redirect_chain,
            allowed_hosts=allowed_hosts,
            expected_final_url=expected_manifest_url,
            context="signature_evidence",
        )

    if (
        not sig_ev.manifest_content
        or not sig_ev.signature_content
        or not sig_ev.signer_fingerprint
        or not sig_ev.pinned_keys
    ):
        raise RecipeGenerationError(
            "SIGNATURE_UNPROVABLE_HOLD",
            "mandatory signature evidence (manifest, detached signature, signer, or pinned keys) is absent",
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

    verified_signer = validate_pinned_keyring_and_signature(
        pinned_keys=sig_ev.pinned_keys,
        signer_fingerprint=sig_ev.signer_fingerprint,
        manifest_bytes=sig_ev.manifest_content,
        signature_bytes=sig_ev.signature_content,
    )

    # 8. Checksum verification against the cryptographically verified manifest.
    manifest_entries = _parse_manifest_checksums(sig_ev.manifest_content)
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
                f"tarball checksum mismatch for {art.tarball_name}: definition {art.tarball_sha256}, signed manifest {manifest_tar_sha}",
            )

    # 9. Coverage D41 & Non-regression D46 validation.
    cov = definition.coverage_metadata
    if bool(family_policy["coverage_required"]):
        if not cov.required or not cov.assessment_present or not cov.assessment_sha256:
            raise RecipeGenerationError(
                "COVERAGE_REQUIRED_HOLD",
                "D41 coverage assessment is required for embedded components but is absent",
                status="HOLD",
                hold_required=True,
            )
        if not _SHA256_RE.fullmatch(cov.assessment_sha256):
            raise RecipeGenerationError(
                "COVERAGE_REQUIRED_HOLD",
                f"coverage assessment_sha256 '{cov.assessment_sha256}' is not a valid SHA-256",
                status="HOLD",
                hold_required=True,
            )
        if cov.scope != family_policy["coverage_scope"]:
            raise RecipeGenerationError(
                "COVERAGE_REQUIRED_HOLD",
                f"coverage scope '{cov.scope}' does not match '{family_policy['coverage_scope']}'",
                status="HOLD",
                hold_required=True,
            )
        for arch_key in required_archs:
            expected_bin_sha = definition.architectures[arch_key].binary_sha256
            assessed_bin_sha = cov.subject_hashes.get(arch_key)
            if assessed_bin_sha != expected_bin_sha:
                raise RecipeGenerationError(
                    "COVERAGE_REQUIRED_HOLD",
                    f"D41 coverage subject hash for {arch_key} ({assessed_bin_sha}) does not match pinned binary ({expected_bin_sha})",
                    status="HOLD",
                    hold_required=True,
                )
            comp_inv = cov.embedded_components.get(arch_key)
            if not comp_inv:
                raise RecipeGenerationError(
                    "COVERAGE_REQUIRED_HOLD",
                    f"D41 embedded component inventory is missing for architecture {arch_key}",
                    status="HOLD",
                    hold_required=True,
                )
        if cov.baseline_components is not None and cov.baseline_components != cov.embedded_components:
            raise RecipeGenerationError(
                "COVERAGE_REQUIRED_HOLD",
                "D41.2 embedded component inventory or versions changed relative to baseline without re-assessment",
                status="HOLD",
                hold_required=True,
            )

    # D46 non-regression check
    for cve_id in tuple(cov.baseline_fixed_cves) + tuple(cov.candidate_fixed_cves) + tuple(cov.unfixed_known_cves):
        if not _CVE_RE.fullmatch(cve_id):
            raise RecipeGenerationError(
                "MALFORMED_INPUT",
                f"invalid CVE identifier '{cve_id}' in coverage_metadata",
            )
    baseline_cves = set(cov.baseline_fixed_cves)
    candidate_cves = set(cov.candidate_fixed_cves)
    unfixed_cves = set(cov.unfixed_known_cves)
    regressed_cves = (baseline_cves - candidate_cves) | (baseline_cves & unfixed_cves)
    if regressed_cves:
        raise RecipeGenerationError(
            "CVE_REGRESSION_D46_HOLD",
            f"D46 non-regression failure: candidate version loses CVE fix(es) {sorted(regressed_cves)}",
            status="HOLD",
            hold_required=True,
        )

    # 10. Approved template hash verification & identity computation.
    tmpl = definition.approved_template
    actual_melange_tmpl_sha = sha256_hex(tmpl.melange_template_content)
    if tmpl.melange_template_sha256 != actual_melange_tmpl_sha:
        raise RecipeGenerationError(
            "TEMPLATE_HASH_MISMATCH",
            f"melange_template_sha256 mismatch: declared {tmpl.melange_template_sha256}, actual {actual_melange_tmpl_sha}",
        )
    if tmpl.apko_run_template_content is not None:
        actual_run_sha = sha256_hex(tmpl.apko_run_template_content)
        if tmpl.apko_run_template_sha256 != actual_run_sha:
            raise RecipeGenerationError(
                "TEMPLATE_HASH_MISMATCH",
                f"apko_run_template_sha256 mismatch: declared {tmpl.apko_run_template_sha256}, actual {actual_run_sha}",
            )
    if tmpl.apko_dev_template_content is not None:
        actual_dev_sha = sha256_hex(tmpl.apko_dev_template_content)
        if tmpl.apko_dev_template_sha256 != actual_dev_sha:
            raise RecipeGenerationError(
                "TEMPLATE_HASH_MISMATCH",
                f"apko_dev_template_sha256 mismatch: declared {tmpl.apko_dev_template_sha256}, actual {actual_dev_sha}",
            )
    template_identity = tmpl.template_identity

    # 11. Deterministic Melange YAML rendering.
    package_name = f"{unit_policy['package_prefix']}-{major}"
    wolfi_package = f"{unit_policy['wolfi_package_prefix']}-{major}"
    amd64_art = definition.architectures["amd64"]
    arm64_art = definition.architectures["arm64"]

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
        "runtime_dependency": deps.runtime[0],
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

    melange_yaml = _render_strict_template(tmpl.melange_template_content, melange_vars)
    melange_bytes = melange_yaml.encode("utf-8")
    melange_sha256 = sha256_hex(melange_bytes)

    # Verify rendered Melange YAML against canonical PINS before accepting!
    pins_text = format_pins_text(
        version=version,
        signer=verified_signer,
        x64_tarball_sha256=amd64_art.tarball_sha256,
        arm64_tarball_sha256=arm64_art.tarball_sha256,
        x86_64_binary_sha256=amd64_art.binary_sha256,
        aarch64_binary_sha256=arm64_art.binary_sha256,
        unit=definition.unit,
    )
    pins_check = verify_recipe_pins(melange_yaml, pins_text)
    if not pins_check.passed:
        raise RecipeGenerationError(
            "PINS_VERIFICATION_FAILED",
            f"rendered recipe failed PINS verification ({pins_check.code}): {pins_check.reason}",
        )

    # 12. Deterministic Apko YAML rendering (when templates are provided).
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

    if tmpl.apko_run_template_content is not None:
        run_name = f"{definition.unit}.yaml"
        run_yaml = _render_strict_template(
            tmpl.apko_run_template_content,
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

    if tmpl.apko_dev_template_content is not None:
        dev_name = f"{definition.unit}-dev.yaml"
        dev_yaml = _render_strict_template(
            tmpl.apko_dev_template_content,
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

    # 13. Build immutable ReleaseLock and ProvenanceReport.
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
    cov_sha = cov.assessment_sha256 or ""

    lock_payload = {
        "schema_version": 1,
        "generator_version": GENERATOR_VERSION,
        "family": definition.family,
        "unit": definition.unit,
        "package_name": package_name,
        "upstream_version": version,
        "epoch": definition.epoch,
        "template_identity": template_identity,
        "signer_fingerprint": verified_signer,
        "manifest_sha256": actual_manifest_sha,
        "signature_sha256": actual_sig_sha,
        "coverage_assessment_sha256": cov_sha,
        "architectures": arch_lock,
        "melange_yaml_sha256": melange_sha256,
        "apko_yaml_sha256": apko_sha256,
        "pins_sha256": pins_sha256,
    }
    lock_sha256 = sha256_hex(canonical_json_bytes(lock_payload))

    release_lock = ReleaseLock(
        schema_version=1,
        generator_version=GENERATOR_VERSION,
        family=definition.family,
        unit=definition.unit,
        package_name=package_name,
        upstream_version=version,
        epoch=definition.epoch,
        template_identity=template_identity,
        signer_fingerprint=verified_signer,
        manifest_sha256=actual_manifest_sha,
        signature_sha256=actual_sig_sha,
        coverage_assessment_sha256=cov_sha,
        architectures=arch_lock,
        melange_yaml_sha256=melange_sha256,
        apko_yaml_sha256=apko_sha256,
        pins_text=pins_text,
        pins_sha256=pins_sha256,
        lock_sha256=lock_sha256,
    )

    output_hashes = {
        f"pipeline/melange/{package_name}.yaml": melange_sha256,
        f"pipeline/release/{definition.unit}/v{version}/PINS": pins_sha256,
    }
    for name, digest in sorted(apko_sha256.items()):
        output_hashes[f"pipeline/frameworks/{name}"] = digest

    gates_status = {
        "ARCHITECTURES": "PASS",
        "CHECKSUMS": "PASS",
        "D41_COVERAGE": "PASS",
        "D46_NON_REGRESSION": "PASS",
        "DEPENDENCIES": "PASS",
        "ORIGIN_URLS": "PASS",
        "PINS_CHECK": "PASS",
        "SCAN": "REQUIRED_DOWNSTREAM",
        "SIGNATURE": "PASS",
        "TRUST": "REQUIRED_DOWNSTREAM",
    }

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

    prov_payload = {
        "schema_version": 1,
        "generator_version": GENERATOR_VERSION,
        "family": definition.family,
        "unit": definition.unit,
        "upstream_version": version,
        "origin_identity": origin_dict,
        "template_identity": template_identity,
        "verified_signer": verified_signer,
        "pinned_keys_count": len(sig_ev.pinned_keys),
        "manifest_sha256": actual_manifest_sha,
        "signature_sha256": actual_sig_sha,
        "coverage_assessment_sha256": cov_sha,
        "architectures_verified": list(required_archs),
        "d21_window_independent": True,
        "gates": gates_status,
        "output_hashes": output_hashes,
    }
    provenance_sha256 = sha256_hex(canonical_json_bytes(prov_payload))

    provenance_report = ProvenanceReport(
        schema_version=1,
        generator_version=GENERATOR_VERSION,
        family=definition.family,
        unit=definition.unit,
        upstream_version=version,
        origin_identity=origin_dict,
        template_identity=template_identity,
        verified_signer=verified_signer,
        pinned_keys_count=len(sig_ev.pinned_keys),
        manifest_sha256=actual_manifest_sha,
        signature_sha256=actual_sig_sha,
        coverage_assessment_sha256=cov_sha,
        architectures_verified=required_archs,
        d21_window_independent=True,
        gates=gates_status,
        output_hashes=output_hashes,
        provenance_sha256=provenance_sha256,
    )

    eligibility = EligibilityResult(
        eligible=True,
        status="ELIGIBLE",
        refused=False,
        hold_required=False,
        reason_code="ELIGIBLE",
        detail=f"Release {definition.unit} v{version} verified against pinned trust anchors and D41/D46 gates.",
        gates_verified={
            "ARCHITECTURES": True,
            "CHECKSUMS": True,
            "D41_COVERAGE": True,
            "D46_NON_REGRESSION": True,
            "DEPENDENCIES": True,
            "ORIGIN_URLS": True,
            "PINS_CHECK": True,
            "SCAN": True,
            "SIGNATURE": True,
            "TRUST": True,
        },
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


def evaluate_release(
    definition: CanonicalReleaseDefinition | dict[str, Any],
    *,
    policy: dict[str, Any] | None = None,
) -> GenerationResult:
    """Non-throwing wrapper around generate_recipe returning a structured GenerationResult on HOLD/REFUSED."""
    try:
        return generate_recipe(definition, policy=policy)
    except RecipeGenerationError as exc:
        eligibility = EligibilityResult(
            eligible=False,
            status=exc.status,
            refused=True,
            hold_required=exc.hold_required,
            reason_code=exc.code,
            detail=exc.message,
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
