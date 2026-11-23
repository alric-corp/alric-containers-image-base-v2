"""Evidence-based release data resolver for Node.js alternative routes.

Reads captured official evidence (PINS, SHASUMS256.txt, SHASUMS256.txt.sig,
keys/PINNED, keys/*.asc, coverage/assessment.json) and approved templates to
build a CanonicalReleaseDefinition without modifying trust anchors.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .models import (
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
    sha256_hex,
)
from .renderer import ORIGINS_PATH, TEMPLATES_DIR, load_origins_policy


def _parse_pins_file(pins_path: Path) -> dict[str, Any]:
    if not pins_path.is_file():
        raise RecipeGenerationError(
            "MALFORMED_INPUT",
            f"missing PINS file at '{pins_path.name}'",
        )
    versions: list[str] = []
    signers: list[str] = []
    tarballs: dict[str, str] = {}
    binaries: dict[str, str] = {}

    for raw_line in pins_path.read_text(encoding="utf-8").splitlines():
        stripped = raw_line.strip()
        if not stripped or raw_line.startswith("#"):
            continue
        fields = raw_line.split()
        if fields[0] == "version" and len(fields) == 2:
            versions.append(fields[1])
        elif fields[0] == "signer" and len(fields) == 2:
            signers.append(fields[1])
        elif fields[0] == "tarball" and len(fields) == 3:
            if fields[1] in tarballs:
                raise RecipeGenerationError("MALFORMED_INPUT", f"duplicate tarball '{fields[1]}' in PINS")
            tarballs[fields[1]] = fields[2]
        elif fields[0] == "binary" and len(fields) == 3:
            if fields[1] in binaries:
                raise RecipeGenerationError("MALFORMED_INPUT", f"duplicate binary '{fields[1]}' in PINS")
            binaries[fields[1]] = fields[2]
        else:
            raise RecipeGenerationError("MALFORMED_INPUT", f"malformed line in PINS: '{raw_line}'")

    if len(versions) != 1 or len(signers) != 1:
        raise RecipeGenerationError("MALFORMED_INPUT", "PINS must contain exactly one version and one signer")

    return {
        "version": versions[0],
        "signer": signers[0],
        "tarballs": tarballs,
        "binaries": binaries,
    }


def load_pinned_keys(keys_dir: Path) -> tuple[PinnedKeyAnchor, ...]:
    pinned_file = keys_dir / "PINNED"
    if not pinned_file.is_file():
        raise RecipeGenerationError(
            "SIGNATURE_UNPROVABLE_HOLD",
            "missing keys/PINNED trust anchor file",
            status="HOLD",
            hold_required=True,
        )
    anchors: list[PinnedKeyAnchor] = []
    for raw_line in pinned_file.read_text(encoding="utf-8").splitlines():
        stripped = raw_line.strip()
        if not stripped or raw_line.startswith("#"):
            continue
        fields = raw_line.split()
        if len(fields) != 3:
            raise RecipeGenerationError(
                "INVALID_KEY_ANCHOR",
                f"malformed line in keys/PINNED: '{raw_line}'",
            )
        fpr, expected_sha, filename = fields
        key_path = keys_dir / filename
        if not key_path.is_file():
            raise RecipeGenerationError(
                "INVALID_KEY_ANCHOR",
                f"missing pinned key file '{filename}'",
            )
        armored = key_path.read_text(encoding="utf-8")
        anchors.append(
            PinnedKeyAnchor(
                fingerprint=fpr,
                file_sha256=expected_sha,
                filename=filename,
                armored_public_key=armored,
            )
        )
    return tuple(anchors)


def load_coverage_metadata(coverage_dir: Path, *, required: bool = True) -> CoverageMetadata:
    assessment_path = coverage_dir / "assessment.json"
    if not assessment_path.is_file():
        return CoverageMetadata(
            required=required,
            assessment_present=False,
            assessment_sha256=None,
            scope=None,
            subject_hashes={},
            embedded_components={},
        )
    raw_bytes = assessment_path.read_bytes()
    doc_sha256 = sha256_hex(raw_bytes)
    try:
        doc = json.loads(raw_bytes.decode("utf-8"))
    except Exception as exc:
        raise RecipeGenerationError(
            "MALFORMED_INPUT",
            f"malformed coverage/assessment.json: {exc}",
        ) from exc

    if not isinstance(doc, dict):
        raise RecipeGenerationError("MALFORMED_INPUT", "coverage/assessment.json must be a JSON object")

    subject_hashes: dict[str, str] = {}
    embedded_components: dict[str, dict[str, str]] = {}
    for subj in doc.get("subjects", []):
        if not isinstance(subj, dict):
            continue
        arch = subj.get("architecture")
        node_sha = subj.get("node_sha256")
        inv = subj.get("inventory")
        if isinstance(arch, str) and isinstance(node_sha, str):
            subject_hashes[arch] = node_sha
        if isinstance(arch, str) and isinstance(inv, dict):
            embedded_components[arch] = {str(k): str(v) for k, v in sorted(inv.items())}

    return CoverageMetadata(
        required=required,
        assessment_present=True,
        assessment_sha256=doc_sha256,
        scope=doc.get("scope"),
        subject_hashes=subject_hashes,
        embedded_components=embedded_components,
    )


def load_approved_templates(
    unit_policy: dict[str, Any],
    *,
    templates_dir: Path | None = None,
    include_apko: bool = True,
    template_version: str = "1.0.0",
) -> ApprovedTemplate:
    tdir = TEMPLATES_DIR if templates_dir is None else templates_dir
    melange_name = unit_policy["melange_template"]
    melange_text = (tdir / melange_name).read_text(encoding="utf-8")
    melange_sha = sha256_hex(melange_text)

    run_text: str | None = None
    run_sha: str | None = None
    dev_text: str | None = None
    dev_sha: str | None = None
    if include_apko:
        run_name = unit_policy.get("apko_run_template")
        dev_name = unit_policy.get("apko_dev_template")
        if run_name:
            run_text = (tdir / run_name).read_text(encoding="utf-8")
            run_sha = sha256_hex(run_text)
        if dev_name:
            dev_text = (tdir / dev_name).read_text(encoding="utf-8")
            dev_sha = sha256_hex(dev_text)

    return ApprovedTemplate(
        template_id=f"nodejs-official-binary:{melange_name}",
        template_version=template_version,
        melange_template_content=melange_text,
        melange_template_sha256=melange_sha,
        apko_run_template_content=run_text,
        apko_run_template_sha256=run_sha,
        apko_dev_template_content=dev_text,
        apko_dev_template_sha256=dev_sha,
    )


def resolve_node_release_from_evidence(
    *,
    repo_root: Path,
    unit: str = "nodejs24",
    version: str | None = None,
    route_active: bool = False,
    include_apko: bool = True,
    origins_path: Path | None = None,
    templates_dir: Path | None = None,
) -> CanonicalReleaseDefinition:
    """Resolve a CanonicalReleaseDefinition for a Node.js unit from versioned official evidence."""
    origins = load_origins_policy(ORIGINS_PATH if origins_path is None else origins_path)
    family_policy = origins["families"]["nodejs"]
    if unit not in family_policy["units"]:
        raise RecipeGenerationError("UNKNOWN_UNIT", f"unknown Node.js unit '{unit}'")
    unit_policy = family_policy["units"][unit]
    unit_dir = repo_root / unit_policy["release_dir"]

    if version is None:
        release_dirs = sorted(
            p for p in unit_dir.iterdir()
            if p.is_dir() and p.name.startswith("v") and p.name not in ("keys", "coverage")
        )
        if not release_dirs:
            raise RecipeGenerationError("MALFORMED_INPUT", f"no version directory found in {unit_dir}")
        version_dir = release_dirs[-1]
    else:
        dir_name = version if version.startswith("v") else f"v{version}"
        version_dir = unit_dir / dir_name

    pins_data = _parse_pins_file(version_dir / "PINS")
    resolved_version = pins_data["version"]

    manifest_path = version_dir / "SHASUMS256.txt"
    sig_path = version_dir / "SHASUMS256.txt.sig"
    manifest_bytes = manifest_path.read_bytes() if manifest_path.is_file() else None
    sig_bytes = sig_path.read_bytes() if sig_path.is_file() else None

    pinned_keys = load_pinned_keys(unit_dir / "keys")
    coverage_meta = load_coverage_metadata(
        unit_dir / "coverage",
        required=bool(family_policy["coverage_required"]),
    )
    approved_template = load_approved_templates(
        unit_policy,
        templates_dir=templates_dir,
        include_apko=include_apko,
    )

    arch_mapping = origins["architecture_mapping"]
    platform_by_arch = family_policy["platform_by_arch"]
    architectures: dict[str, ArchitectureArtifact] = {}
    for arch_key in origins["required_architectures"]:
        melange_arch = arch_mapping[arch_key]["melange_arch"]
        platform = platform_by_arch[arch_key]
        tarball_name = family_policy["tarball_filename_template"].format(
            version=resolved_version, platform=platform
        )
        download_url = family_policy["tarball_url_template"].format(
            version=resolved_version, platform=platform
        )
        if tarball_name not in pins_data["tarballs"] or melange_arch not in pins_data["binaries"]:
            continue
        architectures[arch_key] = ArchitectureArtifact(
            arch=arch_key,
            melange_arch=melange_arch,
            platform=platform,
            tarball_name=tarball_name,
            download_url=download_url,
            tarball_sha256=pins_data["tarballs"][tarball_name],
            binary_sha256=pins_data["binaries"][melange_arch],
        )

    package_url = family_policy["package_url_template"].format(version=resolved_version)
    manifest_url = family_policy["manifest_url_template"].format(version=resolved_version)
    signature_url = family_policy["signature_url_template"].format(version=resolved_version)

    allowed_urls = [package_url, manifest_url, signature_url] + [
        art.download_url for art in architectures.values()
    ]

    return CanonicalReleaseDefinition(
        family="nodejs",
        unit=unit,
        upstream_version=resolved_version,
        epoch=0,
        allowed_official_urls=tuple(allowed_urls),
        architectures=architectures,
        signature_evidence=SignatureEvidence(
            required=bool(family_policy["signature_required"]),
            scheme=family_policy["signature_scheme"],
            signer_fingerprint=pins_data["signer"],
            manifest_content=manifest_bytes,
            manifest_sha256=None if manifest_bytes is None else sha256_hex(manifest_bytes),
            signature_content=sig_bytes,
            signature_sha256=None if sig_bytes is None else sha256_hex(sig_bytes),
            manifest_url=manifest_url,
            signature_url=signature_url,
            pinned_keys=pinned_keys,
        ),
        authorized_dependencies=AuthorizedDependencies(
            provides=tuple(unit_policy["authorized_provides"]),
            runtime=tuple(unit_policy["authorized_runtime_dependencies"]),
            build_packages=tuple(unit_policy["authorized_build_packages"]),
            repositories=(family_policy["wolfi_repository"],),
            keyring=(family_policy["wolfi_keyring"],),
            apko_dev_extra_packages=tuple(unit_policy["authorized_apko_dev_extra_packages"]),
        ),
        approved_template=approved_template,
        origin_identity=OriginIdentity(
            vendor=family_policy["vendor"],
            product=family_policy["product"],
            cpe_vendor=family_policy["cpe_vendor"],
            cpe_product=family_policy["cpe_product"],
            license=family_policy["license"],
            source_commit=unit_policy["source_commit"],
            package_url=package_url,
            allowed_hosts=tuple(family_policy["allowed_hosts"]),
        ),
        coverage_metadata=coverage_meta,
        gate_policy=GateEnforcementPolicy(),
        route_active=route_active,
        evidence_origin="official_pinned_artifacts",
    )
