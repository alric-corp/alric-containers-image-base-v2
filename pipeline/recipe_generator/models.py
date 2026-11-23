"""Canonical domain models for the deterministic Melange and Apko recipe generator.

All data structures are immutable and validated fail-closed: unknown fields, malformed
types, AI-sourced payloads, arbitrary YAML/shell fragments, or missing mandatory fields
raise a controlled RecipeGenerationError.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import json
from typing import Any

GENERATOR_VERSION = "1.0.0"

FORBIDDEN_UNTRUSTED_KEYS = frozenset({
    "ai_generated",
    "ai_response",
    "llm_output",
    "llm_yaml",
    "model_prompt",
    "raw_yaml",
    "raw_shell",
    "arbitrary_runs",
    "unverified_ai",
    "execute_remote",
})

FORBIDDEN_EVIDENCE_ORIGINS = frozenset({
    "ai",
    "llm",
    "model",
    "chatgpt",
    "claude",
    "gemini",
    "copilot",
    "unverified",
    "prompt",
})


def sha256_hex(data: bytes | str) -> str:
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def canonical_json_bytes(payload: Any) -> bytes:
    return (
        json.dumps(payload, sort_keys=True, ensure_ascii=True, separators=(",", ":"))
        + "\n"
    ).encode("utf-8")


class RecipeGenerationError(Exception):
    """Controlled failure raised when release definition or evidence violates policy."""

    def __init__(
        self,
        code: str,
        message: str,
        *,
        status: str = "REFUSED",
        hold_required: bool = False,
    ) -> None:
        super().__init__(f"{status} [{code}]: {message}")
        self.code = code
        self.message = message
        self.status = status
        self.hold_required = hold_required or (status == "HOLD")


def _require_dict(value: Any, context: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise RecipeGenerationError(
            "MALFORMED_INPUT",
            f"{context} must be a mapping, got {type(value).__name__}",
        )
    for k in value:
        if not isinstance(k, str):
            raise RecipeGenerationError(
                "MALFORMED_INPUT",
                f"{context} keys must be strings, got {type(k).__name__}",
            )
    return value


def _check_fields(
    mapping: dict[str, Any],
    *,
    required: frozenset[str],
    optional: frozenset[str],
    context: str,
) -> None:
    keys = set(mapping.keys())
    forbidden = keys & FORBIDDEN_UNTRUSTED_KEYS
    if forbidden:
        raise RecipeGenerationError(
            "UNTRUSTED_AI_INPUT",
            f"{context} contains forbidden AI or arbitrary code field(s): {sorted(forbidden)}",
        )
    allowed = required | optional
    unknown = keys - allowed
    if unknown:
        raise RecipeGenerationError(
            "UNKNOWN_FIELD",
            f"{context} contains unknown field(s): {sorted(unknown)}",
        )
    missing = required - keys
    if missing:
        raise RecipeGenerationError(
            "MALFORMED_INPUT",
            f"{context} is missing required field(s): {sorted(missing)}",
        )


def _require_str(value: Any, name: str, *, allow_empty: bool = False) -> str:
    if not isinstance(value, str):
        raise RecipeGenerationError(
            "MALFORMED_INPUT",
            f"{name} must be a string, got {type(value).__name__}",
        )
    if not allow_empty and not value.strip():
        raise RecipeGenerationError(
            "MALFORMED_INPUT",
            f"{name} must not be empty",
        )
    return value


def _require_bool(value: Any, name: str) -> bool:
    if not isinstance(value, bool):
        raise RecipeGenerationError(
            "MALFORMED_INPUT",
            f"{name} must be a boolean, got {type(value).__name__}",
        )
    return value


def _require_int(value: Any, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise RecipeGenerationError(
            "MALFORMED_INPUT",
            f"{name} must be an integer, got {type(value).__name__}",
        )
    return value


def _require_str_tuple(value: Any, name: str) -> tuple[str, ...]:
    if not isinstance(value, (list, tuple)):
        raise RecipeGenerationError(
            "MALFORMED_INPUT",
            f"{name} must be a sequence of strings, got {type(value).__name__}",
        )
    items: list[str] = []
    for idx, item in enumerate(value):
        items.append(_require_str(item, f"{name}[{idx}]"))
    return tuple(items)


@dataclass(frozen=True)
class ArchitectureArtifact:
    arch: str
    melange_arch: str
    platform: str
    tarball_name: str
    download_url: str
    tarball_sha256: str
    binary_sha256: str
    redirect_chain: tuple[str, ...] = ()

    @classmethod
    def from_dict(cls, data: Any, context: str = "architecture") -> ArchitectureArtifact:
        mapping = _require_dict(data, context)
        _check_fields(
            mapping,
            required=frozenset({
                "arch",
                "melange_arch",
                "platform",
                "tarball_name",
                "download_url",
                "tarball_sha256",
                "binary_sha256",
            }),
            optional=frozenset({"redirect_chain"}),
            context=context,
        )
        return cls(
            arch=_require_str(mapping["arch"], f"{context}.arch"),
            melange_arch=_require_str(mapping["melange_arch"], f"{context}.melange_arch"),
            platform=_require_str(mapping["platform"], f"{context}.platform"),
            tarball_name=_require_str(mapping["tarball_name"], f"{context}.tarball_name"),
            download_url=_require_str(mapping["download_url"], f"{context}.download_url"),
            tarball_sha256=_require_str(mapping["tarball_sha256"], f"{context}.tarball_sha256"),
            binary_sha256=_require_str(mapping["binary_sha256"], f"{context}.binary_sha256"),
            redirect_chain=_require_str_tuple(
                mapping.get("redirect_chain", ()),
                f"{context}.redirect_chain",
            ),
        )


@dataclass(frozen=True)
class PinnedKeyAnchor:
    fingerprint: str
    file_sha256: str
    filename: str
    armored_public_key: str

    @classmethod
    def from_dict(cls, data: Any, context: str = "pinned_key") -> PinnedKeyAnchor:
        mapping = _require_dict(data, context)
        _check_fields(
            mapping,
            required=frozenset({"fingerprint", "file_sha256", "filename", "armored_public_key"}),
            optional=frozenset(),
            context=context,
        )
        return cls(
            fingerprint=_require_str(mapping["fingerprint"], f"{context}.fingerprint"),
            file_sha256=_require_str(mapping["file_sha256"], f"{context}.file_sha256"),
            filename=_require_str(mapping["filename"], f"{context}.filename"),
            armored_public_key=_require_str(
                mapping["armored_public_key"], f"{context}.armored_public_key"
            ),
        )


@dataclass(frozen=True)
class SignatureEvidence:
    required: bool
    scheme: str
    signer_fingerprint: str | None
    manifest_content: bytes | None
    manifest_sha256: str | None
    signature_content: bytes | None
    signature_sha256: str | None
    manifest_url: str | None
    signature_url: str | None
    pinned_keys: tuple[PinnedKeyAnchor, ...] = ()
    redirect_chain: tuple[str, ...] = ()

    @classmethod
    def from_dict(cls, data: Any, context: str = "signature_evidence") -> SignatureEvidence:
        mapping = _require_dict(data, context)
        _check_fields(
            mapping,
            required=frozenset({"required", "scheme"}),
            optional=frozenset({
                "signer_fingerprint",
                "manifest_content",
                "manifest_sha256",
                "signature_content",
                "signature_sha256",
                "manifest_url",
                "signature_url",
                "pinned_keys",
                "redirect_chain",
            }),
            context=context,
        )
        manifest_raw = mapping.get("manifest_content")
        if isinstance(manifest_raw, str):
            manifest_bytes: bytes | None = manifest_raw.encode("utf-8")
        elif isinstance(manifest_raw, bytes) or manifest_raw is None:
            manifest_bytes = manifest_raw
        else:
            raise RecipeGenerationError(
                "MALFORMED_INPUT",
                f"{context}.manifest_content must be bytes, str or None",
            )

        sig_raw = mapping.get("signature_content")
        if isinstance(sig_raw, str):
            sig_bytes: bytes | None = sig_raw.encode("utf-8")
        elif isinstance(sig_raw, bytes) or sig_raw is None:
            sig_bytes = sig_raw
        else:
            raise RecipeGenerationError(
                "MALFORMED_INPUT",
                f"{context}.signature_content must be bytes, str or None",
            )

        raw_keys = mapping.get("pinned_keys", ())
        if not isinstance(raw_keys, (list, tuple)):
            raise RecipeGenerationError(
                "MALFORMED_INPUT",
                f"{context}.pinned_keys must be a sequence",
            )
        keys = tuple(
            k if isinstance(k, PinnedKeyAnchor) else PinnedKeyAnchor.from_dict(k, f"{context}.pinned_keys[{i}]")
            for i, k in enumerate(raw_keys)
        )

        signer = mapping.get("signer_fingerprint")
        manifest_sha = mapping.get("manifest_sha256")
        signature_sha = mapping.get("signature_sha256")
        manifest_url = mapping.get("manifest_url")
        signature_url = mapping.get("signature_url")

        return cls(
            required=_require_bool(mapping["required"], f"{context}.required"),
            scheme=_require_str(mapping["scheme"], f"{context}.scheme"),
            signer_fingerprint=None if signer is None else _require_str(signer, f"{context}.signer_fingerprint"),
            manifest_content=manifest_bytes,
            manifest_sha256=None if manifest_sha is None else _require_str(manifest_sha, f"{context}.manifest_sha256"),
            signature_content=sig_bytes,
            signature_sha256=None if signature_sha is None else _require_str(signature_sha, f"{context}.signature_sha256"),
            manifest_url=None if manifest_url is None else _require_str(manifest_url, f"{context}.manifest_url"),
            signature_url=None if signature_url is None else _require_str(signature_url, f"{context}.signature_url"),
            pinned_keys=keys,
            redirect_chain=_require_str_tuple(
                mapping.get("redirect_chain", ()),
                f"{context}.redirect_chain",
            ),
        )


@dataclass(frozen=True)
class AuthorizedDependencies:
    provides: tuple[str, ...]
    runtime: tuple[str, ...]
    build_packages: tuple[str, ...]
    repositories: tuple[str, ...]
    keyring: tuple[str, ...]
    apko_dev_extra_packages: tuple[str, ...] = ("npm", "busybox")

    @classmethod
    def from_dict(cls, data: Any, context: str = "authorized_dependencies") -> AuthorizedDependencies:
        mapping = _require_dict(data, context)
        _check_fields(
            mapping,
            required=frozenset({
                "provides",
                "runtime",
                "build_packages",
                "repositories",
                "keyring",
            }),
            optional=frozenset({"apko_dev_extra_packages"}),
            context=context,
        )
        return cls(
            provides=_require_str_tuple(mapping["provides"], f"{context}.provides"),
            runtime=_require_str_tuple(mapping["runtime"], f"{context}.runtime"),
            build_packages=_require_str_tuple(mapping["build_packages"], f"{context}.build_packages"),
            repositories=_require_str_tuple(mapping["repositories"], f"{context}.repositories"),
            keyring=_require_str_tuple(mapping["keyring"], f"{context}.keyring"),
            apko_dev_extra_packages=_require_str_tuple(
                mapping.get("apko_dev_extra_packages", ("npm", "busybox")),
                f"{context}.apko_dev_extra_packages",
            ),
        )


@dataclass(frozen=True)
class ApprovedTemplate:
    template_id: str
    template_version: str
    melange_template_content: str
    melange_template_sha256: str
    apko_run_template_content: str | None = None
    apko_run_template_sha256: str | None = None
    apko_dev_template_content: str | None = None
    apko_dev_template_sha256: str | None = None

    @property
    def template_identity(self) -> str:
        """Deterministic cryptographic identity of the template set.

        Any modification to template ID, version, or template bytes yields a new identity.
        """
        actual_melange_sha = sha256_hex(self.melange_template_content)
        actual_apko_run_sha = (
            sha256_hex(self.apko_run_template_content)
            if self.apko_run_template_content is not None
            else None
        )
        actual_apko_dev_sha = (
            sha256_hex(self.apko_dev_template_content)
            if self.apko_dev_template_content is not None
            else None
        )
        payload = {
            "template_id": self.template_id,
            "template_version": self.template_version,
            "melange_template_sha256": actual_melange_sha,
            "apko_run_template_sha256": actual_apko_run_sha,
            "apko_dev_template_sha256": actual_apko_dev_sha,
        }
        return sha256_hex(canonical_json_bytes(payload))

    @classmethod
    def from_dict(cls, data: Any, context: str = "approved_template") -> ApprovedTemplate:
        mapping = _require_dict(data, context)
        _check_fields(
            mapping,
            required=frozenset({
                "template_id",
                "template_version",
                "melange_template_content",
                "melange_template_sha256",
            }),
            optional=frozenset({
                "apko_run_template_content",
                "apko_run_template_sha256",
                "apko_dev_template_content",
                "apko_dev_template_sha256",
            }),
            context=context,
        )
        apko_run = mapping.get("apko_run_template_content")
        apko_run_sha = mapping.get("apko_run_template_sha256")
        apko_dev = mapping.get("apko_dev_template_content")
        apko_dev_sha = mapping.get("apko_dev_template_sha256")
        return cls(
            template_id=_require_str(mapping["template_id"], f"{context}.template_id"),
            template_version=_require_str(mapping["template_version"], f"{context}.template_version"),
            melange_template_content=_require_str(
                mapping["melange_template_content"], f"{context}.melange_template_content"
            ),
            melange_template_sha256=_require_str(
                mapping["melange_template_sha256"], f"{context}.melange_template_sha256"
            ),
            apko_run_template_content=None if apko_run is None else _require_str(apko_run, f"{context}.apko_run_template_content"),
            apko_run_template_sha256=None if apko_run_sha is None else _require_str(apko_run_sha, f"{context}.apko_run_template_sha256"),
            apko_dev_template_content=None if apko_dev is None else _require_str(apko_dev, f"{context}.apko_dev_template_content"),
            apko_dev_template_sha256=None if apko_dev_sha is None else _require_str(apko_dev_sha, f"{context}.apko_dev_template_sha256"),
        )


@dataclass(frozen=True)
class OriginIdentity:
    vendor: str
    product: str
    cpe_vendor: str
    cpe_product: str
    license: str
    source_commit: str
    package_url: str
    allowed_hosts: tuple[str, ...]

    @classmethod
    def from_dict(cls, data: Any, context: str = "origin_identity") -> OriginIdentity:
        mapping = _require_dict(data, context)
        _check_fields(
            mapping,
            required=frozenset({
                "vendor",
                "product",
                "cpe_vendor",
                "cpe_product",
                "license",
                "source_commit",
                "package_url",
                "allowed_hosts",
            }),
            optional=frozenset(),
            context=context,
        )
        return cls(
            vendor=_require_str(mapping["vendor"], f"{context}.vendor"),
            product=_require_str(mapping["product"], f"{context}.product"),
            cpe_vendor=_require_str(mapping["cpe_vendor"], f"{context}.cpe_vendor"),
            cpe_product=_require_str(mapping["cpe_product"], f"{context}.cpe_product"),
            license=_require_str(mapping["license"], f"{context}.license"),
            source_commit=_require_str(mapping["source_commit"], f"{context}.source_commit"),
            package_url=_require_str(mapping["package_url"], f"{context}.package_url"),
            allowed_hosts=_require_str_tuple(mapping["allowed_hosts"], f"{context}.allowed_hosts"),
        )


@dataclass(frozen=True)
class CoverageMetadata:
    required: bool
    assessment_present: bool
    assessment_sha256: str | None
    scope: str | None
    subject_hashes: dict[str, str]
    embedded_components: dict[str, dict[str, str]]
    baseline_components: dict[str, dict[str, str]] | None = None
    baseline_fixed_cves: tuple[str, ...] = ()
    candidate_fixed_cves: tuple[str, ...] = ()
    unfixed_known_cves: tuple[str, ...] = ()

    @classmethod
    def from_dict(cls, data: Any, context: str = "coverage_metadata") -> CoverageMetadata:
        mapping = _require_dict(data, context)
        _check_fields(
            mapping,
            required=frozenset({
                "required",
                "assessment_present",
            }),
            optional=frozenset({
                "assessment_sha256",
                "scope",
                "subject_hashes",
                "embedded_components",
                "baseline_components",
                "baseline_fixed_cves",
                "candidate_fixed_cves",
                "unfixed_known_cves",
            }),
            context=context,
        )
        raw_subjects = _require_dict(mapping.get("subject_hashes", {}), f"{context}.subject_hashes")
        subject_hashes = {
            _require_str(k, f"{context}.subject_hashes.key"): _require_str(v, f"{context}.subject_hashes[{k}]")
            for k, v in raw_subjects.items()
        }
        raw_components = _require_dict(mapping.get("embedded_components", {}), f"{context}.embedded_components")
        embedded_components: dict[str, dict[str, str]] = {}
        for arch, comp_map in raw_components.items():
            arch_key = _require_str(arch, f"{context}.embedded_components.arch")
            comp_dict = _require_dict(comp_map, f"{context}.embedded_components[{arch_key}]")
            embedded_components[arch_key] = {
                _require_str(ck, f"{context}.embedded_components[{arch_key}].key"): _require_str(
                    cv, f"{context}.embedded_components[{arch_key}][{ck}]"
                )
                for ck, cv in comp_dict.items()
            }

        raw_baseline = mapping.get("baseline_components")
        baseline_components: dict[str, dict[str, str]] | None = None
        if raw_baseline is not None:
            base_dict = _require_dict(raw_baseline, f"{context}.baseline_components")
            baseline_components = {}
            for arch, comp_map in base_dict.items():
                arch_key = _require_str(arch, f"{context}.baseline_components.arch")
                comp_dict = _require_dict(comp_map, f"{context}.baseline_components[{arch_key}]")
                baseline_components[arch_key] = {
                    _require_str(ck, f"{context}.baseline_components[{arch_key}].key"): _require_str(
                        cv, f"{context}.baseline_components[{arch_key}][{ck}]"
                    )
                    for ck, cv in comp_dict.items()
                }

        sha = mapping.get("assessment_sha256")
        scope = mapping.get("scope")
        return cls(
            required=_require_bool(mapping["required"], f"{context}.required"),
            assessment_present=_require_bool(mapping["assessment_present"], f"{context}.assessment_present"),
            assessment_sha256=None if sha is None else _require_str(sha, f"{context}.assessment_sha256"),
            scope=None if scope is None else _require_str(scope, f"{context}.scope"),
            subject_hashes=subject_hashes,
            embedded_components=embedded_components,
            baseline_components=baseline_components,
            baseline_fixed_cves=_require_str_tuple(
                mapping.get("baseline_fixed_cves", ()), f"{context}.baseline_fixed_cves"
            ),
            candidate_fixed_cves=_require_str_tuple(
                mapping.get("candidate_fixed_cves", ()), f"{context}.candidate_fixed_cves"
            ),
            unfixed_known_cves=_require_str_tuple(
                mapping.get("unfixed_known_cves", ()), f"{context}.unfixed_known_cves"
            ),
        )


@dataclass(frozen=True)
class GateEnforcementPolicy:
    trust_gate_required: bool = True
    scan_gate_required: bool = True
    d41_coverage_required: bool = True
    d46_non_regression_required: bool = True

    @classmethod
    def from_dict(cls, data: Any, context: str = "gate_policy") -> GateEnforcementPolicy:
        mapping = _require_dict(data, context)
        _check_fields(
            mapping,
            required=frozenset(),
            optional=frozenset({
                "trust_gate_required",
                "scan_gate_required",
                "d41_coverage_required",
                "d46_non_regression_required",
            }),
            context=context,
        )
        return cls(
            trust_gate_required=_require_bool(
                mapping.get("trust_gate_required", True), f"{context}.trust_gate_required"
            ),
            scan_gate_required=_require_bool(
                mapping.get("scan_gate_required", True), f"{context}.scan_gate_required"
            ),
            d41_coverage_required=_require_bool(
                mapping.get("d41_coverage_required", True), f"{context}.d41_coverage_required"
            ),
            d46_non_regression_required=_require_bool(
                mapping.get("d46_non_regression_required", True), f"{context}.d46_non_regression_required"
            ),
        )


@dataclass(frozen=True)
class CanonicalReleaseDefinition:
    family: str
    unit: str
    upstream_version: str
    epoch: int
    allowed_official_urls: tuple[str, ...]
    architectures: dict[str, ArchitectureArtifact]
    signature_evidence: SignatureEvidence
    authorized_dependencies: AuthorizedDependencies
    approved_template: ApprovedTemplate
    origin_identity: OriginIdentity
    coverage_metadata: CoverageMetadata
    gate_policy: GateEnforcementPolicy = field(default_factory=GateEnforcementPolicy)
    route_active: bool = False
    evidence_origin: str = "official_pinned_artifacts"

    @classmethod
    def from_dict(cls, data: Any) -> CanonicalReleaseDefinition:
        mapping = _require_dict(data, "release_definition")
        _check_fields(
            mapping,
            required=frozenset({
                "family",
                "unit",
                "upstream_version",
                "allowed_official_urls",
                "architectures",
                "signature_evidence",
                "authorized_dependencies",
                "approved_template",
                "origin_identity",
                "coverage_metadata",
            }),
            optional=frozenset({
                "epoch",
                "gate_policy",
                "route_active",
                "evidence_origin",
            }),
            context="release_definition",
        )

        raw_archs = _require_dict(mapping["architectures"], "release_definition.architectures")
        architectures: dict[str, ArchitectureArtifact] = {}
        for arch_name, arch_val in raw_archs.items():
            key = _require_str(arch_name, "release_definition.architectures.key")
            item = (
                arch_val
                if isinstance(arch_val, ArchitectureArtifact)
                else ArchitectureArtifact.from_dict(arch_val, f"release_definition.architectures[{key}]")
            )
            architectures[key] = item

        sig = mapping["signature_evidence"]
        sig_obj = sig if isinstance(sig, SignatureEvidence) else SignatureEvidence.from_dict(sig)

        deps = mapping["authorized_dependencies"]
        deps_obj = deps if isinstance(deps, AuthorizedDependencies) else AuthorizedDependencies.from_dict(deps)

        tmpl = mapping["approved_template"]
        tmpl_obj = tmpl if isinstance(tmpl, ApprovedTemplate) else ApprovedTemplate.from_dict(tmpl)

        origin = mapping["origin_identity"]
        origin_obj = origin if isinstance(origin, OriginIdentity) else OriginIdentity.from_dict(origin)

        cov = mapping["coverage_metadata"]
        cov_obj = cov if isinstance(cov, CoverageMetadata) else CoverageMetadata.from_dict(cov)

        gates = mapping.get("gate_policy")
        gates_obj = (
            GateEnforcementPolicy()
            if gates is None
            else (gates if isinstance(gates, GateEnforcementPolicy) else GateEnforcementPolicy.from_dict(gates))
        )

        evidence_origin = _require_str(
            mapping.get("evidence_origin", "official_pinned_artifacts"),
            "release_definition.evidence_origin",
        )
        if evidence_origin.strip().lower() in FORBIDDEN_EVIDENCE_ORIGINS:
            raise RecipeGenerationError(
                "UNTRUSTED_AI_INPUT",
                f"evidence_origin '{evidence_origin}' is not an official verifiable artifact source",
            )

        return cls(
            family=_require_str(mapping["family"], "release_definition.family"),
            unit=_require_str(mapping["unit"], "release_definition.unit"),
            upstream_version=_require_str(mapping["upstream_version"], "release_definition.upstream_version"),
            epoch=_require_int(mapping.get("epoch", 0), "release_definition.epoch"),
            allowed_official_urls=_require_str_tuple(
                mapping["allowed_official_urls"], "release_definition.allowed_official_urls"
            ),
            architectures=architectures,
            signature_evidence=sig_obj,
            authorized_dependencies=deps_obj,
            approved_template=tmpl_obj,
            origin_identity=origin_obj,
            coverage_metadata=cov_obj,
            gate_policy=gates_obj,
            route_active=_require_bool(mapping.get("route_active", False), "release_definition.route_active"),
            evidence_origin=evidence_origin,
        )


@dataclass(frozen=True)
class EligibilityResult:
    eligible: bool
    status: str  # "ELIGIBLE", "HOLD", "REFUSED"
    refused: bool
    hold_required: bool
    reason_code: str
    detail: str
    gates_verified: dict[str, bool]

    def to_dict(self) -> dict[str, Any]:
        return {
            "detail": self.detail,
            "eligible": self.eligible,
            "gates_verified": dict(sorted(self.gates_verified.items())),
            "hold_required": self.hold_required,
            "reason_code": self.reason_code,
            "refused": self.refused,
            "status": self.status,
        }


@dataclass(frozen=True)
class ReleaseLock:
    schema_version: int
    generator_version: str
    family: str
    unit: str
    package_name: str
    upstream_version: str
    epoch: int
    template_identity: str
    signer_fingerprint: str
    manifest_sha256: str
    signature_sha256: str
    coverage_assessment_sha256: str
    architectures: dict[str, dict[str, str]]
    melange_yaml_sha256: str
    apko_yaml_sha256: dict[str, str]
    pins_text: str
    pins_sha256: str
    lock_sha256: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "apko_yaml_sha256": dict(sorted(self.apko_yaml_sha256.items())),
            "architectures": {k: dict(sorted(v.items())) for k, v in sorted(self.architectures.items())},
            "coverage_assessment_sha256": self.coverage_assessment_sha256,
            "epoch": self.epoch,
            "family": self.family,
            "generator_version": self.generator_version,
            "lock_sha256": self.lock_sha256,
            "manifest_sha256": self.manifest_sha256,
            "melange_yaml_sha256": self.melange_yaml_sha256,
            "package_name": self.package_name,
            "pins_sha256": self.pins_sha256,
            "pins_text": self.pins_text,
            "schema_version": self.schema_version,
            "signature_sha256": self.signature_sha256,
            "signer_fingerprint": self.signer_fingerprint,
            "template_identity": self.template_identity,
            "unit": self.unit,
            "upstream_version": self.upstream_version,
        }

    def to_canonical_bytes(self) -> bytes:
        return canonical_json_bytes(self.to_dict())


@dataclass(frozen=True)
class ProvenanceReport:
    schema_version: int
    generator_version: str
    family: str
    unit: str
    upstream_version: str
    origin_identity: dict[str, Any]
    template_identity: str
    verified_signer: str
    pinned_keys_count: int
    manifest_sha256: str
    signature_sha256: str
    coverage_assessment_sha256: str
    architectures_verified: tuple[str, ...]
    d21_window_independent: bool
    gates: dict[str, str]
    output_hashes: dict[str, str]
    provenance_sha256: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "architectures_verified": list(self.architectures_verified),
            "coverage_assessment_sha256": self.coverage_assessment_sha256,
            "d21_window_independent": self.d21_window_independent,
            "family": self.family,
            "gates": dict(sorted(self.gates.items())),
            "generator_version": self.generator_version,
            "manifest_sha256": self.manifest_sha256,
            "origin_identity": dict(sorted(self.origin_identity.items())),
            "output_hashes": dict(sorted(self.output_hashes.items())),
            "pinned_keys_count": self.pinned_keys_count,
            "provenance_sha256": self.provenance_sha256,
            "schema_version": self.schema_version,
            "signature_sha256": self.signature_sha256,
            "template_identity": self.template_identity,
            "unit": self.unit,
            "upstream_version": self.upstream_version,
            "verified_signer": self.verified_signer,
        }

    def to_canonical_bytes(self) -> bytes:
        return canonical_json_bytes(self.to_dict())


@dataclass(frozen=True)
class GenerationResult:
    eligibility: EligibilityResult
    melange_recipe_yaml: str | None
    melange_recipe_bytes: bytes | None
    yaml_sha256: str | None
    apko_configs: dict[str, str]
    apko_sha256: dict[str, str]
    release_lock: ReleaseLock | None
    provenance_report: ProvenanceReport | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "apko_configs": dict(sorted(self.apko_configs.items())),
            "apko_sha256": dict(sorted(self.apko_sha256.items())),
            "eligibility": self.eligibility.to_dict(),
            "melange_recipe_yaml": self.melange_recipe_yaml,
            "provenance_report": None if self.provenance_report is None else self.provenance_report.to_dict(),
            "release_lock": None if self.release_lock is None else self.release_lock.to_dict(),
            "yaml_sha256": self.yaml_sha256,
        }
