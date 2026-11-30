"""Canonical domain models for the deterministic Melange and Apko recipe generator.

Two inputs are kept apart on purpose:

- the candidate ``CanonicalReleaseDefinition``: release data and evidence that a candidate (a mechanical PR,
  a resolver run over a checkout) brings. It never carries trust: keys, the key set, templates or policy are
  refused as input (``TRUST_INPUT_REFUSED``);
- the ``TrustPolicy``: origins policy, pinned release keys, the signature verifier, the approved templates and
  the approved D41/D46 evidence, read from a trust commit in the git object store by
  ``resolver.load_trust_policy`` and checked against the registry that the same commit carries.

All data structures are immutable and validated fail-closed: unknown fields, malformed types, AI-sourced
payloads, arbitrary YAML/shell fragments, or missing mandatory fields raise a controlled RecipeGenerationError.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import json
from typing import Any

GENERATOR_VERSION = "2.0.0"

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

# Trust material that a candidate input may never bring: the trust policy decides these, not the candidate.
TRUST_INPUT_KEYS = frozenset({
    "pinned_keys",
    "trusted_keys",
    "keyring_files",
    "approved_template",
    "approved_templates",
    "templates",
    "template_content",
    "trust_policy",
    "trust_anchors",
    "origins_policy",
    "verifier",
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

# Gate states. PASS: verified by the generator. HOLD: required evidence is absent, unapproved or divergent.
# REQUIRED_DOWNSTREAM: the generator does not verify it; a named later step must. NOT_OBSERVED/RECORDED:
# informational, never counted as verification.
GATE_PASS = "PASS"
# DECLARED: the generator checked it against the trust commit the caller named, but cannot prove that commit is
# the protected base; it is never counted as verified (gates_verified false) and TRUST_BINDING stays downstream.
GATE_DECLARED = "DECLARED"
GATE_HOLD = "HOLD"
GATE_DOWNSTREAM = "REQUIRED_DOWNSTREAM"
GATE_NOT_OBSERVED = "NOT_OBSERVED"
GATE_RECORDED = "RECORDED_BY_COLLECTOR"

# The contract never claims that the trust commit is the protected base: the caller asserts it.
TRUST_BINDING = "CALLER_ASSERTED"

# Gates that may be DECLARED instead of PASS for ELIGIBLE: their check runs against the trust commit the caller
# asserts (trust_binding CALLER_ASSERTED); only the #218 wrapper binds that commit to the protected base.
DECLARED_GATES = ("TRUST_ROOT", "GENERATOR_CODE")
# Gates that must be PASS (or DECLARED, for DECLARED_GATES) for ELIGIBLE, in the order used to pick the reason
# code of a HOLD.
ELIGIBILITY_GATES = (
    "TRUST_ROOT",
    "GENERATOR_CODE",
    "CANDIDATE_TREE",
    "ORIGIN_URLS",
    "ARCHITECTURES",
    "DEPENDENCIES",
    "SIGNATURE",
    "CHECKSUMS",
    "TEMPLATES",
    "PINS_CHECK",
    "D41_EVIDENCE",
    "D46_NON_REGRESSION",
)
# Gates the generator never verifies; each names the step that must.
DOWNSTREAM_GATES = {
    "BINARY_HASHES": "bin/node hashes come from PINS (derive-binary-hash.sh); the recipe checks them at build",
    "BUILD_FETCH": "melange fetch checks expected-sha256 of each tarball at build",
    "D41_VERDICT": "coverage verdict of the D41 gate over the built image (node_gate)",
    "SCAN": "vulnerability scan of the built image",
    "TRUST": "trust gate of the build and publish pipeline",
    "TRUST_BINDING": "the #218 wrapper authenticates the trust commit as the protected develop base and runs the "
    "generator code of that commit; until then TRUST_ROOT and GENERATOR_CODE are DECLARED",
}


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
    trust_fields = keys & TRUST_INPUT_KEYS
    if trust_fields:
        raise RecipeGenerationError(
            "TRUST_INPUT_REFUSED",
            f"{context} carries trust material {sorted(trust_fields)}; keys, templates and policy come only "
            "from the trust commit",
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


def _optional_str(value: Any, name: str) -> str | None:
    return None if value is None else _require_str(value, name)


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


def _require_bytes(value: Any, name: str) -> bytes | None:
    if value is None or isinstance(value, bytes):
        return value
    if isinstance(value, str):
        return value.encode("utf-8")
    raise RecipeGenerationError("MALFORMED_INPUT", f"{name} must be bytes, str or None")


@dataclass(frozen=True)
class ArchitectureArtifact:
    arch: str
    melange_arch: str
    platform: str
    tarball_name: str
    download_url: str
    tarball_sha256: str
    binary_sha256: str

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
            optional=frozenset(),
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
        )


@dataclass(frozen=True)
class AcquisitionRecord:
    """What a collector observed when it fetched one authorized URL, bound to the bytes it received.

    ``observed_urls`` starts with the requested URL and lists every hop, the last one being the URL that
    served the bytes. The generator checks each hop against the policy and the digest against the verified
    one; it cannot check that the collector told the truth, so the record stays "recorded by collector".
    """

    requested_url: str
    observed_urls: tuple[str, ...]
    received_sha256: str
    collector: str

    @classmethod
    def from_dict(cls, data: Any, context: str = "acquisition") -> AcquisitionRecord:
        mapping = _require_dict(data, context)
        _check_fields(
            mapping,
            required=frozenset({"requested_url", "observed_urls", "received_sha256", "collector"}),
            optional=frozenset(),
            context=context,
        )
        return cls(
            requested_url=_require_str(mapping["requested_url"], f"{context}.requested_url"),
            observed_urls=_require_str_tuple(mapping["observed_urls"], f"{context}.observed_urls"),
            received_sha256=_require_str(mapping["received_sha256"], f"{context}.received_sha256"),
            collector=_require_str(mapping["collector"], f"{context}.collector"),
        )


@dataclass(frozen=True)
class PinnedKeyAnchor:
    fingerprint: str
    file_sha256: str
    filename: str
    armored_public_key: bytes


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
            }),
            context=context,
        )
        return cls(
            required=_require_bool(mapping["required"], f"{context}.required"),
            scheme=_require_str(mapping["scheme"], f"{context}.scheme"),
            signer_fingerprint=_optional_str(mapping.get("signer_fingerprint"), f"{context}.signer_fingerprint"),
            manifest_content=_require_bytes(mapping.get("manifest_content"), f"{context}.manifest_content"),
            manifest_sha256=_optional_str(mapping.get("manifest_sha256"), f"{context}.manifest_sha256"),
            signature_content=_require_bytes(mapping.get("signature_content"), f"{context}.signature_content"),
            signature_sha256=_optional_str(mapping.get("signature_sha256"), f"{context}.signature_sha256"),
            manifest_url=_optional_str(mapping.get("manifest_url"), f"{context}.manifest_url"),
            signature_url=_optional_str(mapping.get("signature_url"), f"{context}.signature_url"),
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
    """Template set of a unit as read from the trust commit; never built from candidate input."""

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
        """Deterministic identity of the template set: any change to ID, version or bytes yields a new one."""
        payload = {
            "template_id": self.template_id,
            "template_version": self.template_version,
            "melange_template_sha256": sha256_hex(self.melange_template_content),
            "apko_run_template_sha256": (
                sha256_hex(self.apko_run_template_content)
                if self.apko_run_template_content is not None
                else None
            ),
            "apko_dev_template_sha256": (
                sha256_hex(self.apko_dev_template_content)
                if self.apko_dev_template_content is not None
                else None
            ),
        }
        return sha256_hex(canonical_json_bytes(payload))


@dataclass(frozen=True)
class TrustedBlob:
    """One file of the trust commit: path, SHA-256 of its bytes and the bytes, as git returned them."""

    path: str
    sha256: str
    content: bytes


@dataclass(frozen=True)
class TrustPolicy:
    """Trust of one unit, loaded from ``trust_commit`` by ``resolver.load_trust_policy``.

    Every blob comes from the git object store at that commit (replace refs ignored), never from the
    candidate's working tree. The renderer checks again that the blobs agree with the registry in
    ``origins`` before it uses them, and records ``identity()`` in the provenance report.
    """

    trust_commit: str
    family: str
    unit: str
    origins_blob: TrustedBlob
    origins: dict[str, Any]
    pinned_file: TrustedBlob
    pinned_keys: tuple[PinnedKeyAnchor, ...]
    verifier: TrustedBlob
    templates: ApprovedTemplate
    template_blobs: tuple[TrustedBlob, ...]
    approved_assessment: TrustedBlob | None
    approved_non_regression: TrustedBlob | None
    package_files: tuple[tuple[str, str], ...]  # (path, sha256) of every generator file at the trust commit
    # (path, sha256) of the regular files directly in the unit's release directory at the trust commit (helper
    # scripts, README), the verifier excluded (it is a trust anchor of its own); P3-3.
    release_files: tuple[tuple[str, str], ...] = ()
    # (path, executable) of the same files and of the verifier, from the git mode at the trust commit (100755 or
    # 100644): a candidate that flips the execute bit changes the script (P3 of #291).
    release_modes: tuple[tuple[str, bool], ...] = ()

    def identity(self) -> dict[str, Any]:
        return {
            "approved_assessment_sha256": (
                None if self.approved_assessment is None else self.approved_assessment.sha256
            ),
            "approved_non_regression_sha256": (
                None if self.approved_non_regression is None else self.approved_non_regression.sha256
            ),
            # Which commit is the protected base is the caller's assertion; only the consumer (#218) binds it.
            "binding": TRUST_BINDING,
            "key_fingerprints": sorted(k.fingerprint for k in self.pinned_keys),
            "keys_pinned_sha256": self.pinned_file.sha256,
            "origins_sha256": self.origins_blob.sha256,
            "source": "git-commit",
            "template_identity": self.templates.template_identity,
            "templates": {blob.path: blob.sha256 for blob in self.template_blobs},
            "trust_commit": self.trust_commit,
            "verifier": {"path": self.verifier.path, "sha256": self.verifier.sha256},
        }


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
    """Which D41/D46 evidence the candidate brings: the SHA-256 of its files, nothing parsed from them.

    The generator reads the content only from the approved copy in the trust commit and requires the
    candidate copy to have the same bytes.
    """

    required: bool
    assessment_sha256: str | None
    non_regression_sha256: str | None = None

    @classmethod
    def from_dict(cls, data: Any, context: str = "coverage_metadata") -> CoverageMetadata:
        mapping = _require_dict(data, context)
        _check_fields(
            mapping,
            required=frozenset({"required"}),
            optional=frozenset({"assessment_sha256", "non_regression_sha256"}),
            context=context,
        )
        return cls(
            required=_require_bool(mapping["required"], f"{context}.required"),
            assessment_sha256=_optional_str(mapping.get("assessment_sha256"), f"{context}.assessment_sha256"),
            non_regression_sha256=_optional_str(
                mapping.get("non_regression_sha256"), f"{context}.non_regression_sha256"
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
    origin_identity: OriginIdentity
    coverage_metadata: CoverageMetadata
    gate_policy: GateEnforcementPolicy = field(default_factory=GateEnforcementPolicy)
    route_active: bool = False
    evidence_origin: str = "official_pinned_artifacts"
    acquisitions: tuple[AcquisitionRecord, ...] = ()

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
                "origin_identity",
                "coverage_metadata",
            }),
            optional=frozenset({
                "epoch",
                "gate_policy",
                "route_active",
                "evidence_origin",
                "acquisitions",
            }),
            context="release_definition",
        )

        raw_archs = _require_dict(mapping["architectures"], "release_definition.architectures")
        architectures: dict[str, ArchitectureArtifact] = {}
        for arch_name, arch_val in raw_archs.items():
            key = _require_str(arch_name, "release_definition.architectures.key")
            architectures[key] = (
                arch_val
                if isinstance(arch_val, ArchitectureArtifact)
                else ArchitectureArtifact.from_dict(arch_val, f"release_definition.architectures[{key}]")
            )

        sig = mapping["signature_evidence"]
        sig_obj = sig if isinstance(sig, SignatureEvidence) else SignatureEvidence.from_dict(sig)

        deps = mapping["authorized_dependencies"]
        deps_obj = deps if isinstance(deps, AuthorizedDependencies) else AuthorizedDependencies.from_dict(deps)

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

        raw_acq = mapping.get("acquisitions", ())
        if not isinstance(raw_acq, (list, tuple)):
            raise RecipeGenerationError("MALFORMED_INPUT", "release_definition.acquisitions must be a sequence")
        acquisitions = tuple(
            item if isinstance(item, AcquisitionRecord)
            else AcquisitionRecord.from_dict(item, f"release_definition.acquisitions[{idx}]")
            for idx, item in enumerate(raw_acq)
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
            origin_identity=origin_obj,
            coverage_metadata=cov_obj,
            gate_policy=gates_obj,
            route_active=_require_bool(mapping.get("route_active", False), "release_definition.route_active"),
            evidence_origin=evidence_origin,
            acquisitions=acquisitions,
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
    gates: dict[str, str] = field(default_factory=dict)
    downstream_gates_required: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "detail": self.detail,
            "downstream_gates_required": list(self.downstream_gates_required),
            "eligible": self.eligible,
            "gates": dict(sorted(self.gates.items())),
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
    trust_commit: str
    signer_fingerprint: str
    manifest_sha256: str
    coverage_assessment_sha256: str
    architectures: dict[str, dict[str, str]]
    melange_yaml_sha256: str
    apko_yaml_sha256: dict[str, str]
    pins_text: str
    pins_sha256: str
    lock_sha256: str

    def payload(self) -> dict[str, Any]:
        """Every field except ``pins_text`` and ``lock_sha256``: the bytes that ``lock_sha256`` covers."""
        return {
            "apko_yaml_sha256": dict(sorted(self.apko_yaml_sha256.items())),
            "architectures": {k: dict(sorted(v.items())) for k, v in sorted(self.architectures.items())},
            "coverage_assessment_sha256": self.coverage_assessment_sha256,
            "epoch": self.epoch,
            "family": self.family,
            "generator_version": self.generator_version,
            "manifest_sha256": self.manifest_sha256,
            "melange_yaml_sha256": self.melange_yaml_sha256,
            "package_name": self.package_name,
            "pins_sha256": self.pins_sha256,
            "schema_version": self.schema_version,
            "signer_fingerprint": self.signer_fingerprint,
            "template_identity": self.template_identity,
            "trust_commit": self.trust_commit,
            "unit": self.unit,
            "upstream_version": self.upstream_version,
        }

    def to_dict(self) -> dict[str, Any]:
        return {**self.payload(), "lock_sha256": self.lock_sha256, "pins_text": self.pins_text}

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
    trust_root: dict[str, Any]
    template_identity: str
    verified_signer: str
    signature_verifier: dict[str, Any]
    manifest_sha256: str
    signature_receipt_sha256: str
    coverage_assessment_sha256: str
    architectures_verified: tuple[str, ...]
    hash_sources: dict[str, str]
    acquisition: dict[str, Any]
    d21_window_independent: bool
    gates: dict[str, str]
    output_hashes: dict[str, str]
    provenance_sha256: str

    def payload(self) -> dict[str, Any]:
        return {
            "acquisition": self.acquisition,
            "architectures_verified": list(self.architectures_verified),
            "coverage_assessment_sha256": self.coverage_assessment_sha256,
            "d21_window_independent": self.d21_window_independent,
            "family": self.family,
            "gates": dict(sorted(self.gates.items())),
            "generator_version": self.generator_version,
            "hash_sources": dict(sorted(self.hash_sources.items())),
            "manifest_sha256": self.manifest_sha256,
            "origin_identity": dict(sorted(self.origin_identity.items())),
            "output_hashes": dict(sorted(self.output_hashes.items())),
            "schema_version": self.schema_version,
            "signature_receipt_sha256": self.signature_receipt_sha256,
            "signature_verifier": self.signature_verifier,
            "template_identity": self.template_identity,
            "trust_root": self.trust_root,
            "unit": self.unit,
            "upstream_version": self.upstream_version,
            "verified_signer": self.verified_signer,
        }

    def to_dict(self) -> dict[str, Any]:
        return {**self.payload(), "provenance_sha256": self.provenance_sha256}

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
