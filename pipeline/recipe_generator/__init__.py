"""Deterministic Melange and Apko recipe generator package for Factory Distroless V2."""
from __future__ import annotations

from .models import (
    GENERATOR_VERSION,
    ApprovedTemplate,
    ArchitectureArtifact,
    AuthorizedDependencies,
    CanonicalReleaseDefinition,
    CoverageMetadata,
    EligibilityResult,
    GateEnforcementPolicy,
    GenerationResult,
    OriginIdentity,
    PinnedKeyAnchor,
    ProvenanceReport,
    RecipeGenerationError,
    ReleaseLock,
    SignatureEvidence,
    canonical_json_bytes,
    sha256_hex,
)
from .pins_checker import PinsCheckResult, format_pins_text, run_bash_pins_checker, verify_recipe_pins
from .renderer import evaluate_release, generate_recipe, load_origins_policy
from .resolver import (
    load_approved_templates,
    load_coverage_metadata,
    load_pinned_keys,
    resolve_node_release_from_evidence,
)


def prepare_mechanical_pr_contract(*args, **kwargs):
    from .cli import prepare_mechanical_pr_contract as _prepare

    return _prepare(*args, **kwargs)


__all__ = [
    "GENERATOR_VERSION",
    "ApprovedTemplate",
    "ArchitectureArtifact",
    "AuthorizedDependencies",
    "CanonicalReleaseDefinition",
    "CoverageMetadata",
    "EligibilityResult",
    "GateEnforcementPolicy",
    "GenerationResult",
    "OriginIdentity",
    "PinnedKeyAnchor",
    "PinsCheckResult",
    "ProvenanceReport",
    "RecipeGenerationError",
    "ReleaseLock",
    "SignatureEvidence",
    "canonical_json_bytes",
    "evaluate_release",
    "format_pins_text",
    "generate_recipe",
    "load_approved_templates",
    "load_coverage_metadata",
    "load_origins_policy",
    "load_pinned_keys",
    "prepare_mechanical_pr_contract",
    "resolve_node_release_from_evidence",
    "run_bash_pins_checker",
    "sha256_hex",
    "verify_recipe_pins",
]
