"""Programmatic and CLI contract for #218 (mechanical PR automation) and #179 (recurring schedule).

Produces a deterministic, fail-closed mechanical update contract payload from verified release evidence,
without modifying workflows and without a second PR integrator. Trust comes only from ``--trust-commit``:
the caller (#218) passes the base commit of the protected branch and checks that it is that commit; the
generator reads keys, verifier, templates and approved evidence from it and records it in the contract.
Exit code 0 and ELIGIBLE mean "consistent with the trust commit the caller gave" (trust_binding
CALLER_ASSERTED), never authority to emit a mechanical PR by themselves.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Any

if not __package__:
    _REPO_ROOT = Path(__file__).resolve().parents[2]
    if str(_REPO_ROOT) not in sys.path:
        sys.path.insert(0, str(_REPO_ROOT))
    __package__ = "pipeline.recipe_generator"

from .models import (
    GENERATOR_VERSION,
    AcquisitionRecord,
    TRUST_BINDING,
    CanonicalReleaseDefinition,
    GenerationResult,
    RecipeGenerationError,
    TrustPolicy,
    canonical_json_bytes,
)
from .pins_checker import verify_recipe_pins
from .renderer import evaluate_release
from .resolver import load_trust_policy, resolve_node_release_from_evidence

CONTRACT_NAME = "factory-recipe-generator-d19-v3"


def _read_acquisitions(path: str | None) -> tuple[AcquisitionRecord, ...]:
    """The producer's acquisition records; each is checked again by the renderer (step 10) against the
    verified digests and the URL policy of the trust commit. Absent: none (ACQUISITION_PATH NOT_OBSERVED)."""
    if path is None:
        return ()
    try:
        data = json.loads(Path(path).read_bytes())
    except (OSError, ValueError) as exc:
        raise RecipeGenerationError("MALFORMED_INPUT", f"--acquisitions: cannot read a JSON list: {exc}") from exc
    if not isinstance(data, list):
        raise RecipeGenerationError("MALFORMED_INPUT", "--acquisitions: the file must hold a JSON list")
    return tuple(AcquisitionRecord.from_dict(item, f"acquisitions[{idx}]") for idx, item in enumerate(data))


def _identity(definition: CanonicalReleaseDefinition | dict[str, Any]) -> tuple[str, str, str, bool]:
    if isinstance(definition, CanonicalReleaseDefinition):
        return definition.family, definition.unit, definition.upstream_version, definition.route_active
    if isinstance(definition, dict):
        return (
            str(definition.get("family", "unknown")),
            str(definition.get("unit", "unknown")),
            str(definition.get("upstream_version", "unknown")),
            definition.get("route_active") is True,
        )
    return "unknown", "unknown", "unknown", False


def prepare_mechanical_pr_contract(
    definition: CanonicalReleaseDefinition | dict[str, Any],
    *,
    trust: TrustPolicy,
    candidate_root: Path | None,
) -> dict[str, Any]:
    """Build the deterministic contract payload consumable by #218 and #179.

    Supports the pipeline:
      detect fix (#215) -> select origin (#216) -> generate recipe (#255) ->
      open mechanical PR (#218) -> run CI -> authorized merge -> start build (#179)

    Artifacts are emitted only when ELIGIBLE. ELIGIBLE means eligible for a mechanical PR; the gates in
    ``eligibility.downstream_gates_required`` still have to pass later. Independent of the 72-hour window
    of D21: route activation and its timing stay with the selector (#216) and D21-R1.
    """
    result: GenerationResult = evaluate_release(definition, trust=trust, candidate_root=candidate_root)
    family, unit, version, route_active = _identity(definition)
    base: dict[str, Any] = {
        "schema_version": 3,
        "contract": CONTRACT_NAME,
        "generator_version": GENERATOR_VERSION,
        "family": family,
        "unit": unit,
        "upstream_version": version,
        "d21_window_independent": True,
        "trust_commit": trust.trust_commit if isinstance(trust, TrustPolicy) else None,
        # The generator never proves that trust_commit is the protected base; only the consumer's
        # wrapper (#218) binds it, and only that wrapper's output counts as mechanical eligibility.
        "trust_binding": TRUST_BINDING,
        "candidate_tree_checked": candidate_root is not None,
        "eligibility": result.eligibility.to_dict(),
    }

    if not result.eligibility.eligible or result.release_lock is None or result.provenance_report is None:
        return {
            **base,
            "template_identity": None,
            "artifacts": [],
            "release_lock": None,
            "provenance_report": None,
            "pins_verification": {
                "passed": False,
                "code": result.eligibility.reason_code,
                "output": f"RESULT FAIL {result.eligibility.reason_code}: {result.eligibility.detail}",
            },
        }

    lock = result.release_lock
    assert result.melange_recipe_yaml is not None
    assert result.yaml_sha256 is not None
    pins_check = verify_recipe_pins(result.melange_recipe_yaml, lock.pins_text)

    artifacts: list[dict[str, Any]] = [
        {
            "path": f"pipeline/melange/{lock.package_name}.yaml",
            "kind": "melange_recipe",
            "sha256": result.yaml_sha256,
            "bytes": len(result.melange_recipe_bytes or b""),
            "content": result.melange_recipe_yaml,
        },
        {
            "path": f"pipeline/release/{unit}/v{version}/PINS",
            "kind": "release_pins",
            "sha256": lock.pins_sha256,
            "bytes": len(lock.pins_text.encode("utf-8")),
            "content": lock.pins_text,
        },
    ]
    if route_active:
        for fname, content in sorted(result.apko_configs.items()):
            artifacts.append(
                {
                    "path": f"pipeline/frameworks/{fname}",
                    "kind": "apko_config",
                    "sha256": result.apko_sha256[fname],
                    "bytes": len(content.encode("utf-8")),
                    "content": content,
                }
            )

    return {
        **base,
        "template_identity": lock.template_identity,
        "artifacts": artifacts,
        "release_lock": lock.to_dict(),
        "provenance_report": result.provenance_report.to_dict(),
        "pins_verification": {
            "passed": pins_check.passed,
            "code": pins_check.code,
            "output": pins_check.output,
        },
    }


def _error_payload(exc: RecipeGenerationError) -> str:
    return canonical_json_bytes({
        "eligible": False,
        "status": exc.status,
        "hold_required": exc.hold_required,
        "reason_code": exc.code,
        "detail": exc.message,
    }).decode("utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="recipe_generator",
        description="Deterministic Melange and Apko recipe generator for Factory Distroless V2.",
    )
    parser.add_argument("--repo-root", default=".", help="Candidate tree: release evidence is read here")
    parser.add_argument(
        "--trust-commit",
        default=None,
        help="Full SHA of the trust commit (the protected base); keys, verifier and templates come from it",
    )
    parser.add_argument(
        "--trust-git-dir",
        default=None,
        help="Repository whose object store holds the trust commit (default: --repo-root)",
    )
    parser.add_argument("--unit", default="nodejs24", help="Catalog unit name (default: nodejs24)")
    parser.add_argument("--version", default=None, help="Upstream version (e.g. 24.22.3)")
    parser.add_argument(
        "--route-active",
        action="store_true",
        help="Include active-route Apko configurations in the contract artifacts",
    )
    parser.add_argument(
        "--acquisitions",
        default=None,
        help="JSON list of acquisition records (requested_url, observed_urls, received_sha256, collector) from "
        "the producer (pipeline/recipe_generator/release_evidence.py montar); without it ACQUISITION_PATH is NOT_OBSERVED",
    )
    parser.add_argument(
        "--format",
        choices=("yaml", "contract-json", "lock-json", "provenance-json"),
        default="contract-json",
        help="Output format; the exit code is 0 only when the release is ELIGIBLE",
    )
    args = parser.parse_args(argv)

    repo_root = Path(args.repo_root).resolve()
    git_dir = Path(args.trust_git_dir).resolve() if args.trust_git_dir else repo_root
    try:
        trust = load_trust_policy(git_dir=git_dir, trust_commit=args.trust_commit, unit=args.unit)
        definition = resolve_node_release_from_evidence(
            repo_root=repo_root,
            trust=trust,
            unit=args.unit,
            version=args.version,
            route_active=args.route_active,
            acquisitions=_read_acquisitions(args.acquisitions),
        )
    except RecipeGenerationError as exc:
        sys.stdout.write(_error_payload(exc))
        return 1

    if args.format == "contract-json":
        contract = prepare_mechanical_pr_contract(definition, trust=trust, candidate_root=repo_root)
        sys.stdout.write(canonical_json_bytes(contract).decode("utf-8"))
        return 0 if contract["eligibility"]["eligible"] else 1

    result = evaluate_release(definition, trust=trust, candidate_root=repo_root)
    if result.release_lock is None or result.provenance_report is None:
        sys.stdout.write(canonical_json_bytes(result.eligibility.to_dict()).decode("utf-8"))
        return 1
    if not result.eligibility.eligible:
        # A recipe, a lock or a provenance report on stdout reads as usable: in HOLD only the eligibility is
        # printed, whatever the format (P3-5 of #257; lock-json and provenance-json, P3 of #291).
        sys.stdout.write(canonical_json_bytes(result.eligibility.to_dict()).decode("utf-8"))
        return 1
    if args.format == "yaml":
        sys.stdout.write(result.melange_recipe_yaml or "")
    elif args.format == "lock-json":
        sys.stdout.write(result.release_lock.to_canonical_bytes().decode("utf-8"))
    else:
        sys.stdout.write(result.provenance_report.to_canonical_bytes().decode("utf-8"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
