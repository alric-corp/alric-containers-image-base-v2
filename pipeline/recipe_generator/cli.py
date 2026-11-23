"""Programmatic and CLI contract for #218 (mechanical PR automation) and #179 (recurring schedule).

Produces a deterministic, fail-closed mechanical update contract payload from verified
release evidence without modifying existing workflows or implementing a duplicate PR integrator.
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
    CanonicalReleaseDefinition,
    GenerationResult,
    RecipeGenerationError,
    canonical_json_bytes,
    sha256_hex,
)
from .pins_checker import verify_recipe_pins
from .renderer import evaluate_release, generate_recipe
from .resolver import resolve_node_release_from_evidence


def prepare_mechanical_pr_contract(
    definition: CanonicalReleaseDefinition | dict[str, Any],
    *,
    policy: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build the deterministic contract payload consumable by #218 and #179.

    Supports the pipeline:
      detect fix (#215) -> resolve release -> generate recipe (#255) ->
      open mechanical PR (#218) -> run CI -> integrate (#218) -> start build (#179)

    Independent of the 72-hour window of D21: route activation remains with the
    selector (#216) and Factory policy.
    """
    result: GenerationResult = evaluate_release(definition, policy=policy)
    if isinstance(definition, dict):
        unit = str(definition.get("unit", "unknown"))
        family = str(definition.get("family", "unknown"))
        version = str(definition.get("upstream_version", "unknown"))
        route_active = bool(definition.get("route_active", False))
    else:
        unit = definition.unit
        family = definition.family
        version = definition.upstream_version
        route_active = definition.route_active

    if not result.eligibility.eligible or result.release_lock is None or result.provenance_report is None:
        return {
            "schema_version": 1,
            "contract": "factory-recipe-generator-d19-v1",
            "generator_version": GENERATOR_VERSION,
            "family": family,
            "unit": unit,
            "upstream_version": version,
            "d21_window_independent": True,
            "eligibility": result.eligibility.to_dict(),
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
        "schema_version": 1,
        "contract": "factory-recipe-generator-d19-v1",
        "generator_version": GENERATOR_VERSION,
        "family": family,
        "unit": unit,
        "upstream_version": version,
        "d21_window_independent": True,
        "eligibility": result.eligibility.to_dict(),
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


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="recipe_generator",
        description="Deterministic Melange and Apko recipe generator for Factory Distroless V2.",
    )
    parser.add_argument("--repo-root", default=".", help="Repository root directory")
    parser.add_argument("--unit", default="nodejs24", help="Catalog unit name (default: nodejs24)")
    parser.add_argument("--version", default=None, help="Upstream version (e.g. 24.22.3)")
    parser.add_argument(
        "--route-active",
        action="store_true",
        help="Include active-route Apko configurations in the contract artifacts",
    )
    parser.add_argument(
        "--format",
        choices=("yaml", "contract-json", "lock-json", "provenance-json"),
        default="contract-json",
        help="Output format",
    )
    args = parser.parse_args(argv)

    repo_root = Path(args.repo_root).resolve()
    try:
        definition = resolve_node_release_from_evidence(
            repo_root=repo_root,
            unit=args.unit,
            version=args.version,
            route_active=args.route_active,
        )
        if args.format == "yaml":
            res = generate_recipe(definition)
            sys.stdout.write(res.melange_recipe_yaml or "")
            return 0
        if args.format == "lock-json":
            res = generate_recipe(definition)
            assert res.release_lock is not None
            sys.stdout.write(res.release_lock.to_canonical_bytes().decode("utf-8"))
            return 0
        if args.format == "provenance-json":
            res = generate_recipe(definition)
            assert res.provenance_report is not None
            sys.stdout.write(res.provenance_report.to_canonical_bytes().decode("utf-8"))
            return 0

        contract = prepare_mechanical_pr_contract(definition)
        sys.stdout.write(canonical_json_bytes(contract).decode("utf-8"))
        return 0 if contract["eligibility"]["eligible"] else 1
    except RecipeGenerationError as exc:
        err_payload = {
            "eligible": False,
            "status": exc.status,
            "hold_required": exc.hold_required,
            "reason_code": exc.code,
            "detail": exc.message,
        }
        sys.stdout.write(canonical_json_bytes(err_payload).decode("utf-8"))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
