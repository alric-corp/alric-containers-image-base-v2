#!/usr/bin/env python3
"""The hosted ECR model-conformance harness (KI-11, phase 0).

What it does, in order:

1. SELF-CHECK the catalog (no backend needed), and FAIL LOUDLY on any gap:
   * every behaviour M-01..M-50 and every hypothesis H-01..H-29 has at least one
     scenario;
   * every scenario names a non-empty source;
   * every switchable-hypothesis field named in the catalog is a real field of the
     model's ``Hypotheses`` dataclass, and the catalog's switchable set is exactly
     the model's switchable set — so the catalog cannot drift from the model
     without this failing;
   * no scenario cites an M/H id outside the model's own M-01..M-50 / H-01..H-29.
2. RUN every scenario against the model backend, recording the predicted result
   and the observed outcome.
3. EMIT a JSON result document and, with ``--roteiro``, the ROTEIRO.md table rows.

Run (no network, no AWS):

    PYTHONPATH=src python3.12 -m hosted.ecr_model_conformance.harness
    PYTHONPATH=src python3.12 -m hosted.ecr_model_conformance.harness --json
    PYTHONPATH=src python3.12 -m hosted.ecr_model_conformance.harness --roteiro

A non-zero exit means a self-check failed or a scenario errored; the roteiro's
"resultado contra o modelo" column is only trustworthy on a zero exit.
"""
from __future__ import annotations

import argparse
import json
import sys
import traceback

from . import scenarios
from .backend import LostResponse, Raised, Returned, Unsupported


class SelfCheckError(AssertionError):
    pass


def self_check(catalog: list, model_fields=None) -> dict:
    """Prove the catalog is complete and consistent. Raise on any gap.

    ``model_fields`` is the model's real ``Hypotheses`` field set, passed only when
    a model-capable backend is present (phase 0). When it is ``None`` (e.g. the
    phase-1 branch, where the model is absent), the catalog-internal checks still
    run and the model cross-check is reported as skipped rather than failing.
    """
    problems = []

    covered_m, covered_h = set(), set()
    for sc in catalog:
        for cid in sc.covers:
            if cid.startswith("M-"):
                covered_m.add(cid)
            elif cid.startswith("H-"):
                covered_h.add(cid)
        if not sc.source or not sc.source.strip():
            problems.append(f"{sc.id}: empty source")
        # no cited id outside the model's own ranges
        for cid in sc.covers:
            if cid not in scenarios.BEHAVIOURS and cid not in scenarios.HYPOTHESES:
                problems.append(f"{sc.id}: cites {cid}, absent from the model's M/H ranges")

    missing_m = [m for m in scenarios.BEHAVIOURS if m not in covered_m]
    missing_h = [h for h in scenarios.HYPOTHESES if h not in covered_h]
    if missing_m:
        problems.append(f"behaviours with no scenario: {missing_m}")
    if missing_h:
        problems.append(f"hypotheses with no scenario: {missing_h}")

    catalog_fields = set(scenarios.SWITCHABLE.values())
    model_check = "skipped (model absent)"
    if model_fields is not None:
        # the catalog's switchable set must equal the model's switchable set, so a
        # drift between this catalog and the model is caught, not hidden.
        bad_fields = catalog_fields - model_fields
        if bad_fields:
            problems.append(f"catalog names non-Hypotheses fields: {sorted(bad_fields)}")
        if catalog_fields != model_fields:
            problems.append(
                f"switchable set drift: catalog={sorted(catalog_fields)} model={sorted(model_fields)}")
        for sc in catalog:
            if sc.hypothesis_field is not None and sc.hypothesis_field not in model_fields:
                problems.append(f"{sc.id}: hypothesis_field {sc.hypothesis_field!r} not on Hypotheses")
        model_check = "passed"

    if problems:
        raise SelfCheckError("; ".join(problems))

    return {
        "behaviours_total": len(scenarios.BEHAVIOURS),
        "hypotheses_total": len(scenarios.HYPOTHESES),
        "behaviours_covered": len(covered_m),
        "hypotheses_covered": len(covered_h),
        "scenarios_total": len(catalog),
        "switchable_hypotheses": len(scenarios.SWITCHABLE),
        "model_cross_check": model_check,
    }


def _describe_outcome(outcome) -> str:
    if isinstance(outcome, Returned):
        keys = ", ".join(sorted(outcome.response)[:4])
        return f"Returned({{{keys}}})"
    if isinstance(outcome, Raised):
        return f"Raised({outcome.code}, {outcome.status})"
    if isinstance(outcome, LostResponse):
        return f"LostResponse(applied={outcome.applied})"
    if isinstance(outcome, Unsupported):
        return "Unsupported (NotModelled)"
    return repr(outcome)


def run_catalog(catalog: list, backend_factory) -> list:
    """Run every scenario on a fresh backend; return a result row per scenario."""
    rows = []
    for sc in catalog:
        backend = backend_factory()
        try:
            obs = sc.run(backend)
            rows.append({
                "id": sc.id,
                "covers": list(sc.covers),
                "source": sc.source,
                "xref": sc.xref,
                "predicted": sc.predicted,
                "observed_outcome": _describe_outcome(obs.outcome),
                "observed_note": obs.note,
                "error": None,
            })
        except Exception:  # noqa: BLE001 - a scenario error is a harness failure
            rows.append({
                "id": sc.id,
                "covers": list(sc.covers),
                "source": sc.source,
                "xref": sc.xref,
                "predicted": sc.predicted,
                "observed_outcome": "ERROR",
                "observed_note": traceback.format_exc().splitlines()[-1],
                "error": traceback.format_exc(),
            })
    return rows


def roteiro_rows(rows: list) -> str:
    """The ROTEIRO.md per-scenario table (ID, fonte, previsto, contra o modelo, fase 1)."""
    lines = [
        "| ID | Cobre | Fonte | Referência cruzada | Resultado previsto | Resultado contra o modelo | Fase 1 |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]
    for r in rows:
        covers = " ".join(r["covers"])
        xref = r["xref"] or "—"
        observed = r["observed_note"] or r["observed_outcome"]
        phase1 = "OBSERVA contra o ECR real" if "observed_only" in (r["observed_note"] or "") \
            else "confirma/refuta contra o ECR real"
        predicted = r["predicted"].replace("|", "\\|")
        observed = observed.replace("|", "\\|")
        lines.append(f"| {r['id']} | {covers} | {r['source']} | {xref} | {predicted} | {observed} | {phase1} |")
    return "\n".join(lines)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="KI-11 phase-0 ECR model-conformance harness")
    parser.add_argument("--json", action="store_true", help="emit the full JSON result document")
    parser.add_argument("--roteiro", action="store_true", help="emit the ROTEIRO.md table rows")
    args = parser.parse_args(argv)

    catalog = scenarios.all_scenarios()

    # The model backend is imported lazily, so the harness module is importable on
    # a branch without the model (phase 1 swaps in the real backend here).
    from .model_backend import ModelBackend, hypotheses_fields

    try:
        summary = self_check(catalog, model_fields=hypotheses_fields())
    except SelfCheckError as exc:
        print(f"SELF-CHECK FAILED: {exc}", file=sys.stderr)
        return 2

    rows = run_catalog(catalog, ModelBackend)
    errors = [r for r in rows if r["error"]]

    if args.roteiro:
        print(roteiro_rows(rows))
    elif args.json:
        print(json.dumps({"summary": summary, "results": rows}, indent=2, ensure_ascii=False))
    else:
        print("KI-11 phase 0 — ECR model-conformance harness")
        print(f"  behaviours covered : {summary['behaviours_covered']}/{summary['behaviours_total']}")
        print(f"  hypotheses covered : {summary['hypotheses_covered']}/{summary['hypotheses_total']}")
        print(f"  scenarios          : {summary['scenarios_total']} "
              f"(switchable hypotheses: {summary['switchable_hypotheses']})")
        print(f"  scenario errors    : {len(errors)}")
        for r in rows:
            mark = "ERR " if r["error"] else "ok  "
            print(f"  {mark}{r['id']:<9} {' '.join(r['covers']):<18} {r['observed_outcome']}")

    if errors:
        for r in errors:
            print(f"\n=== ERROR in {r['id']} ===\n{r['error']}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
