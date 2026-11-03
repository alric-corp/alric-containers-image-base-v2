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
2. RUN every scenario against the model backend, recording for each a STRUCTURED
   VERDICT (PASS / FAIL / NOT_EXECUTED) decided by comparing the observed outcome
   against the scenario's declared expectation. The verdict, never a note's text,
   is what decides the scenario (F1). A scenario that performs no modelled
   operation reports NOT_EXECUTED and is counted as neither proven nor observed
   (F3); against the model backend every scenario must execute, so a NOT_EXECUTED
   is a failure here.
3. EMIT a JSON result document and, with ``--roteiro``, the ROTEIRO.md table rows.

Run (no network, no AWS):

    PYTHONPATH=src python3.12 -m hosted.ecr_model_conformance.harness
    PYTHONPATH=src python3.12 -m hosted.ecr_model_conformance.harness --json
    PYTHONPATH=src python3.12 -m hosted.ecr_model_conformance.harness --roteiro

A non-zero exit means a self-check failed (exit 2) or at least one scenario
errored, diverged from its declared expectation (FAIL), or performed no modelled
operation (NOT_EXECUTED) (exit 1); the roteiro's "resultado contra o modelo"
column is only trustworthy on a zero exit.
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

    # F5: prove the teardown contract actually FAILS on an incomplete or
    # indeterminate cleanup, so the plan's "cleanup failure fails the run" is
    # exercised, not merely asserted in prose.
    controls_check = _teardown_contract_check()
    if controls_check != "passed":
        problems.append(f"teardown contract: {controls_check}")

    # F1-R: prove the H-04 translation oracle REJECTS a response whose external
    # label is the requested type but whose content was not converted (the stored
    # OCI manifest plus a newline, or a non-JSON blob), and ACCEPTS a genuine
    # translation. A weak oracle (external label + different hash only) passes the
    # newline/non-JSON payloads; this check fails loudly if the oracle regresses.
    h04_check = _h04_oracle_check()
    if h04_check != "passed":
        problems.append(f"h04 oracle: {h04_check}")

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
        "teardown_contract": controls_check,
        "h04_oracle": h04_check,
    }


def _h04_oracle_check() -> str:
    """Prove scenarios.h04_translation_ok confirms the EFFECTIVE type (F1-R).

    All offline and in memory, built from the catalog's own IMG["S"]. The genuine
    synthetic translation (inner mediaType = the requested Docker type) is accepted;
    the non-conversions are rejected: the stored OCI bytes unchanged, the stored
    bytes plus a trailing newline (the residual evasion), a non-JSON blob, and a
    payload whose external label is wrong.

    J-01: the valid-JSON check must follow the RFC 8259 grammar, where ``NaN``,
    ``Infinity`` and ``-Infinity`` are NOT valid. A manifest that carries one of
    those tokens (Python's permissive JSON extension) is rejected; a quoted
    ``"NaN"`` string value stays valid and is accepted. Any deviation is a harness
    failure.
    """
    import json as _json
    from . import images, scenarios as _scenarios

    stored = _scenarios.IMG["S"].child_manifests()[0]
    requested = images.DOCKER_MANIFEST_V2

    def entry(manifest, external=requested):
        return {"imageManifest": manifest, "imageManifestMediaType": external}

    # a genuine translation: the model's own observable property (inner mediaType
    # switched to the requested type, re-serialised so the bytes/hash differ).
    doc = _json.loads(stored.text)
    doc["mediaType"] = requested
    translated = _json.dumps(doc, indent=3)

    def with_constant(token):
        # append a `review_constant` member carrying the raw token before the final
        # brace, as the J-01 probe does — valid Docker mediaType, invalid JSON.
        return translated.rstrip()[:-1] + ',"review_constant":' + token + '}'

    def with_quoted(value):
        # a quoted string value: ordinary, valid JSON that must stay accepted.
        return translated.rstrip()[:-1] + ',"review_constant":' + _json.dumps(value) + '}'

    cases = [
        ("genuine_translation", entry(translated), True),
        ("stored_unchanged", entry(stored.text), False),
        ("stored_plus_newline", entry(stored.text + "\n"), False),
        ("non_json", entry("this is not JSON"), False),
        ("wrong_external_label", entry(translated, external=images.OCI_MANIFEST), False),
        # J-01: non-RFC-8259 numeric constants must be rejected.
        ("nan_constant", entry(with_constant("NaN")), False),
        ("infinity_constant", entry(with_constant("Infinity")), False),
        ("neg_infinity_constant", entry(with_constant("-Infinity")), False),
        # the quoted string "NaN" is valid JSON and must stay accepted.
        ("quoted_nan_string", entry(with_quoted("NaN")), True),
    ]
    for name, image, want in cases:
        got = _scenarios.h04_translation_ok(image, stored, requested=requested)
        if got != want:
            return f"{name}: oracle returned {got}, expected {want}"
    return "passed"


def _teardown_contract_check() -> str:
    """Prove TeardownLedger confirms absence and FAILS on a leftover/indeterminate.

    Three cases, all offline and in memory: a clean teardown passes; a resource
    that survives deletion raises CleanupIncomplete; a resource whose absence
    cannot be confirmed (indeterminate read) also raises. Any deviation is a
    harness failure (F5).
    """
    from . import controls

    # 1. clean teardown: every resource gone, confirmed absent.
    store = {("repo", "t"): True, ("image", "i"): True}

    def delete_ok(kind, ref):
        store.pop((kind, ref), None)

    def exists(kind, ref):
        return store.get((kind, ref), False)

    ledger = controls.TeardownLedger(delete=delete_ok, exists=exists)
    ledger.record("repo", "t")
    ledger.record("image", "i")
    try:
        ledger.teardown()
    except controls.CleanupIncomplete as exc:
        return f"clean teardown wrongly failed: {exc}"

    # 2. a leftover (delete is a no-op) must raise.
    def delete_noop(kind, ref):
        pass

    leftover = controls.TeardownLedger(delete=delete_noop, exists=lambda k, r: True)
    leftover.record("repo", "t")
    try:
        leftover.teardown()
        return "a leftover resource did NOT fail the teardown"
    except controls.CleanupIncomplete:
        pass

    # 3. an indeterminate read (absence not confirmed) must raise.
    indet = controls.TeardownLedger(delete=delete_noop, exists=lambda k, r: None)
    indet.record("repo", "t")
    try:
        indet.teardown()
        return "an indeterminate cleanup did NOT fail the teardown"
    except controls.CleanupIncomplete:
        pass

    return "passed"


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
    """Run every scenario on a fresh backend; return a result row per scenario.

    Each row carries the scenario's STRUCTURED VERDICT (F1): ``verdict`` is PASS,
    FAIL or NOT_EXECUTED, decided by the scenario comparing its observed outcome
    against a declared expectation — never by note text. ``error`` is set only when
    the scenario raised. A row is a scenario failure when ``error`` is set OR the
    verdict is FAIL; a NOT_EXECUTED verdict means the scenario performed no modelled
    operation and is counted as neither proven nor observed.
    """
    rows = []
    for sc in catalog:
        backend = backend_factory()
        try:
            obs = sc.run(backend)
            verdict = obs.verdict
            if verdict is None:
                # a scenario with no declared expectation cannot be trusted green.
                verdict = _missing_verdict()
            rows.append({
                "id": sc.id,
                "covers": list(sc.covers),
                "source": sc.source,
                "xref": sc.xref,
                "predicted": sc.predicted,
                "observed_outcome": _describe_outcome(obs.outcome),
                "observed_note": obs.note,
                "verdict": verdict.status,
                "expected": verdict.expected,
                "actual": verdict.actual,
                "executed": verdict.executed,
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
                "verdict": "FAIL",
                "expected": "a modelled outcome",
                "actual": "scenario raised",
                "executed": True,
                "error": traceback.format_exc(),
            })
    return rows


def _missing_verdict():
    from .backend import Verdict, FAIL
    return Verdict(FAIL, "a declared expectation", "the scenario declared no verdict")


def roteiro_rows(rows: list) -> str:
    """The ROTEIRO.md per-scenario table (ID, fonte, previsto, contra o modelo, fase 1)."""
    lines = [
        "| ID | Cobre | Fonte | Referência cruzada | Resultado previsto | Resultado contra o modelo | Fase 1 |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]
    for r in rows:
        covers = " ".join(r["covers"])
        xref = r["xref"] or "—"
        observed = f"[{r['verdict']}] " + (r["observed_note"] or r["observed_outcome"])
        phase1 = "OBSERVA contra o ECR real" if r["verdict"] == "NOT_EXECUTED" \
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
    failures = [r for r in rows if r["verdict"] == "FAIL"]
    not_executed = [r for r in rows if r["verdict"] == "NOT_EXECUTED"]

    # Phase 0 runs against the model backend, which CAN force every reading, so
    # every scenario must EXECUTE. A NOT_EXECUTED here is therefore a failure (the
    # expected place for it is the phase-1 real backend, which cannot switch).
    summary["scenario_failures"] = len(failures)
    summary["scenario_errors"] = len(errors)
    summary["not_executed"] = len(not_executed)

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
        print(f"  scenario failures  : {len(failures)}")
        print(f"  not executed       : {len(not_executed)}")
        for r in rows:
            if r["error"]:
                mark = "ERR "
            elif r["verdict"] == "FAIL":
                mark = "FAIL"
            elif r["verdict"] == "NOT_EXECUTED":
                mark = "N/X "
            else:
                mark = "ok  "
            print(f"  {mark}{r['id']:<9} {' '.join(r['covers']):<18} {r['observed_outcome']}")

    for r in failures:
        if not r["error"]:
            print(f"\n=== FAIL in {r['id']}: expected {r['expected']}, got {r['actual']}",
                  file=sys.stderr)
    for r in errors:
        print(f"\n=== ERROR in {r['id']} ===\n{r['error']}", file=sys.stderr)
    for r in not_executed:
        print(f"\n=== NOT EXECUTED in {r['id']}: {r['actual']} "
              f"(phase 0 must execute every scenario)", file=sys.stderr)

    # A non-zero exit on ANY error, FAIL, or NOT_EXECUTED (F1/F3): a divergence
    # from a declared expectation, a scenario that raised, or a scenario that ran
    # no modelled operation all fail the run.
    if errors or failures or not_executed:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
