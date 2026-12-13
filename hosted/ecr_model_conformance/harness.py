#!/usr/bin/env python3
"""The hosted ECR model-conformance harness (KI-11, phase 0 and phase 1).

``--backend model`` (the default) is phase 0, unchanged: the catalog against the KI-07 model.
``--backend real`` is phase 1: the same catalog against hosted ECR through
``real_backend.RealBackend``, from the configuration of the dispatch workflow; it never imports
``model_backend`` and runs the self-check with ``model_fields=None``. See :func:`real_main`.

What the model path does, in order:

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
import pathlib
import re
import sys
import traceback

from . import controls, scenarios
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

    # F4: the ROTEIRO §7.1 table against controls.PHASE1_IAM_ACTIONS, which the roteiro says this
    # self-check crosses. Phase 0 defined controls.iam_matrix_problems but never called it.
    iam_check = _iam_matrix_check()
    if iam_check != "passed":
        problems.append(f"iam matrix: {iam_check}")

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
        "iam_matrix": iam_check,
    }


ROTEIRO = pathlib.Path(__file__).with_name("ROTEIRO.md")


def _roteiro_section(text: str, heading: str, next_heading: str) -> str:
    start = text.find(heading)
    end = text.find(next_heading, start + 1)
    return text[start:end] if start >= 0 and end > start else ""


def _iam_matrix_check(roteiro_text=None) -> str:
    """The §7.1 table lists exactly controls.PHASE1_IAM_ACTIONS and no withheld action (F4).

    controls.iam_matrix_problems checks that every action and every not-executed arrangement is
    named in §7.1; the table rows (the lines that start with ``|``) must also name no other ECR
    action, so a withheld action never appears as granted.
    """
    if roteiro_text is None:
        try:
            roteiro_text = ROTEIRO.read_text(encoding="utf-8")
        except OSError as exc:
            return f"ROTEIRO.md is not readable ({type(exc).__name__})"
    section = _roteiro_section(roteiro_text, "### 7.1", "### 7.2")
    if not section:
        return "ROTEIRO.md has no §7.1"
    problems = list(controls.iam_matrix_problems(section))
    rows = "\n".join(line for line in section.splitlines() if line.startswith("|"))
    in_table = set(re.findall(r"ecr:[A-Za-z]+", rows))
    for action in sorted(in_table - set(controls.PHASE1_IAM_ACTIONS)):
        problems.append(f"the §7.1 table grants {action}, outside PHASE1_IAM_ACTIONS")
    for action in sorted(set(controls.PHASE1_IAM_ACTIONS) - in_table):
        problems.append(f"the §7.1 table does not grant {action}")
    return "; ".join(problems) if problems else "passed"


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


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="KI-11 ECR model-conformance harness (phase 0 and phase 1)")
    parser.add_argument("--json", action="store_true", help="emit the full JSON result document")
    parser.add_argument("--roteiro", action="store_true", help="emit the ROTEIRO.md table rows")
    parser.add_argument("--backend", choices=("model", "real"), default="model",
                        help="model: phase 0 against the KI-07 model (default); real: phase 1 against hosted ECR")
    real = parser.add_argument_group("phase 1 (--backend real); every value comes from the dispatch configuration")
    real.add_argument("--account", help="the account of the run (12 digits)")
    real.add_argument("--role-arn", help="the ARN of the single pipeline role, without a path")
    real.add_argument("--session-name", help="the role session name the workflow sets")
    real.add_argument("--region", help="the region of the run")
    real.add_argument("--prefix", help="the prefix of every test repository")
    real.add_argument("--run-token", help="r<run>-a<attempt>, unique per run attempt")
    real.add_argument("--window", help="the window identifier of the owner's authorisation")
    real.add_argument("--profile", help="the AWS profile with the web identity of the workflow")
    real.add_argument("--report-dir", help="a new or empty directory for the masked report")
    real.add_argument("--check-config", action="store_true",
                      help="validate the configuration and the catalog, create no client and send nothing")
    return parser


def main(argv=None, **real_options) -> int:
    args = build_parser().parse_args(argv)
    if args.backend == "real":
        return real_main(args, **real_options)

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


# ============================================================================
# Phase 1: the catalog against hosted ECR (--backend real)
# ============================================================================

# Per-scenario classes of a real run. The verdict of a scenario becomes CONFORMS or DIVERGES only
# when the scenario ran with no inconclusive answer, no harness fault and no not-executable call.
CONFORMS = "CONFORMS"            # PASS against hosted ECR
DIVERGES = "DIVERGES"            # FAIL: hosted ECR differs from the model's predicted result
INCONCLUSIVE = "INCONCLUSIVE"    # no usable answer (timeout, connection), or one that says nothing
#                                  about the model (401/403/5xx/throttling/limits), or an arrangement refused
NOT_EXECUTED = "NOT_EXECUTED"    # declared not executable in phase 1, or a switchable hypothesis
NOT_STARTED = "NOT_STARTED"      # the run stopped before this scenario
HARNESS_ERROR = "HARNESS_ERROR"  # the harness could not run or interpret the scenario

# Exit status of a real run, by the worst condition (precedence: 2, 3, 4, 1, 5, 0).
EXIT_OK = 0
EXIT_DIVERGENCE = 1
EXIT_REFUSED = 2        # configuration, self-check or identity refused: no ECR request was sent
EXIT_CLEANUP = 3        # a cleanup left a resource or could not confirm its absence
EXIT_HARNESS = 4
EXIT_INCONCLUSIVE = 5

WINDOW_PATTERN = re.compile(r"[a-z0-9][a-z0-9-]{2,62}")


def phase1_self_check(catalog: list) -> list:
    """The phase-1 tables against the catalog and the matrix; empty when consistent."""
    from . import real_backend

    problems = []
    matrix = list(controls.PHASE1_IAM_ACTIONS)
    if len(matrix) != len(set(matrix)):
        problems.append("PHASE1_IAM_ACTIONS repeats an action")
    for operation, action in sorted(real_backend.OPERATION_ACTIONS.items()):
        if action not in matrix:
            problems.append(f"{operation} is authorized by {action}, outside PHASE1_IAM_ACTIONS")
    used = set(real_backend.OPERATION_ACTIONS.values())
    for action in matrix:
        if action not in used:
            problems.append(f"no operation of the real backend uses the matrix action {action}")
    for action in controls.WITHHELD_ACTIONS:
        if action in used or action in matrix:
            problems.append(f"the withheld {action} is in the matrix or the operation map")
    by_id = {sc.id: sc for sc in catalog}
    for scenario_id in real_backend.PHASE1_NOT_EXECUTED:
        if scenario_id not in by_id:
            problems.append(f"PHASE1_NOT_EXECUTED names {scenario_id}, absent from the catalog")
        elif by_id[scenario_id].hypothesis_field is not None:
            problems.append(f"PHASE1_NOT_EXECUTED names the switchable {scenario_id}")
    if real_backend.TE3_SCENARIO not in by_id or real_backend.TE3_SCENARIO in real_backend.PHASE1_NOT_EXECUTED:
        problems.append(f"{real_backend.TE3_SCENARIO}, the carrier of the TE-3 read, is not an executed scenario")
    for arrangement in controls.NOT_EXECUTED_IN_PHASE1:
        for scenario_id in arrangement.scenarios:
            if scenario_id not in real_backend.PHASE1_NOT_EXECUTED:
                problems.append(f"{scenario_id} ({arrangement.arrangement}) is not declared not executed")
    return problems


def _iso(moment) -> str:
    import datetime
    return datetime.datetime.fromtimestamp(moment, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def classify_real(scenario, observation, error, backend) -> tuple:
    """(class, reason) of one scenario run on the real backend; see the class constants."""
    from . import real_backend as rb

    kinds = [event.kind for event in backend.events]
    first = {kind: next(e.reason for e in backend.events if e.kind == kind) for kind in set(kinds)}
    if "stop" in kinds or isinstance(error, rb.RunStopped):
        return HARNESS_ERROR, first.get("stop", "the run is stopped")
    if "not_executable" in kinds or isinstance(error, rb.NotExecutable):
        return HARNESS_ERROR, "not executable outside PHASE1_NOT_EXECUTED: " + first.get("not_executable", "")
    if "harness_error" in kinds or isinstance(error, rb.HarnessFault):
        return HARNESS_ERROR, first.get("harness_error", "a guard refused a request")
    if "inconclusive" in kinds or isinstance(error, (rb.Inconclusive, rb.ArrangementRefused)):
        return INCONCLUSIVE, first.get("inconclusive", type(error).__name__)
    if error is not None:
        return HARNESS_ERROR, f"the scenario raised {type(error).__name__}"
    verdict = observation.verdict if observation is not None else None
    if verdict is None:
        return HARNESS_ERROR, "the scenario declared no verdict"
    if verdict.status == "NOT_EXECUTED":
        if scenario.hypothesis_field is not None:
            return NOT_EXECUTED, "switchable hypothesis: the real backend cannot force a reading"
        return HARNESS_ERROR, "NOT_EXECUTED outside PHASE1_NOT_EXECUTED"
    if verdict.status == "PASS":
        return CONFORMS, ""
    return DIVERGES, f"expected {verdict.expected}; got {verdict.actual}"


def run_real_catalog(catalog: list, *, ecr, config, preimages, masker, sleep, clock,
                     reread_delays=(0, 2, 5, 10)) -> tuple:
    """Run every scenario on a fresh RealBackend; clean up after each. Return (rows, cleanup_failed).

    A scenario of PHASE1_NOT_EXECUTED is not started. After each started scenario its ledger is torn
    down; a CleanupIncomplete stops the run (no further scenario starts) and fails it.
    """
    from . import real_backend as rb

    rows, cleanup_failed, stop = [], False, None
    for ordinal, scenario in enumerate(catalog, 1):
        row = {"id": scenario.id, "covers": list(scenario.covers), "source": scenario.source,
               "xref": scenario.xref, "predicted": scenario.predicted}
        if stop is not None:
            rows.append(dict(row, **{"class": NOT_STARTED, "reason": stop}))
            continue
        if scenario.id in rb.PHASE1_NOT_EXECUTED:
            rows.append(dict(row, **{"class": NOT_EXECUTED, "reason": rb.PHASE1_NOT_EXECUTED[scenario.id]}))
            continue
        backend = rb.RealBackend(ecr=ecr, config=config, ordinal=ordinal,
                                 catalog_account=scenarios.ACCOUNT, catalog_region=scenarios.REGION,
                                 preimages=preimages, masker=masker, sleep=sleep, clock=clock,
                                 reread_delays=reread_delays)
        started, observation, error, te3 = clock(), None, None, None
        try:
            observation = scenario.run(backend)
        except Exception as exc:  # noqa: BLE001 - classified below, never propagated
            error = exc
        if error is None and scenario.id == rb.TE3_SCENARIO and getattr(observation, "te3_layer", None):
            # E-5, TE-3: a read of the layer the scenario seeded, before the teardown, with a result of its own
            try:
                te3 = backend.layer_probe(scenarios.ACCOUNT, scenarios.REGION, scenarios.REPO,
                                          observation.te3_layer)
            except Exception as exc:  # noqa: BLE001 - a defect of the read never skips the teardown below
                te3 = {"pair": rb.TE3_PAIR, "layer_digest": observation.te3_layer, "result": "HARNESS_ERROR",
                       "status": None, "availability": None, "failures": None,
                       "reason": f"the read raised {type(exc).__name__}"}
        ended = clock()
        created = [backend._alias_of({"repositoryName": ref}) for kind, ref in backend.ledger.created
                   if kind == "repository"]
        cleanup = {"recorded": len(backend.ledger.created), "complete": True, "created": created,
                   "created_confirmed_absent": created, "possible_leftovers": list(backend.possible_leftovers)}
        try:
            backend.ledger.teardown()
        except controls.CleanupIncomplete:
            cleanup["complete"] = False
            cleanup["created_confirmed_absent"] = []
            cleanup_failed = True
            stop = "the cleanup of an earlier scenario is incomplete"
        if backend.possible_leftovers:  # a create without a success answer may have left a repository
            cleanup["complete"] = False
            cleanup_failed = True
            stop = "a repository creation without an answer may have left a repository"
        elif backend.stopped and stop is None:
            stop = backend.stop_reason
        cleanup["events"] = [event.reason for event in backend.events if event.kind == "cleanup"]
        klass, reason = classify_real(scenario, observation, error, backend)
        if backend.possible_leftovers:
            reason += "; possible leftover: " + ", ".join(item["repository"] for item in backend.possible_leftovers)
        verdict = observation.verdict if observation is not None else None
        operations = {}
        for call in backend.calls:
            operations[call["operation"]] = operations.get(call["operation"], 0) + 1  # by API operation
        rows.append(dict(row, **{
            "class": klass, "reason": reason,
            "verdict": None if verdict is None else {"status": verdict.status, "expected": verdict.expected,
                                                      "actual": verdict.actual},
            "note": observation.note if observation is not None else "",
            "events": [{"kind": e.kind, "reason": e.reason} for e in backend.events],
            "requests": operations,
            "retry_attempts_max": max((c.get("retry_attempts") or 0 for c in backend.calls), default=0),
            "calls": [{key: (_iso(value) if key in ("started", "ended") else value)
                       for key, value in call.items()} for call in backend.calls],
            "started": _iso(started), "ended": _iso(ended), "cleanup": cleanup,
            **({"te3": te3} if te3 is not None else {}),
        }))
    return rows, cleanup_failed


def rollup(rows: list) -> dict:
    """The class of every M/H id from the scenarios that cover it; NOT_EXECUTED never confirms."""
    by_id = {}
    for row in rows:
        for cid in row["covers"]:
            by_id.setdefault(cid, []).append(row["class"])
    result = {}
    for cid, classes in sorted(by_id.items()):
        absent = {NOT_EXECUTED, NOT_STARTED}
        if DIVERGES in classes:
            result[cid] = DIVERGES
        elif INCONCLUSIVE in classes or HARNESS_ERROR in classes:
            result[cid] = INCONCLUSIVE
        elif all(klass in absent for klass in classes):
            result[cid] = NOT_EXECUTED
        elif any(klass in absent for klass in classes):
            result[cid] = INCONCLUSIVE  # partly covered: never CONFORMS
        else:
            result[cid] = CONFORMS
    return result


def real_exit(rows: list, cleanup_failed: bool) -> int:
    classes = {row["class"] for row in rows}
    if cleanup_failed:
        return EXIT_CLEANUP
    if HARNESS_ERROR in classes or NOT_STARTED in classes or not ({CONFORMS, DIVERGES, INCONCLUSIVE} & classes):
        return EXIT_HARNESS
    if DIVERGES in classes:
        return EXIT_DIVERGENCE
    if INCONCLUSIVE in classes:
        return EXIT_INCONCLUSIVE
    return EXIT_OK


def write_real_report(report_dir: pathlib.Path, document: dict, masker) -> list:
    """Write report.json and report.md, masked; refuse (write nothing but a note) on any residue."""
    text = masker(json.dumps(document, indent=2, ensure_ascii=False, sort_keys=True, default=str))
    problems = masker.residue(text)
    try:
        json.loads(text)
    except ValueError:
        problems.append("the masked report is not JSON")
    if problems:
        (report_dir / "report-withheld.txt").write_text(
            "the report was withheld: the masking left " + ", ".join(problems) + "\n", encoding="utf-8")
        return problems
    (report_dir / "report.json").write_text(text + "\n", encoding="utf-8")
    lines = ["# KI-11 phase 1 — ECR model conformance (masked)", "",
             f"exit: {document['exit']}; " + ", ".join(f"{k}: {v}" for k, v in sorted(document["counts"].items())),
             "", "| ID | Covers | Class | Reason |", "| --- | --- | --- | --- |"]
    for row in document.get("scenarios", []):
        reason = str(row.get("reason", "")).replace("|", "\\|")
        lines.append(f"| {row['id']} | {' '.join(row['covers'])} | {row['class']} | {reason} |")
    for pair, outcome in sorted(document.get("e5_pairs", {}).items()):
        lines += ["", f"E-5 {pair}: {outcome}"]
    if document.get("possible_leftovers"):
        lines += ["", "Possible leftovers (a CreateRepository without a success answer; not deleted by this run):", ""]
        lines += [f"- {item['repository']} ({item['scenario']}): {item['reason']}" for item in document["possible_leftovers"]]
    markdown = masker("\n".join(lines) + "\n")
    if masker.residue(markdown):
        return ["the markdown summary kept a sensitive value"]
    (report_dir / "report.md").write_text(markdown, encoding="utf-8")
    return []


def real_main(args, *, session_factory=None, clients_factory=None, sleep=None, clock=None,
              reread_delays=(0, 2, 5, 10)) -> int:
    """Phase 1 from the dispatch configuration. Exit status: see the EXIT_* constants.

    Order: configuration and catalog checks (no client); then the clients and the identity check
    (one GetCallerIdentity, no ECR request); then the catalog, scenario by scenario, each cleaned up
    before the next; then the masked report. Every refusal before the catalog sends no ECR request.
    """
    import time
    from . import real_backend as rb

    sleep = sleep or time.sleep
    clock = clock or time.time
    config = rb.RealConfig(account=args.account, role_arn=args.role_arn, session_name=args.session_name,
                           region=args.region, prefix=args.prefix, run_token=args.run_token)
    problems = config.problems()
    if args.window is None or not WINDOW_PATTERN.fullmatch(args.window):
        problems.append("window is missing or malformed")
    if not args.check_config and not args.report_dir:
        problems.append("report_dir is missing")
    if problems:
        print("REFUSED: " + "; ".join(problems), file=sys.stderr)
        return EXIT_REFUSED
    masker = rb.Masker(config)
    catalog = scenarios.all_scenarios()
    try:
        summary = self_check(catalog, model_fields=None)
    except SelfCheckError as exc:
        print(masker(f"SELF-CHECK FAILED: {exc}"), file=sys.stderr)
        return EXIT_REFUSED
    phase1 = phase1_self_check(catalog)
    if phase1:
        print("SELF-CHECK FAILED: " + "; ".join(phase1), file=sys.stderr)
        return EXIT_REFUSED
    if args.check_config:
        print("configuration and catalog accepted; no client was created")
        return EXIT_OK
    report_dir = pathlib.Path(args.report_dir)
    if report_dir.exists() and (not report_dir.is_dir() or any(report_dir.iterdir())):
        print("REFUSED: report_dir exists and is not an empty directory", file=sys.stderr)
        return EXIT_REFUSED
    report_dir.mkdir(parents=True, exist_ok=True)

    document = {
        "task": "KI-11", "phase": 1, "backend": rb.RealBackend.name, "window": args.window,
        "started": _iso(clock()), "self_check": summary,
        "binding": {"account": rb.ACCOUNT_MASK, "region": config.region,
                    "endpoints": rb.endpoints(config.region), "registry_id": "explicit: the configured account",
                    "repositories": "<test-prefix>-s<scenario>-r<n>, created and deleted by this run",
                    "identity": "not checked"},
        "evidence": {"destination": rb.EVIDENCE, "aws_action": None,
                     "content": "this masked report only, uploaded by the workflow from report_dir"},
        "matrix": list(controls.PHASE1_IAM_ACTIONS),
        "not_executed_declared": dict(rb.PHASE1_NOT_EXECUTED),
    }

    def finish(code, rows=(), cleanup_failed=False):
        counts = {}
        for row in rows:
            counts[row["class"]] = counts.get(row["class"], 0) + 1
        used = sorted({call["action"] for row in rows for call in row.get("calls", [])})
        document.update(exit=code, counts=counts, scenarios=list(rows), by_id=rollup(list(rows)),
                        possible_leftovers=[dict(item, scenario=row["id"]) for row in rows
                                            for item in row.get("cleanup", {}).get("possible_leftovers", [])],
                        iam_actions_used=([rb.IDENTITY_ACTION] if document["binding"]["identity"] != "not checked"
                                          else []) + used,
                        cleanup_failed=cleanup_failed, ended=_iso(clock()),
                        e5_pairs={rb.TE3_PAIR: next((row["te3"]["result"] for row in rows if row.get("te3")),
                                                    "NOT_OBSERVED")})
        withheld = write_real_report(report_dir, document, masker)
        if withheld:
            print("REPORT WITHHELD: " + ", ".join(withheld), file=sys.stderr)
            return EXIT_HARNESS
        print(f"KI-11 phase 1 — exit {code}; " + ", ".join(f"{k} {v}" for k, v in sorted(counts.items())))
        for row in rows:
            print(masker(f"  {row['class']:<13} {row['id']:<9} {row.get('reason', '')}"))
        return code

    try:
        session = (session_factory or _default_session)(args.profile)
        ecr, sts = (clients_factory or rb.new_clients)(session, config)
    except Exception as exc:  # noqa: BLE001 - only the type is reported
        document["binding"]["identity"] = f"no clients: {type(exc).__name__}"
        return finish(EXIT_REFUSED)
    identity = rb.verify_identity(sts, config)
    if identity:
        document["binding"]["identity"] = "refused: " + "; ".join(identity)
        return finish(EXIT_REFUSED)
    document["binding"]["identity"] = "verified: the configured account and role session"
    preimages = rb.BlobPreimages()
    with preimages.recording():
        rows, cleanup_failed = run_real_catalog(catalog, ecr=ecr, config=config, preimages=preimages,
                                                masker=masker, sleep=sleep, clock=clock,
                                                reread_delays=reread_delays)
    return finish(real_exit(rows, cleanup_failed), rows, cleanup_failed)


def _default_session(profile):
    import boto3
    if not profile:
        raise ValueError("a named profile is required")
    return boto3.session.Session(profile_name=profile)


if __name__ == "__main__":
    raise SystemExit(main())
