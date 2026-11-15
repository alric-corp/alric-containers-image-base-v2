#!/usr/bin/env python3
"""Build the DEV operational attestation that replaces the manual window signature (CL-09 §10.6).

In DEV only, the promote-dev workflow emits this attestation at the close of the run instead of
the owner signing the window record by hand. The attestation is the pipeline's own account of the
controlled execution: who ran it (the authenticated GitHub identity, from the GitHub runner
variables of the run), what code and configuration were pinned, which release and digests, which
policies, the real start and end, the concurrency-check result, and the final verdict.

AUTHENTICATION OF THE DOCUMENT (CL-09 §10.6): the identity fields come from the GitHub runner
variables of the run (``GITHUB_REPOSITORY``, ``GITHUB_REF``, ``GITHUB_WORKFLOW_REF``,
``GITHUB_RUN_ID``, ``GITHUB_RUN_ATTEMPT``, ``GITHUB_ACTOR``), NOT from the OIDC token: this script
never reads the token and the JSON is not signed. The document therefore is NOT self-authenticating
-- identical bytes can be produced by hand. A reader trusts it only as the artifact of the run
whose GitHub metadata (path, head_branch, head_sha, event, repository) match the authorized emitter
(the reader's rule, §10.6). What this script guarantees is the application-level verdict of that one
run; it is not a cryptographic signature.

HARD RULE (CL-09 §10.6): the attestation is an AUTOMATED act of the PIPELINE, never a personal
signature of the owner. The ``issuer`` block names the pipeline (``actor_type: pipeline``) and the
``signature`` of a human owner is deliberately absent; a reader tells the automated DEV attestation
from a human-signed window record (v1..v6) by ``record`` and ``schema_version``. HOM and production
are out of scope: they keep the human signature (the DEV scope is the explicit ``environment ==
'DEV'`` guard here and in §10.6).

EMITTER IDENTITY, FAIL-CLOSED (CL-09 §10.6): the attestation binds to three runner variables --
``repository``, ``ref`` and ``workflow`` -- and yields a BLOCKED result unless they are the
authorized repository, ref (``refs/heads/develop``) and workflow (``.github/workflows/promote-dev.yml``).
This re-check mirrors the workflow's own pre-write gate (the write is refused up front when the
emitter is not authorized, §10.6/P1-2); here it records the verdict for the reader. It is an
application-level guarantee, independent of the role trust/IAM (the trust keeps the ``refs/heads/*``
wildcard), and is not an IAM barrier: a write from an unauthorized emitter is simply never attested
as trusted.

CONCURRENCY, FAIL-CLOSED (CL-09 §10.4, §10.6, D-G1): the absence of concurrent runs is NOT proof of
exclusivity against an external writer, and no such proof exists today (no lock, lease or fencing).
The ``result`` is PROMOTED only when the D-G1 operational base is satisfied -- NOT a boolean from the
context. The base is: the organizational single-writer policy pinned by the contract SHA-256 at the
pinned commit, the run belongs to the serializing destination concurrency group, and the end-state
detections already run by the gates hold (STALE_PLAN, OPERATION_REUSED, RecordIntegrityError and the
closing read). The attestation records this as an ORGANIZATIONAL guarantee, not proof against an
external writer. When the base is not demonstrated, the result is BLOCKED.

EFFECTIVE PROMOTION, FAIL-CLOSED (P2-N1, owner decision D3 of KI-21): the attestation never says
PROMOTED without a promotion. A promote whose plan is NOTHING_TO_DO ends with 0 and no execution
(CL-09 §8.2), and its report check holds, so the exit and the check of the step cannot tell it
from a real promotion. The builder therefore reads the promote report itself: the promotion is
effective only when the plan is EXECUTABLE and ``execution.promoted`` names at least one unit.
Otherwise the missing element is a problem written into the document and the result is BLOCKED.
This does not decide the NOTHING_TO_DO policy, which stays with the owner.

PARTIAL PROMOTION, A RESULT OF ITS OWN (CL-09 §10.6, owner decision Q-3 (b1); F-3 of the R2): an
execution that promotes at least one unit of the release and leaves at least one without promoting
is never PROMOTED. When conditions 1 to 5 of §10.6 hold it is PARTIAL, and only then the document is
``schema_version`` 2 with ``units``: one ``{"unit", "outcome", "reasons"}`` per unit of
``execution.units``, in the order of the report, copied from the promote report whose SHA-256 goes
in ``steps``. Nothing is inferred, summarised or reordered, and the text of ``reasons`` is not read.
Every other document stays schema 1, PROMOTED or BLOCKED. For such a mixed execution that does not
reach PARTIAL the result is BLOCKED and each condition that failed is one problem in the document.
An exit 1 of the closing read is not accepted because a unit FAILED: the closing read report must
show that failure in the operation of this run, with the release of the plan and the promoted units
COMPLETE (condition 5, ``closing_problems``). The builder reads the reports, exits and checks of the
run; it reads neither the records bucket nor the registry, and it confirms nothing there.

READ COMPATIBILITY (CL-09 §10.6): this is a NEW artifact (``record: operation-attestation``) and
does not change the shape of the manual window records v1..v6. A reader of the old records keeps
working; a reader of the new one keys off ``record`` and ``schema_version``.

DURABILITY (CL-09 §10.6): the attestation is written create-once into the run's reports directory
and uploaded as the GitHub run artifact (retention RD-09), NOT persisted to the records bucket.
Its durability is that of the GitHub artifact; this script makes no S3 write and promises none.

Usage: window_attestation.py CONTEXT REPORTS OUT

CONTEXT is a JSON file the workflow fills from the GitHub runner variables and the pinned dispatch
inputs (see ``CONTEXT_FIELDS``). REPORTS is the directory with the per-step CLI reports and the
``checks.jsonl`` the run already produced. OUT is the attestation file, created create-once
(O_EXCL): an existing file is refused, never overwritten.

Exit 0 only when the attestation is written AND ``result == 'PROMOTED'``; 1 when any required field
is missing/invalid, the environment is not DEV, the emitter is unauthorized, the concurrency base is
not demonstrated, a gate did not conclude, or the promote report shows no effective promotion (the
document is written with ``result: BLOCKED`` and the problems), and 1 also when the promotion is
partial (the document is written with ``result: PARTIAL``; the job stays red, §10.6); 2 on a usage
or input error.
Standard library only; no network, no AWS, no git.
"""
import argparse
import hashlib
import json
import os
import re
import sys

SCHEMA_VERSION = 1
# Only the PARTIAL result is written in schema 2, the one with ``units`` (CL-09 §10.6). A reader of
# schema 1 does not take a 2 by tolerance: it tells them apart by ``record`` and ``schema_version``.
PARTIAL_SCHEMA_VERSION = 2
RECORD = 'operation-attestation'
# The author of the act is the pipeline, never a person. A reader tells this apart from a
# human-signed window record by record == RECORD and issuer.actor_type == ACTOR_TYPE.
ACTOR_TYPE = 'pipeline'

# The ONLY emitter whose attestation is trusted (CL-09 §10.6). These three runner variables are the
# emitter identity the attestation binds to: a run whose repository, ref or workflow is not the
# authorized one yields a BLOCKED result (fail-closed on the emitter). This mirrors the workflow's
# own pre-write gate; here it records the verdict for the reader. It holds whatever the role trust
# is (the trust keeps refs/heads/*) and is not an IAM barrier. Changing the authorized emitter is a
# contract change, not a value a dispatch can pass.
AUTHORIZED_REPOSITORY = 'alric-corp/alric-containers-image-base-v2'
AUTHORIZED_REF = 'refs/heads/develop'
AUTHORIZED_WORKFLOW = '.github/workflows/promote-dev.yml'

# The destination concurrency group that serializes the managed writers of v2/DEV/* and the
# image-base-* stable (D-G1). The run must belong to it for the organizational single-writer base.
DESTINATION_GROUP = 'factory-v2-destination-DEV'

_SHA40 = re.compile(r'[0-9a-f]{40}')
_SHA256 = re.compile(r'[0-9a-f]{64}')
_RUN = re.compile(r'[1-9][0-9]*')
_WINDOW = re.compile(r'[a-z0-9][a-z0-9-]*')
_INSTANT = re.compile(r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]+)?Z')

# The authenticated identity of the run, from the GitHub runner variables of the run. Every value is
# provenance of who ran the automated act; none is a new trust condition (CL-09 §10.1). These are
# NOT OIDC token claims: this script never reads the token (§10.6, authentication of the document).
IDENTITY_CLAIMS = ('repository', 'ref', 'workflow', 'run_id', 'run_attempt', 'actor', 'sha')
# The pinned operational inputs of the window, as in the manual record (CL-09 §10.1).
OPERATION_FIELDS = ('release', 'window', 'config_sha256')
# The D-G1 concurrency base (CL-09 §10.6): the attestation derives exclusivity from these, NEVER
# from a boolean claim. 'group' is the destination concurrency group the run belongs to (must be the
# serializing DESTINATION_GROUP); 'contract_sha256' is the SHA-256 of the §10.6 contract file at the
# pinned commit, pinning the organizational single-writer policy. The end-state detections
# (STALE_PLAN, OPERATION_REUSED, RecordIntegrityError, closing read) are the gates already run by the
# promote/close steps -- read here from the per-step exit/check, not re-evaluated.
CONCURRENCY_FIELDS = ('group', 'contract_sha256')
CONTEXT_FIELDS = (('environment',) + IDENTITY_CLAIMS + OPERATION_FIELDS
                  + tuple(f'concurrency_{name}' for name in CONCURRENCY_FIELDS)
                  + ('started_at', 'ended_at'))

# The per-step reports the run produced; the attestation summarises each by its recorded exit and
# the check verdict, and carries the SHA-256 of the exact report bytes for traceability.
STEPS = ('1-inspect', '2-plan', '3-promote', '4-close')

# P2-N1: the step whose report shows whether anything was promoted, and the statuses of a plan
# (CL-09 §8.2). Only EXECUTABLE runs; with any other status the promote ends with no execution.
PROMOTE_STEP = '3-promote'
PLAN_STATUSES = ('EXECUTABLE', 'NOTHING_TO_DO', 'BLOCKED', 'DISABLED', 'AMBIGUOUS')

# F-3 (CL-09 §10.6, conditions 2 to 5): the closing read, and the closed values of §8.3 and §8.4
# that a problem may name. A value outside them is never copied into a problem.
CLOSE_STEP = '4-close'
ATTEMPTS = ('CONCLUDED', 'ENDED')
END_CAUSES = ('INVALID_CONTEXT', 'OPERATION_INCOMPLETE', 'OPERATION_REUSED', 'STALE_PLAN', 'PORT_ERROR',
              'INVALID_RECORD')
UNIT_OUTCOMES = ('PROMOTED', 'FAILED', 'REFUSED', 'NOT_STARTED', 'UNRESOLVED')
# Condition 4: the only outcomes of a partial promotion. NOT_STARTED and UNRESOLVED are not a
# confirmed "not promoted": with them the promote ends with 3 (§8.3).
PARTIAL_OUTCOMES = ('PROMOTED', 'REFUSED', 'FAILED')
OUTSIDE = 'absent or outside CL-09 §8.3'


def _read_text(path):
    try:
        with open(path, 'rb') as handle:
            return handle.read()
    except OSError:
        return None


def _digest(data):
    return hashlib.sha256(data).hexdigest() if data is not None else None


def _step_exit(reports, label):
    data = _read_text(os.path.join(reports, f'{label}.exit'))
    if data is None:
        return None
    text = data.decode('utf-8', 'replace').strip()
    return int(text) if re.fullmatch(r'-?[0-9]+', text) else None


def _step_check(reports, label):
    data = _read_text(os.path.join(reports, f'{label}.check'))
    if data is None:
        return None
    text = data.decode('utf-8', 'replace').strip()
    return int(text) if re.fullmatch(r'-?[0-9]+', text) else None


def steps_summary(reports):
    """One entry per step, from the artifacts the run already wrote: the recorded exit status, the
    report-check verdict (0 holds; None when the step did not run) and the SHA-256 of the report
    bytes. Pure read; a missing file is reported as None, never invented."""
    summary = []
    for label in STEPS:
        report_bytes = _read_text(os.path.join(reports, f'{label}.json'))
        summary.append({
            'step': label,
            'exit_code': _step_exit(reports, label),
            'report_check': _step_check(reports, label),
            'report_sha256': _digest(report_bytes),
        })
    return summary


def promotion_problems(reports):
    """P2-N1 (D3): the problems that keep a run with no effective promotion from PROMOTED.

    The exit and the check of the promote step cannot tell a promotion from a promote whose plan was
    NOTHING_TO_DO: that one ends with 0 and no execution (CL-09 §8.2), and its report check holds.
    So the promote report is read here. The promotion is effective only when:

    - the plan is EXECUTABLE, the only status that runs (CL-09 §8.2); and
    - ``execution.promoted`` is a list naming at least one unit, each a non-empty text. It is the
      health view (CL-09 §9.5, LC-29): the units whose outcome is PROMOTED, and a PROMOTED outcome
      names a terminal receipt that this execution confirmed.

    Each missing element is one problem, written into the document, so the result is BLOCKED and the
    reader sees why. The two conditions agree in any report the CLI writes; both are read, so an
    incoherent report never passes on one of them alone.

    What this does not cover: it trusts the coherence of the report to the report check of the step
    (GO/NO_GO 3). It does not read the records bucket or the registry back: that is the closing read
    (4-close) and the independent read of KI-32. It does not decide the NOTHING_TO_DO policy, which
    stays with the owner: whatever it becomes, a run with nothing promoted is never PROMOTED, and
    BLOCKED is the only other result that §10.6 has today."""
    data = _read_text(os.path.join(reports, f'{PROMOTE_STEP}.json'))
    if data is None:
        return ['the promote report is missing, so no promotion is shown']
    try:
        report = json.loads(data.decode('utf-8'))
    except ValueError:  # also UnicodeDecodeError
        report = None
    if not isinstance(report, dict):
        return ['the promote report is not one JSON object, so no promotion is shown']
    problems = []
    plan = report.get('plan')
    status = plan.get('status') if isinstance(plan, dict) else None
    if status != 'EXECUTABLE':
        named = status if status in PLAN_STATUSES else 'absent or outside CL-09 §8.2'
        problems.append(f'the promote plan is {named}, not EXECUTABLE, so nothing was promoted')
    execution = report.get('execution')
    promoted = execution.get('promoted') if isinstance(execution, dict) else None
    if (not isinstance(promoted, list) or not promoted
            or not all(isinstance(unit, str) and unit for unit in promoted)):
        problems.append('the promote report names no promoted unit (execution.promoted)')
    return problems


def _report(reports, label, steps):
    """The report of one step as (state, object): 'MISSING' with no file, 'UNREADABLE' when it is
    not one JSON object, 'CHANGED' when its bytes are not those whose SHA-256 is in ``steps``, and
    'READ' with the object. So what the partial reading compares is the report that ``steps`` names."""
    data = _read_text(os.path.join(reports, f'{label}.json'))
    if data is None:
        return 'MISSING', None
    recorded = {entry['step']: entry['report_sha256'] for entry in steps}.get(label)
    if _digest(data) != recorded:
        return 'CHANGED', None
    try:
        report = json.loads(data.decode('utf-8'))
    except (ValueError, RecursionError):  # ValueError is also UnicodeDecodeError; a nesting too deep to decode
        report = None
    return ('READ', report) if isinstance(report, dict) else ('UNREADABLE', None)


def _named(value, closed):
    """``value`` when it is one of the closed values, else a fixed text: nothing else reaches a problem."""
    return value if isinstance(value, str) and value in closed else OUTSIDE


def _code(value):
    return 'absent' if value is None else str(value)


def mixed_units(promote):
    """``execution.units`` of a MIXED execution, else None. An execution is mixed when the promote
    report lists at least one unit with outcome PROMOTED and at least one entry that is not: the
    only executions for which PARTIAL is a question. A release of one unit is never mixed, an
    execution with every unit PROMOTED or with none PROMOTED is not, and a promote with no execution
    (NOTHING_TO_DO and the other statuses of §8.2) has no units at all. For every run that is not
    mixed the builder writes what it wrote before the F-3, byte for byte."""
    execution = promote.get('execution') if isinstance(promote, dict) else None
    units = execution.get('units') if isinstance(execution, dict) else None
    if not isinstance(units, list):
        return None
    promoted = sum(1 for unit in units if isinstance(unit, dict) and unit.get('outcome') == 'PROMOTED')
    return units if 0 < promoted < len(units) else None


def execution_problems(promote, units, steps):
    """Conditions 2 to 4 of CL-09 §10.6 that a mixed execution does not meet, one problem each.

    2. the promote ended with 1 and its report check is 0;
    3. the attempt is CONCLUDED with no end cause (the plan status is already read by
       ``promotion_problems``, so it is not repeated here);
    4. every unit is ``{"unit", "outcome", "reasons"}`` with a name of its own and an outcome among
       PROMOTED, REFUSED and FAILED, and the PROMOTED ones are exactly those of ``execution.promoted``.

    A mixed execution always has one unit PROMOTED and one that is not, so with condition 4 it has
    at least one REFUSED or FAILED. Not covered: the coherence of the report with its exit code,
    which is the report check of the step (GO/NO_GO 3)."""
    problems = []
    entry = {item['step']: item for item in steps}[PROMOTE_STEP]
    if entry['exit_code'] != 1:
        problems.append('the execution promoted one unit and not another, and the promote ended with '
                        f"{_code(entry['exit_code'])}, not 1")
    if entry['report_check'] != 0:
        problems.append(f"the report check of the promote is {_code(entry['report_check'])}, not 0")
    execution = promote['execution']
    if execution.get('attempt') != 'CONCLUDED':
        problems.append(f"the promote attempt is {_named(execution.get('attempt'), ATTEMPTS)}, not CONCLUDED")
    if execution.get('cause') is not None:
        problems.append(f"the promote attempt names the end cause {_named(execution.get('cause'), END_CAUSES)}")
    formed = all(isinstance(unit, dict) and isinstance(unit.get('unit'), str) and unit['unit']
                 and isinstance(unit.get('outcome'), str) and isinstance(unit.get('reasons'), list)
                 and all(isinstance(reason, str) for reason in unit['reasons']) for unit in units)
    if not formed:
        problems.append('a unit of the execution is not {"unit", "outcome", "reasons"} as in CL-09 §9.5')
        return problems
    names = [unit['unit'] for unit in units]
    if len(set(names)) != len(names):
        problems.append('two units of the execution have the same name')
    others = sorted({_named(unit['outcome'], UNIT_OUTCOMES) for unit in units} - set(PARTIAL_OUTCOMES))
    if others:
        problems.append('the execution has a unit that is not PROMOTED, REFUSED or FAILED: ' + ', '.join(others))
    promoted = execution.get('promoted')
    if (not isinstance(promoted, list) or not all(isinstance(name, str) for name in promoted)
            or sorted(promoted) != sorted(unit['unit'] for unit in units if unit['outcome'] == 'PROMOTED')):
        problems.append('the units with outcome PROMOTED are not exactly those of execution.promoted')
    return problems


def closing_problems(promote, units, close_state, close, steps):
    """Condition 5 of CL-09 §10.6: what keeps the closing read from closing a mixed execution.

    An exit 1 of the closing read is NOT accepted because the execution has a unit FAILED. It is the
    expected local failure only when the closing read report itself shows it, compared with the
    execution by the unit name:

    - the operation of this run is the one whose ``op_id`` is the ``op_id`` of the promote report.
      When the block lists it, its ``release`` is ``plan.release.ref`` of that report and every unit
      with outcome PROMOTED is in it with class COMPLETE;
    - every unit of class FAILED of the block is in that operation, and they are exactly the units
      with outcome FAILED of the execution;
    - the exit is 1 with that set not empty and 0 with it empty.

    With no unit FAILED the concluded operation leaves no hold, the closing read does not list it
    and ends with 0 (§8.6, D-02 and D-03): the promoted units are then NOT confirmed by the closing
    read, and the condition does not ask for it, the same limit the PROMOTED result has. The REFUSED
    units stay out of the comparison: nothing was written for them. Not covered: the coherence of
    the closing report with its exit code (the report check of the step), any read of the records
    bucket or of the registry, and a writer between the execution and the closing read (§10.4).

    Every key the comparison reads is checked before it is read: a block that lacks one is outside
    §9.5 and is a problem, so a closing report the check of the step lets through never stops the
    builder before the attestation is written."""
    problems = []
    entry = {item['step']: item for item in steps}[CLOSE_STEP]
    if entry['report_check'] != 0:
        problems.append(f"the report check of the closing read is {_code(entry['report_check'])}, not 0")
    code = entry['exit_code']
    if code not in (0, 1):
        problems.append(f'the closing read ended with {_code(code)}, neither 0 nor 1')
    if close_state != 'READ':
        problems.append({'MISSING': 'the closing read report is missing, so the closing is not shown',
                         'CHANGED': 'the closing read report is not the one named in steps, so the closing is not shown',
                         }.get(close_state, 'the closing read report is not one JSON object, so the closing is not shown'))
        return problems
    reconciliation = close.get('reconciliation')
    operations = reconciliation.get('operations') if isinstance(reconciliation, dict) else None
    formed = isinstance(operations, list) and all(
        isinstance(operation, dict) and 'op_id' in operation
        and (operation['op_id'] is None or isinstance(operation['op_id'], str))
        and isinstance(operation.get('units'), list) and all(
            isinstance(unit, dict) and isinstance(unit.get('unit'), str) and isinstance(unit.get('classification'), str)
            for unit in operation['units'])
        and len({unit['unit'] for unit in operation['units']}) == len(operation['units'])
        for operation in operations)
    if not formed:
        problems.append('the reconciliation block of the closing read is not as in CL-09 §9.5')
        return problems
    op_id = promote.get('op_id')
    if not isinstance(op_id, str) or not op_id:
        problems.append('the promote report names no op_id, so the operation of this run is not known')
        return problems
    own = [operation for operation in operations if operation['op_id'] == op_id]
    if len(own) > 1:
        problems.append('the closing read lists the operation of this run more than once')
        return problems
    classes = {unit['unit']: unit['classification'] for unit in own[0]['units']} if own else {}
    if own:
        plan = promote.get('plan')
        release = plan.get('release') if isinstance(plan, dict) else None
        ref = release.get('ref') if isinstance(release, dict) else None
        if not isinstance(ref, dict) or own[0].get('release') != ref:
            problems.append('the closing read lists the operation of this run with another release')
        if any(classes.get(unit['unit']) != 'COMPLETE' for unit in units if unit.get('outcome') == 'PROMOTED'):
            problems.append('a unit with outcome PROMOTED is not COMPLETE in the operation of this run')
    if any(unit['classification'] == 'FAILED' for operation in operations if operation['op_id'] != op_id
           for unit in operation['units']):
        problems.append('the closing read has a unit of class FAILED in another operation')
    failed_here = {name for name, classification in classes.items() if classification == 'FAILED'}
    failed = {unit['unit'] for unit in units if unit.get('outcome') == 'FAILED'}
    if failed_here - failed:
        problems.append('the closing read has a unit of class FAILED that the execution did not report FAILED')
    if failed - failed_here:
        problems.append('a unit that the execution reported FAILED is not of class FAILED in the closing read')
    any_failed = any(unit['classification'] == 'FAILED' for operation in operations for unit in operation['units'])
    if code == 1 and not any_failed:
        problems.append('the closing read ended with 1 with no unit of class FAILED')
    if code == 0 and any_failed:
        problems.append('the closing read ended with 0 with a unit of class FAILED')
    return problems


def partial_reading(reports, steps):
    """(units, problems) of the partial reading, or None when the execution is not mixed.

    ``units`` is ``execution.units`` of the promote report; ``problems`` are the conditions 2 to 5
    of §10.6 that do not hold, empty when all do. None means the run is not a mixed execution, and
    the builder then writes exactly what it wrote before the F-3. A promote report whose bytes are
    not those named in ``steps`` is a problem by itself: what it shows is not known."""
    state, promote = _report(reports, PROMOTE_STEP, steps)
    if state == 'CHANGED':
        return (), ['the promote report is not the one named in steps, so no result is shown']
    units = mixed_units(promote) if state == 'READ' else None
    if units is None:
        return None
    close_state, close = _report(reports, CLOSE_STEP, steps)
    problems = execution_problems(promote, units, steps)
    if any(not isinstance(unit, dict) or not isinstance(unit.get('unit'), str) for unit in units):
        return units, problems       # no unit name to compare with the closing read
    return units, problems + closing_problems(promote, units, close_state, close, steps)


def emitter_result(context):
    """Fail-closed on the emitter identity (CL-09 §10.6). The attestation is trusted ONLY when the
    authenticated run comes from the authorized emitter: repository == AUTHORIZED_REPOSITORY, ref ==
    AUTHORIZED_REF and the workflow path == AUTHORIZED_WORKFLOW (the GitHub runner variables of the
    run). Any other repository, ref or workflow yields 'UNAUTHORIZED' and the final result is
    BLOCKED. This re-check mirrors the workflow's own pre-write gate (§10.6/P1-2); it holds whatever
    the role trust is (it keeps the refs/heads/* wildcard) and is not an IAM barrier -- a write from
    an unauthorized emitter is never attested as trusted, not prevented at the IAM layer."""
    if (context.get('repository') == AUTHORIZED_REPOSITORY
            and context.get('ref') == AUTHORIZED_REF
            and context.get('workflow') == AUTHORIZED_WORKFLOW):
        return 'AUTHORIZED'
    return 'UNAUTHORIZED'


def organizational_base(context):
    """Elements (a) and (b) of the D-G1 base (CL-09 §10.6): the run belongs to the serializing
    destination group, and the contract is pinned by a well formed SHA-256."""
    contract_sha = context.get('concurrency_contract_sha256')
    return (context.get('concurrency_group') == DESTINATION_GROUP
            and isinstance(contract_sha, str) and _SHA256.fullmatch(contract_sha) is not None)


def concurrency_result(context, steps):
    """Derive the D-G1 exclusivity base (CL-09 §10.6), NEVER a boolean from the context. The result
    is 'DEMONSTRATED' only when every element of the organizational single-writer base holds:

    - the run belongs to the serializing destination concurrency group (DESTINATION_GROUP), which
      is what serializes the managed writers of v2/DEV/* and the image-base-* stable;
    - the §10.6 contract is pinned by its SHA-256 at the pinned commit (contract_sha256 present and
      well formed), so the organizational policy the attestation references is fixed;
    - the end-state detections the gates already run held: the promote (3-promote) and the closing
      read (4-close) each ended with exit 0 and report-check 0 (these carry STALE_PLAN,
      OPERATION_REUSED, RecordIntegrityError and the closing reconcile, CL-09 §8.3/§8.4).

    Anything missing yields 'BLOCKED'. This is an ORGANIZATIONAL guarantee among managed writers,
    not proof against an external writer (no lock, lease or fencing, §10.4); the document says so in
    words. There is no boolean a dispatch can set to force a GO.

    For the PARTIAL result, and only for it, the third element is read with the exits of conditions
    2 and 5 of §10.6 in the place of "exit 0" (``build``): a promote that ends with 1 with the
    attempt CONCLUDED and no cause carries none of those detections, which end the attempt with 3."""
    if not organizational_base(context):
        return 'BLOCKED'
    by_step = {entry['step']: entry for entry in steps}
    for label in ('3-promote', '4-close'):
        entry = by_step.get(label)
        if entry is None or entry['exit_code'] != 0 or entry['report_check'] != 0:
            return 'BLOCKED'
    return 'DEMONSTRATED'


def final_result(steps, concurrency, emitter, problems):
    """PROMOTED only when the emitter is AUTHORIZED, the D-G1 concurrency base is DEMONSTRATED, every
    required gate concluded with success AND there are no validation problems; otherwise BLOCKED
    (fail-closed). A gate concluded with success means the promote and the closing read each ended
    with exit 0 and report-check 0 (the workflow's own Verdict rule). Any unauthorized emitter,
    undemonstrated base, failed gate or problem blocks: a validation problem (e.g. environment !=
    DEV, an invalid field) or the absence of an effective promotion (P2-N1, ``promotion_problems``)."""
    if problems or emitter != 'AUTHORIZED' or concurrency != 'DEMONSTRATED':
        return 'BLOCKED'
    by_step = {entry['step']: entry for entry in steps}
    for label in ('3-promote', '4-close'):
        entry = by_step.get(label)
        if entry is None or entry['exit_code'] != 0 or entry['report_check'] != 0:
            return 'BLOCKED'
    return 'PROMOTED'


def _validate_context(context):
    problems = []
    if not isinstance(context, dict):
        return ['the context is one JSON object']
    for name in CONTEXT_FIELDS:
        if name not in context:
            problems.append(f'context is missing {name}')
    # Only DEV is in scope; HOM and production keep the human signature (CL-09 §10.6).
    if context.get('environment') != 'DEV':
        problems.append("environment is DEV (the automatic attestation is DEV-only)")
    patterns = {'sha': _SHA40, 'config_sha256': _SHA256, 'run_id': _RUN, 'run_attempt': _RUN,
                'window': _WINDOW, 'started_at': _INSTANT, 'ended_at': _INSTANT}
    for name, pattern in patterns.items():
        value = context.get(name)
        if value is not None and (not isinstance(value, str) or pattern.fullmatch(value) is None):
            problems.append(f'{name} is not in the expected form')
    return problems


def build(context, reports):
    """Assemble the attestation document from the run context and the per-step reports. Returns
    (document, problems). The document always carries 'problems' and a 'result' that is 'PROMOTED'
    only when there are no problems and every fail-closed gate holds; 'PARTIAL', in schema 2 with
    'units', only for a mixed execution that meets conditions 1 to 5 of §10.6 (``_partial``);
    otherwise 'BLOCKED'. The problems are written INTO the document, so a reader sees why a run was
    blocked (P2-3)."""
    if not isinstance(context, dict):
        context = {}
    problems = _validate_context(context)
    # P2-N1: never PROMOTED without an effective promotion; the reason goes into the problems.
    problems.extend(promotion_problems(reports))
    steps = steps_summary(reports)
    emitter = emitter_result(context)
    concurrency = concurrency_result(context, steps)
    # The hard rule, asserted before the result so a change that dropped it forces BLOCKED.
    if context.get('environment') != 'DEV':
        pass  # already a problem from _validate_context; environment is echoed as given below.
    result = final_result(steps, concurrency, emitter, problems)
    document = {
        'record': RECORD,
        'schema_version': SCHEMA_VERSION,
        'environment': context.get('environment'),
        # The author of the automated act: the pipeline, never a person. No human 'signature' field.
        'issuer': {
            'actor_type': ACTOR_TYPE,
            'automated': True,
            'description': 'automated operational attestation issued by the DEV promotion pipeline',
        },
        # The authenticated identity of the run, from the GitHub runner variables (not OIDC claims).
        'identity': {name: context.get(name) for name in IDENTITY_CLAIMS},
        # Fail-closed on the emitter identity: AUTHORIZED only from the authorized repository/ref/workflow.
        'emitter': {'authorized_repository': AUTHORIZED_REPOSITORY, 'authorized_ref': AUTHORIZED_REF,
                    'authorized_workflow': AUTHORIZED_WORKFLOW, 'result': emitter},
        # The pinned operation, as in the manual window record.
        'operation': {name: context.get(name) for name in OPERATION_FIELDS},
        'policies': context.get('policies') if isinstance(context.get('policies'), list) else [],
        'window_times': {'started_at': context.get('started_at'), 'ended_at': context.get('ended_at')},
        # The D-G1 base, derived (not a boolean): the group, the pinned contract SHA-256 and the
        # organizational-guarantee statement, plus the derived result. Never proof against an
        # external writer.
        'concurrency': {
            'group': context.get('concurrency_group'),
            'contract_sha256': context.get('concurrency_contract_sha256'),
            'statement': 'garantia organizacional, não prova contra escritor externo',
            'result': concurrency,
        },
        'steps': steps,
        # The validation/fail-closed problems, written into the document so a reader sees them (P2-3).
        'problems': problems,
        'result': result,
    }
    # The hard rule, asserted on the built document itself, so a change that dropped it fails here.
    if document['issuer'].get('actor_type') != ACTOR_TYPE or 'signature' in document:
        problems.append('the attestation must be pipeline-issued and carry no human signature')
        document['problems'] = problems
        document['result'] = 'BLOCKED'
    # F-3: a mixed execution is PARTIAL or BLOCKED, never PROMOTED; any other run is untouched.
    reading = partial_reading(reports, steps)
    if reading is not None:
        _partial(document, context, emitter, problems, reading)
    return document, problems


def _partial(document, context, emitter, problems, reading):
    """Apply the partial reading to the document of a MIXED execution (CL-09 §10.6).

    A mixed execution is never PROMOTED. It is PARTIAL when the conditions 2 to 5 hold (``reading``
    has no problem) and condition 1 does: no problem, the emitter AUTHORIZED and the elements (a)
    and (b) of the D-G1 base. Then, and only then, the document is schema 2 with ``units`` and the
    D-G1 base is DEMONSTRATED, its third element read with the exits of conditions 2 and 5. In
    every other case the result is BLOCKED in schema 1, with the failed conditions in ``problems``."""
    units, reasons = reading
    problems.extend(reasons)
    document['problems'] = problems
    document['result'] = 'BLOCKED'
    if problems or emitter != 'AUTHORIZED' or not organizational_base(context):
        return
    document['schema_version'] = PARTIAL_SCHEMA_VERSION
    document['units'] = [{'unit': unit['unit'], 'outcome': unit['outcome'], 'reasons': list(unit['reasons'])}
                         for unit in units]
    document['concurrency']['result'] = 'DEMONSTRATED'
    document['result'] = 'PARTIAL'


def write_create_once(path, document):
    """Write the document create-once (O_EXCL, O_NOFOLLOW, 0600). An existing file is refused."""
    body = json.dumps(document, indent=2, sort_keys=True) + '\n'
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, 'w', encoding='utf-8') as handle:
        handle.write(body)
    return body


def main(argv):
    parser = argparse.ArgumentParser(description='Build the DEV operational attestation (CL-09 §10.6).')
    parser.add_argument('context')
    parser.add_argument('reports')
    parser.add_argument('out')
    args = parser.parse_args(argv)
    raw = _read_text(args.context)
    if raw is None:
        sys.stderr.write('cannot read the context file\n')
        return 2
    try:
        context = json.loads(raw.decode('utf-8'))
    except ValueError:
        sys.stderr.write('the context is not valid JSON\n')
        return 2
    document, problems = build(context, args.reports)
    try:
        write_create_once(args.out, document)
    except FileExistsError:
        sys.stderr.write('the attestation already exists; create-once refuses to overwrite it\n')
        return 2
    except OSError as error:
        sys.stderr.write(f'cannot write the attestation: {type(error).__name__}\n')
        return 2
    print(json.dumps({'result': document['result'], 'concurrency': document['concurrency']['result'],
                      'emitter': document['emitter']['result'], 'problems': problems}, sort_keys=True))
    # Exit 0 only on a trusted, demonstrated PROMOTED; any BLOCKED, PARTIAL or problem is a non-zero
    # exit so the workflow's Verdict refuses a green run (P1-3; §10.6, the job is red in a PARTIAL).
    # The document is already written either way.
    if problems:
        for name in problems:
            sys.stderr.write(f'::error::attestation incomplete: {name}\n')
    if document['result'] != 'PROMOTED':
        sys.stderr.write(f"::error::attestation result is {document['result']}, not PROMOTED\n")
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
