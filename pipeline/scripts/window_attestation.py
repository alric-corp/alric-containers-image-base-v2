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
document is written with ``result: BLOCKED`` and the problems); 2 on a usage or input error.
Standard library only; no network, no AWS, no git.
"""
import argparse
import hashlib
import json
import os
import re
import sys

SCHEMA_VERSION = 1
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
    words. There is no boolean a dispatch can set to force a GO."""
    if context.get('concurrency_group') != DESTINATION_GROUP:
        return 'BLOCKED'
    contract_sha = context.get('concurrency_contract_sha256')
    if not isinstance(contract_sha, str) or _SHA256.fullmatch(contract_sha) is None:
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
    only when there are no problems and every fail-closed gate holds; otherwise 'BLOCKED'. The
    problems are written INTO the document, so a reader sees why a run was blocked (P2-3)."""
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
    return document, problems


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
    # Exit 0 only on a trusted, demonstrated PROMOTED; any BLOCKED or problem is a non-zero exit so
    # the workflow's Verdict refuses a green run (P1-3). The document is already written either way.
    if problems:
        for name in problems:
            sys.stderr.write(f'::error::attestation incomplete: {name}\n')
    if document['result'] != 'PROMOTED':
        sys.stderr.write(f"::error::attestation result is {document['result']}, not PROMOTED\n")
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
