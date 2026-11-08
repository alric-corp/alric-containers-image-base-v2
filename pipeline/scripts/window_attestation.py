#!/usr/bin/env python3
"""Build the DEV operational attestation that replaces the manual window signature (CL-09 §10.6).

In DEV only, the promote-dev workflow emits this attestation at the close of the run instead of
the owner signing the window record by hand. The attestation is the pipeline's own account of the
controlled execution: who ran it (the authenticated GitHub identity, from the OIDC/context claims),
what code and configuration were pinned, which release and digests, which policies, the real start
and end, the concurrency-check result, and the final verdict.

HARD RULE (CL-09 §10.6): the attestation is an AUTOMATED act of the PIPELINE, never a personal
signature of the owner. The ``issuer`` block names the pipeline (``actor_type: pipeline``) and the
``signature`` of a human owner is deliberately absent; a reader must be able to tell the automated
DEV attestation from a human-signed window record (v1..v6) without guessing. HOM and production are
out of scope: they keep the human signature (the DEV scope is the explicit ``environment == 'DEV'``
guard here and in §10.6).

EMITTER IDENTITY, FAIL-CLOSED (CL-09 §10.6): the attestation binds to two OIDC/context claims --
``ref`` and ``workflow`` -- and yields a BLOCKED result unless they are the authorized ref
(``refs/heads/develop``) and workflow (``.github/workflows/promote-dev.yml``). This is an
application-level guarantee of the workflow/attestation, checked at runtime by the run itself; it
does NOT depend on the role trust or on IAM, and holds whatever the trust is (the role trust keeps
the ``refs/heads/*`` wildcard, by the owner's decision of 2026-11-08). It is not an IAM barrier: a
write made outside the authorized emitter is simply never attested as trusted, not prevented at the
IAM layer (§10.6, limite).

CONCURRENCY, FAIL-CLOSED (CL-09 §10.4, §10.6): the absence of concurrent runs is NOT absolute proof
of exclusivity against an external writer. When the required operational conditions cannot be
DEMONSTRATED (the concurrency evidence is not ``concluded`` and ``exclusive``), the final result is
BLOCKED and the attestation says so; it never records a promotion as safe on an assumption.

READ COMPATIBILITY (CL-09 §10.6): this is a NEW artifact (``record: operation-attestation``) and
does not change the shape of the manual window records v1..v6. A reader of the old records keeps
working; a reader of the new one keys off ``record`` and ``schema_version``.

Usage: window_attestation.py CONTEXT REPORTS OUT

CONTEXT is a JSON file with the run context and the dispatch inputs (the workflow fills it from the
GitHub context and the ``inputs.*``; see ``context_fields``). REPORTS is the directory with the
per-step CLI reports and the ``checks.jsonl`` the run already produced. OUT is the attestation file,
created create-once (O_EXCL): an existing file is refused, never overwritten.

Exit 0 when the attestation is written and every required field holds; 1 when a required field is
missing or the environment is not DEV; 2 on a usage or input error. Standard library only; no
network, no AWS, no git.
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

# The ONLY emitter whose attestation is trusted (CL-09 §10.6, security precondition §4). The
# automated attestation is only as strong as the human signature it replaces when it can come from
# exactly one trusted workflow, on the protected branch, with the single role. These two OIDC/context
# claims are the emitter identity the attestation binds to: a run whose ref or workflow is not the
# authorized one yields a BLOCKED result (fail-closed on the emitter), never a trusted attestation.
# Changing the authorized emitter is a contract change, not a value a dispatch can pass.
AUTHORIZED_REF = 'refs/heads/develop'
AUTHORIZED_WORKFLOW = '.github/workflows/promote-dev.yml'

_SHA40 = re.compile(r'[0-9a-f]{40}')
_SHA256 = re.compile(r'[0-9a-f]{64}')
_RUN = re.compile(r'[1-9][0-9]*')
_WINDOW = re.compile(r'[a-z0-9][a-z0-9-]*')
_INSTANT = re.compile(r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]+)?Z')

# The authenticated identity of the run, from the GitHub OIDC / context claims. Every claim is
# provenance of who ran the automated act; none is a new trust condition (CL-09 §10.1).
IDENTITY_CLAIMS = ('repository', 'ref', 'workflow', 'run_id', 'run_attempt', 'actor', 'sha')
# The pinned operational inputs of the window, as in the manual record (CL-09 §10.1).
OPERATION_FIELDS = ('release', 'window', 'config_sha256')
# The concurrency evidence the workflow observed (CL-09 §10.2/§10.4): the run is the single pending
# run of its destination group and no other admitted writer was observed. 'exclusive' is the
# worker's claim of that observation; it is never treated as absolute proof (fail-closed below).
CONCURRENCY_FIELDS = ('group', 'status', 'exclusive')
CONTEXT_FIELDS = (('environment',) + IDENTITY_CLAIMS + OPERATION_FIELDS
                  + tuple(f'concurrency_{name}' for name in CONCURRENCY_FIELDS)
                  + ('started_at', 'ended_at'))

# The per-step reports the run produced; the attestation summarises each by its recorded exit and
# the check verdict, and carries the SHA-256 of the exact report bytes for traceability.
STEPS = ('1-inspect', '2-plan', '3-promote', '4-close')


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


def emitter_result(context):
    """Fail-closed on the emitter identity (CL-09 §10.6). The attestation is trusted ONLY when the
    authenticated run comes from the authorized emitter: ref == AUTHORIZED_REF and the workflow path
    == AUTHORIZED_WORKFLOW (the OIDC/context claims). Any other ref or workflow yields 'UNAUTHORIZED'
    and the final result is BLOCKED. This runtime check holds whatever the role trust is (it keeps
    the refs/heads/* wildcard): a write from an unauthorized emitter is never attested as trusted. It
    is an application-level guarantee, not an IAM barrier -- it does not prevent such a write, only
    refuses to attest it (§10.6, limite)."""
    if context.get('ref') == AUTHORIZED_REF and context.get('workflow') == AUTHORIZED_WORKFLOW:
        return 'AUTHORIZED'
    return 'UNAUTHORIZED'


def concurrency_result(context):
    """Fail-closed (CL-09 §10.4, §10.6): the write is demonstrated exclusive ONLY when the observed
    concurrency status is 'concluded' AND the run claims 'exclusive' is true. Anything else -- an
    inconclusive observation, or exclusivity not claimed -- yields 'BLOCKED', because the absence of
    a concurrent run is not absolute proof against an external writer."""
    status = context.get('concurrency_status')
    exclusive = context.get('concurrency_exclusive')
    demonstrated = status == 'concluded' and exclusive is True
    return 'DEMONSTRATED' if demonstrated else 'BLOCKED'


def final_result(steps, concurrency, emitter):
    """GO only when the emitter is AUTHORIZED, every gate concluded with success AND exclusivity was
    demonstrated; otherwise BLOCKED (fail-closed). A gate concluded with success means the promote
    and the closing read each ended with exit 0 and a report-check of 0 (the workflow's own Verdict
    rule). An unauthorized emitter or an undemonstrated exclusivity blocks before any gate is read."""
    if emitter != 'AUTHORIZED' or concurrency != 'DEMONSTRATED':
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
    (document, problems); problems is empty when every required field holds."""
    problems = _validate_context(context)
    steps = steps_summary(reports)
    emitter = emitter_result(context)
    concurrency = concurrency_result(context)
    result = final_result(steps, concurrency, emitter)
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
        # The authenticated identity of the run (OIDC / GitHub context claims).
        'identity': {name: context.get(name) for name in IDENTITY_CLAIMS},
        # Fail-closed on the emitter identity: AUTHORIZED only from the authorized ref and workflow.
        'emitter': {'authorized_ref': AUTHORIZED_REF, 'authorized_workflow': AUTHORIZED_WORKFLOW,
                    'result': emitter},
        # The pinned operation, as in the manual window record.
        'operation': {name: context.get(name) for name in OPERATION_FIELDS},
        'policies': context.get('policies') if isinstance(context.get('policies'), list) else [],
        'window_times': {'started_at': context.get('started_at'), 'ended_at': context.get('ended_at')},
        'concurrency': {name: context.get(f'concurrency_{name}') for name in CONCURRENCY_FIELDS}
                       | {'result': concurrency},
        'steps': steps,
        'result': result,
    }
    # The hard rule, asserted on the built document itself, so a change that dropped it fails here.
    if document['issuer'].get('actor_type') != ACTOR_TYPE or 'signature' in document:
        problems.append('the attestation must be pipeline-issued and carry no human signature')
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
                      'problems': problems}, sort_keys=True))
    if problems:
        for name in problems:
            sys.stderr.write(f'::error::attestation incomplete: {name}\n')
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
