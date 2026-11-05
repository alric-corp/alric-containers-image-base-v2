"""The evidence of one phase: ``inventory.json``, ``readback.json`` or ``role.json``, and SHA256SUMS.

The document follows CL-10 §9.4: ``phase``, ``sha``, ``identity_arn``, ``started_at`` and
``finished_at`` in UTC, ``verdict`` and ``checks`` (``id``, ``origin``, ``command``, ``expected``,
``observed``, ``result``, ``detail``). It adds, per read, the operation, the parameters, the region,
each attempt with its start and end, the outcome and the SHA-256 of the sanitized response in
canonical form, for both rounds. Everything goes through ``sanitize`` before it is written: the
account becomes a marker, request IDs, ``RoleId``, ``UserId`` and credentials are dropped, and no
document content is kept. No raw response is ever written.
"""

import hashlib
import json
import os
import pathlib

from . import ACCOUNT_MARKER, REGION, __version__
from .canonical import HASH_REPRESENTATION
from .phases import FAIL, NOT_PROVEN, OBSERVED, PASS, verdict
from .sanitize import mask_text, sanitize

SCHEMA = 'factory-distroless.ki09-evidence.v1'
FILES = {'inventory': 'inventory.json', 'readback': 'readback.json', 'role': 'role.json'}


def _command(read):
    reading = read.reading
    return f'{reading.client} {reading.operation} {json.dumps(reading.params, sort_keys=True)}'


def build(outcome, checks, static_not_proven, meta):
    lines = []
    reads_by_id = {}
    for round_ in outcome.rounds:
        reads_by_id.update({rid: round_.reads[rid] for rid in round_.order if rid not in reads_by_id})
    for line in outcome.lines:
        spec = checks[line.id]
        lines.append({
            'id': line.id, 'section': spec['section'], 'origin': spec['origin'], 'blocking': spec['blocking'],
            'verification': spec['verification'], 'expected': spec['expected'],
            'command': [_command(reads_by_id[rid]) for rid in line.reads if rid in reads_by_id],
            'observed': line.observed, 'result': line.result, 'detail': line.detail,
            'absence_confirmed': line.absence_confirmed, 'changed_during_reading': line.changed,
            'notes': line.notes, 'requirement_rows': line.requirement_rows, 'reads': line.reads,
        })
    readings = []
    order = []
    for round_ in outcome.rounds:
        order += [rid for rid in round_.order if rid not in order]
    for rid in order:
        per_round = [round_.reads.get(rid) for round_ in outcome.rounds]
        any_read = next(read for read in per_round if read is not None)
        readings.append({
            'id': rid, 'line': any_read.reading.line, 'client': any_read.reading.client,
            'region': any_read.region, 'operation': any_read.reading.operation, 'params': any_read.reading.params,
            'rounds': [read.evidence() if read is not None else None for read in per_round],
            'changed_between_rounds': rid in outcome.changed_reads,
        })
    stopped = outcome.stopped
    final = verdict(outcome.phase, outcome.lines, checks) if stopped is None else \
        ('NO_GO' if outcome.phase == 'inventory' else 'FAIL')
    not_proven = [line.id for line in outcome.lines if line.result == NOT_PROVEN]
    document = {
        'schema': SCHEMA,
        'phase': outcome.phase,
        'tool_version': __version__,
        'hash_representation': HASH_REPRESENTATION,
        'sha': meta['sha'],
        'account': ACCOUNT_MARKER,
        'region': REGION,
        'profile': meta['profile'],
        'identity_arn': meta.get('identity_arn'),
        'started_at': meta['started_at'],
        'finished_at': meta['finished_at'],
        'rounds': [{'round': n, 'started_at': start, 'finished_at': end}
                   for n, (start, end) in enumerate(outcome.round_times, 1)],
        'verdict': final,
        'stopped': stopped,
        'requirements_table': meta['requirements_table'],
        'sends_counted': meta.get('sends'),
        'checks': lines,
        'summary': {
            'divergences': [line.id for line in outcome.lines if line.result == FAIL],
            'absences_confirmed': [line.id for line in outcome.lines if line.result == PASS and line.absence_confirmed],
            'not_proven': not_proven,
            'not_proven_by_this_phase': static_not_proven if outcome.phase == 'readback' else [],
            'observed': [line.id for line in outcome.lines if line.result == OBSERVED],
            'notes': [f'{line.id}: {note}' for line in outcome.lines for note in line.notes],
            'changed_reads': outcome.changed_reads,
        },
        'readings': readings,
    }
    return sanitize(document), final


def identity_arn(outcome):
    for round_ in outcome.rounds:
        for rid in round_.order:
            read = round_.reads[rid]
            if read.reading.operation == 'GetCallerIdentity' and read.data:
                return mask_text(read.data.get('Arn', ''))
    return None


def write(out_dir, phase, document):
    out_dir = pathlib.Path(out_dir)
    out_dir.mkdir(mode=0o700, parents=True, exist_ok=False)
    body = (json.dumps(document, indent=2, ensure_ascii=False, sort_keys=False) + '\n').encode('utf-8')
    name = FILES[phase]
    path = out_dir / name
    with open(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'wb') as handle:
        handle.write(body)
    sums = f'{hashlib.sha256(body).hexdigest()}  {name}\n'.encode('ascii')
    with open(os.open(out_dir / 'SHA256SUMS', os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'wb') as handle:
        handle.write(sums)
    return path
