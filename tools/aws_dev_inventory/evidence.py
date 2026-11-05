"""The evidence of one phase: ``inventory.json``, ``readback.json`` or ``role.json``, and SHA256SUMS.

The document follows CL-10 §9.4: ``phase``, ``sha``, ``identity_arn``, ``started_at`` and
``finished_at`` in UTC, ``verdict`` and ``checks`` (``id``, ``origin``, ``command``, ``expected``,
``observed``, ``result``, ``detail``). It adds, per read, the operation, the parameters, the region,
each attempt with its start and end, the outcome and the SHA-256 of the sanitized response in
canonical form, for both rounds. Everything goes through ``sanitize`` before it is written: the
account becomes a marker, request IDs, ``RoleId``, ``UserId`` and credentials are dropped, and no
document content is kept. No raw response is ever written.

The ``summary`` keeps apart what the owner reads in four groups: the facts collected (the reads
and their outcomes, the lines only registered), the confirmed absences, the reads denied and the
indeterminations, and the comparison with the approved expected (divergences, lines as expected,
and lines that wait for the CL-10 amendment). Every line result stays one of the four of §9.4;
``limits`` says what the rounds and the hashes do not prove.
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
LIMITS = (
    'Two rounds with equal hashes show the same observation at two instants; they do not exclude a change '
    'between the rounds, even one that was reverted.',
    'A reference hash (--expected-trust-sha256, --expected-inline-sha256) equal to the current one shows equal '
    'documents at the two reads; it does not exclude a change between them.',
    'Each read gives the state at its own instant, not what happened before or after it.',
    'An absence is confirmed only by the "not found" code each line expects; a 401 or 403 is never an absence.',
)


def _not_proven_reason(line):
    if line.changed:
        return 'changed-during-reading'
    if line.pending_amendment:
        return 'pending-amendment'
    if line.denied:
        return 'access-denied'
    return line.reason or 'did-not-conclude'


def _outcomes(outcome, number):
    if len(outcome.rounds) < number:
        return None
    counts = {}
    for read in outcome.rounds[number - 1].reads.values():
        counts[read.outcome] = counts.get(read.outcome, 0) + 1
    return dict(sorted(counts.items()))


def _summary(outcome, readings, static_not_proven):
    lines = outcome.lines
    return {
        # 1. facts collected: what was read and what is only registered
        'facts': {'readings': len(readings), 'outcomes_round_1': _outcomes(outcome, 1),
                  'outcomes_round_2': _outcomes(outcome, 2)},
        'observed': [line.id for line in lines if line.result == OBSERVED],
        # 2. confirmed absences, each by the "not found" code its line expects
        'absences_confirmed': [line.id for line in lines if line.result == PASS and line.absence_confirmed],
        # 3. reads denied (a finding, never an absence) and indeterminations
        'access_denied': [{'line': line.id, 'result': line.result, 'reads': line.denied}
                          for line in lines if line.denied],
        'access_denied_registered': [{'line': line.id, 'reads': line.registered_denials}
                                     for line in lines if line.registered_denials],
        'not_proven': [line.id for line in lines if line.result == NOT_PROVEN],
        'not_proven_reasons': {line.id: _not_proven_reason(line) for line in lines if line.result == NOT_PROVEN},
        'not_proven_by_this_phase': static_not_proven if outcome.phase == 'readback' else [],
        'changed_reads': outcome.changed_reads,
        # 4. comparison with the approved expected
        'divergences': [line.id for line in lines if line.result == FAIL and line.divergent],
        'as_expected': [line.id for line in lines if line.result == PASS and not line.absence_confirmed],
        'pending_amendment': [line.id for line in lines if line.pending_amendment],
        'notes': [f'{line.id}: {note}' for line in lines for note in line.notes],
    }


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
            'divergent': line.divergent, 'access_denied_reads': line.denied,
            'access_denied_registered': line.registered_denials, 'pending_amendment': line.pending_amendment,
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
        'summary': _summary(outcome, readings, static_not_proven),
        'limits': list(LIMITS),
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
