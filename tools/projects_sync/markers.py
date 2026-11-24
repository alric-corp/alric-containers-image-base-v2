"""Grammar of the canonical Issue marker and of the six handoff messages.

Issue and comment text is untrusted data. These functions recognize only the
exact machine line, the ``## HANDOFF — <TYPE>`` header and the ``- field: value``
lines right below it. Every other line is ignored and never read as an
instruction.
"""

import re

from . import MESSAGE_AGENTS

TASK_ID = r'(?:IN|CL|CO|KI)-[0-9]{2}[A-Z]?(?:-[A-Z][A-Z0-9]*)?'
INCREMENT = r'[a-z0-9]+(?:-[a-z0-9]+)*'
TASK_ID_RE = re.compile(TASK_ID)
INCREMENT_RE = re.compile(INCREMENT)
SHA40_RE = re.compile(r'[0-9a-f]{40}')
SHA256_RE = re.compile(r'[0-9a-f]{64}')

MARKER_PREFIX = '<!-- factory-distroless:v1'
ISSUE_MARKER_RE = re.compile(
    r'<!-- factory-distroless:v1 org=(?P<org>[A-Za-z0-9-]+) repo=(?P<repo>[A-Za-z0-9._-]+) '
    r'task=(?P<task>' + TASK_ID + r')(?: increment=(?P<increment>' + INCREMENT + r'))? -->')
MESSAGE_MARKER_RE = re.compile(
    r'<!-- factory-distroless:v1 msg=(?P<type>[A-Z_]+) task=(?P<task>' + TASK_ID + r') '
    r'sha=(?P<sha>[0-9a-f]{40}|none) -->')
FIELD_RE = re.compile(r'- (?P<name>[a-z][a-z0-9_]*): (?P<value>\S.*)')
HEADER_PREFIX = '## HANDOFF — '

ISSUE_SECTIONS = ('## 1. Identidade', '## 2. Objetivo', '## 3. Contexto', '## 4. Escopo autorizado',
                  '## 5. Fora de escopo', '## 6. Dependências', '## 7. Critérios de aceite',
                  '## 8. Handoff', '## 9. Evidências', '## 10. Decisão do owner',
                  '## 11. Próxima ação')

MESSAGE_TYPES = ('IMPLEMENTATION_REQUEST', 'IMPLEMENTATION_REPORT', 'REVIEW_REQUEST', 'REVIEW_RESULT',
                 'OWNER_DECISION', 'INTEGRATION_REPORT')
REQUIRED_FIELDS = {
    'IMPLEMENTATION_REQUEST': ('agente', 'solicitante', 'base_sha', 'branch', 'worktree'),
    'IMPLEMENTATION_REPORT': ('agente', 'base_sha', 'final_sha', 'testes'),
    'REVIEW_REQUEST': ('solicitante', 'revisor', 'reviewed_sha', 'base_sha'),
    'REVIEW_RESULT': ('revisor', 'reviewed_sha', 'resultado'),
    'OWNER_DECISION': ('decisao', 'registrado_por', 'referencia'),
    'INTEGRATION_REPORT': ('integrador', 'integrated_sha', 'branch_destino', 'forma', 'testes'),
}
# The marker repeats this field; OWNER_DECISION carries an optional SHA instead.
MARKER_SHA_FIELD = {
    'IMPLEMENTATION_REQUEST': 'base_sha',
    'IMPLEMENTATION_REPORT': 'final_sha',
    'REVIEW_REQUEST': 'reviewed_sha',
    'REVIEW_RESULT': 'reviewed_sha',
    'INTEGRATION_REPORT': 'integrated_sha',
}
SHA_FIELDS = ('base_sha', 'final_sha', 'reviewed_sha', 'integrated_sha')
AGENT_FIELDS = ('agente', 'solicitante', 'revisor', 'registrado_por', 'integrador')
RESULTS = ('PASS', 'BLOCKED')
DECISIONS = ('aceite', 'rejeicao', 'mudanca_de_escopo', 'excecao_contratual', 'publicacao', 'operacao_aws',
             'cutover', 'confirmacao_de_parecer')


def canonical_key(org, repo, task, increment=None):
    """Join key of a task across GitHub, the Work Ledger and the local state."""
    key = '%s/%s#%s' % (org, repo, task)
    return key + '/' + increment if increment else key


def split_lines(text):
    return (text or '').replace('\r\n', '\n').replace('\r', '\n').split('\n')


def read_issue_marker(body):
    """Return the org, repo, task and increment of the exact marker on the first line, or None."""
    match = ISSUE_MARKER_RE.fullmatch(split_lines(body)[0])
    if not match:
        return None
    return {'org': match['org'], 'repo': match['repo'], 'task': match['task'], 'increment': match['increment']}


def parse_issue_marker(body, org, repo):
    """Classify the marker of an Issue body.

    ``kind`` is ``canonical`` (exact marker of this repository on the first
    line), ``foreign`` (exact marker of another repository), ``malformed`` (a
    first line that starts like a marker), ``forged`` (a marker below the first
    line) or ``none``.
    """
    lines = split_lines(body)
    marker = read_issue_marker(body)
    if marker:
        kind = 'canonical' if (marker['org'], marker['repo']) == (org, repo) else 'foreign'
        return {'kind': kind, 'task': marker['task'], 'increment': marker['increment']}
    if lines[0].startswith(MARKER_PREFIX):
        return {'kind': 'malformed'}
    if any(MARKER_PREFIX in line for line in lines[1:]):
        return {'kind': 'forged'}
    return {'kind': 'none'}


def _unquote(value):
    if len(value) >= 2 and value[0] == value[-1] == '`':
        return value[1:-1]
    return value


def parse_message(body):
    """Parse a protocol comment.

    ``kind`` is ``message``, ``malformed``, ``forged`` or ``none``. A message
    carries ``type``, ``task``, ``sha``, the ``fields`` read from the
    ``- field: value`` block under the header, and the parsing ``problems``.
    """
    lines = split_lines(body)
    match = MESSAGE_MARKER_RE.fullmatch(lines[0])
    if not match:
        if lines[0].startswith(MARKER_PREFIX):
            return {'kind': 'malformed'}
        if any(MARKER_PREFIX in line for line in lines[1:]):
            return {'kind': 'forged'}
        return {'kind': 'none'}
    message = {'kind': 'message', 'type': match['type'], 'task': match['task'], 'sha': match['sha'],
               'fields': {}, 'problems': []}
    if match['type'] not in MESSAGE_TYPES:
        message['problems'].append('unknown message type %s' % match['type'])
    if len(lines) < 2 or lines[1] != HEADER_PREFIX + match['type']:
        message['problems'].append('the second line must be "## HANDOFF — %s"' % match['type'])
    index = 2
    while index < len(lines) and not lines[index].strip():
        index += 1
    while index < len(lines):
        field = FIELD_RE.fullmatch(lines[index].rstrip())
        if not field:
            break
        if field['name'] in message['fields']:
            message['problems'].append('duplicate field %s' % field['name'])
        else:
            message['fields'][field['name']] = _unquote(field['value'].strip())
        index += 1
    if any(MARKER_PREFIX in line for line in lines[1:]):
        message['problems'].append('a protocol marker appears below the first line')
    return message


def validate_message(message, issue_task, git):
    """Return the problems that make a parsed message invalid; empty when valid.

    ``git`` answers ``commit_exists(sha)`` and ``is_ancestor(ancestor, descendant)``.
    """
    problems = list(message['problems'])
    kind, fields, sha = message['type'], message['fields'], message['sha']
    if message['task'] != issue_task:
        problems.append('message task %s differs from the Issue task %s' % (message['task'], issue_task))
    if kind not in MESSAGE_TYPES:
        return problems
    for name in REQUIRED_FIELDS[kind]:
        if name not in fields:
            problems.append('missing field %s' % name)
    for name in AGENT_FIELDS:
        if name in fields and fields[name] not in MESSAGE_AGENTS:
            problems.append('field %s must be one of the canonical agents' % name)
    for name in SHA_FIELDS:
        if name not in fields:
            continue
        if not SHA40_RE.fullmatch(fields[name]):
            problems.append('field %s must be a full 40-hex SHA' % name)
        elif not git.commit_exists(fields[name]):
            problems.append('field %s names a commit that is not in the clone' % name)
    marker_field = MARKER_SHA_FIELD.get(kind)
    if marker_field and sha == 'none':
        problems.append('the marker sha must be the full %s' % marker_field)
    elif marker_field and fields.get(marker_field) != sha:
        problems.append('the marker sha differs from %s' % marker_field)
    elif not marker_field and sha != 'none' and not git.commit_exists(sha):
        problems.append('the marker sha names a commit that is not in the clone')
    if 'resultado' in fields and fields['resultado'] not in RESULTS:
        problems.append('resultado must be PASS or BLOCKED')
    if 'parecer_sha256' in fields and not SHA256_RE.fullmatch(fields['parecer_sha256']):
        problems.append('parecer_sha256 must have 64 hex characters')
    if 'body_sha256' in fields and not SHA256_RE.fullmatch(fields['body_sha256']):
        problems.append('body_sha256 must have 64 hex characters')
    if kind == 'OWNER_DECISION':
        problems += _decision_problems(fields, sha)
    if kind == 'IMPLEMENTATION_REPORT' and not problems:
        if not git.is_ancestor(fields['base_sha'], fields['final_sha']):
            problems.append('final_sha does not descend from base_sha')
    return problems


def _decision_problems(fields, sha):
    decision = fields.get('decisao')
    if decision not in DECISIONS:
        return ['decisao must be one of ' + ', '.join(DECISIONS)]
    problems = []
    if decision == 'confirmacao_de_parecer':
        for name in ('reviewed_sha', 'resultado', 'parecer_sha256'):
            if name not in fields:
                problems.append('confirmacao_de_parecer needs %s' % name)
        if sha != fields.get('reviewed_sha'):
            problems.append('the marker sha must repeat reviewed_sha')
    if decision == 'mudanca_de_escopo' and 'body_sha256' not in fields:
        problems.append('mudanca_de_escopo needs body_sha256')
    return problems


def check_issue_sections(body):
    """Return the problems with the 11 normative sections of an Issue body."""
    headings = tuple(line for line in split_lines(body) if line.startswith('## '))
    if headings == ISSUE_SECTIONS:
        return []
    return ['the body headings differ from the 11 normative sections in order']
