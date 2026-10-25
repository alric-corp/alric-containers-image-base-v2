"""Read-only inputs of the planner.

GitHub is read only through ``gh api graphql`` with query documents, and every
document passes ``require_query`` before it reaches the runner. The Conductor's
Work Ledger exports are read through a strict subset of YAML, or as JSON,
because the package depends on nothing outside the standard library. The Git
clone is asked only ``cat-file``, ``merge-base`` and ``rev-parse`` questions.
"""

import datetime
import hashlib
import json
import pathlib
import re
import subprocess

from . import GITHUB_SNAPSHOT_SCHEMA, LEDGER_SCHEMA, MANIFEST_SCHEMAS, STATE_SCHEMA
from .markers import SHA40_RE, TASK_ID_RE


class SourceError(Exception):
    """A read failed. The message is already redacted."""


class InputError(ValueError):
    """An input file does not follow its format. The message names the file and line."""


_SECRETS = (
    re.compile(r'\bgh[pousr]_[A-Za-z0-9]{16,}'),
    re.compile(r'\bgithub_pat_[A-Za-z0-9_]{16,}'),
    re.compile(r'(?i)\bauthorization\s*:\s*\S+(?:\s+\S+)?'),
    re.compile(r'(?i)\b(?:bearer|token)\s+[A-Za-z0-9._~+/=-]{8,}'),
    re.compile(r'\b(?:AKIA|ASIA)[A-Z0-9]{16}\b'),
)


def redact(text):
    """Replace anything that looks like a credential."""
    text = str(text)
    for pattern in _SECRETS:
        text = pattern.sub('[REDACTED]', text)
    return text


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def sha256_text(text):
    return sha256_bytes(text.encode('utf-8'))


def dump_json(value):
    return json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False) + '\n'


def load_json(path):
    path = pathlib.Path(path)
    try:
        return json.loads(path.read_text(encoding='utf-8'))
    except json.JSONDecodeError as error:
        raise InputError('%s:%d: %s' % (path.name, error.lineno, error.msg)) from None


# GitHub ------------------------------------------------------------------------------------------

ISSUES_QUERY = '''query($owner: String!, $name: String!, $first: Int!, $after: String) {
  repository(owner: $owner, name: $name) {
    issues(first: $first, after: $after, states: [OPEN, CLOSED], orderBy: {field: CREATED_AT, direction: ASC}) {
      pageInfo { hasNextPage endCursor }
      nodes {
        id number title body state createdAt author { login }
        comments(first: 100) {
          pageInfo { hasNextPage endCursor }
          nodes { id body createdAt author { login } }
        }
      }
    }
  }
}'''

COMMENTS_QUERY = '''query($id: ID!, $first: Int!, $after: String) {
  node(id: $id) {
    ... on Issue {
      comments(first: $first, after: $after) {
        pageInfo { hasNextPage endCursor }
        nodes { id body createdAt author { login } }
      }
    }
  }
}'''

PROJECT_QUERY = '''query($login: String!, $number: Int!) {
  organization(login: $login) {
    projectV2(number: $number) {
      id title public closed
      fields(first: 100) {
        totalCount
        nodes {
          ... on ProjectV2FieldCommon { id name dataType }
          ... on ProjectV2SingleSelectField { options { id name } }
        }
      }
      workflows(first: 100) { totalCount nodes { number name enabled } }
    }
  }
}'''

ITEMS_QUERY = '''query($login: String!, $number: Int!, $first: Int!, $after: String) {
  organization(login: $login) {
    projectV2(number: $number) {
      items(first: $first, after: $after, archivedStates: [ARCHIVED, NOT_ARCHIVED]) {
        pageInfo { hasNextPage endCursor }
        nodes {
          id isArchived type
          content {
            __typename
            ... on Issue { id number repository { nameWithOwner } }
            ... on PullRequest { id number repository { nameWithOwner } }
          }
          fieldValues(first: 50) {
            nodes {
              __typename
              ... on ProjectV2ItemFieldSingleSelectValue { name field { ... on ProjectV2FieldCommon { name } } }
              ... on ProjectV2ItemFieldTextValue { text field { ... on ProjectV2FieldCommon { name } } }
            }
          }
        }
      }
    }
  }
}'''

MAX_PAGES = 1000


def require_query(document):
    """Refuse any GraphQL document that is not a single read."""
    if not document.lstrip().startswith('query') or re.search(r'\b(?:mutation|subscription)\b', document):
        raise SourceError('only GraphQL query documents may be sent')


def gh_runner(args):
    """Run ``gh`` and return (status, stdout, stderr). ``gh`` reads its own credentials."""
    completed = subprocess.run(['gh'] + list(args), capture_output=True, text=True, check=False)
    return completed.returncode, completed.stdout, completed.stderr


def run_query(runner, document, variables):
    require_query(document)
    args = ['api', 'graphql', '-f', 'query=' + document]
    for name, value in sorted(variables.items()):
        if value is None:
            continue
        args += ['-F' if isinstance(value, int) else '-f', '%s=%s' % (name, value)]
    status, out, err = runner(args)
    if status != 0:
        raise SourceError('gh exited with status %d: %s' % (status, redact(err.strip())[:500]))
    try:
        payload = json.loads(out)
    except json.JSONDecodeError:
        raise SourceError('gh returned a body that is not JSON') from None
    if payload.get('errors'):
        raise SourceError('GraphQL errors: ' + redact(json.dumps(payload['errors'], ensure_ascii=False))[:500])
    return payload.get('data') or {}


def _paginate(runner, document, variables, path, after=None):
    """Follow ``endCursor`` until ``hasNextPage`` is false.

    Returns (nodes, error). On error the nodes read so far are kept, and the
    caller marks the source as incomplete.
    """
    nodes, seen = [], set()
    try:
        for _ in range(MAX_PAGES):
            connection = run_query(runner, document, dict(variables, after=after))
            for key in path:
                connection = (connection or {}).get(key)
            if connection is None:
                raise SourceError('the response has no %s' % '.'.join(path))
            nodes.extend(node for node in connection.get('nodes') or [] if node)
            info = connection.get('pageInfo') or {}
            if not info.get('hasNextPage'):
                return nodes, None
            after = info.get('endCursor')
            if not after or after in seen:
                raise SourceError('the pagination cursor did not advance')
            seen.add(after)
        raise SourceError('more than %d pages' % MAX_PAGES)
    except SourceError as error:
        return nodes, str(error)


def _login(node):
    return ((node or {}).get('author') or {}).get('login')


def _comment(node):
    return {'id': node['id'], 'body': node.get('body') or '', 'author': _login(node),
            'created_at': node.get('createdAt')}


def _item(node):
    content = node.get('content') or {}
    fields = {}
    for value in (node.get('fieldValues') or {}).get('nodes') or []:
        name = ((value or {}).get('field') or {}).get('name')
        if value and name and value.get('__typename') == 'ProjectV2ItemFieldSingleSelectValue':
            fields[name] = value.get('name')
        elif value and name and value.get('__typename') == 'ProjectV2ItemFieldTextValue':
            fields[name] = value.get('text')
    return {'id': node['id'], 'archived': bool(node.get('isArchived')), 'content_type': content.get('__typename'),
            'content_id': content.get('id'), 'number': content.get('number'),
            'repository': (content.get('repository') or {}).get('nameWithOwner'), 'fields': fields}


def _project(project):
    fields = []
    for node in (project.get('fields') or {}).get('nodes') or []:
        if node and node.get('name'):
            fields.append({'id': node.get('id'), 'name': node['name'], 'data_type': node.get('dataType'),
                           'options': [{'id': o['id'], 'name': o['name']} for o in node.get('options') or []]})
    workflows = [{'number': w['number'], 'name': w['name'], 'enabled': bool(w['enabled'])}
                 for w in (project.get('workflows') or {}).get('nodes') or [] if w]
    return {'id': project.get('id'), 'title': project.get('title'), 'public': project.get('public'),
            'closed': project.get('closed'), 'fields': sorted(fields, key=lambda f: f['name']),
            'workflows': sorted(workflows, key=lambda w: w['number'])}


def _utc_now():
    return datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


def fetch_github(runner, org, repo, project_number, page_size=100, now=None):
    """Read the Project, every Issue with its comments and every Project item.

    Issues include closed ones and items include archived ones; every
    connection is paginated to the end. A failed read leaves its source marked
    incomplete and is listed in ``errors``; the other sources are still read.
    """
    snapshot = {'schema': GITHUB_SNAPSHOT_SCHEMA, 'org': org, 'repo': repo, 'project_number': project_number,
                'fetched_at': now or _utc_now(), 'complete': {}, 'errors': [], 'project': None,
                'issues': [], 'items': []}

    def record(source, error):
        snapshot['complete'][source] = error is None
        if error is not None:
            snapshot['errors'].append({'source': source, 'message': redact(error)})

    try:
        data = run_query(runner, PROJECT_QUERY, {'login': org, 'number': project_number})
        project = (data.get('organization') or {}).get('projectV2')
        if project is None:
            raise SourceError('project %d not found' % project_number)
        snapshot['project'] = _project(project)
        truncated = [name for name in ('fields', 'workflows')
                     if (project.get(name) or {}).get('totalCount', 0) > len((project.get(name) or {}).get('nodes') or [])]
        record('project', 'truncated: ' + ', '.join(truncated) if truncated else None)
    except SourceError as error:
        record('project', str(error))

    nodes, error = _paginate(runner, ISSUES_QUERY, {'owner': org, 'name': repo, 'first': page_size},
                             ('repository', 'issues'))
    record('issues', error)
    comments_error = None
    for node in nodes:
        connection = node.get('comments') or {}
        comments = [c for c in connection.get('nodes') or [] if c]
        if (connection.get('pageInfo') or {}).get('hasNextPage'):
            more, more_error = _paginate(runner, COMMENTS_QUERY, {'id': node['id'], 'first': page_size},
                                         ('node', 'comments'), after=connection['pageInfo'].get('endCursor'))
            comments += more
            if more_error:
                comments_error = 'issue #%s: %s' % (node.get('number'), more_error)
        snapshot['issues'].append({
            'id': node['id'], 'number': node['number'], 'title': node.get('title') or '',
            'body': node.get('body') or '', 'state': node.get('state'), 'author': _login(node),
            'created_at': node.get('createdAt'),
            'comments': sorted((_comment(c) for c in comments), key=lambda c: (c['created_at'] or '', c['id']))})
    record('comments', comments_error if error is None else 'issues listing incomplete')

    nodes, error = _paginate(runner, ITEMS_QUERY, {'login': org, 'number': project_number, 'first': page_size},
                             ('organization', 'projectV2', 'items'))
    record('items', error)
    snapshot['items'] = sorted((_item(node) for node in nodes), key=lambda i: i['id'])
    snapshot['issues'].sort(key=lambda i: i['number'])
    return snapshot


def load_github_snapshot(path):
    snapshot = load_json(path)
    if not isinstance(snapshot, dict) or snapshot.get('schema') != GITHUB_SNAPSHOT_SCHEMA:
        raise InputError('%s: schema must be %s' % (pathlib.Path(path).name, GITHUB_SNAPSHOT_SCHEMA))
    return snapshot


# YAML subset of the Conductor's exports ----------------------------------------------------------

_KEY_RE = re.compile(r'(?P<key>[A-Za-z0-9_][A-Za-z0-9_.-]*):(?P<rest>(?: .*)?)')
_ESCAPES = {'"': '"', '\\': '\\', '/': '/', 'b': '\b', 'f': '\f', 'n': '\n', 'r': '\r', 't': '\t'}


def parse_yaml_subset(text, source='<text>'):
    """Parse the YAML subset used by the Conductor's Work Ledger exports.

    Accepted: comments, block mappings, block sequences, sequences of mappings
    and double-quoted strings, indented with spaces; the top-level node may be
    indented, as in a partial update. Anything else (plain or single-quoted
    values, flow collections, anchors, tags, block scalars, several documents,
    tabs, duplicate keys) is refused with the line number, so an export that
    drifts from the format fails closed.
    """
    lines = []
    for number, raw in enumerate(text.split('\n'), start=1):
        raw = raw.rstrip('\r')
        if '\t' in raw:
            raise InputError('%s:%d: tabs are not allowed' % (source, number))
        content = raw.strip()
        if not content or content.startswith('#'):
            continue
        if content in ('---', '...'):
            raise InputError('%s:%d: only one document is accepted' % (source, number))
        indent = len(raw) - len(raw.lstrip(' '))
        lines.append([number, indent, raw[indent:].rstrip(' ')])
    if not lines:
        raise InputError('%s: empty document' % source)
    position, value = _yaml_block(lines, 0, lines[0][1], source)
    if position != len(lines):
        raise InputError('%s:%d: unexpected indentation' % (source, lines[position][0]))
    return value


def _yaml_block(lines, position, indent, source):
    content = lines[position][2]
    if content == '-' or content.startswith('- '):
        return _yaml_sequence(lines, position, indent, source)
    return _yaml_mapping(lines, position, indent, source)


def _yaml_sequence(lines, position, indent, source):
    items = []
    while position < len(lines):
        number, current, content = lines[position]
        if current < indent:
            break
        if current > indent or not content.startswith('- '):
            raise InputError('%s:%d: expected "- " at column %d' % (source, number, indent + 1))
        rest = content[2:]
        if rest.startswith(' '):
            raise InputError('%s:%d: exactly one space must follow "-"' % (source, number))
        if _KEY_RE.fullmatch(rest):
            lines[position] = [number, indent + 2, rest]
            position, value = _yaml_mapping(lines, position, indent + 2, source)
        else:
            value = _yaml_scalar(rest, source, number)
            position += 1
        items.append(value)
    return position, items


def _yaml_mapping(lines, position, indent, source):
    mapping = {}
    while position < len(lines):
        number, current, content = lines[position]
        if current < indent:
            break
        if current > indent:
            raise InputError('%s:%d: unexpected indentation' % (source, number))
        match = _KEY_RE.fullmatch(content)
        if not match:
            raise InputError('%s:%d: expected "key: value"' % (source, number))
        key, rest = match['key'], match['rest']
        if key in mapping:
            raise InputError('%s:%d: duplicate key %s' % (source, number, key))
        if rest:
            mapping[key] = _yaml_scalar(rest, source, number)
            position += 1
            continue
        position += 1
        if position >= len(lines) or lines[position][1] <= indent:
            raise InputError('%s:%d: key %s has no value' % (source, number, key))
        position, mapping[key] = _yaml_block(lines, position, lines[position][1], source)
    return position, mapping


def _yaml_scalar(text, source, number):
    text = text.lstrip(' ')
    if not text.startswith('"'):
        raise InputError('%s:%d: values must be double-quoted strings' % (source, number))
    chars, index = [], 1
    while index < len(text):
        char = text[index]
        if char == '"':
            if text[index + 1:].strip():
                raise InputError('%s:%d: unexpected text after the closing quote' % (source, number))
            return ''.join(chars)
        if char == '\\':
            escape = text[index + 1:index + 2]
            digits = text[index + 2:index + 6]
            if escape in _ESCAPES:
                chars.append(_ESCAPES[escape])
                index += 1
            elif escape == 'u' and re.fullmatch(r'[0-9A-Fa-f]{4}', digits):
                chars.append(chr(int(digits, 16)))
                index += 5
            else:
                raise InputError('%s:%d: unsupported escape' % (source, number))
        else:
            chars.append(char)
        index += 1
    raise InputError('%s:%d: unterminated string' % (source, number))


def read_structured(path):
    """Read a YAML-subset or JSON file; return (value, sha256 of its bytes)."""
    path = pathlib.Path(path)
    data = path.read_bytes()
    try:
        text = data.decode('utf-8')
    except UnicodeDecodeError:
        raise InputError('%s: not UTF-8' % path.name) from None
    if path.suffix == '.json':
        try:
            value = json.loads(text)
        except json.JSONDecodeError as error:
            raise InputError('%s:%d: %s' % (path.name, error.lineno, error.msg)) from None
    else:
        value = parse_yaml_subset(text, path.name)
    return value, sha256_bytes(data)


def ledger_entries(document, source):
    """Return (metadata, {id: entry}) from an export or from a partial update.

    An export is a mapping with a ``tarefas`` list; a partial update is a list
    of entries. Every entry needs an ``id`` with the Task ID grammar.
    """
    if isinstance(document, list):
        meta, entries = {}, document
    elif isinstance(document, dict) and isinstance(document.get('tarefas'), list):
        if document.get('schema', LEDGER_SCHEMA) != LEDGER_SCHEMA:
            raise InputError('%s: schema must be %s' % (source, LEDGER_SCHEMA))
        meta = {key: value for key, value in document.items() if key != 'tarefas'}
        entries = document['tarefas']
    else:
        raise InputError('%s: expected a "tarefas" list or a list of entries' % source)
    tasks = {}
    for index, entry in enumerate(entries, start=1):
        if not isinstance(entry, dict) or not isinstance(entry.get('id'), str):
            raise InputError('%s: entry %d has no "id"' % (source, index))
        if not TASK_ID_RE.fullmatch(entry['id']):
            raise InputError('%s: entry %d has an invalid id' % (source, index))
        if entry['id'] in tasks:
            raise InputError('%s: duplicate id %s' % (source, entry['id']))
        tasks[entry['id']] = entry
    return meta, tasks


def load_ledger(path, updates=()):
    """Load a Work Ledger export and apply partial updates in order.

    Each entry of an update replaces the whole entry with the same id, as the
    Conductor's updates do; fields absent from the update are not inherited.
    """
    document, digest = read_structured(path)
    meta, tasks = ledger_entries(document, pathlib.Path(path).name)
    sources = [{'file': pathlib.Path(path).name, 'sha256': digest, 'kind': 'export', 'entries': sorted(tasks)}]
    provenance = {task_id: digest for task_id in tasks}
    replaced = {}
    for update in updates:
        update_document, update_digest = read_structured(update)
        _, entries = ledger_entries(update_document, pathlib.Path(update).name)
        sources.append({'file': pathlib.Path(update).name, 'sha256': update_digest, 'kind': 'update',
                        'entries': sorted(entries)})
        for task_id, entry in entries.items():
            if task_id in tasks:
                replaced[task_id] = {'previous_sha256': provenance[task_id], 'by_sha256': update_digest}
            tasks[task_id] = entry
            provenance[task_id] = update_digest
    return {'schema': LEDGER_SCHEMA, 'sources': sources, 'meta': meta, 'tasks': tasks,
            'provenance': provenance, 'replaced': replaced}


# Publication manifest and local state ------------------------------------------------------------

def load_publication_manifest(path):
    """Read the drafts approved for publication.

    An entry is approved only with an ``approval`` record by the owner whose
    ``sha256`` equals the entry's; the actual hash of the draft file is computed
    here so the planner can refuse a draft changed after its approval.
    """
    path = pathlib.Path(path)
    data = load_json(path)
    if not isinstance(data, dict) or data.get('schema') not in MANIFEST_SCHEMAS:
        raise InputError('%s: schema must be one of %s' % (path.name, ', '.join(MANIFEST_SCHEMAS)))
    entries = []
    for index, raw in enumerate(data.get('issues') or [], start=1):
        if not isinstance(raw, dict) or not isinstance(raw.get('task'), str) or not isinstance(raw.get('file'), str):
            raise InputError('%s: issue entry %d needs "task" and "file"' % (path.name, index))
        draft = path.parent / raw['file']
        approval = raw.get('approval') if isinstance(raw.get('approval'), dict) else {}
        declared = raw.get('sha256')
        entries.append({
            'file': raw['file'], 'task': raw['task'], 'increment': raw.get('increment'),
            'title': raw.get('title'), 'status': raw.get('status'), 'status_cause': raw.get('status_cause'),
            'frente': raw.get('frente'), 'prioridade': raw.get('prioridade'), 'agente': raw.get('agente'),
            'declared_sha256': declared,
            'actual_sha256': sha256_bytes(draft.read_bytes()) if draft.is_file() else None,
            'approved': approval.get('by') == 'owner' and declared is not None and approval.get('sha256') == declared,
        })
    return entries


def empty_state():
    return {'schema': STATE_SCHEMA, 'mappings': {}, 'pending_creations': {}, 'processed_comments': [],
            'last_input_fingerprint': None}


def load_state(path):
    """Read the writer's local state, or start an empty one."""
    if path is None:
        return empty_state()
    state = load_json(path)
    if not isinstance(state, dict) or state.get('schema') != STATE_SCHEMA:
        raise InputError('%s: schema must be %s' % (pathlib.Path(path).name, STATE_SCHEMA))
    merged = empty_state()
    merged.update(state)
    if not isinstance(merged['mappings'], dict) or not isinstance(merged['pending_creations'], dict) \
            or not isinstance(merged['processed_comments'], list):
        raise InputError('%s: mappings, pending_creations and processed_comments have the wrong type'
                         % pathlib.Path(path).name)
    return merged


# Git clone ---------------------------------------------------------------------------------------

_REV_RE = re.compile(r'[A-Za-z0-9][A-Za-z0-9._/-]*')


def git_runner(args):
    completed = subprocess.run(['git'] + list(args), capture_output=True, text=True, check=False)
    return completed.returncode, completed.stdout, completed.stderr


class GitOracle:
    """Answers SHA questions from the local clone with read-only commands.

    Revisions come from untrusted text, so each one must look like a SHA or a
    branch name before it reaches ``git``; nothing that starts with ``-`` is
    ever passed through.
    """

    COMMANDS = ('cat-file', 'merge-base', 'rev-parse')

    def __init__(self, git_dir, runner=None):
        self.git_dir = str(git_dir)
        self.runner = runner or git_runner
        self._cache = {}

    def _run(self, command, *args):
        if command not in self.COMMANDS:
            raise SourceError('git %s is not one of the read-only commands of this package' % command)
        key = (command,) + args
        if key not in self._cache:
            self._cache[key] = self.runner(['--no-optional-locks', '-C', self.git_dir, command] + list(args))
        return self._cache[key][0], self._cache[key][1]

    @staticmethod
    def _safe(revision):
        if not isinstance(revision, str) or not _REV_RE.fullmatch(revision) or '..' in revision:
            raise SourceError('refusing an unsafe revision')
        return revision

    def commit_exists(self, sha):
        if not isinstance(sha, str) or not SHA40_RE.fullmatch(sha):
            return False
        return self._run('cat-file', '-e', sha + '^{commit}')[0] == 0

    def resolve(self, revision):
        status, out = self._run('rev-parse', '--verify', '--quiet', self._safe(revision) + '^{commit}')
        return out.strip() if status == 0 else None

    def is_ancestor(self, ancestor, descendant):
        return self._run('merge-base', '--is-ancestor', self._safe(ancestor), self._safe(descendant))[0] == 0
