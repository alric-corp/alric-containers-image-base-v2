"""Read-only inputs of the planner.

GitHub is read only through ``gh api graphql`` with query documents, and every
document passes ``require_query`` before it reaches the runner. Each response is
checked against the shape the planner needs: a missing, null, truncated or
malformed part leaves its source incomplete and is never read as an empty
collection. The Conductor's Work Ledger exports are read through a strict
subset of YAML, or as strict JSON, because the package depends on nothing
outside the standard library. The Git clone is asked only ``cat-file``,
``merge-base`` and ``rev-parse`` questions.

Text from GitHub is untrusted. ``normalize_github`` keeps only the lines the
protocol reads, masks credential-shaped text in them and keeps the SHA-256 of
the original, so plans and saved snapshots carry no free text. Replaying a
saved snapshot always gives the same plan, but only a live read makes an
operation executable.
"""

import datetime
import hashlib
import json
import os
import pathlib
import re
import stat
import subprocess

from . import (AGENTS, FIELD_VALUES, GITHUB_SNAPSHOT_SCHEMA, LEDGER_SCHEMA, LEDGER_STATUS_CODES, MANAGED_FIELDS,
               MANIFEST_SCHEMAS, STATE_SCHEMA)
from .markers import (DECISIONS, FIELD_RE, HEADER_PREFIX, INCREMENT_RE, ISSUE_MARKER_RE, MARKER_PREFIX,
                      MESSAGE_MARKER_RE, RESULTS, SHA256_RE, SHA40_RE, TASK_ID, TASK_ID_RE, check_issue_sections,
                      read_issue_marker, split_lines)

SOURCES = ('project', 'issues', 'comments', 'items')


class SourceError(Exception):
    """A read failed. The message is already redacted."""


class InputError(ValueError):
    """An input does not follow its format. The message names the file and, when known, the line."""


_SECRETS = (
    re.compile(r'\bgh[pousr]_[A-Za-z0-9]{16,}'),
    re.compile(r'\bgithub_pat_[A-Za-z0-9_]{16,}'),
    re.compile(r'(?i)\bauthorization\s*:\s*\S+(?:\s+\S+)?'),
    re.compile(r'(?i)\b(?:bearer|token)\s+[A-Za-z0-9._~+/=-]{8,}'),
    re.compile(r'\b(?:AKIA|ASIA)[A-Z0-9]{16}\b'),
    re.compile(r'-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----'),
    re.compile(r'(?i)\b(?:aws_secret_access_key|aws_session_token|password|passwd|secret|senha)\s*[:=]\s*\S+'),
)


MASK = '[REDACTED]'


def redact(text):
    """Replace anything that looks like a credential."""
    text = str(text)
    for pattern in _SECRETS:
        text = pattern.sub(MASK, text)
    return text


def credential_shaped(text):
    return redact(text) != text


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def sha256_text(text):
    return sha256_bytes(text.encode('utf-8'))


def dump_json(value):
    return json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False) + '\n'


def check_text(value, where):
    """Refuse any string, key or value, that is not valid Unicode text, such as a lone surrogate."""
    pending = [value]
    while pending:
        current = pending.pop()
        if isinstance(current, str):
            try:
                current.encode('utf-8')
            except UnicodeEncodeError:
                raise InputError('%s: a string is not valid Unicode text' % where) from None
        elif isinstance(current, dict):
            pending.extend(current.keys())
            pending.extend(current.values())
        elif isinstance(current, list):
            pending.extend(current)


def _unique_pairs(pairs):
    value = {}
    for key, item in pairs:
        if key in value:
            raise ValueError('duplicate key %s' % key)
        value[key] = item
    return value


def _no_constant(name):
    raise ValueError('%s is not JSON' % name)


def parse_json(text, source):
    """Parse strict JSON: no duplicate keys, no NaN or Infinity and only valid Unicode text."""
    try:
        value = json.loads(text, object_pairs_hook=_unique_pairs, parse_constant=_no_constant)
    except json.JSONDecodeError as error:
        raise InputError('%s:%d: %s' % (source, error.lineno, error.msg)) from None
    except RecursionError:
        raise InputError('%s: the document is nested too deeply' % source) from None
    except ValueError as error:
        raise InputError('%s: %s' % (source, redact(error))) from None
    check_text(value, source)
    return value


def _decode(data, name):
    try:
        return data.decode('utf-8')
    except UnicodeDecodeError:
        raise InputError('%s: not UTF-8' % name) from None


def load_json(path):
    path = pathlib.Path(path)
    return parse_json(_decode(path.read_bytes(), path.name), path.name)


def _is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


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
          fieldValues(first: 100) {
            totalCount
            pageInfo { hasNextPage endCursor }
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
SINGLE_SELECT_VALUE = 'ProjectV2ItemFieldSingleSelectValue'
TEXT_VALUE = 'ProjectV2ItemFieldTextValue'
CONTENT_TYPES = ('Issue', 'PullRequest', 'DraftIssue')
PLACEHOLDER = '[…]'
_PREFIX_PLACEHOLDER = MARKER_PREFIX + ' ' + PLACEHOLDER
_ID_RE = re.compile(r'[A-Za-z0-9_-]{1,128}')
_LOGIN_RE = re.compile(r'[A-Za-z0-9][A-Za-z0-9_-]{0,99}(?:\[bot\])?')
_TIME_RE = re.compile(r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]+)?Z')
_REPOSITORY_RE = re.compile(r'[A-Za-z0-9-]{1,39}/[A-Za-z0-9._-]{1,100}')
_DATA_TYPE_RE = re.compile(r'[A-Z][A-Z_]*')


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
        raise SourceError('gh exited with status %s: %s' % (status, redact(str(err or '').strip())[:500]))
    try:
        payload = parse_json(str(out or ''), 'the gh response')
    except InputError:
        raise SourceError('gh returned a body that is not strict JSON') from None
    if not isinstance(payload, dict):
        raise SourceError('gh returned a body that is not a JSON object')
    if payload.get('errors'):
        raise SourceError('GraphQL errors: ' + redact(json.dumps(payload['errors'], ensure_ascii=False))[:500])
    if not isinstance(payload.get('data'), dict):
        raise SourceError('the response has no data')
    return payload['data']


def _connection(value, name):
    """Return (nodes, pageInfo) of a connection, or raise when any part is missing or malformed."""
    if not isinstance(value, dict) or not isinstance(value.get('nodes'), list) \
            or not isinstance(value.get('pageInfo'), dict):
        raise SourceError('%s has no nodes or no pageInfo' % name)
    info = value['pageInfo']
    if not isinstance(info.get('hasNextPage'), bool):
        raise SourceError('%s has no hasNextPage' % name)
    if info['hasNextPage'] and not (isinstance(info.get('endCursor'), str) and info['endCursor']):
        raise SourceError('%s has a next page without a cursor' % name)
    if not all(isinstance(node, dict) for node in value['nodes']):
        raise SourceError('%s has a null or malformed node' % name)
    return value['nodes'], info


def _counted(value, name):
    """Return (nodes, totalCount) of a list read in one page; a count below the nodes read is a contradiction."""
    if not isinstance(value, dict) or not isinstance(value.get('nodes'), list) or not _is_int(value.get('totalCount')):
        raise SourceError('the Project %s have no nodes or no totalCount' % name)
    if not all(isinstance(node, dict) for node in value['nodes']):
        raise SourceError('the Project %s have a null or malformed node' % name)
    if value['totalCount'] < len(value['nodes']):
        raise SourceError('the Project %s report a totalCount below the nodes returned' % name)
    return value['nodes'], value['totalCount']


def _paginate(runner, document, variables, path, after=None):
    """Follow ``endCursor`` until ``hasNextPage`` is false.

    Returns (nodes, error). On error the nodes read so far are kept, and the
    caller marks the source as incomplete.
    """
    nodes, seen = [], set()
    try:
        for _ in range(MAX_PAGES):
            value = run_query(runner, document, dict(variables, after=after))
            for key in path:
                value = value.get(key) if isinstance(value, dict) else None
                if value is None:
                    raise SourceError('the response has no %s' % '.'.join(path))
            page, info = _connection(value, '.'.join(path))
            nodes.extend(page)
            if not info['hasNextPage']:
                return nodes, None
            after = info['endCursor']
            if after in seen:
                raise SourceError('the pagination cursor did not advance')
            seen.add(after)
        raise SourceError('more than %d pages' % MAX_PAGES)
    except SourceError as error:
        return nodes, str(error)


def _author(node):
    author = node.get('author')
    if author is None:
        return None
    if not isinstance(author, dict):
        raise SourceError('an author is not an object')
    return author.get('login')


def _project_from_response(data, number):
    organization = data.get('organization')
    if not isinstance(organization, dict):
        raise SourceError('the organization was not found')
    project = organization.get('projectV2')
    if not isinstance(project, dict):
        raise SourceError('project %d was not found' % number)
    fields, fields_total = _counted(project.get('fields'), 'fields')
    workflows, workflows_total = _counted(project.get('workflows'), 'workflows')
    raw = {'id': project.get('id'), 'public': project.get('public'), 'closed': project.get('closed'),
           'fields': [{'id': node.get('id'), 'name': node.get('name'), 'data_type': node.get('dataType'),
                       'options': node.get('options', [])} for node in fields],
           'workflows': [{'number': node.get('number'), 'name': node.get('name'), 'enabled': node.get('enabled')}
                         for node in workflows]}
    truncated = [name for name, nodes, total in (('fields', fields, fields_total), ('workflows', workflows,
                                                                                    workflows_total))
                 if total > len(nodes)]
    return raw, 'truncated: ' + ', '.join(truncated) if truncated else None


def _issue_comments(runner, node, page_size):
    embedded, info = _connection(node.get('comments'), 'the comments of an Issue')
    comments = list(embedded)
    if info['hasNextPage']:
        more, error = _paginate(runner, COMMENTS_QUERY, {'id': node['id'], 'first': page_size}, ('node', 'comments'),
                                after=info['endCursor'])
        comments += more
        if error:
            raise SourceError(error)
    return [{'id': comment.get('id'), 'body': comment.get('body'), 'author': _author(comment),
             'created_at': comment.get('createdAt')} for comment in comments]


def _item_from_node(node):
    content = node.get('content')
    if content is not None and not isinstance(content, dict):
        raise SourceError('the content of an item is not an object')
    connection = node.get('fieldValues')
    values, info = _connection(connection, 'the field values of an item')
    if info['hasNextPage'] or not _is_int(connection.get('totalCount')) or connection['totalCount'] != len(values):
        raise SourceError('the field values of an item are truncated or their totalCount is inconsistent')
    fields = {}
    for value in values:
        kind = value.get('__typename')
        if kind not in (SINGLE_SELECT_VALUE, TEXT_VALUE):
            continue
        field = value.get('field')
        name = field.get('name') if isinstance(field, dict) else None
        if not isinstance(name, str):
            raise SourceError('a field value has no field name')
        if name not in MANAGED_FIELDS:
            continue
        if name in fields:
            raise SourceError('an item has two values for %s' % name)
        fields[name] = value.get('name' if kind == SINGLE_SELECT_VALUE else 'text')
    content = content or {}
    repository = content.get('repository')
    return {'id': node.get('id'), 'archived': node.get('isArchived'), 'content_type': content.get('__typename'),
            'content_id': content.get('id'), 'number': content.get('number'),
            'repository': repository.get('nameWithOwner') if isinstance(repository, dict) else None,
            'fields': fields}


def _utc_now():
    return datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


def fetch_github(runner, org, repo, project_number, page_size=100, now=None):
    """Read the Project, every Issue with its comments and every Project item.

    Issues include closed ones and items include archived ones; every
    connection is paginated to the end. A failed, truncated or malformed read
    leaves its source marked incomplete and is listed in ``errors``; the other
    sources are still read. The result is already normalized.
    """
    snapshot = {'schema': GITHUB_SNAPSHOT_SCHEMA, 'read': 'live', 'org': org, 'repo': repo,
                'project_number': project_number, 'fetched_at': now or _utc_now(), 'complete': {}, 'errors': [],
                'project': None, 'issues': [], 'items': []}

    def record(source, error):
        snapshot['complete'][source] = error is None
        if error is not None:
            snapshot['errors'].append({'source': source, 'message': redact(error)[:500]})

    try:
        raw, truncated = _project_from_response(run_query(runner, PROJECT_QUERY,
                                                          {'login': org, 'number': project_number}), project_number)
        snapshot['project'] = _project(raw)
        record('project', truncated)
    except (SourceError, InputError) as error:
        record('project', str(error))

    nodes, issues_error = _paginate(runner, ISSUES_QUERY, {'owner': org, 'name': repo, 'first': page_size},
                                    ('repository', 'issues'))
    comments_error, issues = None, []
    for node in nodes:
        raw = {'id': node.get('id'), 'number': node.get('number'), 'title': node.get('title'),
               'body': node.get('body'), 'state': node.get('state'), 'created_at': node.get('createdAt')}
        try:
            raw['author'] = _author(node)
            issue = _issue(dict(raw, comments=[]), 'an Issue')
        except (SourceError, InputError) as error:
            issues_error = issues_error or str(error)
            continue
        try:
            issue['comments'] = _comments(_issue_comments(runner, node, page_size), 'Issue #%d' % issue['number'])
        except (SourceError, InputError) as error:
            comments_error = comments_error or 'Issue #%d: %s' % (issue['number'], error)
        issues.append(issue)
    ambiguous = _shared_comment_ids(issues)
    if ambiguous:
        comments_error = comments_error or 'a comment id appears in more than one Issue'
        for issue in issues:
            issue['comments'] = [comment for comment in issue['comments'] if comment['id'] not in ambiguous]
    try:
        snapshot['issues'] = _unique(issues, 'number', 'Issue')
    except InputError as error:
        issues_error = issues_error or str(error)
    record('issues', issues_error)
    record('comments', comments_error if issues_error is None else 'the Issue listing is incomplete')

    nodes, items_error = _paginate(runner, ITEMS_QUERY, {'login': org, 'number': project_number, 'first': page_size},
                                   ('organization', 'projectV2', 'items'))
    items = []
    for node in nodes:
        try:
            items.append(_item(_item_from_node(node), 'a Project item'))
        except (SourceError, InputError) as error:
            items_error = items_error or str(error)
    try:
        snapshot['items'] = _unique_items(items)
    except InputError as error:
        items_error = items_error or str(error)
    record('items', items_error)
    return snapshot


# Normalized GitHub snapshot ----------------------------------------------------------------------

def protocol_view(text, kind):
    """Return (view, tainted) of an Issue body (``kind`` issue) or of a comment (``kind`` comment).

    The view keeps, line by line, what the protocol reads: the marker line, the
    ``## `` headings of an Issue, the header and the field block of a message
    and any line with the marker prefix, with credential-shaped text masked.
    Blank lines stay blank and every other line becomes a placeholder that no
    rule reads, so free text never leaves this function. ``tainted`` is true
    when a kept line had to be masked, or already holds the mask, so a saved
    view stays tainted; the planner does not trust such content.
    """
    lines = split_lines(text)
    keep = set()
    if (ISSUE_MARKER_RE if kind == 'issue' else MESSAGE_MARKER_RE).fullmatch(lines[0]):
        keep.add(0)
        if kind == 'comment':
            if len(lines) > 1 and lines[1].startswith(HEADER_PREFIX):
                keep.add(1)
            index = 2
            while index < len(lines) and not lines[index].strip():
                index += 1
            while index < len(lines) and FIELD_RE.fullmatch(lines[index].rstrip()):
                keep.add(index)
                index += 1
    view, tainted = [], False
    for index, line in enumerate(lines):
        if not line.strip():
            view.append('')
        elif index in keep or (kind == 'issue' and line.startswith('## ')):
            masked = redact(line)
            tainted = tainted or masked != line or MASK in line
            view.append(masked)
        elif MARKER_PREFIX in line and (index > 0 or line.startswith(MARKER_PREFIX)):
            view.append(_PREFIX_PLACEHOLDER)
        else:
            view.append(PLACEHOLDER)
    return '\n'.join(view), tainted


def _string(value, where, field):
    if not isinstance(value, str):
        raise InputError('%s: %s must be a string' % (where, field))
    check_text(value, where)
    return value


def _node_id(value, where, field, optional=False):
    if value is None and optional:
        return None
    if not isinstance(value, str) or not _ID_RE.fullmatch(value) or credential_shaped(value):
        raise InputError('%s: %s is not a node ID' % (where, field))
    return value


def _login(value, where):
    if value is None:
        return None
    if not isinstance(value, str) or not _LOGIN_RE.fullmatch(value) or credential_shaped(value):
        raise InputError('%s: the author is not a login' % where)
    return value


def _time(value, where, field):
    if not isinstance(value, str) or not _TIME_RE.fullmatch(value):
        raise InputError('%s: %s is not a UTC time' % (where, field))
    return value


def _flag(value, where, field):
    if not isinstance(value, bool):
        raise InputError('%s: %s must be true or false' % (where, field))
    return value


def _digest(value, where, field):
    if not isinstance(value, str) or not SHA256_RE.fullmatch(value):
        raise InputError('%s: %s must have 64 hex characters' % (where, field))
    return value


def _text_view(raw, kind, where):
    """Return (view, sha256 of the original, tainted) for a body read now or saved before."""
    body = _string(raw.get('body'), where, 'body')
    view, tainted = protocol_view(body, kind)
    if 'body_sha256' in raw:
        return view, _digest(raw['body_sha256'], where, 'body_sha256'), \
            tainted or _flag(raw.get('tainted', False), where, 'tainted')
    return view, sha256_text(body), tainted


def _comment(raw, where):
    if not isinstance(raw, dict):
        raise InputError('%s: a comment is not an object' % where)
    comment_id = _node_id(raw.get('id'), where, 'a comment id')
    where = '%s, comment %s' % (where, comment_id)
    body, digest, tainted = _text_view(raw, 'comment', where)
    return {'id': comment_id, 'author': _login(raw.get('author'), where),
            'created_at': _time(raw.get('created_at'), where, 'created_at'), 'body': body, 'body_sha256': digest,
            'tainted': tainted}


def _comments(raws, where):
    if not isinstance(raws, list):
        raise InputError('%s: comments must be a list' % where)
    comments = {}
    for raw in raws:
        comment = _comment(raw, where)
        if comment['id'] in comments and comments[comment['id']] != comment:
            raise InputError('%s: comment %s appears twice with different content' % (where, comment['id']))
        comments[comment['id']] = comment
    return sorted(comments.values(), key=lambda c: (c['created_at'], c['id']))


def _issue(raw, where):
    if not isinstance(raw, dict):
        raise InputError('%s is not an object' % where)
    number = raw.get('number')
    if not _is_int(number) or number < 1:
        raise InputError('%s: number must be a positive integer' % where)
    where = 'Issue #%d' % number
    if raw.get('state') not in ('OPEN', 'CLOSED'):
        raise InputError('%s: state must be OPEN or CLOSED' % where)
    if 'title_sha256' in raw:
        title = _digest(raw['title_sha256'], where, 'title_sha256')
    else:
        title = sha256_text(_string(raw.get('title'), where, 'title'))
    body, digest, tainted = _text_view(raw, 'issue', where)
    return {'id': _node_id(raw.get('id'), where, 'id'), 'number': number, 'state': raw['state'],
            'author': _login(raw.get('author'), where), 'created_at': _time(raw.get('created_at'), where, 'created_at'),
            'title_sha256': title, 'body': body, 'body_sha256': digest, 'tainted': tainted,
            'comments': _comments(raw.get('comments'), where)}


def _field_value(name, value, where):
    """A canonical value is kept; any other text is kept only as its SHA-256."""
    if value is None:
        return None
    if isinstance(value, str):
        check_text(value, where)
        return value if value in FIELD_VALUES[name] else {'non_canonical_sha256': sha256_text(value)}
    if isinstance(value, dict) and set(value) == {'non_canonical_sha256'}:
        return {'non_canonical_sha256': _digest(value['non_canonical_sha256'], where, name)}
    raise InputError('%s: the value of %s is neither text nor a recorded digest' % (where, name))


def _item(raw, where):
    if not isinstance(raw, dict):
        raise InputError('%s is not an object' % where)
    item_id = _node_id(raw.get('id'), where, 'id')
    where = 'item %s' % item_id
    content_type = raw.get('content_type')
    if content_type is not None and content_type not in CONTENT_TYPES:
        raise InputError('%s: content_type is not one of %s' % (where, ', '.join(CONTENT_TYPES)))
    number = raw.get('number')
    if number is not None and (not _is_int(number) or number < 1):
        raise InputError('%s: number must be a positive integer' % where)
    repository = raw.get('repository')
    if repository is not None and (not isinstance(repository, str) or not _REPOSITORY_RE.fullmatch(repository)):
        raise InputError('%s: repository is not owner/name' % where)
    fields = raw.get('fields')
    if not isinstance(fields, dict):
        raise InputError('%s: fields must be a mapping' % where)
    return {'id': item_id, 'archived': _flag(raw.get('archived'), where, 'archived'), 'content_type': content_type,
            'content_id': _node_id(raw.get('content_id'), where, 'content_id', optional=True), 'number': number,
            'repository': repository,
            'fields': {name: _field_value(name, value, where) for name, value in sorted(fields.items())
                       if name in MANAGED_FIELDS}}


def _project(raw, where='the Project'):
    if not isinstance(raw, dict):
        raise InputError('%s is not an object' % where)
    if not isinstance(raw.get('fields'), list) or not isinstance(raw.get('workflows'), list):
        raise InputError('%s: fields and workflows must be lists' % where)
    managed = {}
    for node in raw['fields']:
        name = node.get('name') if isinstance(node, dict) else None
        if not isinstance(name, str):
            raise InputError('%s: a field has no name' % where)
        if name not in MANAGED_FIELDS:
            continue
        if name in managed:
            raise InputError('%s: two fields are named %s' % (where, name))
        options = node.get('options', [])
        if not isinstance(options, list) or not all(isinstance(option, dict) for option in options):
            raise InputError('%s: the options of %s must be a list' % (where, name))
        kept = {}
        for option in options:
            if option.get('name') in FIELD_VALUES[name]:
                if option['name'] in kept:
                    raise InputError('%s: %s has two options named %s' % (where, name, option['name']))
                kept[option['name']] = _node_id(option.get('id'), where, 'an option id of %s' % name)
        data_type = node.get('data_type')
        if not isinstance(data_type, str) or not _DATA_TYPE_RE.fullmatch(data_type):
            raise InputError('%s: the data type of %s is malformed' % (where, name))
        managed[name] = {'id': _node_id(node.get('id'), where, 'the id of %s' % name), 'name': name,
                         'data_type': data_type,
                         'options': [{'id': kept[value], 'name': value} for value in FIELD_VALUES[name]
                                     if value in kept]}
    workflows = {}
    for node in raw['workflows']:
        if not isinstance(node, dict) or not _is_int(node.get('number')) or node['number'] in workflows:
            raise InputError('%s: a workflow has no number or a repeated one' % where)
        workflows[node['number']] = {'number': node['number'],
                                     'name': redact(_string(node.get('name'), where, 'a workflow name'))[:100],
                                     'enabled': _flag(node.get('enabled'), where, 'enabled')}
    return {'id': _node_id(raw.get('id'), where, 'id'), 'public': _flag(raw.get('public'), where, 'public'),
            'closed': _flag(raw.get('closed'), where, 'closed'), 'fields': [managed[name] for name in sorted(managed)],
            'workflows': [workflows[number] for number in sorted(workflows)]}


def _unique(records, key, label):
    found = {}
    for record in records:
        previous = found.get(record[key])
        if previous is not None and previous != record:
            raise InputError('%s %s appears twice with different content' % (label, record[key]))
        found[record[key]] = record
    ids = [record['id'] for record in found.values()]
    if len(set(ids)) != len(ids):
        raise InputError('two %ss have the same id' % label)
    return [found[value] for value in sorted(found)]


def _unique_items(items):
    items = _unique(items, 'id', 'item')
    contents = [item['content_id'] for item in items if item['content_id']]
    if len(set(contents)) != len(contents):
        raise InputError('two Project items link the same content')
    return items


def _shared_comment_ids(issues):
    """Comment node ids found in more than one Issue: such an identity is ambiguous."""
    owners = {}
    for issue in issues:
        for comment in issue['comments']:
            owners.setdefault(comment['id'], set()).add(issue['id'])
    return {comment for comment, found in owners.items() if len(found) > 1}


def normalize_github(snapshot):
    """Return the checked, normalized copy of a live read or of a saved snapshot.

    Every collection is mandatory: a missing ``complete`` flag, ``errors``,
    ``project``, ``issues``, ``items`` or per-Issue ``comments`` is an input
    error, never an empty collection, and so is a source flagged complete that
    also lists an error. ``read`` is ``live`` only for data read by
    ``fetch_github``; anything else is a replay, which never executes.
    """
    if not isinstance(snapshot, dict):
        raise InputError('the GitHub snapshot is not an object')
    missing = [key for key in ('complete', 'errors', 'project', 'issues', 'items') if key not in snapshot]
    if missing:
        raise InputError('the GitHub snapshot has no %s' % ', '.join(missing))
    complete, errors, issues, items = snapshot['complete'], snapshot['errors'], snapshot['issues'], snapshot['items']
    if not isinstance(complete, dict) or set(complete) != set(SOURCES) \
            or not all(isinstance(flag, bool) for flag in complete.values()):
        raise InputError('the GitHub snapshot needs a true or false "complete" flag for each of %s' % ', '.join(SOURCES))
    if not isinstance(errors, list) or not all(isinstance(error, dict) and isinstance(error.get('source'), str)
                                               and isinstance(error.get('message'), str) for error in errors):
        raise InputError('the GitHub snapshot has malformed errors')
    check_text(errors, 'the GitHub snapshot')
    if not isinstance(issues, list) or not isinstance(items, list):
        raise InputError('the GitHub snapshot: issues and items must be lists')
    if any(complete.get(error['source']) for error in errors):
        raise InputError('the GitHub snapshot flags as complete a source that has an error')
    project = None if snapshot['project'] is None else _project(snapshot['project'])
    if project is None and complete['project']:
        raise InputError('the GitHub snapshot flags the Project as complete without its configuration')
    normalized_issues = _unique([_issue(raw, 'issue %d' % position) for position, raw in enumerate(issues, start=1)],
                                'number', 'Issue')
    if _shared_comment_ids(normalized_issues):
        raise InputError('the GitHub snapshot has a comment id in more than one Issue')
    fetched_at = snapshot.get('fetched_at')
    number = snapshot.get('project_number')
    return {
        'schema': GITHUB_SNAPSHOT_SCHEMA,
        'read': 'live' if snapshot.get('read') == 'live' else 'snapshot',
        'org': redact(snapshot['org']) if isinstance(snapshot.get('org'), str) else None,
        'repo': redact(snapshot['repo']) if isinstance(snapshot.get('repo'), str) else None,
        'project_number': number if _is_int(number) else None,
        'fetched_at': None if fetched_at is None else _time(fetched_at, 'the GitHub snapshot', 'fetched_at'),
        'complete': dict(complete),
        'errors': [{'source': redact(error['source'])[:40], 'message': redact(error['message'])[:500]}
                   for error in errors],
        'project': project,
        'issues': normalized_issues,
        'items': _unique_items([_item(raw, 'item %d' % position) for position, raw in enumerate(items, start=1)]),
    }


def load_github_snapshot(path):
    """Read a snapshot written by ``--save-snapshot``; it is always a replay.

    Only the normalized format is accepted: normalizing the file must give the
    file back. The earlier format, with original text, is refused.
    """
    name = pathlib.Path(path).name
    snapshot = load_json(path)
    if not isinstance(snapshot, dict) or snapshot.get('schema') != GITHUB_SNAPSHOT_SCHEMA:
        raise InputError('%s: schema must be %s' % (name, GITHUB_SNAPSHOT_SCHEMA))
    try:
        normalized = normalize_github(snapshot)
    except InputError as error:
        raise InputError('%s: %s' % (name, error)) from None
    stored = {key: value for key, value in snapshot.items() if key != 'read'}
    if stored != {key: value for key, value in normalized.items() if key != 'read'}:
        raise InputError('%s: not the normalized format written by --save-snapshot; snapshots with original text '
                         'are no longer read' % name)
    return dict(normalized, read='snapshot')


# YAML subset of the Conductor's exports ----------------------------------------------------------

class _Located(dict):
    """A mapping read from the YAML subset that remembers the line of each key."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.lines = {}


_KEY_RE = re.compile(r'(?P<key>[A-Za-z0-9_][A-Za-z0-9_.-]*):(?P<rest>(?: .*)?)')
_ESCAPES = {'"': '"', '\\': '\\', '/': '/', 'b': '\b', 'f': '\f', 'n': '\n', 'r': '\r', 't': '\t'}
_HEX4_RE = re.compile(r'[0-9A-Fa-f]{4}')


def parse_yaml_subset(text, source='<text>'):
    """Parse the YAML subset used by the Conductor's Work Ledger exports.

    Accepted: comments, block mappings, block sequences, sequences of mappings
    and double-quoted strings, indented with spaces; the top-level node may be
    indented, as in a partial update. Anything else (plain or single-quoted
    values, flow collections, anchors, tags, block scalars, several documents,
    tabs, duplicate keys, lone surrogate escapes) is refused with the line
    number, so an export that drifts from the format fails closed.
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
    try:
        position, value = _yaml_block(lines, 0, lines[0][1], source)
    except RecursionError:
        raise InputError('%s: the document is nested too deeply' % source) from None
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
    mapping = _Located()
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
        mapping.lines[key] = number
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
            if escape in _ESCAPES:
                chars.append(_ESCAPES[escape])
                index += 1
            elif escape == 'u' and _HEX4_RE.fullmatch(text[index + 2:index + 6]):
                code = int(text[index + 2:index + 6], 16)
                index += 5
                if 0xD800 <= code <= 0xDBFF and text[index + 1:index + 3] == '\\u' \
                        and _HEX4_RE.fullmatch(text[index + 3:index + 7]) \
                        and 0xDC00 <= int(text[index + 3:index + 7], 16) <= 0xDFFF:
                    code = 0x10000 + ((code - 0xD800) << 10) + (int(text[index + 3:index + 7], 16) - 0xDC00)
                    index += 6
                elif 0xD800 <= code <= 0xDFFF:
                    raise InputError('%s:%d: a \\u escape is a lone surrogate' % (source, number))
                chars.append(chr(code))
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
    text = _decode(data, path.name)
    value = parse_json(text, path.name) if path.suffix == '.json' else parse_yaml_subset(text, path.name)
    return value, sha256_bytes(data)


# Work Ledger -------------------------------------------------------------------------------------

# Free-text fields whose full SHAs are checked against the clone.
SHA_TEXT_FIELDS = ('sha_base', 'sha_entrega', 'sha_alvo', 'sha_revisado', 'entregas_anteriores')
CONFIRMATION_FIELDS = ('tarefa', 'tipo', 'data', 'sha', 'sha256', 'artefato', 'resultado', 'parecer_sha256')
# References each kind of owner confirmation needs; the others need sha, or sha256 with artefato.
CONFIRMATION_REFERENCES = {'confirmacao_de_parecer': ('sha', 'resultado', 'parecer_sha256'),
                           'publicacao': ('sha256',), 'mudanca_de_escopo': ('sha256',)}
_DATE_RE = re.compile(r'[0-9]{4}-[0-9]{2}-[0-9]{2}(?:T[0-9]{2}:[0-9]{2}:[0-9]{2}Z)?')


def _valid_date(text):
    if not isinstance(text, str) or not _DATE_RE.fullmatch(text):
        return False
    try:
        datetime.datetime.strptime(text, '%Y-%m-%dT%H:%M:%SZ' if 'T' in text else '%Y-%m-%d')
    except ValueError:
        return False
    return True


def _located(source, mapping, key):
    line = getattr(mapping, 'lines', {}).get(key)
    return '%s:%d' % (source, line) if line else source


def check_ledger_entry(entry, source):
    """Check the fields the planner reads in one Work Ledger task; raise ``InputError`` otherwise.

    Free text is preserved without effect, except the SHA fields, which must be
    text. The structured fields of ``ledger-snapshot.v1`` are all optional, and
    each one present must follow its closed grammar.
    """
    task = entry['id']

    def fail(key, message, mapping=entry):
        raise InputError('%s: task %s: %s' % (_located(source, mapping, key), task, message))

    for name in SHA_TEXT_FIELDS:
        value = entry.get(name)
        if value is not None and not all(isinstance(text, str) for text in (value if isinstance(value, list) else [value])):
            fail(name, '%s must be a string or a list of strings' % name)
    code = entry.get('codigo_status')
    if code is not None and (not isinstance(code, str) or code not in LEDGER_STATUS_CODES):
        fail('codigo_status', 'codigo_status must be one of ' + ', '.join(LEDGER_STATUS_CODES))
    cause = entry.get('causa_bloqueio')
    if cause is not None and (not isinstance(cause, str) or not cause.strip()):
        fail('causa_bloqueio', 'causa_bloqueio must be a non-empty string')
    if cause is not None and credential_shaped(cause):
        fail('causa_bloqueio', 'causa_bloqueio contains credential-shaped text')
    if code == 'BLOCKED' and cause is None:
        fail('codigo_status', 'codigo_status BLOCKED needs causa_bloqueio')
    for name in ('implementador', 'revisor'):
        value = entry.get(name)
        if value is not None and (not isinstance(value, str) or value not in AGENTS):
            fail(name, '%s must be one of the canonical agents' % name)
    confirmations = entry.get('confirmacoes_owner')
    if confirmations is None:
        return
    if not isinstance(confirmations, list):
        fail('confirmacoes_owner', 'confirmacoes_owner must be a list')
    for position, confirmation in enumerate(confirmations, start=1):
        def wrong(key, message, mapping=confirmation if isinstance(confirmation, dict) else entry):
            if getattr(mapping, 'lines', {}).get(key) is None:
                mapping, key = entry, 'confirmacoes_owner'
            fail(key, 'confirmation %d: %s' % (position, message), mapping)

        if not isinstance(confirmation, dict):
            wrong(None, 'is not a mapping')
        unknown = sorted(key for key in confirmation if key not in CONFIRMATION_FIELDS)
        if unknown:
            wrong(unknown[0], 'unknown field %s' % redact(unknown[0])[:40])
        for key, value in confirmation.items():
            if not isinstance(value, str):
                wrong(key, '%s must be a string' % key)
        if confirmation.get('tarefa') != task:
            wrong('tarefa', 'tarefa must repeat the task id')
        kind = confirmation.get('tipo')
        if kind not in DECISIONS:
            wrong('tipo', 'tipo must be one of ' + ', '.join(DECISIONS))
        if not _valid_date(confirmation.get('data')):
            wrong('data', 'data must be a date (YYYY-MM-DD) or a UTC time (YYYY-MM-DDTHH:MM:SSZ)')
        if 'sha' in confirmation and not SHA40_RE.fullmatch(confirmation['sha']):
            wrong('sha', 'sha must be a full 40-hex SHA')
        for key in ('sha256', 'parecer_sha256'):
            if key in confirmation and not SHA256_RE.fullmatch(confirmation[key]):
                wrong(key, '%s must have 64 hex characters' % key)
        artifact = confirmation.get('artefato')
        if artifact is not None and (not artifact.strip() or len(artifact) > 200 or credential_shaped(artifact)):
            wrong('artefato', 'artefato must be a short identifier without credential-shaped text')
        if kind == 'confirmacao_de_parecer':
            if confirmation.get('resultado', RESULTS[0]) not in RESULTS:
                wrong('resultado', 'resultado must be PASS or BLOCKED')
        else:
            for key in ('resultado', 'parecer_sha256'):
                if key in confirmation:
                    wrong(key, '%s only applies to confirmacao_de_parecer' % key)
        required = CONFIRMATION_REFERENCES.get(kind)
        if required and any(key not in confirmation for key in required):
            wrong(None, '%s needs %s' % (kind, ', '.join(required)))
        if not required and 'sha' not in confirmation and not ('sha256' in confirmation and artifact is not None):
            wrong(None, '%s needs sha, or sha256 with artefato' % kind)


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
            raise InputError('%s: entry %d has an invalid id' % (_located(source, entry, 'id'), index))
        if entry['id'] in tasks:
            raise InputError('%s: duplicate id %s' % (_located(source, entry, 'id'), entry['id']))
        check_ledger_entry(entry, source)
        tasks[entry['id']] = entry
    return meta, tasks


def load_ledger(path, updates=(), pins=()):
    """Load a Work Ledger export and apply partial updates in order.

    Each entry of an update replaces the whole entry with the same id, as the
    Conductor's updates do; fields absent from the update are not inherited.
    A file is ``pinned`` when its SHA-256 is one of ``pins``, the digests the
    operator received from the Conductor; only a fully pinned Ledger confirms
    reviews and owner decisions.
    """
    pins = set(pins)
    document, digest = read_structured(path)
    meta, tasks = ledger_entries(document, pathlib.Path(path).name)
    sources = [{'file': pathlib.Path(path).name, 'sha256': digest, 'kind': 'export', 'entries': sorted(tasks),
                'pinned': digest in pins}]
    provenance = {task_id: digest for task_id in tasks}
    replaced = {}
    for update in updates:
        update_document, update_digest = read_structured(update)
        _, entries = ledger_entries(update_document, pathlib.Path(update).name)
        sources.append({'file': pathlib.Path(update).name, 'sha256': update_digest, 'kind': 'update',
                        'entries': sorted(entries), 'pinned': update_digest in pins})
        for task_id, entry in entries.items():
            if task_id in tasks:
                replaced[task_id] = {'previous_sha256': provenance[task_id], 'by_sha256': update_digest}
            tasks[task_id] = entry
            provenance[task_id] = update_digest
    return {'schema': LEDGER_SCHEMA, 'sources': sources, 'meta': meta, 'tasks': tasks,
            'provenance': provenance, 'replaced': replaced,
            'unused_pins': sorted(pins - {source['sha256'] for source in sources})}


def check_ledger(ledger):
    """Check a loaded Work Ledger, or an equivalent mapping, and return the parts the planner reads."""
    if not isinstance(ledger, dict) or not isinstance(ledger.get('tasks'), dict):
        raise InputError('the Work Ledger must be a mapping with "tasks"')
    check_text(ledger, 'the Work Ledger')
    for task_id, entry in ledger['tasks'].items():
        if not isinstance(task_id, str) or not isinstance(entry, dict) or entry.get('id') != task_id \
                or not TASK_ID_RE.fullmatch(task_id):
            raise InputError('the Work Ledger has a task whose id does not match its key')
        check_ledger_entry(entry, 'the Work Ledger')
    provenance, sources = ledger.get('provenance', {}), ledger.get('sources', [])
    if not isinstance(provenance, dict) or not all(isinstance(value, str) for value in provenance.values()):
        raise InputError('the Work Ledger provenance must map task ids to digests')
    if not isinstance(sources, list) or not all(
            isinstance(source, dict) and isinstance(source.get('sha256'), str) and SHA256_RE.fullmatch(source['sha256'])
            and isinstance(source.get('pinned', False), bool) for source in sources):
        raise InputError('the Work Ledger sources must have a sha256 and a pinned flag')
    unused = ledger.get('unused_pins', [])
    if not isinstance(unused, list) or not all(isinstance(pin, str) and SHA256_RE.fullmatch(pin) for pin in unused):
        raise InputError('the Work Ledger unused pins must be digests')
    return {'tasks': ledger['tasks'], 'provenance': provenance, 'replaced': ledger.get('replaced', {}),
            'sources': [{'file': redact(source.get('file', '?'))[:100], 'sha256': source['sha256'],
                         'kind': redact(source.get('kind', '?'))[:20], 'pinned': source.get('pinned', False)}
                        for source in sources],
            'unused_pins': unused}


# Publication manifest and local state ------------------------------------------------------------

# Values that an approval repeats, so that it covers them and not only the draft bytes.
APPROVED_VALUES = ('title', 'status', 'status_cause', 'frente', 'prioridade', 'agente')
_OPTIONAL_TEXT = ('increment', 'title', 'status', 'status_cause', 'frente', 'prioridade', 'agente', 'sha256')


def _draft_path(root, name, where):
    """Resolve a draft name inside the drafts directory.

    Without absolute paths, ``..`` components or links, a name cannot leave the
    directory, so no resolved path is ever compared after the fact.
    """
    parts = name.split('/')  # an absolute path starts with an empty part
    if not name or '\x00' in name or '\\' in name or any(part in ('', '.', '..') for part in parts):
        raise InputError('%s: "file" must be a relative path inside the drafts directory' % where)
    candidate = root
    for part in parts:
        candidate = candidate / part
        if candidate.is_symlink():
            raise InputError('%s: "file" goes through a symbolic link' % where)
    return candidate


def _read_draft(path, where):
    """Return the bytes of a draft, or None when it does not exist. Links and special files are refused."""
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    except OSError:
        raise InputError('%s: the draft cannot be opened without following a link' % where) from None
    with os.fdopen(descriptor, 'rb') as handle:
        if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
            raise InputError('%s: the draft is not a regular file' % where)
        return handle.read()


def describe_draft(data):
    """Return the identity of a draft: its SHA-256, the fields of its first-line marker and its section problems."""
    if data is None:
        return None
    try:
        text = data.decode('utf-8')
    except UnicodeDecodeError:
        return {'sha256': sha256_bytes(data), 'utf8': False, 'marker': None, 'sections': []}
    return {'sha256': sha256_bytes(data), 'utf8': True, 'marker': read_issue_marker(text),
            'sections': check_issue_sections(text)}


def _approval(approval, declared, values):
    """Return (problems, approved). An approval covers the draft hash and repeats the approved values."""
    if approval is None:
        return [], False
    problems = []
    if approval.get('by') != 'owner':
        problems.append('the approval is not by the owner')
    if declared is None or approval.get('sha256') != declared:
        problems.append('the approval names another draft hash')
    for name in APPROVED_VALUES:
        if approval.get(name) != values[name]:
            problems.append('the approval does not cover the current %s' % name)
    return problems, not problems


def load_publication_manifest(path):
    """Read the drafts approved for publication.

    Every draft must be a regular file named by a relative path inside the
    manifest's directory, read without following links. The identity of each
    draft (hash, marker and sections) is read here, so the planner can refuse a
    draft changed after its approval or one whose marker names another task.
    """
    path = pathlib.Path(path)
    data = load_json(path)
    if not isinstance(data, dict) or data.get('schema') not in MANIFEST_SCHEMAS:
        raise InputError('%s: schema must be one of %s' % (path.name, ', '.join(MANIFEST_SCHEMAS)))
    repository = data.get('repository')
    if repository is not None and not isinstance(repository, str):
        raise InputError('%s: repository must be a string' % path.name)
    raws = data.get('issues', [])
    if not isinstance(raws, list):
        raise InputError('%s: issues must be a list' % path.name)
    root = path.parent.resolve()
    entries = []
    for index, raw in enumerate(raws, start=1):
        where = '%s: issue entry %d' % (path.name, index)
        if not isinstance(raw, dict) or not isinstance(raw.get('task'), str) or not isinstance(raw.get('file'), str):
            raise InputError('%s needs "task" and "file"' % where)
        for name in _OPTIONAL_TEXT:
            if raw.get(name) is not None and not isinstance(raw[name], str):
                raise InputError('%s: %s must be a string' % (where, name))
        approval = raw.get('approval')
        if approval is not None and not isinstance(approval, dict):
            raise InputError('%s: approval must be a mapping' % where)
        draft = describe_draft(_read_draft(_draft_path(root, raw['file'], where), where))
        values = {name: raw.get(name) for name in APPROVED_VALUES}
        problems, approved = _approval(approval, raw.get('sha256'), values)
        entries.append(dict(values, file=raw['file'], task=raw['task'], increment=raw.get('increment'),
                            repository=repository, declared_sha256=raw.get('sha256'),
                            actual_sha256=draft['sha256'] if draft else None, draft=draft, approved=approved,
                            approval_problems=problems))
    return entries


def check_manifest(entries):
    """Check publication entries (``load_publication_manifest`` output or equivalent) and return them."""
    if entries is None:
        return None
    if not isinstance(entries, list) or not all(isinstance(entry, dict) for entry in entries):
        raise InputError('the publication manifest must be a list of entries')
    check_text(entries, 'the publication manifest')
    for index, entry in enumerate(entries, start=1):
        where = 'publication entry %d' % index
        if not isinstance(entry.get('task'), str) or not isinstance(entry.get('file'), str):
            raise InputError('%s needs "task" and "file"' % where)
        for name in ('increment', 'repository', 'declared_sha256', 'actual_sha256') + APPROVED_VALUES:
            if entry.get(name) is not None and not isinstance(entry[name], str):
                raise InputError('%s: %s must be a string' % (where, name))
        if not isinstance(entry.get('approved'), bool):
            raise InputError('%s: approved must be true or false' % where)
        problems = entry.get('approval_problems', [])
        if not isinstance(problems, list) or not all(isinstance(problem, str) for problem in problems):
            raise InputError('%s: approval_problems must be a list of strings' % where)
        draft = entry.get('draft')
        if draft is not None and not (isinstance(draft, dict) and isinstance(draft.get('utf8'), bool)
                                      and isinstance(draft.get('sections'), list)
                                      and (draft.get('marker') is None or isinstance(draft['marker'], dict))):
            raise InputError('%s: draft is malformed' % where)
    return entries


_KEY_GRAMMAR = re.compile(r'[A-Za-z0-9-]+/[A-Za-z0-9._-]+#' + TASK_ID + r'(?:/[a-z0-9]+(?:-[a-z0-9]+)*)?')


def empty_state():
    return {'schema': STATE_SCHEMA, 'mappings': {}, 'pending_creations': {}, 'processed_comments': [],
            'last_input_fingerprint': None}


def check_state(state, where='the writer state'):
    """Check the writer's state and return it; raise ``InputError`` on any malformed part."""
    if not isinstance(state, dict):
        raise InputError('%s is not a mapping' % where)
    merged = empty_state()
    merged.update(state)
    check_text(merged, where)
    if not isinstance(merged['mappings'], dict) or not isinstance(merged['pending_creations'], dict) \
            or not isinstance(merged['processed_comments'], list):
        raise InputError('%s: mappings, pending_creations and processed_comments have the wrong type' % where)
    for key, mapping in merged['mappings'].items():
        if not _KEY_GRAMMAR.fullmatch(key) or not isinstance(mapping, dict):
            raise InputError('%s: a mapping key or value is malformed' % where)
        if not _is_int(mapping.get('issue_number')) or mapping['issue_number'] < 1:
            raise InputError('%s: %s: issue_number must be a positive integer' % (where, key))
        for name in ('issue_id', 'project_item_id'):
            _node_id(mapping.get(name), '%s: %s' % (where, key), name, optional=True)
        if mapping.get('body_sha256') is not None:
            _digest(mapping['body_sha256'], '%s: %s' % (where, key), 'body_sha256')
        written = mapping.get('last_written', {})
        if not isinstance(written, dict) or any(field not in MANAGED_FIELDS or not isinstance(value, str)
                                                or value not in FIELD_VALUES[field] for field, value in written.items()):
            raise InputError('%s: %s: last_written must map Project fields to canonical values' % (where, key))
    for key, pending in merged['pending_creations'].items():
        if not _KEY_GRAMMAR.fullmatch(key) or not isinstance(pending, dict):
            raise InputError('%s: a pending creation is malformed' % where)
        if pending.get('body_sha256') is not None:
            _digest(pending['body_sha256'], '%s: %s' % (where, key), 'body_sha256')
    for comment in merged['processed_comments']:
        _node_id(comment, where, 'a processed comment')
    if merged['last_input_fingerprint'] is not None:
        _digest(merged['last_input_fingerprint'], where, 'last_input_fingerprint')
    return merged


def load_state(path):
    """Read the writer's local state, or start an empty one."""
    if path is None:
        return empty_state()
    state = load_json(path)
    if not isinstance(state, dict) or state.get('schema') != STATE_SCHEMA:
        raise InputError('%s: schema must be %s' % (pathlib.Path(path).name, STATE_SCHEMA))
    return check_state(state, pathlib.Path(path).name)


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
