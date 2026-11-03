"""Synthetic builders for the planner tests. Nothing here is real repository data."""

import hashlib
import json

from projects_sync import (FIELDS, FRENTE_OPTIONS, GITHUB_SNAPSHOT_SCHEMA, LEDGER_SCHEMA, LEDGER_STATUS_CODES,
                           ORG, PRIORIDADE_OPTIONS, REPO, STATUS_OPTIONS)
from projects_sync.markers import ISSUE_SECTIONS, canonical_key
from projects_sync.planner import publication_digest, publication_payload
from projects_sync.sources import (COMMENTS_QUERY, ISSUES_QUERY, ITEMS_QUERY, PROJECT_QUERY, describe_draft,
                                   empty_state, sha256_text)

OWNER = 'TomasAlric'
STRANGER = 'someone-else'
SOURCES = ('project', 'issues', 'comments', 'items')


def sha(n):
    """A synthetic, well-distributed 40-hex SHA."""
    return hashlib.sha1(b'synthetic-%d' % n).hexdigest()


def key(task, increment=None):
    return canonical_key(ORG, REPO, task, increment)


def issue_body(task, increment=None, extra=''):
    suffix = ' increment=%s' % increment if increment else ''
    marker = '<!-- factory-distroless:v1 org=%s repo=%s task=%s%s -->' % (ORG, REPO, task, suffix)
    return marker + '\n' + '\n\n'.join('%s\n\nTexto.' % heading for heading in ISSUE_SECTIONS) + extra + '\n'


def message(kind, task, marker_sha, free_text='Texto livre do relatório.', **fields):
    lines = ['<!-- factory-distroless:v1 msg=%s task=%s sha=%s -->' % (kind, task, marker_sha), '## HANDOFF — ' + kind, '']
    lines += ['- %s: %s' % (name, value) for name, value in fields.items()]
    return '\n'.join(lines) + '\n\n' + free_text + '\n'


def comment(cid, body, author=OWNER, at='2026-10-25T10:00:00Z'):
    return {'id': cid, 'body': body, 'author': author, 'created_at': at}


def issue(number, task, author=OWNER, body=None, comments=(), state='OPEN'):
    return {'id': 'I_%d' % number, 'number': number, 'title': '[%s] Tarefa sintética' % task,
            'body': issue_body(task) if body is None else body, 'state': state, 'author': author,
            'created_at': '2026-10-25T09:00:00Z', 'comments': list(comments)}


def item(number, fields=None, archived=False):
    return {'id': 'PVTI_%d' % number, 'archived': archived, 'content_type': 'Issue', 'content_id': 'I_%d' % number,
            'number': number, 'repository': '%s/%s' % (ORG, REPO), 'fields': dict(fields or {})}


def project_fields():
    def options(prefix, names):
        return [{'id': '%s_%d' % (prefix, index), 'name': name} for index, name in enumerate(names)]
    return [
        {'id': 'F_status', 'name': 'Status', 'data_type': 'SINGLE_SELECT', 'options': options('S', STATUS_OPTIONS)},
        {'id': 'F_frente', 'name': 'Frente', 'data_type': 'SINGLE_SELECT', 'options': options('F', FRENTE_OPTIONS)},
        {'id': 'F_prioridade', 'name': 'Prioridade', 'data_type': 'SINGLE_SELECT',
         'options': options('P', PRIORIDADE_OPTIONS)},
        {'id': 'F_agente', 'name': 'Agente responsável', 'data_type': 'TEXT', 'options': []},
    ]


def project(workflows_enabled=False):
    fields = project_fields()
    workflows = [{'number': 1, 'name': 'Item closed', 'enabled': workflows_enabled},
                 {'number': 6, 'name': 'Item added to project', 'enabled': workflows_enabled}]
    return {'id': 'PVT_synthetic', 'title': 'Projeto sintético', 'public': True, 'closed': False,
            'fields': fields, 'workflows': workflows}


def github(issues=(), items=(), workflows_enabled=False, incomplete=(), fetched_at='2026-10-25T12:00:00Z', read='live'):
    """A GitHub read in memory; ``read`` is ``live`` as if ``fetch_github`` had produced it."""
    return {'schema': GITHUB_SNAPSHOT_SCHEMA, 'read': read, 'org': ORG, 'repo': REPO, 'project_number': 2,
            'fetched_at': fetched_at,
            'complete': {source: source not in incomplete for source in SOURCES},
            'errors': [{'source': source, 'message': 'synthetic failure'} for source in incomplete],
            'project': project(workflows_enabled), 'issues': list(issues), 'items': list(items)}


DESIRED = {'status': 'Em revisão', 'frente': 'CL', 'prioridade': 'P1 Alta', 'agente': 'Claude Code'}


def entry(task, approved=True, body=None, **values):
    """A publication entry as ``load_publication_manifest`` returns it, for a draft with this body."""
    values = dict(DESIRED, **values)
    body = issue_body(task) if body is None else body
    draft = describe_draft(body.encode('utf-8'))
    return {'file': '%s.md' % task, 'task': task, 'increment': None, 'title': '[%s] Tarefa sintética' % task,
            'status': values['status'], 'status_cause': values.get('status_cause'), 'frente': values['frente'],
            'prioridade': values['prioridade'], 'agente': values['agente'], 'repository': '%s/%s' % (ORG, REPO),
            'declared_sha256': draft['sha256'], 'actual_sha256': draft['sha256'], 'draft': draft,
            'approved': approved, 'approval_problems': []}


def fields_of(manifest_entry):
    return {field: manifest_entry[attr] for field, attr in FIELDS}


def mapping(number, body, last_written=None):
    return {'issue_number': number, 'issue_id': 'I_%d' % number, 'project_item_id': 'PVTI_%d' % number,
            'body_sha256': sha256_text(body), 'last_written': dict(last_written or {})}


def state(mappings=None, pending=None, processed=(), fingerprint=None):
    value = empty_state()
    value.update(mappings=dict(mappings or {}), pending_creations=dict(pending or {}),
                 processed_comments=list(processed), last_input_fingerprint=fingerprint)
    return value


def in_sync(task='CL-16', number=1, comments=(), **values):
    """GitHub, manifest and state for one task whose fields already match the writer's last writes."""
    manifest_entry = entry(task, **values)
    written = fields_of(manifest_entry)
    snapshot = github(issues=[issue(number, task, comments=comments)], items=[item(number, written)])
    return snapshot, [manifest_entry], state({key(task): mapping(number, issue_body(task), written)})


class FakeGit:
    """Stand-in for GitOracle with a fixed set of commits and ancestry pairs."""

    def __init__(self, commits=(), ancestry=(), heads=None):
        self.commits = set(commits)
        self.ancestry = set(ancestry)
        self.heads = {'HEAD': sha(9999), 'develop': sha(9998)} if heads is None else dict(heads)

    def commit_exists(self, value):
        return value in self.commits

    def resolve(self, revision):
        if revision in self.heads:
            return self.heads[revision]
        found = [commit for commit in self.commits if commit.startswith(revision)]
        return found[0] if len(found) == 1 else None

    def is_ancestor(self, ancestor, descendant):
        return ancestor == descendant or (ancestor, descendant) in self.ancestry


def fake_git_runner(commits, heads=None):
    """A runner for the real GitOracle that answers from a set of commits."""
    heads = {'HEAD': sha(9999)} if heads is None else dict(heads)
    calls = []

    def run(args):
        calls.append(list(args))
        command = args[3]
        if command == 'cat-file':
            return (0 if args[5].split('^')[0] in commits else 1), '', ''
        if command == 'rev-parse':
            revision = args[6].split('^')[0]
            found = [heads[revision]] if revision in heads else [c for c in commits if c.startswith(revision)]
            return (0, found[0] + '\n', '') if len(found) == 1 else (1, '', '')
        if command == 'merge-base':
            return 1, '', ''
        return 128, '', 'unexpected command'

    run.calls = calls
    return run


def apply_plan(plan, snapshot, writer_state, bodies):
    """Apply the plan the way the future executor would, in memory."""
    for operation in plan['operations']:
        target = operation['key']
        if operation['op'] == 'create_issue':
            number = max([existing['number'] for existing in snapshot['issues']], default=0) + 1
            created = issue(number, target.split('#', 1)[1], body=bodies[target])
            created['title'] = operation['title']
            snapshot['issues'].append(created)
            writer_state['mappings'][target] = {'issue_number': number, 'issue_id': created['id'],
                                                'project_item_id': None, 'body_sha256': sha256_text(bodies[target]),
                                                'last_written': {}}
        elif operation['op'] == 'record_mapping':
            writer_state['mappings'][target] = {'issue_number': operation['issue'], 'issue_id': operation['issue_id'],
                                                'project_item_id': operation['project_item_id'],
                                                'body_sha256': operation['body_sha256'], 'last_written': {}}
            writer_state['pending_creations'].pop(target, None)
        elif operation['op'] == 'add_to_project':
            mapped = writer_state['mappings'][target]
            snapshot['items'].append(item(mapped['issue_number']))
            mapped['project_item_id'] = 'PVTI_%d' % mapped['issue_number']
        elif operation['op'] == 'set_field':
            mapped = writer_state['mappings'][target]
            linked = next(i for i in snapshot['items'] if i['content_id'] == mapped['issue_id'])
            linked['fields'][operation['field']] = operation['value']
            mapped['last_written'][operation['field']] = operation['value']
        elif operation['op'] == 'notify_conductor':
            writer_state['processed_comments'].append(operation['comment'])
    return snapshot, writer_state


FAKE_TOKEN = 'ghp_' + 'A' * 36
FAKE_BEARER = 'abcdefghijklmnopqrstuvwx'


def issue_node(number, comments=(), more_comments=False, author=OWNER, body='Corpo sintético'):
    return {'id': 'I_%d' % number, 'number': number, 'title': 'Issue %d' % number, 'body': body, 'state': 'OPEN',
            'createdAt': '2026-10-25T%02d:%02d:%02dZ' % (number // 3600 % 24, number // 60 % 60, number % 60),
            'author': {'login': author},
            'comments': {'pageInfo': {'hasNextPage': more_comments, 'endCursor': 'c1' if more_comments else None},
                         'nodes': list(comments)}}


def comment_node(cid, minute=0):
    return {'id': cid, 'body': 'Comentário %s' % cid, 'createdAt': '2026-10-25T01:%02d:00Z' % minute,
            'author': {'login': OWNER}}


def item_node(number, archived=False):
    return {'id': 'PVTI_%d' % number, 'isArchived': archived, 'type': 'ISSUE',
            'content': {'__typename': 'Issue', 'id': 'I_%d' % number, 'number': number,
                        'repository': {'nameWithOwner': '%s/%s' % (ORG, REPO)}},
            'fieldValues': {'totalCount': 3, 'pageInfo': {'hasNextPage': False, 'endCursor': None}, 'nodes': [
                {'__typename': 'ProjectV2ItemFieldSingleSelectValue', 'name': 'Backlog', 'field': {'name': 'Status'}},
                {'__typename': 'ProjectV2ItemFieldTextValue', 'text': 'Codex', 'field': {'name': 'Agente responsável'}},
                {'__typename': 'ProjectV2ItemFieldDateValue', 'field': {'name': 'Ignored'}}]}}


class FakeGh:
    """Answers the package's GraphQL queries from canned pages and records every call.

    ``issue_pages`` and ``item_pages`` are lists of pages; ``comment_pages`` maps an
    Issue id to the pages after the one embedded in the Issue; ``fail_on`` is a
    (query, page) pair answered with an error that carries fake credentials.
    """

    NAMES = {ISSUES_QUERY: 'issues', COMMENTS_QUERY: 'comments', ITEMS_QUERY: 'items', PROJECT_QUERY: 'project'}

    def __init__(self, issue_pages=((),), item_pages=((),), comment_pages=None, workflows_enabled=False,
                 fail_on=None, stuck_cursor=False):
        self.issue_pages = [list(page) for page in issue_pages]
        self.item_pages = [list(page) for page in item_pages]
        self.comment_pages = dict(comment_pages or {})
        self.workflows_enabled = workflows_enabled
        self.fail_on = fail_on
        self.stuck_cursor = stuck_cursor
        self.calls = []

    @staticmethod
    def _page(nodes, index, total):
        more = index + 1 < total
        return {'pageInfo': {'hasNextPage': more, 'endCursor': 'c%d' % (index + 1) if more else None}, 'nodes': nodes}

    def __call__(self, args):
        self.calls.append(list(args))
        document = args[3].split('=', 1)[1]
        variables = dict(pair.split('=', 1) for pair in args[5::2])
        name = self.NAMES[document]
        index = int(variables['after'][1:]) if 'after' in variables else 0
        if self.fail_on == (name, index):
            return 1, '', 'HTTP 502; token %s; Authorization: bearer %s' % (FAKE_TOKEN, FAKE_BEARER)
        if name == 'project':
            fields = [{'id': field['id'], 'name': field['name'], 'dataType': field['data_type'],
                       'options': field['options']} for field in project_fields()]
            project = {'id': 'PVT_fake', 'title': 'Fake', 'public': True, 'closed': False,
                       'fields': {'totalCount': len(fields), 'nodes': fields},
                       'workflows': {'totalCount': 1, 'nodes': [{'number': 1, 'name': 'Item closed',
                                                                 'enabled': self.workflows_enabled}]}}
            data = {'organization': {'projectV2': project}}
        elif name == 'issues':
            page = self._page(self.issue_pages[index], index, len(self.issue_pages))
            if self.stuck_cursor:
                page['pageInfo'] = {'hasNextPage': True, 'endCursor': 'c1'}
            data = {'repository': {'issues': page}}
        elif name == 'comments':
            extra = self.comment_pages[variables['id']]
            position = index - 1
            more = position + 1 < len(extra)
            data = {'node': {'comments': {'pageInfo': {'hasNextPage': more, 'endCursor': 'c%d' % (index + 1) if more else None},
                                          'nodes': extra[position]}}}
        else:
            data = {'organization': {'projectV2': {'items': self._page(self.item_pages[index], index, len(self.item_pages))}}}
        return 0, json.dumps({'data': data}), ''


SHAS = {name: sha(number) for number, name in enumerate(('base', 'previous', 'delivery', 'fix'), start=1)}
LEDGER_DIGEST = hashlib.sha256(b'synthetic-ledger').hexdigest()
STATUS_CODES = {status: code for code, status in LEDGER_STATUS_CODES.items()}


def confirmation(kind, task='CL-16', when='2026-10-25', **references):
    """A structured owner confirmation of a Ledger task (``confirmacoes_owner``)."""
    return dict(tarefa=task, tipo=kind, data=when, **references)


def ledger(*tasks, pinned=True):
    """A loaded Work Ledger, as ``load_ledger`` returns it, with one export that is pinned unless told otherwise."""
    entries = {task['id']: task for task in tasks}
    return {'schema': LEDGER_SCHEMA, 'meta': {}, 'tasks': entries,
            'provenance': {task: LEDGER_DIGEST for task in entries}, 'replaced': {}, 'unused_pins': [],
            'sources': [{'file': 'synthetic-export.yaml', 'sha256': LEDGER_DIGEST, 'kind': 'export',
                         'entries': sorted(entries), 'pinned': pinned}]}


def digest(manifest_entry, project_id='PVT_synthetic'):
    """The publication digest of a manifest entry for the synthetic Project."""
    return publication_digest(publication_payload(ORG, REPO, project_id, manifest_entry))


def published(manifest_entry, confirmations=(), project_id='PVT_synthetic', **fields):
    """A Ledger task that confirms the exact publication payload of a manifest entry and agrees with its Status."""
    values = dict({'codigo_status': STATUS_CODES[manifest_entry['status']]}, **fields)
    owner = [confirmation('publicacao', manifest_entry['task'], sha256=digest(manifest_entry, project_id))]
    return dict(id=manifest_entry['task'], confirmacoes_owner=owner + list(confirmations), **values)
SHORT = {name + '_short': value[:7] for name, value in SHAS.items()}

LEDGER_EXPORT = '''# Exportação sintética com a forma da exportação v2 do Conductor.
# Nenhum dado é real.

fonte: "Work Ledger sintético (3 itens): uma linha com dois-pontos: e 'aspas simples'."

regras:
  - "Um parecer só conta quando o owner o fornece associado ao SHA exato."

papeis_vigentes:
  conductor: "coordena, delega e mantém o Work Ledger"
  kiro_crew: "implementa o que foi autorizado e integra localmente"

identificadores:
  work_ledger: "IN-90, CO-90-F, KI-90"
  reservas:
    IN-91: "reservado; não reutilizar"

tarefas:
  - id: "IN-90"
    titulo: "Tarefa sintética com §13.4 e 1ª entrega"
    incremento: "V2-00, linha de integração"
    status: "revisão dirigida PASS; aguarda o aceite final do owner"
    responsavel: "Kiro Crew (implementação); Codex (revisão); owner (aceite)"
    dependencias:
      - "aceite final do owner"
    sha_base: "%(base)s"
    sha_entrega: "%(delivery)s"
    entregas_anteriores:
      - "%(previous)s (1ª entrega)"
    revisao:
      - "%(previous_short)s: IN_90_REVIEW BLOCKED (achado F1)"
      - "%(delivery_short)s: IN_90_REVIEW PASS (sem defeito), confirmado pelo owner em 2026-10-25"
    aceite_owner: "pendente"
    proximo_passo: "aceite final do owner"

  - id: "CO-90-F"
    titulo: "Correção sintética"
    status: "CORRECTION_REQUIRED: revisão BLOCKED; nova correção em andamento"
    responsavel: "Kiro Crew (correção); Codex (revisão)"
    sha_base: "%(base)s"
    sha_entrega: "%(previous)s (revisada, BLOCKED)"
    revisao: "%(previous_short)s: CO_90_F_REVIEW BLOCKED, confirmado pelo owner em 2026-10-25"
    escopo_da_nova_correcao: "campo que a atualização não repete"

  - id: "KI-90"
    titulo: "Bloqueio sintético"
    status: "BLOCKED; espera a janela autorizada pelo owner"
    responsavel: "Kiro (entrega)"
    sha_base: "não se aplica"

outros_itens_do_work_ledger:
  - "IN-89: item encerrado."
''' % dict(SHAS, **SHORT)

LEDGER_UPDATE = '''  - id: "CO-90-F"
    titulo: "Correção sintética"
    status: "REVIEW_PENDING: nova correção entregue; espera a revisão"
    responsavel: "Kiro Crew (correção); Codex (revisão)"
    sha_base: "%(base)s"
    sha_entrega: "%(fix)s"
    entregas_anteriores:
      - "%(previous)s (1ª correção; revisão BLOCKED)"
    revisao:
      - "%(previous_short)s: CO_90_F_REVIEW BLOCKED, confirmado pelo owner em 2026-10-25"
      - "%(fix_short)s: revisão dirigida do delta pedida; resultado ainda não fornecido pelo owner"
''' % dict(SHAS, **SHORT)
