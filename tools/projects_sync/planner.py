"""Deterministic dry-run planner.

``build_plan`` compares GitHub, the Work Ledger, the publication manifest and
the writer's local state. It returns the operations an authorized writer would
perform, with the conflicts, invalid inputs, ignored content and signals found
on the way. Apart from the read-only questions it asks the injected Git oracle
it performs no I/O, and the same inputs always give the same plan.
"""

import json
import re

from . import AUTHOR_ALLOWLIST, FIELD_VALUES, FIELDS, ORG, PLAN_SCHEMA, REPO, TARGET_BRANCH
from .markers import (SHA40_RE, TASK_ID_RE, canonical_key, check_issue_sections, parse_issue_marker,
                      parse_message, validate_message)
from .sources import empty_state, redact, sha256_text

OPERATION_ORDER = ('record_mapping', 'reconcile_issue', 'create_issue', 'add_to_project', 'set_field',
                   'notify_conductor')
# Local operations change only the writer's state; the others would write to GitHub.
REQUIRES = {
    'record_mapping': ('github-complete',),
    'reconcile_issue': (),
    'create_issue': ('github-complete', 'native-workflows-disabled'),
    'add_to_project': ('github-complete', 'native-workflows-disabled'),
    'set_field': ('github-complete', 'native-workflows-disabled'),
    'notify_conductor': (),
}
SOURCES = ('project', 'issues', 'comments', 'items')
# Leading codes of a Ledger status. Any other status text is reported, never guessed.
STATUS_CODES = {'BACKLOG': 'Backlog', 'IN_PROGRESS': 'Em andamento', 'CORRECTION_REQUIRED': 'Em andamento',
                'REVIEW_PENDING': 'Em revisão', 'NEEDS_OWNER': 'Precisa de você', 'BLOCKED': 'Bloqueado'}
LEDGER_AGENTS = {'kiro crew': 'Kiro Worker', 'kiro': 'Kiro Worker', 'kiro worker': 'Kiro Worker',
                 'kiro conductor': 'Kiro Conductor', 'conductor': 'Kiro Conductor', 'codex': 'Codex',
                 'claude code': 'Claude Code', 'claude': 'Claude Code', 'owner': 'Owner'}
_CODE_RE = re.compile(r'(?P<code>[A-Z][A-Z_]*[A-Z])(?:[:;,]\s*(?P<rest>.*))?$', re.S)
_REVIEW_SHA_FIRST = re.compile(r'(?P<sha>[0-9a-f]{7,40}): (?P<token>[A-Z][A-Z0-9_]*) (?P<result>PASS|BLOCKED)\b')
_REVIEW_SHA_LAST = re.compile(r'(?P<token>[A-Z][A-Z0-9_]*) (?P<result>PASS|BLOCKED) em (?P<sha>[0-9a-f]{7,40})\b')
_REVIEW_NO_SHA = re.compile(r'(?P<token>[A-Z][A-Z0-9_]*_REVIEW) (?P<result>PASS|BLOCKED)\b')
_REVIEW_PENDING = re.compile(r'(?P<sha>[0-9a-f]{7,40}): ')
_OWNER_CONFIRMED = re.compile(r'confirmad[oa] pelo owner')
_FULL_SHA = re.compile(r'(?<![0-9a-f])[0-9a-f]{40}(?![0-9a-f])')
_LEDGER_SHA_FIELDS = ('sha_base', 'sha_entrega', 'sha_alvo', 'sha_revisado', 'entregas_anteriores')
_FIELD_NAMES = dict(FIELDS)


def build_plan(github, git, ledger=None, manifest=None, state=None, org=ORG, repo=REPO,
               allowlist=AUTHOR_ALLOWLIST, target_branch=TARGET_BRANCH):
    """Return the plan as a JSON-serializable dict; see ``sincronizacao.md``."""
    return _Planner(github, git, ledger, manifest, state or empty_state(), org, repo, tuple(allowlist),
                    target_branch).run()


def fingerprint(github, ledger, manifest, state):
    """Hash of everything the plan depends on, without read timestamps.

    Two reads of the same GitHub, Ledger, manifest and state give the same
    fingerprint, so a caller can skip waking agents when nothing changed.
    """
    issues = [{'number': i['number'], 'id': i['id'], 'title': i.get('title'), 'state': i.get('state'),
               'author': i.get('author'), 'body_sha256': sha256_text(i.get('body') or ''),
               'comments': [{'id': c['id'], 'author': c.get('author'), 'body_sha256': sha256_text(c.get('body') or '')}
                            for c in i.get('comments') or []]}
              for i in sorted(github.get('issues') or [], key=lambda i: i['number'])]
    items = [{'id': i['id'], 'archived': i.get('archived'), 'content_id': i.get('content_id'), 'fields': i.get('fields')}
             for i in sorted(github.get('items') or [], key=lambda i: i['id'])]
    value = {'issues': issues, 'items': items, 'workflows': (github.get('project') or {}).get('workflows'),
             'complete': github.get('complete'), 'ledger': (ledger or {}).get('tasks'), 'manifest': manifest,
             'state': {name: state.get(name) for name in ('mappings', 'pending_creations', 'processed_comments')}}
    return sha256_text(json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(',', ':')))


def _text(value, limit=300):
    if isinstance(value, list):
        value = '; '.join(str(part) for part in value)
    if value is None:
        return None
    value = redact(str(value))
    return value if len(value) <= limit else value[:limit - 1] + '…'


def _task_of(key):
    return key.split('#', 1)[1].split('/', 1)[0]


def _ledger_agent(text):
    if not isinstance(text, str):
        return None
    return LEDGER_AGENTS.get(text.split(';')[0].split('(')[0].strip().lower())


def _sort_key(entry):
    order = OPERATION_ORDER.index(entry['op']) if entry.get('op') in OPERATION_ORDER else 0
    return (entry.get('key') or '', order, entry.get('field') or '', json.dumps(entry, sort_keys=True, ensure_ascii=False))


class _Planner:

    def __init__(self, github, git, ledger, manifest, state, org, repo, allowlist, target_branch):
        self.github, self.git, self.ledger, self.manifest, self.state = github, git, ledger, manifest, state
        self.org, self.repo, self.allowlist, self.target_branch = org, repo, allowlist, target_branch
        self.operations, self.conflicts, self.invalid, self.ignored, self.signals = [], [], [], [], []
        self.preconditions = {}
        self.by_number = {}   # issue number -> issue
        self.canonical = {}   # key -> canonical issues from allowlisted authors
        self.issue_keys = {}  # issue number -> key
        self.messages = {}    # key -> valid protocol messages
        self.items = {}       # issue node id -> project item
        self.ledger_views = {}
        self.desired = {}     # key -> approved manifest entry
        self.derived = {}

    def run(self):
        self._check_preconditions()
        self._read_issues()
        self._read_items()
        self._read_ledger()
        self._read_manifest()
        keys = sorted(set(self.desired) | set(self.state['mappings']) | set(self.canonical))
        for key in keys:
            self._derive(key)
        for key in keys:
            self._reconcile(key)
        self._compare_ledger()
        self._notify()
        return self._assemble(keys)

    # Inputs ---------------------------------------------------------------------------------------

    def _check_preconditions(self):
        complete = self.github.get('complete') or {}
        missing = [source for source in SOURCES if not complete.get(source)]
        self.preconditions['github-complete'] = (
            not missing, 'incomplete: ' + ', '.join(missing) if missing else 'every source was read to the end')
        project = self.github.get('project')
        if project is None:
            self.preconditions['native-workflows-disabled'] = (False, 'the Project configuration was not read')
            return
        enabled = [w['name'] for w in project.get('workflows') or [] if w.get('enabled')]
        self.preconditions['native-workflows-disabled'] = (
            not enabled, 'enabled: ' + ', '.join(enabled) if enabled else 'every native workflow is disabled')

    def _read_issues(self):
        for issue in sorted(self.github.get('issues') or [], key=lambda i: i['number']):
            self.by_number[issue['number']] = issue
            marker = parse_issue_marker(issue.get('body'), self.org, self.repo)
            reference = {'issue': issue['number'], 'title': _text(issue.get('title'), 120)}
            if issue.get('author') not in self.allowlist:
                self.ignored.append(dict(reference, kind='issue', reason='author_not_allowlisted', marker=marker['kind']))
                continue
            if marker['kind'] == 'none':
                self.signals.append(dict(reference, kind='unmanaged_issue', detail='no canonical marker on the first line'))
                continue
            if marker['kind'] != 'canonical':
                self.ignored.append(dict(reference, kind='issue', reason=marker['kind'] + '_marker'))
                continue
            key = canonical_key(self.org, self.repo, marker['task'], marker['increment'])
            self.canonical.setdefault(key, []).append(issue)
            self.issue_keys[issue['number']] = key
            problems = check_issue_sections(issue.get('body'))
            if problems:
                self.invalid.append(dict(reference, kind='issue_body', key=key, problems=problems))
            self._read_comments(key, marker['task'], issue)

    def _read_comments(self, key, task, issue):
        for comment in issue.get('comments') or []:
            reference = {'issue': issue['number'], 'comment': comment['id'], 'key': key}
            if comment.get('author') not in self.allowlist:
                self.ignored.append(dict(reference, kind='comment', reason='author_not_allowlisted'))
                continue
            parsed = parse_message(comment.get('body'))
            if parsed['kind'] == 'none':
                continue
            if parsed['kind'] != 'message':
                self.ignored.append(dict(reference, kind='comment', reason=parsed['kind'] + '_marker'))
                continue
            problems = validate_message(parsed, task, self.git)
            if problems:
                self.invalid.append(dict(reference, kind='message', type=parsed['type'], problems=problems))
                continue
            self.messages.setdefault(key, []).append(
                dict(parsed, comment=comment['id'], issue=issue['number'], created_at=comment.get('created_at')))

    def _read_items(self):
        repository = '%s/%s' % (self.org, self.repo)
        canonical_ids = {issue['id'] for issues in self.canonical.values() for issue in issues}
        for item in self.github.get('items') or []:
            if item.get('content_type') == 'Issue' and item.get('repository') == repository and item.get('content_id'):
                self.items[item['content_id']] = item
            if item.get('content_id') not in canonical_ids:
                self.signals.append({'kind': 'unmanaged_item', 'item': item['id'], 'content_type': item.get('content_type'),
                                     'number': item.get('number'), 'detail': 'a Project item without a canonical Issue'})

    def _read_ledger(self):
        if not self.ledger:
            return
        invalid = 0
        for task_id, entry in sorted(self.ledger['tasks'].items()):
            view, problems = self._ledger_view(task_id, entry)
            self.ledger_views[task_id] = view
            if problems:
                invalid += 1
                self.invalid.append({'kind': 'ledger_task', 'task': task_id,
                                     'key': canonical_key(self.org, self.repo, task_id), 'problems': problems})
        self.preconditions['ledger-valid'] = (
            not invalid, '%d invalid Ledger tasks' % invalid if invalid else 'every Ledger task is valid')

    def _ledger_view(self, task_id, entry):
        status = entry.get('status') if isinstance(entry.get('status'), str) else ''
        code = _CODE_RE.match(status)
        view = {'id': task_id, 'title': _text(entry.get('titulo')), 'status': _text(status),
                'status_code': code['code'] if code else None,
                'mapped_status': STATUS_CODES.get(code['code']) if code else None,
                'agent': _ledger_agent(entry.get('responsavel')), 'acceptance': _text(entry.get('aceite_owner')),
                'source_sha256': self.ledger['provenance'].get(task_id), 'reviews': self._ledger_reviews(entry),
                'shas': []}
        problems = []
        if view['status_code'] == 'BLOCKED':
            cause = (code['rest'] or '').strip()
            cause = cause or next((str(entry[name]) for name in ('causa', 'bloqueio', 'motivo') if entry.get(name)), '')
            if cause:
                view['blocked_cause'] = _text(cause)
            else:
                problems.append('a BLOCKED task needs its cause')
        for name in _LEDGER_SHA_FIELDS:
            values = entry.get(name)
            for text in values if isinstance(values, list) else [values]:
                for sha in _FULL_SHA.findall(text if isinstance(text, str) else ''):
                    present = self.git.commit_exists(sha)
                    view['shas'].append({'field': name, 'sha': sha, 'in_clone': present})
                    if not present:
                        problems.append('%s names %s, which is not in the clone' % (name, sha))
        for review in view['reviews']:
            if review['sha_text'] and review['sha'] is None:
                problems.append('review %s does not resolve in the clone' % review['sha_text'])
        return view, problems

    def _ledger_reviews(self, entry):
        values = entry.get('revisao')
        reviews = []
        for text in values if isinstance(values, list) else [values]:
            if not isinstance(text, str):
                continue
            match = _REVIEW_SHA_FIRST.match(text) or _REVIEW_SHA_LAST.match(text)
            sha_text = match['sha'] if match else None
            if not match:
                match = _REVIEW_NO_SHA.match(text)
                found = _FULL_SHA.search(entry.get('sha_revisado') or '') if match else None
                sha_text = found.group(0) if found else None
            if not match:
                pending = _REVIEW_PENDING.match(text)
                if pending:
                    reviews.append({'sha': self._resolve(pending['sha']), 'sha_text': pending['sha'], 'token': None,
                                    'result': None, 'owner_confirmed': False})
                continue
            reviews.append({'sha': self._resolve(sha_text) if sha_text else None, 'sha_text': sha_text,
                            'token': match['token'], 'result': match['result'],
                            'owner_confirmed': bool(_OWNER_CONFIRMED.search(text))})
        return reviews

    def _resolve(self, text):
        if SHA40_RE.fullmatch(text):
            return text if self.git.commit_exists(text) else None
        return self.git.resolve(text)

    def _read_manifest(self):
        for entry in self.manifest or []:
            key = canonical_key(self.org, self.repo, entry['task'], entry.get('increment'))
            problems = []
            if not TASK_ID_RE.fullmatch(entry['task']):
                problems.append('invalid Task ID')
            if not isinstance(entry.get('title'), str) or not entry['title'].startswith('[%s] ' % entry['task']):
                problems.append('the title must start with "[%s] "' % entry['task'])
            for field, attr in FIELDS:
                if entry.get(attr) not in FIELD_VALUES[field]:
                    problems.append('%s must be one of the Project values' % field)
            if entry.get('declared_sha256') is None or entry.get('actual_sha256') != entry['declared_sha256']:
                problems.append('the draft hash differs from the manifest')
            if entry.get('status') == 'Bloqueado' and not self._cause(entry):
                problems.append('Bloqueado needs a recorded cause')
            if key in self.desired:
                problems.append('duplicate manifest entry')
            if problems:
                self.invalid.append({'kind': 'manifest_entry', 'key': key, 'problems': problems})
                continue
            self.desired[key] = entry

    def _cause(self, entry):
        return entry.get('status_cause') or (self.ledger_views.get(entry['task']) or {}).get('blocked_cause')

    # Derived technical state ---------------------------------------------------------------------

    def _derive(self, key):
        by_type = {}
        for message in sorted(self.messages.get(key, []), key=lambda m: (m.get('created_at') or '', m['comment'])):
            by_type.setdefault(message['type'], []).append(message)
        reports = by_type.get('IMPLEMENTATION_REPORT', [])
        implementer = reports[-1]['fields']['agente'] if reports else (self.desired.get(key) or {}).get('agente')
        derived = {'delivery': None, 'review': self._review(key, by_type, implementer), 'acceptance': 'PENDING',
                   'integration': None}
        if reports:
            fields = reports[-1]['fields']
            derived['delivery'] = {'sha': fields['final_sha'], 'base': fields['base_sha'], 'agent': fields['agente']}
        for decision in by_type.get('OWNER_DECISION', []):
            self.signals.append({'kind': 'owner_decision_recorded', 'key': key, 'comment': decision['comment'],
                                 'decision': decision['fields']['decisao'],
                                 'detail': 'a record only; the Conductor confirms it with the owner before acting'})
            if decision['fields']['decisao'] == 'aceite':
                derived['acceptance'] = 'ACCEPTANCE_RECORDED'
        integrations = by_type.get('INTEGRATION_REPORT', [])
        if integrations:
            sha = integrations[-1]['fields']['integrated_sha']
            state = 'INTEGRATED' if self.git.is_ancestor(sha, self.target_branch) else 'INTEGRATION_UNVERIFIED'
            derived['integration'] = {'sha': sha, 'target': self.target_branch, 'state': state}
        self.derived[key] = derived

    def _review(self, key, by_type, implementer):
        requests = by_type.get('REVIEW_REQUEST', [])
        results = by_type.get('REVIEW_RESULT', [])
        if not requests:
            for result in results:
                self.signals.append({'kind': 'review_unverified', 'key': key, 'comment': result['comment'],
                                     'sha': result['fields']['reviewed_sha'], 'claimed': result['fields']['resultado'],
                                     'reasons': ['no REVIEW_REQUEST designates a reviewer for this SHA']})
            return {'state': 'REVIEW_UNVERIFIED', 'sha': results[-1]['fields']['reviewed_sha']} if results else None
        request = requests[-1]
        sha = request['fields']['reviewed_sha']
        matching = [result for result in results if result['fields']['reviewed_sha'] == sha]
        if not matching:
            return {'state': 'REVIEW_REQUESTED', 'sha': sha, 'reviewer': request['fields']['revisor']}
        result = matching[-1]
        claimed = result['fields']['resultado']
        reasons = []
        if result['fields']['revisor'] != request['fields']['revisor']:
            reasons.append('the reviewer is not the designated one')
        if implementer and result['fields']['revisor'] == implementer:
            reasons.append('the reviewer is the implementer')
        if not self._owner_confirmed(key, sha, result, by_type):
            reasons.append('no owner confirmation bound to the exact SHA')
        if reasons:
            self.signals.append({'kind': 'review_unverified', 'key': key, 'comment': result['comment'], 'sha': sha,
                                 'claimed': claimed, 'reasons': reasons})
            state = 'REVIEW_UNVERIFIED'
        else:
            state = 'REVIEW_PASS_VERIFIED' if claimed == 'PASS' else 'REVIEW_BLOCKED'
        return {'state': state, 'sha': sha, 'reviewer': result['fields']['revisor'], 'claimed': claimed,
                'reasons': reasons}

    def _owner_confirmed(self, key, sha, result, by_type):
        claimed = result['fields']['resultado']
        digest = result['fields'].get('parecer_sha256')
        for decision in by_type.get('OWNER_DECISION', []):
            fields = decision['fields']
            if fields['decisao'] == 'confirmacao_de_parecer' and fields.get('reviewed_sha') == sha \
                    and fields.get('resultado') == claimed and digest in (None, fields.get('parecer_sha256')):
                return True
        view = self.ledger_views.get(_task_of(key)) or {}
        return any(review['sha'] == sha and review['result'] == claimed and review['owner_confirmed']
                   for review in view.get('reviews', []))

    # Reconciliation ------------------------------------------------------------------------------

    def _operation(self, op, key, **details):
        required = REQUIRES[op]
        blocked = [name for name in required if not self.preconditions.get(name, (False, ''))[0]]
        self.operations.append(dict(details, op=op, key=key, requires=list(required), executable=not blocked,
                                    blocked_by=blocked))

    def _field_ids(self, field, value):
        for candidate in (self.github.get('project') or {}).get('fields') or []:
            if candidate['name'] == field:
                options = {option['name']: option['id'] for option in candidate.get('options') or []}
                return candidate['id'], options.get(value)
        return None, None

    def _set_field(self, key, entry, field, current, **extra):
        value = entry[_FIELD_NAMES[field]]
        if field == 'Status' and value == 'Concluído' and self.derived[key]['acceptance'] != 'ACCEPTANCE_RECORDED':
            self.invalid.append({'kind': 'status_without_acceptance', 'key': key,
                                 'problems': ['Concluído needs a recorded owner acceptance; a PASS is not acceptance']})
            return
        field_id, option_id = self._field_ids(field, value)
        details = dict(extra, field=field, value=value, expected_current=current, field_id=field_id,
                       option_id=option_id, reason='bring the field to the approved value')
        if field == 'Status' and value == 'Bloqueado':
            details['cause'] = self._cause(entry)
        self._operation('set_field', key, **details)

    def _reconcile(self, key):
        entry = self.desired.get(key)
        issues = self.canonical.get(key, [])
        mapping = self.state['mappings'].get(key)
        if len(issues) > 1:
            self.conflicts.append({'kind': 'duplicate_issue', 'key': key, 'issues': sorted(i['number'] for i in issues),
                                   'detail': 'several canonical Issues carry this key; nothing is planned for it'})
            return
        if mapping:
            self._reconcile_mapped(key, entry, mapping)
            return
        if issues:
            issue = issues[0]
            item = self.items.get(issue['id'])
            self._operation('record_mapping', key, issue=issue['number'], issue_id=issue['id'],
                            project_item_id=item['id'] if item else None,
                            body_sha256=sha256_text(issue.get('body') or ''),
                            reason='a canonical Issue already carries this key; adopt it instead of creating another')
            return
        if entry is None:
            return
        if key in self.state['pending_creations']:
            self._operation('reconcile_issue', key, reason='a creation had an indeterminate result; read again, never create blindly')
            return
        if not self.preconditions['github-complete'][0]:
            self._operation('reconcile_issue', key, reason='the Issue listing is incomplete, so absence is not confirmed')
            return
        if not entry['approved']:
            self.signals.append({'kind': 'awaiting_publication_approval', 'key': key,
                                 'draft_sha256': entry['declared_sha256'],
                                 'detail': 'no Issue carries this key and the draft has no owner approval to publish'})
            return
        self._operation('create_issue', key, title=entry['title'], body_file=entry['file'],
                        body_sha256=entry['declared_sha256'], reason='an approved draft has no Issue')
        self._operation('add_to_project', key, depends_on='create_issue', reason='link the new Issue to the Project')
        for field, _ in FIELDS:
            self._set_field(key, entry, field, None, depends_on='add_to_project')

    def _reconcile_mapped(self, key, entry, mapping):
        issue = self.by_number.get(mapping.get('issue_number'))
        complete = self.preconditions['github-complete'][0]
        if issue is None:
            if complete:
                self.conflicts.append({'kind': 'mapped_issue_missing', 'key': key, 'issue': mapping.get('issue_number'),
                                       'detail': 'the mapped Issue is absent from a complete listing'})
            else:
                self._operation('reconcile_issue', key, reason='the Issue listing is incomplete')
            return
        if self.issue_keys.get(issue['number']) != key:
            self.conflicts.append({'kind': 'mapping_mismatch', 'key': key, 'issue': issue['number'],
                                   'detail': 'the mapped Issue no longer carries this key from an allowlisted author'})
            return
        self._check_scope(key, issue, mapping)
        if entry is None:
            self.signals.append({'kind': 'mapped_not_in_manifest', 'key': key, 'issue': issue['number']})
            return
        item = self.items.get(issue['id'])
        if item is None:
            if not complete:
                self._operation('reconcile_issue', key, reason='the item listing is incomplete')
                return
            self._operation('add_to_project', key, issue=issue['number'], issue_id=issue['id'],
                            reason='the Issue is not in the Project')
            for field, _ in FIELDS:
                self._set_field(key, entry, field, None, depends_on='add_to_project')
            return
        if item.get('archived'):
            self.conflicts.append({'kind': 'item_archived', 'key': key, 'item': item['id'],
                                   'detail': 'the item was archived; it is never unarchived automatically'})
            return
        last_written = mapping.get('last_written') or {}
        for field, attr in FIELDS:
            current, last = item['fields'].get(field), last_written.get(field)
            if current != last:
                self.conflicts.append({'kind': 'external_change', 'key': key, 'field': field, 'current': current,
                                       'last_written': last, 'desired': entry[attr],
                                       'detail': 'changed by someone other than the writer; never overwritten'})
            elif current != entry[attr]:
                self._set_field(key, entry, field, current, item=item['id'])

    def _check_scope(self, key, issue, mapping):
        recorded = mapping.get('body_sha256')
        current = sha256_text(issue.get('body') or '')
        if not recorded or recorded == current:
            return
        decisions = [message for message in self.messages.get(key, []) if message['type'] == 'OWNER_DECISION'
                     and message['fields']['decisao'] == 'mudanca_de_escopo'
                     and message['fields'].get('body_sha256') == current]
        if decisions:
            self.signals.append({'kind': 'scope_change_recorded', 'key': key, 'issue': issue['number'],
                                 'body_sha256': current, 'comment': decisions[-1]['comment'],
                                 'detail': 'the Conductor confirms the decision with the owner before updating the state'})
            return
        self.conflicts.append({'kind': 'scope_change_without_owner_decision', 'key': key, 'issue': issue['number'],
                               'recorded_body_sha256': recorded, 'current_body_sha256': current,
                               'detail': 'the normative body changed without an OWNER_DECISION for this exact body'})

    def _compare_ledger(self):
        if not self.ledger:
            return
        tracked = {_task_of(key) for key in set(self.desired) | set(self.state['mappings']) | set(self.canonical)}
        for task_id, view in sorted(self.ledger_views.items()):
            key = canonical_key(self.org, self.repo, task_id)
            if task_id not in tracked:
                self.signals.append({'kind': 'unmirrored_ledger_task', 'key': key, 'task': task_id,
                                     'status': view['status']})
                continue
            entry = self.desired.get(key)
            if entry is None:
                continue
            if view['mapped_status'] is None:
                self.signals.append({'kind': 'ledger_status_unmapped', 'key': key, 'desired': entry['status'],
                                     'ledger_status': view['status'],
                                     'detail': 'free-text Ledger status; the approved Status stands and a person checks it'})
            elif view['mapped_status'] != entry['status']:
                self.signals.append({'kind': 'ledger_status_differs', 'key': key, 'desired': entry['status'],
                                     'ledger_code': view['status_code'], 'ledger_status': view['status']})
            if view['agent'] and view['agent'] != entry['agente']:
                self.signals.append({'kind': 'ledger_agent_differs', 'key': key, 'desired': entry['agente'],
                                     'ledger_agent': view['agent']})
        for key, entry in sorted(self.desired.items()):
            if entry['task'] not in self.ledger_views:
                self.signals.append({'kind': 'not_in_ledger', 'key': key,
                                     'detail': 'the approved entry has no Ledger task with the same id'})

    def _notify(self):
        processed = set(self.state.get('processed_comments') or [])
        for key in sorted(self.messages):
            for message in self.messages[key]:
                if message['comment'] not in processed:
                    self._operation('notify_conductor', key, comment=message['comment'], type=message['type'],
                                    sha=message['sha'], reason='a new valid protocol message')

    # Output --------------------------------------------------------------------------------------

    def _assemble(self, keys):
        digest = fingerprint(self.github, self.ledger, self.manifest, self.state)
        tasks = []
        for key in keys:
            entry = self.desired.get(key)
            mapping = self.state['mappings'].get(key) or {}
            issues = self.canonical.get(key, [])
            issue = issues[0] if len(issues) == 1 else None
            item = self.items.get(issue['id']) if issue else None
            tasks.append({
                'key': key, 'task': _task_of(key),
                'issue': issue['number'] if issue else mapping.get('issue_number'),
                'project_item': item['id'] if item else mapping.get('project_item_id'),
                'desired': {field: entry[attr] for field, attr in FIELDS} if entry else None,
                'current': {field: item['fields'].get(field) for field, _ in FIELDS} if item else None,
                'ledger': self.ledger_views.get(_task_of(key)), 'derived': self.derived.get(key)})
        github = self.github
        plan = {
            'schema': PLAN_SCHEMA, 'mode': 'dry-run', 'repository': '%s/%s' % (self.org, self.repo),
            'inputs': {
                'github': {'fetched_at': github.get('fetched_at'), 'complete': github.get('complete'),
                           'errors': [dict(error, message=redact(error.get('message'))) for error in github.get('errors') or []],
                           'issues': len(github.get('issues') or []),
                           'comments': sum(len(i.get('comments') or []) for i in github.get('issues') or []),
                           'items': len(github.get('items') or [])},
                'ledger': {'sources': self.ledger['sources'], 'replaced': self.ledger['replaced'],
                           'tasks': len(self.ledger['tasks'])} if self.ledger else None,
                'manifest': {'entries': len(self.manifest)} if self.manifest is not None else None,
                'state': {name: len(self.state.get(name) or []) for name in
                          ('mappings', 'pending_creations', 'processed_comments')}},
            'fingerprint': digest,
            'unchanged': digest == self.state.get('last_input_fingerprint'),
            'partial': not self.preconditions['github-complete'][0],
            'preconditions': [{'id': name, 'ok': ok, 'detail': detail}
                              for name, (ok, detail) in sorted(self.preconditions.items())],
            'operations': sorted(self.operations, key=_sort_key),
            'conflicts': sorted(self.conflicts, key=_sort_key),
            'invalid': sorted(self.invalid, key=_sort_key),
            'ignored': sorted(self.ignored, key=_sort_key),
            'signals': sorted(self.signals, key=_sort_key),
            'tasks': tasks,
        }
        plan['summary'] = {name: len(plan[name]) for name in ('operations', 'conflicts', 'invalid', 'ignored', 'signals')}
        plan['summary']['executable_operations'] = sum(1 for op in plan['operations'] if op['executable'])
        return plan
