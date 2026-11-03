"""Deterministic dry-run planner.

``build_plan`` compares GitHub, the Work Ledger, the publication manifest and
the writer's local state. It returns the operations an authorized writer would
perform, with the conflicts, invalid inputs, ignored content and signals found
on the way. Apart from the read-only questions it asks the injected Git oracle
it performs no I/O, and the same inputs with the same Git answers always give
the same plan.

Authorization fails closed. A remote operation is executable only when every
source was read to the end, the native workflows are off, the Work Ledger is
valid and pinned, the manifest entry is approved for its exact values and the
Ledger carries the owner's structured confirmation. Protocol comments are
records: they can keep a review unverified or suspend a task, never authorize.
"""

import json
import re

from . import AUTHOR_ALLOWLIST, FIELD_VALUES, FIELDS, LEDGER_STATUS_CODES, ORG, PLAN_SCHEMA, REPO, TARGET_BRANCH
from .markers import (INCREMENT_RE, TASK_ID_RE, canonical_key, check_issue_sections, parse_issue_marker,
                      parse_message, validate_message)
from .sources import (SHA_TEXT_FIELDS, SOURCES, check_ledger, check_manifest, check_state, check_text,
                      credential_shaped, empty_state, normalize_github, redact, sha256_text)

OPERATION_ORDER = ('record_mapping', 'reconcile_issue', 'create_issue', 'add_to_project', 'set_field',
                   'notify_conductor')
# Every remote operation needs these preconditions; each also lists the authorizations of its own task.
REMOTE = ('github-live', 'github-complete', 'native-workflows-disabled', 'ledger-valid', 'ledger-provenance')
# Local operations change only the writer's state; the others would write to GitHub. Nothing planned from a
# saved snapshot executes: a replay is for audit and for checking determinism.
REQUIRES = {
    'record_mapping': ('github-live', 'github-complete'),
    'reconcile_issue': ('github-live',),
    'create_issue': REMOTE,
    'add_to_project': REMOTE,
    'set_field': REMOTE,
    'notify_conductor': ('github-live', 'github-complete'),
}
PUBLICATION_SCHEMA = 'factory-distroless.publication-payload.v1'
_FULL_SHA = re.compile(r'(?<![0-9a-f])[0-9a-f]{40}(?![0-9a-f])')
_FIELD_NAMES = dict(FIELDS)


def build_plan(github, git, ledger=None, manifest=None, state=None, org=ORG, repo=REPO,
               allowlist=AUTHOR_ALLOWLIST, target_branch=TARGET_BRANCH):
    """Return the plan as a JSON-serializable dict; see ``sincronizacao.md``.

    Every input is checked first, and a malformed one raises ``InputError``.
    """
    allowlist = tuple(allowlist)  # read once, so the check and the planner see the same authors
    check_text({'org': org, 'repo': repo, 'allowlist': list(allowlist), 'target_branch': target_branch},
               'the planner configuration')
    return _Planner(normalize_github(github), git, None if ledger is None else check_ledger(ledger),
                    check_manifest(manifest), check_state(empty_state() if state is None else state), org, repo,
                    allowlist, target_branch).run()


def publication_payload(org, repo, project_id, entry):
    """The canonical payload that one publication confirmation authorizes: the Issue and its four fields."""
    return {'schema': PUBLICATION_SCHEMA, 'org': org, 'repo': repo, 'project_id': project_id, 'task': entry['task'],
            'increment': entry.get('increment'), 'title': entry.get('title'), 'body_sha256': entry.get('declared_sha256'),
            'status': entry.get('status'), 'frente': entry.get('frente'), 'prioridade': entry.get('prioridade'),
            'agente': entry.get('agente')}


def publication_digest(payload):
    """SHA-256 of the payload as compact JSON (sorted keys, no spaces, UTF-8, no final newline)."""
    return sha256_text(json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(',', ':')))


def fingerprint(github, ledger, manifest, state, git_answers=(), config=None):
    """Hash of everything the plan depends on, without read timestamps or error texts.

    It covers the read mode, the normalized GitHub read (original texts by
    their SHA-256 and the protocol view that the parser reads by its own
    SHA-256), the Project fields and workflows, the Ledger with its pins, the
    manifest, the writer's state, the planner's configuration and every answer
    of the Git oracle, so two inputs with the same fingerprint give the same plan.
    """
    issues = [{'number': i['number'], 'id': i['id'], 'state': i['state'], 'author': i['author'],
               'title_sha256': i['title_sha256'], 'body_sha256': i['body_sha256'], 'view_sha256': sha256_text(i['body']),
               'tainted': i['tainted'],
               'comments': [{'id': c['id'], 'author': c['author'], 'created_at': c['created_at'],
                             'body_sha256': c['body_sha256'], 'view_sha256': sha256_text(c['body']),
                             'tainted': c['tainted']} for c in i['comments']]}
              for i in github['issues']]
    value = {'config': config, 'read': github['read'], 'complete': github['complete'], 'project': github['project'],
             'issues': issues, 'items': github['items'], 'manifest': manifest, 'git': list(git_answers),
             'ledger': {name: ledger[name] for name in ('tasks', 'provenance', 'sources')} if ledger else None,
             'state': {name: state.get(name) for name in ('mappings', 'pending_creations', 'processed_comments')}}
    return sha256_text(json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(',', ':')))


def _task_of(key):
    return key.split('#', 1)[1].split('/', 1)[0]


def _sort_key(entry):
    order = OPERATION_ORDER.index(entry['op']) if entry.get('op') in OPERATION_ORDER else 0
    return (entry.get('key') or '', order, entry.get('field') or '', json.dumps(entry, sort_keys=True, ensure_ascii=False))


class _ObservedGit:
    """Forwards the Git questions and keeps every answer, so the fingerprint covers them."""

    def __init__(self, git):
        self.git, self._answers = git, {}

    def _ask(self, name, *args):
        if (name,) + args not in self._answers:
            self._answers[(name,) + args] = getattr(self.git, name)(*args)
        return self._answers[(name,) + args]

    def commit_exists(self, sha):
        return self._ask('commit_exists', sha)

    def resolve(self, revision):
        return self._ask('resolve', revision)

    def is_ancestor(self, ancestor, descendant):
        return self._ask('is_ancestor', ancestor, descendant)

    def answers(self):
        return sorted((list(question) + [answer] for question, answer in self._answers.items()), key=json.dumps)


class _Planner:

    def __init__(self, github, git, ledger, manifest, state, org, repo, allowlist, target_branch):
        self.github, self.git, self.ledger, self.manifest, self.state = github, _ObservedGit(git), ledger, manifest, state
        self.org, self.repo, self.allowlist, self.target_branch = org, repo, allowlist, target_branch
        self.operations, self.conflicts, self.invalid, self.ignored, self.signals = [], [], [], [], []
        self.preconditions = {}
        self.by_number = {}   # issue number -> issue
        self.canonical = {}   # key -> canonical issues from allowlisted authors
        self.issue_keys = {}  # issue number -> key
        self.messages = {}    # key -> valid protocol messages
        self.items = {}       # issue node id -> project item
        self.fields = {}      # managed field name -> Project field definition
        self.ledger_views = {}
        self.desired = {}     # key -> manifest entry that passed every check
        self.derived = {}
        self.suspended = set()  # keys with contradictory owner decisions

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
        live = self.github['read'] == 'live'
        self.preconditions['github-live'] = (
            live, 'read live from GitHub' if live else 'planned from a saved snapshot; a replay never executes')
        complete = self.github['complete']
        missing = [source for source in SOURCES if not complete[source]]
        self.preconditions['github-complete'] = (
            not missing, 'incomplete: ' + ', '.join(missing) if missing else 'every source was read to the end')
        project = self.github['project']
        if project is None or not complete['project']:
            self.preconditions['native-workflows-disabled'] = (False, 'the Project configuration was not read to the end')
            return
        enabled = [w['name'] for w in project['workflows'] if w['enabled']]
        self.preconditions['native-workflows-disabled'] = (
            not enabled, 'enabled: ' + ', '.join(enabled) if enabled else 'every native workflow is disabled')
        self.fields = {field['name']: field for field in project['fields']}

    def _quarantined(self, key):
        return len(self.canonical.get(key, [])) > 1

    def _read_issues(self):
        for issue in self.github['issues']:
            self.by_number[issue['number']] = issue
            marker = parse_issue_marker(issue['body'], self.org, self.repo)
            reference = {'issue': issue['number']}
            if issue['author'] not in self.allowlist:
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
        for key, issues in sorted(self.canonical.items()):
            if len(issues) > 1:
                continue  # quarantined: nothing is read from an ambiguous identity
            issue = issues[0]
            problems = check_issue_sections(issue['body'])
            if issue['tainted']:
                problems.append('a protocol line of the body contains credential-shaped text')
            if problems:
                self.invalid.append({'issue': issue['number'], 'kind': 'issue_body', 'key': key, 'problems': problems})
            self._read_comments(key, _task_of(key), issue)

    def _read_comments(self, key, task, issue):
        for comment in issue['comments']:
            reference = {'issue': issue['number'], 'comment': comment['id'], 'key': key}
            if comment['author'] not in self.allowlist:
                self.ignored.append(dict(reference, kind='comment', reason='author_not_allowlisted'))
                continue
            parsed = parse_message(comment['body'])
            if parsed['kind'] == 'none':
                continue
            if parsed['kind'] != 'message':
                self.ignored.append(dict(reference, kind='comment', reason=parsed['kind'] + '_marker'))
                continue
            if comment['tainted']:
                self.ignored.append(dict(reference, kind='comment', reason='credential_shaped_text'))
                continue
            problems = validate_message(parsed, task, self.git)
            if problems:
                self.invalid.append(dict(reference, kind='message', type=redact(parsed['type'])[:40],
                                         problems=[redact(problem)[:200] for problem in problems]))
                continue
            self.messages.setdefault(key, []).append(
                dict(parsed, comment=comment['id'], issue=issue['number'], created_at=comment['created_at']))

    def _read_items(self):
        repository = '%s/%s' % (self.org, self.repo)
        canonical_ids = {issue['id'] for issues in self.canonical.values() for issue in issues}
        for item in self.github['items']:
            if item['content_type'] == 'Issue' and item['repository'] == repository and item['content_id']:
                self.items[item['content_id']] = item
            if item['content_id'] not in canonical_ids:
                self.signals.append({'kind': 'unmanaged_item', 'item': item['id'], 'content_type': item['content_type'],
                                     'number': item['number'], 'detail': 'a Project item without a canonical Issue'})

    def _read_ledger(self):
        if self.ledger is None:
            for name in ('ledger-valid', 'ledger-provenance'):
                self.preconditions[name] = (False, 'no Work Ledger export was given')
            return
        sources = self.ledger['sources']
        unpinned = [source['file'] for source in sources if not source['pinned']]
        provenance = bool(sources) and not unpinned
        detail = ('every file matches a SHA-256 pinned by the operator' if provenance
                  else 'not pinned: ' + ', '.join(unpinned) if unpinned else 'no file was read with its pins')
        if self.ledger['unused_pins']:
            detail += '; %d pins match no file' % len(self.ledger['unused_pins'])
        self.preconditions['ledger-provenance'] = (provenance, detail)
        pinned = {source['sha256'] for source in sources if source['pinned']}
        invalid = 0
        for task_id, entry in sorted(self.ledger['tasks'].items()):
            view, problems = self._ledger_view(task_id, entry)
            view['trusted'] = provenance and view['source_sha256'] in pinned and not problems
            self.ledger_views[task_id] = view
            if problems:
                invalid += 1
                self.invalid.append({'kind': 'ledger_task', 'task': task_id,
                                     'key': canonical_key(self.org, self.repo, task_id), 'problems': problems})
        self.preconditions['ledger-valid'] = (
            not invalid, '%d invalid Ledger tasks' % invalid if invalid else 'every Ledger task is valid')

    def _ledger_view(self, task_id, entry):
        """Structured view of a Ledger task. Free text is never read as a status, an agent or a decision."""
        code = entry.get('codigo_status')
        confirmations = [dict(sorted(confirmation.items())) for confirmation in entry.get('confirmacoes_owner') or []]
        view = {'id': task_id, 'status_code': code, 'mapped_status': LEDGER_STATUS_CODES.get(code) if code else None,
                'blocked_cause': entry.get('causa_bloqueio'), 'implementer': entry.get('implementador'),
                'reviewer': entry.get('revisor'), 'confirmations': confirmations,
                'source_sha256': self.ledger['provenance'].get(task_id), 'shas': []}
        problems = []
        for name in SHA_TEXT_FIELDS:
            values = entry.get(name)
            for text in values if isinstance(values, list) else [values]:
                for sha in _FULL_SHA.findall(text or ''):
                    present = self.git.commit_exists(sha)
                    view['shas'].append({'field': name, 'sha': sha, 'in_clone': present})
                    if not present:
                        problems.append('%s names %s, which is not in the clone' % (name, sha))
        for position, confirmation in enumerate(confirmations, start=1):
            if confirmation.get('sha') and not self.git.commit_exists(confirmation['sha']):
                problems.append('confirmation %d names %s, which is not in the clone' % (position, confirmation['sha']))
        return view, problems

    def _trusted_view(self, task):
        view = self.ledger_views.get(task)
        return view if view and view['trusted'] else None

    def _read_manifest(self):
        repository = '%s/%s' % (self.org, self.repo)
        counts = {}
        for entry in self.manifest or []:
            key = canonical_key(self.org, self.repo, entry['task'], entry.get('increment'))
            counts[key] = counts.get(key, 0) + 1
        for index, entry in enumerate(self.manifest or [], start=1):
            task, increment = entry['task'], entry.get('increment')
            if not TASK_ID_RE.fullmatch(task) or (increment is not None and not INCREMENT_RE.fullmatch(increment)):
                self.invalid.append({'kind': 'manifest_entry', 'entry': index, 'key': None,
                                     'problems': ['invalid Task ID or increment']})
                continue
            key = canonical_key(self.org, self.repo, task, increment)
            problems = []
            if entry.get('repository') != repository:
                problems.append('the manifest does not name this repository')
            title = entry.get('title')
            if not isinstance(title, str) or not title.startswith('[%s] ' % task):
                problems.append('the title must start with "[%s] "' % task)
            elif credential_shaped(title):
                problems.append('the title contains credential-shaped text')
            for field, attr in FIELDS:
                if entry.get(attr) not in FIELD_VALUES[field]:
                    problems.append('%s must be one of the Project values' % field)
            if entry.get('declared_sha256') is None or entry.get('actual_sha256') != entry['declared_sha256']:
                problems.append('the draft hash differs from the manifest')
            problems += self._draft_problems(task, increment, entry.get('draft'))
            if entry.get('status_cause') is not None and credential_shaped(entry['status_cause']):
                problems.append('status_cause contains credential-shaped text')
            elif entry.get('status') == 'Bloqueado' and not self._cause(entry):
                problems.append('Bloqueado needs a recorded cause')
            problems += entry.get('approval_problems') or []
            if counts[key] > 1:
                problems.append('duplicate manifest entry')
            if problems:
                self.invalid.append({'kind': 'manifest_entry', 'key': key, 'problems': problems})
                continue
            self.desired[key] = entry

    def _draft_problems(self, task, increment, draft):
        """The draft must be the Issue of this exact task: canonical marker, same task and increment, 11 sections."""
        if draft is None:
            return ['the draft file is missing']
        if not draft['utf8']:
            return ['the draft is not UTF-8']
        marker = draft['marker']
        if marker is None:
            return ['the draft has no canonical marker on its first line'] + list(draft['sections'])
        problems = []
        if (marker.get('org'), marker.get('repo')) != (self.org, self.repo):
            problems.append('the draft marker names another repository')
        if marker.get('task') != task:
            problems.append('the draft marker names task %s, not %s' % (redact(marker.get('task'))[:40], task))
        if marker.get('increment') != increment:
            problems.append('the draft marker names another increment')
        return problems + list(draft['sections'])

    def _cause(self, entry):
        return entry.get('status_cause') or (self.ledger_views.get(entry['task']) or {}).get('blocked_cause')

    # Derived technical state ---------------------------------------------------------------------

    def _derive(self, key):
        if self._quarantined(key):
            self.derived[key] = None
            return
        by_type = {}
        for message in sorted(self.messages.get(key, []), key=lambda m: (m['created_at'], m['comment'])):
            by_type.setdefault(message['type'], []).append(message)
        view = self._trusted_view(_task_of(key))
        contradictory = set()
        if view:
            outcomes = {}
            for confirmation in view['confirmations']:
                if confirmation['tipo'] == 'confirmacao_de_parecer':
                    outcomes.setdefault(confirmation['sha'], set()).add(
                        (confirmation['resultado'], confirmation['parecer_sha256']))
            contradictory = {sha for sha, found in outcomes.items() if len(found) > 1}
            for sha in sorted(contradictory):
                self._suspend(key, 'review', sha)
        derived = {'delivery': None, 'review': self._review(key, by_type, view, contradictory),
                   'acceptance': self._acceptance(key, by_type, view), 'integration': None}
        reports = by_type.get('IMPLEMENTATION_REPORT', [])
        if reports:
            fields = reports[-1]['fields']
            derived['delivery'] = {'sha': fields['final_sha'], 'base': fields['base_sha'],
                                   'declared_agent': fields['agente']}
        for decision in by_type.get('OWNER_DECISION', []):
            self.signals.append({'kind': 'owner_decision_recorded', 'key': key, 'comment': decision['comment'],
                                 'decision': decision['fields']['decisao'],
                                 'detail': 'a record only; decisions count from the structured confirmations of the Work Ledger'})
        integrations = by_type.get('INTEGRATION_REPORT', [])
        if integrations:
            sha = integrations[-1]['fields']['integrated_sha']
            state = 'INTEGRATED' if self.git.is_ancestor(sha, self.target_branch) else 'INTEGRATION_UNVERIFIED'
            derived['integration'] = {'sha': sha, 'target': self.target_branch, 'state': state}
        self.derived[key] = derived

    def _suspend(self, key, subject, sha=None):
        self.suspended.add(key)
        self.conflicts.append({'kind': 'contradictory_owner_decisions', 'key': key, 'subject': subject, 'sha': sha,
                               'detail': 'the task is suspended until the Conductor reconciles the decisions'})

    def _review(self, key, by_type, view, contradictory):
        requests = by_type.get('REVIEW_REQUEST', [])
        results = by_type.get('REVIEW_RESULT', [])
        if not requests:
            reasons = ['no REVIEW_REQUEST designates a reviewer for this SHA']
            for result in results:
                self._unverified(key, result, reasons)
            if not results:
                return None
            return {'state': 'REVIEW_UNVERIFIED', 'sha': results[-1]['fields']['reviewed_sha'],
                    'claimed': results[-1]['fields']['resultado'], 'reasons': reasons}
        request = requests[-1]
        sha, designated = request['fields']['reviewed_sha'], request['fields']['revisor']
        matching = [result for result in results if result['fields']['reviewed_sha'] == sha]
        if not matching:
            return {'state': 'REVIEW_REQUESTED', 'sha': sha, 'reviewer': designated}
        result = matching[-1]
        reviewer, claimed = result['fields']['revisor'], result['fields']['resultado']
        reasons = []
        if reviewer != designated:
            reasons.append('the reviewer is not the designated one')
        reports = by_type.get('IMPLEMENTATION_REPORT', [])
        if any(report['fields']['agente'] == reviewer for report in reports):
            reasons.append('an IMPLEMENTATION_REPORT names the reviewer as implementer')
        if view is None:
            reasons.append('no trusted Work Ledger entry attributes the implementer and the reviewer and confirms the parecer')
        else:
            reasons += self._ledger_review_reasons(view, sha, reviewer, claimed, result, reports, contradictory)
        if reasons:
            self._unverified(key, result, reasons)
            state = 'REVIEW_UNVERIFIED'
        else:
            state = 'REVIEW_PASS_VERIFIED' if claimed == 'PASS' else 'REVIEW_BLOCKED'
        return {'state': state, 'sha': sha, 'reviewer': reviewer, 'claimed': claimed, 'reasons': reasons}

    @staticmethod
    def _ledger_review_reasons(view, sha, reviewer, claimed, result, reports, contradictory):
        """Independence and confirmation come only from the structured fields of a trusted Ledger entry."""
        reasons = []
        implementer = view['implementer']
        if implementer is None:
            reasons.append('the Work Ledger does not attribute the implementer')
        elif implementer == reviewer:
            reasons.append('the reviewer is the implementer')
        elif reports and reports[-1]['fields']['agente'] != implementer:
            reasons.append('the last IMPLEMENTATION_REPORT names another implementer than the Work Ledger')
        if view['reviewer'] is None:
            reasons.append('the Work Ledger does not attribute the reviewer')
        elif view['reviewer'] != reviewer:
            reasons.append('the Work Ledger attributes the review to another agent')
        outcomes = {(confirmation['resultado'], confirmation['parecer_sha256']) for confirmation in view['confirmations']
                    if confirmation['tipo'] == 'confirmacao_de_parecer' and confirmation['sha'] == sha}
        if sha in contradictory:
            reasons.append('contradictory owner confirmations for this SHA')
        elif not outcomes:
            reasons.append('no owner confirmation bound to the exact SHA')
        else:
            confirmed, parecer = outcomes.pop()
            if confirmed != claimed:
                reasons.append('the owner confirmed another result')
            if result['fields'].get('parecer_sha256') not in (None, parecer):
                reasons.append('the parecer hash differs from the confirmed one')
        return reasons

    def _unverified(self, key, result, reasons):
        self.signals.append({'kind': 'review_unverified', 'key': key, 'comment': result['comment'],
                             'sha': result['fields']['reviewed_sha'], 'claimed': result['fields']['resultado'],
                             'reasons': list(reasons)})

    def _acceptance(self, key, by_type, view):
        """PENDING, ACCEPTED, REJECTED or SUSPENDED.

        Only an ``aceite`` confirmed in a trusted Ledger entry accepts. Every
        ``aceite`` and ``rejeicao``, confirmed or only recorded in a comment,
        must be ordered by Git ancestry against the others; when two of them
        cannot be ordered the decisions contradict each other and the task is
        suspended. A rejection or a delivery after the acceptance prevails.
        """
        records = [(message['fields']['decisao'], None if message['sha'] == 'none' else message['sha'])
                   for message in by_type.get('OWNER_DECISION', []) if message['fields']['decisao'] in ('aceite', 'rejeicao')]
        confirmed = [(confirmation['tipo'], confirmation.get('sha')) for confirmation in (view or {}).get('confirmations', [])
                     if confirmation['tipo'] in ('aceite', 'rejeicao')]
        accepted = [sha for kind, sha in confirmed if kind == 'aceite']
        acceptances = accepted + [sha for kind, sha in records if kind == 'aceite']
        rejections = [sha for kind, sha in confirmed + records if kind == 'rejeicao']

        def before(first, second):
            return first is not None and second is not None and first != second and self.git.is_ancestor(first, second)

        if any(not (before(rejection, acceptance) or before(acceptance, rejection))
               for acceptance in acceptances for rejection in rejections):
            self._suspend(key, 'acceptance')
            return 'SUSPENDED'
        winners = [sha for sha in accepted if all(before(rejection, sha) for rejection in rejections)]
        if not winners:
            return 'REJECTED' if rejections else 'PENDING'
        late = sorted({report['fields']['final_sha'] for report in by_type.get('IMPLEMENTATION_REPORT', [])
                       if not any(sha is not None and (report['fields']['final_sha'] == sha
                                                       or self.git.is_ancestor(report['fields']['final_sha'], sha))
                                  for sha in winners)})
        if late:
            self.signals.append({'kind': 'delivery_after_acceptance', 'key': key, 'shas': late,
                                 'detail': 'the confirmed acceptance does not cover these deliveries'})
            return 'PENDING'
        return 'ACCEPTED'

    # Reconciliation ------------------------------------------------------------------------------

    def _operation(self, op, key, checks=None, **details):
        checks = checks or {}
        blocked = [name for name in REQUIRES[op] if not self.preconditions[name][0]]
        blocked += [name for name in sorted(checks) if not checks[name]]
        self.operations.append(dict(details, op=op, key=key, requires=list(REQUIRES[op]) + sorted(checks),
                                    executable=not blocked, blocked_by=blocked))

    def _missing_fields(self, entry):
        """Managed fields, or options for the approved values, that the Project lacks."""
        missing = []
        for field, attr in FIELDS:
            definition = self.fields.get(field)
            if definition is None:
                missing.append(field)
            elif definition['data_type'] == 'SINGLE_SELECT' and entry[attr] not in [o['name'] for o in definition['options']]:
                missing.append('%s: %s' % (field, entry[attr]))
        return missing

    def _digest(self, entry):
        project = self.github['project']
        if project is None:
            return None
        return publication_digest(publication_payload(self.org, self.repo, project['id'], entry))

    def _authorizations(self, entry):
        """The owner must confirm, in a trusted Ledger entry, the digest of this exact payload: the draft, the
        title and the four field values. A confirmation never covers a payload that differs in any of them."""
        view, digest = self._trusted_view(entry['task']), self._digest(entry)
        confirmed = bool(view) and digest is not None and any(
            confirmation['tipo'] == 'publicacao' and confirmation.get('sha256') == digest
            for confirmation in view['confirmations'])
        return {'owner-publication-confirmed': confirmed}

    def _issue_authorizations(self, entry, issue):
        """Authorizations for a write on an Issue that already exists: the confirmed payload must also describe
        that Issue as it is now, with its title and its body. A confirmation of another normative context, such
        as the body before a confirmed scope change, never carries over to it."""
        matches = (issue['title_sha256'] == sha256_text(entry['title'])
                   and issue['body_sha256'] == entry['declared_sha256'])
        return dict(self._authorizations(entry), **{'issue-matches-payload': matches})

    def _set_field(self, key, entry, field, current, checks, **extra):
        value = entry[_FIELD_NAMES[field]]
        if field == 'Status' and value == 'Concluído' and self.derived[key]['acceptance'] != 'ACCEPTED':
            self.invalid.append({'kind': 'status_without_acceptance', 'key': key, 'problems': [
                'Concluído needs the owner acceptance confirmed in the Work Ledger; a PASS is not acceptance']})
            return
        definition = self.fields[field]
        checks = dict(checks)
        if field == 'Status':
            view = self._trusted_view(entry['task'])
            checks['ledger-status-confirmed'] = bool(view) and view['mapped_status'] == value
        details = dict(extra, field=field, value=value, expected_current=current, field_id=definition['id'],
                       option_id=next((o['id'] for o in definition['options'] if o['name'] == value), None),
                       reason='bring the field to the approved value')
        if field == 'Status' and value == 'Bloqueado':
            details['cause'] = self._cause(entry)
        self._operation('set_field', key, checks, **details)

    def _reconcile(self, key):
        entry = self.desired.get(key)
        issues = self.canonical.get(key, [])
        mapping = self.state['mappings'].get(key)
        if len(issues) > 1:
            self.conflicts.append({'kind': 'duplicate_issue', 'key': key, 'issues': sorted(i['number'] for i in issues),
                                   'detail': 'several canonical Issues carry this key; it is quarantined, and nothing '
                                             'is planned or notified for it'})
            return
        if key in self.suspended:
            return
        if mapping:
            self._reconcile_mapped(key, entry, mapping)
            return
        if issues:
            self._adopt(key, issues[0])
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
        if self._fields_missing(key, entry):
            return
        checks = self._authorizations(entry)
        self._operation('create_issue', key, checks, title=entry['title'], body_file=entry['file'],
                        body_sha256=entry['declared_sha256'], publication_sha256=self._digest(entry),
                        reason='an approved draft has no Issue')
        self._operation('add_to_project', key, checks, depends_on='create_issue', reason='link the new Issue to the Project')
        for field, _ in FIELDS:
            self._set_field(key, entry, field, None, checks, depends_on='add_to_project')

    def _fields_missing(self, key, entry):
        missing = self._missing_fields(entry)
        if missing:
            self.invalid.append({'kind': 'project_field_missing', 'key': key, 'fields': missing,
                                 'problems': ['the Project lacks a field or an option for the approved values']})
        return bool(missing)

    def _adopt(self, key, issue):
        pending = self.state['pending_creations'].get(key)
        if pending is not None and pending.get('body_sha256') == issue['body_sha256']:
            item = self.items.get(issue['id'])
            self._operation('record_mapping', key, issue=issue['number'], issue_id=issue['id'],
                            project_item_id=item['id'] if item else None, body_sha256=issue['body_sha256'],
                            reason='the Issue of an indeterminate creation appeared with the approved body')
            return
        self.conflicts.append({'kind': 'adoption_required', 'key': key, 'issue': issue['number'],
                               'body_sha256': issue['body_sha256'],
                               'detail': 'a canonical Issue carries this key without a mapping in the writer state; '
                                         'adoption is never automatic'})

    def _reconcile_mapped(self, key, entry, mapping):
        issue = self.by_number.get(mapping['issue_number'])
        complete = self.preconditions['github-complete'][0]
        if issue is None:
            if complete:
                self.conflicts.append({'kind': 'mapped_issue_missing', 'key': key, 'issue': mapping['issue_number'],
                                       'detail': 'the mapped Issue is absent from a complete listing'})
            else:
                self._operation('reconcile_issue', key, reason='the Issue listing is incomplete')
            return
        if self.issue_keys.get(issue['number']) != key:
            self.conflicts.append({'kind': 'mapping_mismatch', 'key': key, 'issue': issue['number'],
                                   'detail': 'the mapped Issue no longer carries this key from an allowlisted author'})
            return
        scope_conflict = self._check_scope(key, issue, mapping)
        if entry is None:
            self.signals.append({'kind': 'mapped_not_in_manifest', 'key': key, 'issue': issue['number']})
            return
        if not complete:
            self._operation('reconcile_issue', key, reason='a source is incomplete, so the fields are not compared')
            return
        item = self.items.get(issue['id'])
        if item is None:
            if scope_conflict:
                return  # a conflict suspends every protected write of the task until the Conductor reconciles it
            if not entry['approved']:
                self.signals.append({'kind': 'awaiting_update_approval', 'key': key, 'fields': ['Project item'],
                                     'detail': 'the Issue is not in the Project and the entry has no owner approval'})
            elif not self._fields_missing(key, entry):
                checks = self._issue_authorizations(entry, issue)
                self._operation('add_to_project', key, checks, issue=issue['number'], issue_id=issue['id'],
                                reason='the Issue is not in the Project')
                for field, _ in FIELDS:
                    self._set_field(key, entry, field, None, checks, depends_on='add_to_project')
            return
        if item['archived']:
            self.conflicts.append({'kind': 'item_archived', 'key': key, 'item': item['id'],
                                   'detail': 'the item was archived; it is never unarchived automatically'})
            return
        last_written = mapping.get('last_written') or {}
        pending, conflicted = [], False
        for field, attr in FIELDS:
            current, last = item['fields'].get(field), last_written.get(field)
            if current is not None and not isinstance(current, str):
                conflicted = True
                self.conflicts.append({'kind': 'non_canonical_value', 'key': key, 'field': field, 'current': current,
                                       'detail': 'the Project holds a value outside the canonical grammar; it is never overwritten'})
            elif current != last:
                conflicted = True
                self.conflicts.append({'kind': 'external_change', 'key': key, 'field': field, 'current': current,
                                       'last_written': last, 'desired': entry[attr],
                                       'detail': 'changed by someone other than the writer; never overwritten'})
            elif current != entry[attr]:
                pending.append(field)
        if scope_conflict or conflicted or not pending:
            return  # a conflict, in the body or in any field, suspends every protected write of the task
        if not entry['approved']:
            self.signals.append({'kind': 'awaiting_update_approval', 'key': key, 'fields': pending,
                                 'detail': 'the manifest would change these fields, but its entry has no owner '
                                           'approval for the current values'})
            return
        if self._fields_missing(key, entry):
            return
        checks = self._issue_authorizations(entry, issue)
        for field in pending:
            self._set_field(key, entry, field, item['fields'].get(field), checks, item=item['id'])

    def _check_scope(self, key, issue, mapping):
        """Return True when the normative body changed without a structured confirmation (a conflict)."""
        recorded, current = mapping.get('body_sha256'), issue['body_sha256']
        if not recorded or recorded == current:
            return False
        view = self._trusted_view(_task_of(key))
        if view and any(confirmation['tipo'] == 'mudanca_de_escopo' and confirmation.get('sha256') == current
                        for confirmation in view['confirmations']):
            self.signals.append({'kind': 'scope_change_confirmed', 'key': key, 'issue': issue['number'],
                                 'body_sha256': current,
                                 'detail': 'the Work Ledger confirms this body; the Conductor updates the writer state'})
            return False
        conflict = {'kind': 'scope_change_without_owner_decision', 'key': key, 'issue': issue['number'],
                    'recorded_body_sha256': recorded, 'current_body_sha256': current,
                    'detail': 'the normative body changed without a structured owner confirmation for this exact body'}
        records = [message['comment'] for message in self.messages.get(key, []) if message['type'] == 'OWNER_DECISION'
                   and message['fields']['decisao'] == 'mudanca_de_escopo'
                   and message['fields'].get('body_sha256') == current]
        if records:
            conflict['recorded_in_comments'] = records
        self.conflicts.append(conflict)
        return True

    def _compare_ledger(self):
        if self.ledger is None:
            return
        tracked = {_task_of(key) for key in set(self.desired) | set(self.state['mappings']) | set(self.canonical)}
        for task_id, view in sorted(self.ledger_views.items()):
            key = canonical_key(self.org, self.repo, task_id)
            if task_id not in tracked:
                self.signals.append({'kind': 'unmirrored_ledger_task', 'key': key, 'task': task_id,
                                     'status_code': view['status_code']})
                continue
            entry = self.desired.get(key)
            if entry is None:
                continue
            if view['status_code'] is None:
                self.signals.append({'kind': 'ledger_status_unmapped', 'key': key, 'desired': entry['status'],
                                     'detail': 'the Ledger task has no structured codigo_status; free text is never mapped'})
            elif view['mapped_status'] != entry['status']:
                self.signals.append({'kind': 'ledger_status_differs', 'key': key, 'desired': entry['status'],
                                     'ledger_code': view['status_code'], 'ledger_status': view['mapped_status']})
            if view['implementer'] and view['implementer'] != entry['agente']:
                self.signals.append({'kind': 'ledger_agent_differs', 'key': key, 'desired': entry['agente'],
                                     'ledger_agent': view['implementer']})
        for key, entry in sorted(self.desired.items()):
            if entry['task'] not in self.ledger_views:
                self.signals.append({'kind': 'not_in_ledger', 'key': key,
                                     'detail': 'the manifest entry has no Ledger task with the same id'})

    def _notify(self):
        processed = set(self.state['processed_comments'])
        for key in sorted(self.messages):
            if key in self.suspended:
                continue
            for message in self.messages[key]:
                if message['comment'] not in processed:
                    self._operation('notify_conductor', key, comment=message['comment'], type=message['type'],
                                    sha=message['sha'], reason='a new valid protocol message')

    # Output --------------------------------------------------------------------------------------

    def _assemble(self, keys):
        config = {'org': self.org, 'repo': self.repo, 'allowlist': list(self.allowlist),
                  'target_branch': self.target_branch, 'project_number': self.github['project_number']}
        digest = fingerprint(self.github, self.ledger, self.manifest, self.state, self.git.answers(), config)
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
                'publication_sha256': self._digest(entry) if entry else None,
                'current': {field: item['fields'].get(field) for field, _ in FIELDS} if item else None,
                'ledger': self.ledger_views.get(_task_of(key)), 'derived': self.derived.get(key),
                'quarantined': len(issues) > 1, 'suspended': key in self.suspended})
        github, ledger = self.github, self.ledger
        plan = {
            'schema': PLAN_SCHEMA, 'mode': 'dry-run', 'repository': '%s/%s' % (self.org, self.repo),
            'inputs': {
                'config': config,
                'github': {'fetched_at': github['fetched_at'], 'complete': github['complete'], 'errors': github['errors'],
                           'issues': len(github['issues']),
                           'comments': sum(len(issue['comments']) for issue in github['issues']),
                           'items': len(github['items'])},
                'ledger': {'sources': ledger['sources'], 'tasks': len(ledger['tasks']),
                           'replaced': {redact(task)[:40]: {redact(name)[:40]: redact(value)[:80]
                                                            for name, value in sorted(replacement.items())}
                                        for task, replacement in sorted(ledger['replaced'].items())},
                           'unused_pins': len(ledger['unused_pins'])} if ledger else None,
                'manifest': {'entries': len(self.manifest)} if self.manifest is not None else None,
                'state': {name: len(self.state[name]) for name in ('mappings', 'pending_creations', 'processed_comments')}},
            'fingerprint': digest,
            'unchanged': digest == self.state['last_input_fingerprint'],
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
