"""OS-3b: contraprovas de produto com HTTP sintético, sem rede/credenciais.

F15-F21 estão fora. Os seis métodos mutáveis são recusados invariavelmente.
Fake do OS-3a só fabrica histórico em memória: não é persistência durável.
"""
import ast
from copy import deepcopy
from dataclasses import replace
from datetime import timedelta
import hashlib
import json
from pathlib import Path
import socket
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlencode, urlsplit

from distroless_factory.adapters.health_classification import Read, ReadClass
from distroless_factory.adapters.health_contract import credential_shape
from distroless_factory.adapters.health_delivery import (
    ACK_LABEL, BASE_LABEL, Ack, Delivery, incident_key, process,
)
from distroless_factory.drivers.github_health_delivery import (
    API, VERSION, GithubHealthDelivery, Issuer, Limits, Provenance, Response, WritesDisabled,
)
from tests.unit.adapters.test_health_delivery import Fake, OWNER, REPOSITORY, T, listed, occurrence

REPO_ID = 77
ISSUER = Issuer(901, 'Bot', 902)
DATE = 'Tue, 03 Nov 2026 13:00:00 GMT'
SOURCE = Path(__file__).resolve().parents[3] / 'src/distroless_factory/drivers/github_health_delivery.py'


def iso(at):
    return at.isoformat().replace('+00:00', 'Z')


def user(actor=OWNER):
    return {'login': actor.login, 'id': actor.id, 'type': actor.type}


def emitter():
    return {'login': 'test-emitter', 'id': ISSUER.id, 'type': ISSUER.type}


def labels(names):
    return [{'id': n + 1, 'name': name, 'color': 'abcdef'} for n, name in enumerate(sorted(names))]


def fake(acked=False):
    value = Fake()
    process(occurrence(), value, value)
    if acked:
        value.label(1)
        process(occurrence(), value, value)
    return value


def wire_issue(item):
    return {'id': 1000 + item.number, 'number': item.number, 'body': item.body,
            'repository_url': API + '/repos/' + item.repository,
            'state': item.state, 'labels': labels(item.labels),
            'created_at': iso(item.created_at), 'updated_at': iso(item.created_at),
            'user': emitter(), 'performed_via_github_app': {'id': ISSUER.app_id}}


def wire_comment(item, number=1):
    return {'id': item.id, 'body': item.body, 'created_at': iso(item.created_at),
            'updated_at': iso(item.created_at), 'user': emitter(),
            'performed_via_github_app': {'id': ISSUER.app_id},
            'issue_url': API + '/repos/' + REPOSITORY + '/issues/' + str(number)}


def wire_event(item):
    raw = {'id': item.id, 'event': item.kind, 'created_at': iso(item.created_at),
           'actor': None if item.actor is None else user(item.actor),
           'performed_via_github_app': None}
    if item.label is not None:
        raw['label'] = {'name': item.label, 'color': 'abcdef'}
    return raw


def packed(value):
    return ('<!-- factory-health:delivery:v1 incident_key=' + value['incident_key']
            + ' event_id=' + value['event_id'] + ' -->\n'
            + json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True))


class HttpFixture:
    """Transport dublado, sem requests/boto/socket. Não simula IAM instalado."""
    def __init__(self, value=None):
        value = fake() if value is None else value
        self.calls, self.counts, self.rules = [], {}, {}
        self.date, self.etags = DATE, False
        self.issue = {n: wire_issue(i) for n, i in value.data.items()}
        self.data = {'/labels': labels((BASE_LABEL, ACK_LABEL)),
                     '/issues': list(self.issue.values())}
        for number in self.issue:
            self.data['/issues/' + str(number) + '/comments'] = [wire_comment(x, number) for x in value.comments[number]]
            self.data['/issues/' + str(number) + '/events'] = [wire_event(x) for x in value.events[number]]
            self.data['/issues/' + str(number) + '/labels'] = deepcopy(self.issue[number]['labels'])

    def response(self, request, value, *, status=200, headers=None, body=None, url=None):
        raw = json.dumps(value, separators=(',', ':')).encode() if body is None else body
        h = {'Date': self.date, 'X-GitHub-Api-Version-Selected': VERSION,
             'X-GitHub-Request-Id': 'synthetic-request'}
        h.update(headers or {})
        if self.etags and status == 200:
            tag = '"' + hashlib.sha256(raw).hexdigest() + '"'
            h['ETag'] = tag
            if dict(request.headers).get('If-None-Match') == tag:
                status, raw = 304, b''
        return Response(status, url or request.url, h, raw)

    def request(self, request):
        self.calls.append(request)
        if request.method != 'GET':
            raise AssertionError('write reached HTTP transport')
        parsed = urlsplit(request.url)
        suffix = parsed.path
        for prefix in ('/repos/' + REPOSITORY, '/repositories/' + str(REPO_ID)):
            if suffix.startswith(prefix):
                suffix = suffix[len(prefix):]
                break
        count = self.counts[suffix] = self.counts.get(suffix, 0) + 1
        if suffix in self.rules:
            result = self.rules[suffix](request, count)
            if isinstance(result, Response):
                return result
            if isinstance(result, Exception):
                raise result
        if suffix == '':
            return self.response(request, {'id': REPO_ID, 'full_name': REPOSITORY})
        if suffix.startswith('/users/'):
            return self.response(request, user())
        if suffix in self.data:
            rows = deepcopy(self.data[suffix])
            page = int(parse_qs(parsed.query).get('page', ['1'])[0])
            start = (page - 1) * 100
            selected = rows[start:start + 100]
            headers = {}
            if start + 100 < len(rows):
                query = {k: v[0] for k, v in parse_qs(parsed.query).items() if k not in ('page', 'after')}
                query.update(after='opaque-cursor', page=str(page + 1))
                # Different query ordering and numeric path are intentional.
                headers['Link'] = ('<' + API + '/repositories/' + str(REPO_ID) + suffix
                                   + '?' + urlencode(dict(reversed(tuple(query.items())))) + '>; rel="next"')
            return self.response(request, selected, headers=headers)
        number = suffix.removeprefix('/issues/')
        if number.isdecimal() and int(number) in self.issue:
            return self.response(request, deepcopy(self.issue[int(number)]))
        return self.response(request, {}, status=404)


def driver(http=None, **kwargs):
    http = HttpFixture() if http is None else http
    return GithubHealthDelivery(REPOSITORY, REPO_ID, http, lambda: T + timedelta(hours=1),
                                issuers=(ISSUER,), reports=lambda key: listed(), **kwargs)


def pagination_fixture(suffix, size, *, first='next', terminal='current'):
    """Put projected evidence after an ignored page, using only supplied Links."""
    http = HttpFixture()
    if suffix == '/issues':
        head = [{'id': n + 2000, 'pull_request': {}} for n in range(size)]
        tail = [deepcopy(http.issue[1])]
    elif suffix.endswith('/comments'):
        head = [{'id': n + 1, 'body': 'ordinary comment', 'user': {'id': 123},
                 'issue_url': API + '/repos/' + REPOSITORY + '/issues/1'} for n in range(size)]
        tail = [deepcopy(http.data[suffix][0])]
        tail[0]['id'] = size + 1
    elif suffix.endswith('/events'):
        head = [{'id': n + 1, 'event': 'renamed', 'created_at': iso(T)} for n in range(size)]
        tail = [{'id': size + 1, 'event': 'labeled', 'created_at': iso(T + timedelta(minutes=1)),
                 'label': {'name': BASE_LABEL}, 'actor': user(), 'performed_via_github_app': None}]
    else:
        head = [{'id': n + 1, 'name': 'ordinary-' + str(n)} for n in range(size)]
        tail = [{'id': size + 1, 'name': BASE_LABEL}]
        if suffix != '/labels':
            http.issue[1]['labels'] = deepcopy(head + tail)

    def pages(req, count):
        query = {k: v[0] for k, v in parse_qs(urlsplit(req.url).query).items()}
        page = query.get('page', '1')
        query['page'] = '2' if page == '1' or terminal == 'current' else '1'
        target = API + '/repositories/' + str(REPO_ID) + suffix + '?' + urlencode(dict(reversed(tuple(query.items()))))
        if page == '1':
            link = '<' + target + '>; rel="' + first + '"'
            if first == 'malformed':
                link = 'malformed'
            elif first == 'foreign':
                link = '<https://invalid.example/issues>; rel="last"'
            return http.response(req, head, headers={'Link': link})
        headers = {} if terminal == 'absent' else {'Link': '<' + target + '>; rel="last"'}
        return http.response(req, tail, headers=headers)

    http.rules[suffix] = pages
    return http


class GithubEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.http = HttpFixture()
        self.driver = driver(self.http)

    def concluded(self, reading):
        self.assertIs(reading.status, ReadClass.CONCLUDED, self.driver.failure)
        return reading.value

    def failed(self, reading, status=None):
        self.assertIsNot(reading.status, ReadClass.CONCLUDED)
        self.assertIsNone(reading.value)
        if status is not None:
            self.assertIs(reading.status, status)
        self.assertTrue(all(x.method == 'GET' for x in self.http.calls))

    def test_f01_zero_one_two_pr_and_closed_are_not_silently_adopted(self):
        self.assertEqual(len(self.concluded(self.driver.issues(BASE_LABEL, 'all'))), 1)
        self.http.data['/issues'] = []
        self.assertEqual(self.concluded(self.driver.issues(BASE_LABEL, 'all')), ())
        first = deepcopy(self.http.issue[1])
        second = deepcopy(first)
        second.update(id=1002, number=2, state='closed')
        pr = deepcopy(first)
        pr.update(id=5000, number=3, pull_request={})
        self.http.data['/issues'] = [first, pr, second]
        result = self.concluded(self.driver.issues(BASE_LABEL, 'all'))
        self.assertEqual(tuple(x.state for x in result), ('open', 'closed'))
        decision = process(occurrence(), self.driver, self.driver)
        self.assertIs(decision.delivery, Delivery.CONFLICT)
        self.assertEqual(decision.effects, ())
        self.assertIn('pull-request', [x.reason for x in self.driver.records])

    def test_f02_different_days_and_repeat_use_existing_os3a_rules(self):
        value = fake()
        process(occurrence(1), value, value)
        self.assertEqual(incident_key(occurrence().event), incident_key(occurrence(1).event))
        self.http = HttpFixture(value)
        self.driver = driver(self.http)
        result = process(occurrence(1), self.driver, self.driver)
        self.assertIs(result.delivery, Delivery.CONFIRMED)
        self.assertEqual(result.effects, ())
        self.assertEqual(len(value.data), 1)
        self.assertEqual(len(value.comments[1]), 2)
        self.assertTrue(all(x.method == 'GET' for x in self.http.calls))

    def test_f03_duplicate_main_on_third_page_is_seen_before_decision(self):
        item = self.http.issue[1]
        rows = [{'id': n + 2000, 'pull_request': {}} for n in range(200)]
        second = deepcopy(item)
        second.update(id=9999, number=2)
        self.http.data['/issues'] = rows + [deepcopy(item), second]
        result = process(occurrence(), self.driver, self.driver)
        self.assertIs(result.delivery, Delivery.CONFLICT)
        self.assertEqual(result.effects, ())
        self.assertEqual(self.http.counts['/issues'], 6)

    def test_f04_full_short_empty_pages_end_only_without_next(self):
        for count in (0, 1, 100, 101, 200):
            with self.subTest(count=count):
                self.http = HttpFixture()
                self.driver = driver(self.http)
                self.http.data['/issues'] = [{'id': n + 1, 'pull_request': {}} for n in range(count)]
                self.assertEqual(self.concluded(self.driver.issues(BASE_LABEL, 'all')), ())
                self.assertEqual(self.http.counts['/issues'], max(1, (count + 99) // 100) * 2)
        for first in ([], [{'id': 50, 'pull_request': {}}]):
            with self.subTest(first_size=len(first)):
                self.http = HttpFixture()
                self.driver = driver(self.http)
                def pages(req, count):
                    q = parse_qs(urlsplit(req.url).query)
                    if q.get('page') == ['2']:
                        return self.http.response(req, [])
                    target = req.url + '&page=2'
                    return self.http.response(req, first, headers={'Link': '<' + target + '>; rel="next"'})
                self.http.rules['/issues'] = pages
                self.assertEqual(self.concluded(self.driver.issues(BASE_LABEL, 'all')), ())
                self.assertEqual(self.http.counts['/issues'], 4)

    def test_f05_links_scope_cursor_cycles_ambiguity_and_changed_filters(self):
        for link in ('<https://invalid.example/issues>; rel="next"',
                     '<https://api.github.com/repositories/88/issues?per_page=100>; rel="next"',
                     '<https://api.github.com/repos/example/factory/issues?per_page=100&state=open>; rel="next"',
                     'malformed', '<{url}>; rel="next", <{url}>; rel="next"', '<{url}>; rel="next"'):
            with self.subTest(link=link):
                self.http = HttpFixture()
                self.driver = driver(self.http)
                self.http.rules['/issues'] = lambda req, count: self.http.response(req, [], headers={'Link': link.format(url=req.url)})
                self.failed(self.driver.issues(BASE_LABEL, 'all'))
                self.assertEqual(self.http.counts['/issues'], 1)
        self.http = HttpFixture()
        self.driver = driver(self.http)
        self.http.data['/issues'] = [{'id': n + 1, 'pull_request': {}} for n in range(101)]
        self.concluded(self.driver.issues(BASE_LABEL, 'all'))
        self.assertTrue(any('/repositories/77/' in x.url and 'after=opaque-cursor' in x.url for x in self.http.calls))

    def test_f06_interrupted_last_page_never_returns_partial_success(self):
        for status in (401, 403, 404, 410, 429, 500, 'timeout', 'truncated'):
            with self.subTest(status=status):
                self.http = HttpFixture()
                self.driver = driver(self.http)
                self.http.data['/issues'] = [{'id': n + 1, 'pull_request': {}} for n in range(101)]
                def failure(req, count):
                    if parse_qs(urlsplit(req.url).query).get('page') == ['2']:
                        if status == 'timeout':
                            return TimeoutError('transport failed')
                        if status == 'truncated':
                            return self.http.response(req, None, body=b'[{')
                        return self.http.response(req, {}, status=status)
                self.http.rules['/issues'] = failure
                self.failed(self.driver.issues(BASE_LABEL, 'all'))
                self.assertIsNotNone(self.driver.failure)

    def test_f06_budgets_pages_bytes_requests_and_local_time(self):
        for limits in (Limits(pages=1), Limits(bytes=1), Limits(requests=1)):
            with self.subTest(limits=limits):
                self.http = HttpFixture()
                self.driver = driver(self.http, limits=limits)
                self.failed(self.driver.issues(BASE_LABEL, 'all'))
        times = iter((T, T + timedelta(seconds=121)))
        self.driver = GithubHealthDelivery(REPOSITORY, REPO_ID, self.http, lambda: next(times), issuers=(ISSUER,))
        self.failed(self.driver.issues(BASE_LABEL, 'all'))

    def test_f06_array_contract_refuses_search_envelope_and_oversized_page(self):
        for value in ({'total_count': 1, 'items': self.http.data['/issues']},
                      [{'id': x + 1, 'pull_request': {}} for x in range(101)]):
            with self.subTest(kind=type(value).__name__):
                self.http.rules['/issues'] = lambda req, count: self.http.response(req, value)
                self.failed(self.driver.issues(BASE_LABEL, 'all'))

    def test_r1_valid_next_reaches_evidence_with_current_or_absent_last(self):
        for suffix in ('/issues', '/issues/1/comments', '/issues/1/events', '/labels', '/issues/1/labels'):
            for size in (1, 100):
                for terminal in ('current', 'absent'):
                    with self.subTest(suffix=suffix, size=size, terminal=terminal):
                        self.http = pagination_fixture(suffix, size, terminal=terminal)
                        self.driver = driver(self.http)
                        reading = self.driver.issues(BASE_LABEL, 'all') if suffix in ('/issues', '/labels') else self.driver.readback(1)
                        value = self.concluded(reading)
                        if suffix in ('/issues', '/labels'):
                            self.assertEqual(tuple(x.number for x in value), (1,))
                        elif suffix.endswith('/comments'):
                            self.assertEqual(len(value.history.value), 1)
                        elif suffix.endswith('/events'):
                            self.assertEqual(len(value.timeline.value), 1)
                        else:
                            self.assertEqual(len(value.issue.labels), size + 1)
                        self.assertTrue(any(parse_qs(urlsplit(x.url).query).get('page') == ['2'] for x in self.http.calls))
                        self.assertTrue(all(x.method == 'GET' for x in self.http.calls))

    def test_r1_last_ahead_without_next_never_concludes_partial_evidence(self):
        for suffix in ('/issues', '/issues/1/comments', '/issues/1/events', '/labels', '/issues/1/labels'):
            for size in (1, 100):
                with self.subTest(suffix=suffix, size=size):
                    self.http = pagination_fixture(suffix, size, first='last')
                    self.driver = driver(self.http)
                    reading = self.driver.issues(BASE_LABEL, 'all') if suffix in ('/issues', '/labels') else self.driver.readback(1)
                    self.failed(reading, ReadClass.INDETERMINATE)
                    self.assertEqual(self.driver.failure.reason, 'terminal-link-contradiction')
                    self.assertTrue(any(rel == 'last' for r in self.driver.receipts for _, rel in r.links))
                    self.assertFalse(any(parse_qs(urlsplit(x.url).query).get('page') == ['2'] for x in self.http.calls))

    def test_r1_last_before_current_page_is_also_a_contradictory_terminal(self):
        for suffix in ('/issues', '/issues/1/comments', '/issues/1/events', '/labels', '/issues/1/labels'):
            with self.subTest(suffix=suffix):
                self.http = pagination_fixture(suffix, 100, terminal='prior')
                self.driver = driver(self.http)
                reading = self.driver.issues(BASE_LABEL, 'all') if suffix in ('/issues', '/labels') else self.driver.readback(1)
                self.failed(reading, ReadClass.INDETERMINATE)
                self.assertEqual(self.driver.failure.reason, 'terminal-link-contradiction')

    def test_r1_malformed_or_foreign_last_never_reaches_its_target(self):
        for suffix in ('/issues', '/issues/1/comments', '/issues/1/events', '/labels', '/issues/1/labels'):
            for first in ('malformed', 'foreign'):
                with self.subTest(suffix=suffix, first=first):
                    self.http = pagination_fixture(suffix, 100, first=first)
                    self.driver = driver(self.http)
                    reading = self.driver.issues(BASE_LABEL, 'all') if suffix in ('/issues', '/labels') else self.driver.readback(1)
                    self.failed(reading)
                    self.assertEqual(self.http.counts[suffix], 1)

    def test_f07_repeated_ids_and_inventory_reread_changes(self):
        self.http.data['/issues'] = [{'id': 10, 'pull_request': {}}, {'id': 10, 'pull_request': {}}]
        self.failed(self.driver.issues(BASE_LABEL, 'all'), ReadClass.CONFLICT)
        self.http = HttpFixture()
        self.driver = driver(self.http)
        self.http.rules['/issues'] = lambda req, count: self.http.response(req, [] if count == 2 else self.http.data['/issues'])
        self.failed(self.driver.issues(BASE_LABEL, 'all'), ReadClass.CONFLICT)

    def test_f08_late_unlabeled_closed_reopened_are_not_omitted(self):
        for kind in ('unlabeled', 'closed', 'reopened'):
            with self.subTest(kind=kind):
                self.http = HttpFixture(fake(acked=True))
                self.driver = driver(self.http)
                existing = self.http.data['/issues/1/events']
                tail = [{'id': n + 100, 'event': 'renamed', 'created_at': iso(T + timedelta(minutes=1))}
                        for n in range(100)]
                final = {'id': 500, 'event': kind, 'created_at': iso(T + timedelta(minutes=2)),
                         'actor': user(), 'performed_via_github_app': None}
                if kind == 'unlabeled':
                    final['label'] = {'name': ACK_LABEL, 'color': 'abcdef'}
                self.http.data['/issues/1/events'] = existing + tail + [final]
                snapshot = self.concluded(self.driver.readback(1))
                self.assertEqual(snapshot.timeline.value[-1].kind, kind)
                self.assertEqual(self.http.counts['/issues/1/events'], 4)

    def test_f09_repeated_event_and_comment_ids_fail_closed(self):
        for collection in ('events', 'comments'):
            with self.subTest(collection=collection):
                self.http = HttpFixture(fake(acked=True))
                self.driver = driver(self.http)
                key = '/issues/1/' + collection
                self.http.data[key].append(deepcopy(self.http.data[key][0]))
                self.failed(self.driver.readback(1), ReadClass.CONFLICT)

    def test_f09_equal_bodies_in_distinct_comments_are_passed_to_os3a_conflict(self):
        rows = self.http.data['/issues/1/comments']
        duplicate = deepcopy(rows[0])
        duplicate['id'] += 1
        rows.append(duplicate)
        result = process(occurrence(), self.driver, self.driver)
        self.assertIs(result.delivery, Delivery.CONFLICT)
        self.assertEqual(result.effects, ())

    def test_f10_ordinary_comments_are_audited_not_machine_history(self):
        common = {'id': 900, 'body': 'observacao humana', 'user': {'id': 123},
                  'performed_via_github_app': None,
                  'issue_url': API + '/repos/' + REPOSITORY + '/issues/1'}
        self.http.data['/issues/1/comments'].append(common)
        snapshot = self.concluded(self.driver.readback(1))
        self.assertEqual(len(snapshot.history.value), 1)
        self.assertTrue(any(x.id == 900 and not x.projected and x.author_id == 123 for x in self.driver.records))
        projections = [x for x in self.driver.projections if x.collection == 'comments']
        self.assertEqual(len(projections), 2)
        self.assertEqual(projections[0].raw_ids, (1, 900))
        self.assertEqual(projections[0].projected_ids, (1,))
        self.assertEqual(projections[0].discarded, ((900, 'ordinary-comment'),))

    def test_f10_forged_edited_unknown_schema_and_bad_markers_are_not_concluded(self):
        for change in ('author', 'app', 'edited', 'schema', 'marker', 'payload', 'duplicate-json'):
            with self.subTest(change=change):
                self.http = HttpFixture()
                self.driver = driver(self.http)
                item = self.http.data['/issues/1/comments'][0]
                if change == 'author':
                    item['user']['id'] = 777
                elif change == 'app':
                    item['performed_via_github_app']['id'] = 778
                elif change == 'edited':
                    item['updated_at'] = iso(T + timedelta(minutes=10))
                elif change == 'marker':
                    item['body'] = '<!-- factory-health:future -->\n{}'
                elif change == 'duplicate-json':
                    item['body'] = item['body'].replace('"schema_version":1', '"schema_version":1,"schema_version":1')
                else:
                    marker, body = item['body'].split('\n', 1)
                    value = json.loads(body)
                    value['schema_version' if change == 'schema' else 'event_id'] = 2 if change == 'schema' else 'f' * 64
                    item['body'] = marker + '\n' + json.dumps(value, sort_keys=True, separators=(',', ':'))
                self.failed(self.driver.readback(1))

    def test_f10_unconfigured_issuer_and_forged_principal_never_prove_absence(self):
        self.driver = GithubHealthDelivery(REPOSITORY, REPO_ID, self.http, lambda: T)
        self.failed(self.driver.issues(BASE_LABEL, 'all'))
        self.failed(self.driver.readback(1))
        self.driver = driver(self.http)
        self.http.data['/issues'][0]['user']['id'] = 555
        self.failed(self.driver.issues(BASE_LABEL, 'all'))

    def test_f11_actor_identity_type_absence_and_root_app_control_ack(self):
        for change, expected in (('valid', Ack.ACKED), ('renamed', Ack.ACKED), ('null', Ack.NOT_PROVEN),
                                 ('id', Ack.NOT_PROVEN), ('bot', Ack.NOT_PROVEN),
                                 ('app', Ack.NOT_PROVEN), ('missing-app', Ack.NOT_PROVEN)):
            with self.subTest(change=change):
                self.http = HttpFixture(fake(acked=True))
                self.driver = driver(self.http)
                item = self.http.data['/issues/1/events'][0]
                if change == 'renamed':
                    item['actor']['login'] = 'renamed-account'
                elif change == 'null':
                    item['actor'] = None
                elif change == 'id':
                    item['actor']['id'] = 999
                elif change == 'bot':
                    item['actor']['type'] = 'Bot'
                elif change == 'app':
                    item['performed_via_github_app'] = {'id': 700}
                elif change == 'missing-app':
                    del item['performed_via_github_app']
                result = process(occurrence(), self.driver, self.driver)
                self.assertIs(result.ack.state, expected)
                self.assertEqual(result.effects, ())
                if change == 'missing-app':
                    snapshot = self.concluded(self.driver.readback(1))
                    self.assertIs(snapshot.timeline.value[0].actor.performed_via_github_app, Provenance.UNKNOWN)

    def test_f12_login_exact_numeric_id_and_unknown_types(self):
        self.assertEqual(self.concluded(self.driver.identity(OWNER.login)).id, OWNER.id)
        for field, value in (('login', OWNER.login.upper()), ('id', True), ('id', '101'),
                             ('type', 'Bot'), ('type', 'FutureUser')):
            with self.subTest(field=field, value=value):
                bad = user()
                bad[field] = value
                self.http.rules['/users/' + OWNER.login] = lambda req, count: self.http.response(req, bad)
                self.failed(self.driver.identity(OWNER.login))
        self.http.rules.clear()
        before = len(self.http.calls)
        self.failed(self.driver.identity('../unexpected'))
        self.assertEqual(len(self.http.calls), before)

    def test_f12_reused_login_new_id_does_not_accept_old_ack(self):
        self.http = HttpFixture(fake(acked=True))
        self.driver = driver(self.http)
        new = user()
        new['id'] = 303
        self.http.rules['/users/' + OWNER.login] = lambda req, count: self.http.response(req, new)
        result = process(occurrence(), self.driver, self.driver)
        self.assertIsNot(result.ack.state, Ack.ACKED)
        self.assertIs(result.delivery, Delivery.NOT_PROVEN)

    def test_f13_tied_ack_preserves_order_and_exposes_core_conflict(self):
        self.http = HttpFixture(fake(acked=True))
        self.driver = driver(self.http)
        item = deepcopy(self.http.data['/issues/1/events'][0])
        item.update(id=88, event='unlabeled')
        self.http.data['/issues/1/events'].append(item)
        snapshot = self.concluded(self.driver.readback(1))
        self.assertEqual(tuple(x.kind for x in snapshot.timeline.value), ('labeled', 'unlabeled'))
        result = process(occurrence(), self.driver, self.driver)
        self.assertIs(result.delivery, Delivery.CONFLICT)
        self.assertEqual(result.reason, 'ack-order-ambiguous')
        self.assertEqual(result.effects, ())

    def test_f13_timestamp_inversion_and_unknown_event_fail_closed(self):
        for change in ('order', 'unknown'):
            with self.subTest(change=change):
                self.http = HttpFixture(fake(acked=True))
                self.driver = driver(self.http)
                item = deepcopy(self.http.data['/issues/1/events'][0])
                item.update(id=99, created_at=iso(T) if change == 'order' else iso(T + timedelta(minutes=1)))
                if change == 'unknown':
                    item['event'] = 'transferred'
                self.http.data['/issues/1/events'].append(item)
                self.failed(self.driver.readback(1))

    def test_f14_label_without_event_is_not_acknowledgement(self):
        self.http = HttpFixture(fake(acked=True))
        self.driver = driver(self.http)
        self.http.data['/issues/1/events'] = []
        result = process(occurrence(), self.driver, self.driver)
        self.assertIs(result.ack.state, Ack.NOT_PROVEN)
        self.assertEqual(result.effects, ())

    def test_f14_issue_history_events_labels_reread_divergence(self):
        for suffix in ('/issues/1', '/issues/1/comments', '/issues/1/events', '/issues/1/labels'):
            with self.subTest(suffix=suffix):
                self.http = HttpFixture(fake(acked=True))
                self.driver = driver(self.http)
                def diverge(req, count):
                    if suffix == '/issues/1':
                        value = deepcopy(self.http.issue[1])
                        if count == 2:
                            value['state'] = 'closed'
                    else:
                        value = self.http.data[suffix] if count == 1 else []
                    return self.http.response(req, value)
                self.http.rules[suffix] = diverge
                self.failed(self.driver.readback(1), ReadClass.CONFLICT)

    def test_f22_validated_304_and_uncached_304(self):
        self.http.etags = True
        self.concluded(self.driver.readback(1))
        self.assertTrue(any(x.from_cache for x in self.driver.receipts))
        self.assertTrue(all(len(x.body_sha256) == 64 for x in self.driver.receipts))
        self.http = HttpFixture()
        self.driver = driver(self.http)
        self.http.rules[''] = lambda req, count: self.http.response(req, None, status=304, body=b'')
        self.failed(self.driver.readback(1))
        self.http.rules.clear()
        self.http.rules['/issues'] = lambda req, count: self.http.response(req, None, status=304, body=b'')
        self.failed(self.driver.issues(BASE_LABEL, 'all'))

    def test_f22_cache_is_not_reused_across_credentials_or_api_version(self):
        self.http.etags = True
        self.concluded(self.driver.readback(1))
        self.driver._credential = object()  # Opaque fixture, not an actual token.
        start = len(self.http.calls)
        self.concluded(self.driver.readback(1))
        self.assertNotIn('If-None-Match', dict(self.http.calls[start].headers))
        self.http.rules[''] = lambda req, count: self.http.response(req, {}, headers={'X-GitHub-Api-Version-Selected': 'different'})
        self.failed(self.driver.readback(1))

    def test_f22_regressive_date_is_not_snapshot_time(self):
        self.concluded(self.driver.readback(1))
        self.http.date = 'Tue, 03 Nov 2026 12:59:59 GMT'
        self.failed(self.driver.readback(1))
        self.assertEqual(self.driver.failure.reason, 'snapshot-date-regressed')

    def test_f23_fractional_local_clock_is_not_fabricated_service_time(self):
        self.driver = GithubHealthDelivery(REPOSITORY, REPO_ID, self.http,
                                          lambda: T + timedelta(hours=1, microseconds=999999), issuers=(ISSUER,))
        snapshot = self.concluded(self.driver.readback(1))
        self.assertEqual(snapshot.read_at, T + timedelta(hours=1))
        self.assertEqual(snapshot.read_at.microsecond, 0)
        self.http.date = 'Tue, 03 Nov 2026 12:00:00 GMT'
        self.failed(self.driver.readback(1))

    def test_r2_each_response_date_in_both_passes_must_fit_final_service_date(self):
        for suffix, count in (('', 1), ('/issues/1', 1), ('/issues/1/comments', 1),
                              ('/issues/1/events', 1), ('/issues/1/labels', 1),
                              ('/issues/1/comments', 2), ('/issues/1/events', 2), ('/issues/1/labels', 2)):
            with self.subTest(suffix=suffix, count=count):
                self.http = HttpFixture()
                self.driver = driver(self.http)
                def future(req, seen):
                    if seen == count:
                        raw = ({'id': REPO_ID, 'full_name': REPOSITORY} if suffix == '' else
                               self.http.issue[1] if suffix == '/issues/1' else self.http.data[suffix])
                        return self.http.response(req, raw, headers={'Date': 'Tue, 03 Nov 2026 13:01:00 GMT'})
                self.http.rules[suffix] = future
                self.failed(self.driver.readback(1), ReadClass.INDETERMINATE)
                self.assertEqual(self.driver.failure.reason, 'snapshot-date-before-evidence')
                self.assertTrue(any(r.date == T + timedelta(hours=1, minutes=1) for r in self.driver.receipts))
                self.assertEqual(self.driver.receipts[-1].date, T + timedelta(hours=1))

    def test_r2_updated_at_after_final_date_is_not_compatible_even_by_a_fraction(self):
        for delta in (timedelta(microseconds=1), timedelta(minutes=1)):
            with self.subTest(delta=delta):
                self.http = HttpFixture()
                self.http.issue[1]['updated_at'] = iso(T + timedelta(hours=1) + delta)
                self.driver = driver(self.http)
                self.failed(self.driver.readback(1), ReadClass.INDETERMINATE)
                self.assertEqual(self.driver.failure.reason, 'snapshot-date-before-evidence')

    def test_r2_dates_on_each_page_of_either_pass_are_evidence(self):
        for suffix in ('/issues/1/comments', '/issues/1/events', '/issues/1/labels'):
            for count in (1, 2, 3, 4):
                with self.subTest(suffix=suffix, request=count):
                    self.http = pagination_fixture(suffix, 100)
                    self.driver = driver(self.http)
                    original = self.http.rules[suffix]
                    def future(req, seen):
                        response = original(req, seen)
                        if seen == count:
                            response = replace(response, headers={**response.headers, 'Date': 'Tue, 03 Nov 2026 13:01:00 GMT'})
                        return response
                    self.http.rules[suffix] = future
                    self.failed(self.driver.readback(1), ReadClass.INDETERMINATE)
                    self.assertEqual(self.driver.failure.reason, 'snapshot-date-before-evidence')
                    self.assertEqual(self.http.counts[suffix], 4)

    def test_r2_discarded_timestamps_from_either_pass_still_bound_the_snapshot(self):
        for suffix, fields in (('/issues/1/comments', ('created_at', 'updated_at')),
                               ('/issues/1/events', ('created_at',))):
            for field in fields:
                for count in (1, 2):
                    with self.subTest(suffix=suffix, field=field, count=count):
                        self.http = HttpFixture()
                        self.driver = driver(self.http)
                        common = ({'id': 900, 'body': 'ordinary comment', 'created_at': iso(T), 'updated_at': iso(T),
                                   'issue_url': API + '/repos/' + REPOSITORY + '/issues/1'}
                                  if suffix.endswith('/comments') else
                                  {'id': 900, 'event': 'renamed', 'created_at': iso(T)})
                        self.http.data[suffix].append(common)
                        def future(req, seen):
                            rows = deepcopy(self.http.data[suffix])
                            if seen == count:
                                rows[-1][field] = iso(T + timedelta(hours=1, minutes=1))
                            return self.http.response(req, rows)
                        self.http.rules[suffix] = future
                        self.failed(self.driver.readback(1), ReadClass.INDETERMINATE)
                        self.assertEqual(self.driver.failure.reason, 'snapshot-date-before-evidence')

    def test_r2_created_at_of_each_projected_kind_must_fit_final_date(self):
        for kind in ('issue', 'comment', 'event'):
            with self.subTest(kind=kind):
                self.http = HttpFixture(fake(acked=True))
                self.driver = driver(self.http)
                raw = (self.http.issue[1] if kind == 'issue' else
                       self.http.data['/issues/1/' + ('comments' if kind == 'comment' else 'events')][0])
                raw['created_at'] = iso(T + timedelta(hours=1, minutes=1))
                if kind == 'comment':
                    raw['updated_at'] = raw['created_at']
                self.failed(self.driver.readback(1))

    def test_r2_compatible_bounds_use_actual_final_date_and_keep_local_fraction_separate(self):
        for minutes, updated in ((0, T + timedelta(minutes=30)), (0, T + timedelta(hours=1)),
                                 (1, T + timedelta(hours=1, minutes=1))):
            with self.subTest(minutes=minutes, updated=updated):
                self.http = HttpFixture()
                self.http.issue[1]['updated_at'] = iso(updated)
                self.http.data['/issues/1/comments'].append({
                    'id': 900, 'body': 'ordinary comment', 'created_at': iso(updated), 'updated_at': iso(updated),
                    'issue_url': API + '/repos/' + REPOSITORY + '/issues/1'})
                def final(req, count):
                    if count == 2:
                        return self.http.response(req, self.http.issue[1], headers={
                            'Date': 'Tue, 03 Nov 2026 13:0' + str(minutes) + ':00 GMT'})
                self.http.rules['/issues/1'] = final
                self.driver = GithubHealthDelivery(REPOSITORY, REPO_ID, self.http,
                    lambda: T + timedelta(hours=1, microseconds=999999), issuers=(ISSUER,))
                snapshot = self.concluded(self.driver.readback(1))
                self.assertEqual(snapshot.read_at, T + timedelta(hours=1, minutes=minutes))
                self.assertEqual(snapshot.read_at, self.driver.receipts[-1].date)
                self.assertEqual(snapshot.read_at.microsecond, 0)

    def test_r2_rejected_temporal_evidence_does_not_advance_observed_snapshot(self):
        first = self.concluded(self.driver.readback(1))
        self.http.issue[1]['updated_at'] = iso(T + timedelta(hours=1, minutes=1))
        self.failed(self.driver.readback(1))
        self.assertEqual(self.driver._observed_at[1], first.read_at)
        self.http.issue[1]['updated_at'] = iso(T + timedelta(minutes=30))
        self.assertEqual(self.concluded(self.driver.readback(1)).read_at, first.read_at)

    def test_f24_reports_and_deadlines_only_delegate_or_fail_closed(self):
        self.assertIsInstance(self.driver.reports('a' * 64), type(listed()))
        self.failed(self.driver.deadline(occurrence()), ReadClass.UNAVAILABLE)
        missing = GithubHealthDelivery(REPOSITORY, REPO_ID, self.http, lambda: T)
        self.assertIs(missing.reports('a' * 64).status, ReadClass.UNAVAILABLE)
        source = Read.indeterminate()
        value = GithubHealthDelivery(REPOSITORY, REPO_ID, self.http, lambda: T,
                                     reports=lambda key: source, deadline=lambda event: source)
        self.assertIs(value.reports('a' * 64), source)
        self.assertIs(value.deadline(occurrence()), source)
        self.assertEqual(self.http.calls, [])

    def test_f25_six_mutations_refuse_before_any_http_call(self):
        for name, args in (('create_issue', ('body', (BASE_LABEL,))), ('comment', (1, 'body')),
                           ('add_label', (1, ACK_LABEL)), ('remove_label', (1, ACK_LABEL)),
                           ('reopen', (1,)), ('close', (1,))):
            with self.subTest(operation=name):
                with self.assertRaisesRegex(WritesDisabled, 'github-writes-disabled'):
                    getattr(self.driver, name)(*args)
        self.assertEqual(self.http.calls, [])

    def test_r3_synthetic_login_is_rejected_before_transport_and_receipts(self):
        login = 'AK' + 'IA' + 'A' * 16
        self.assertTrue(credential_shape(login))
        reading = self.driver.identity(login)
        self.assertFalse(bool(self.http.calls), 'unexpected transport call')
        self.assertFalse(any(login in r.requested_url or login in r.effective_url for r in self.driver.receipts))
        self.assertFalse(bool(self.driver.records))
        self.assertFalse(bool(self.driver.projections))
        self.failed(reading, ReadClass.INDETERMINATE)
        self.assertEqual(self.driver.failure.reason, 'invalid-login')

    def test_r3_each_http_argument_is_gated_before_any_request_or_receipt(self):
        synthetic = 'AS' + 'IA' + 'A' * 16
        for name, method, args in (
                ('login-shape', 'identity', (synthetic,)), ('login-path', 'identity', ('../unexpected',)),
                ('login-type', 'identity', (None,)), ('number-shape', 'readback', (synthetic,)),
                ('number-bool', 'readback', (True,)), ('number-zero', 'readback', (0,)),
                ('number-negative', 'readback', (-1,)), ('number-fraction', 'readback', (1.5,)),
                ('label-shape', 'issues', (synthetic, 'all')), ('label-other', 'issues', ('other', 'all')),
                ('state-shape', 'issues', (BASE_LABEL, synthetic)), ('state-other', 'issues', (BASE_LABEL, 'open'))):
            with self.subTest(argument=name):
                self.http = HttpFixture()
                self.driver = driver(self.http)
                reading = getattr(self.driver, method)(*args)
                self.assertFalse(bool(self.http.calls), 'unexpected transport call')
                self.assertFalse(bool(self.driver.receipts))
                self.assertFalse(bool(self.driver.records))
                self.assertFalse(bool(self.driver.projections))
                self.failed(reading)

    def test_r3_valid_identity_keeps_its_legitimate_url_receipt(self):
        actor = self.concluded(self.driver.identity(OWNER.login))
        self.assertEqual(actor.id, OWNER.id)
        self.assertEqual(len(self.http.calls), 1)
        self.assertEqual(len(self.driver.receipts), 1)
        self.assertEqual(self.driver.receipts[0].requested_url, API + '/users/' + OWNER.login)

    def test_r3_reports_and_deadline_keep_source_contracts_without_http_or_receipts(self):
        calls, reports, deadline = [], Read.of(()), Read.of(T)
        reader = GithubHealthDelivery(REPOSITORY, REPO_ID, self.http, lambda: T,
            reports=lambda key: (calls.append(('reports', key)), reports)[1],
            deadline=lambda item: (calls.append(('deadline', item)), deadline)[1])
        key, item = 'a' * 64, occurrence()
        self.assertIs(reader.reports(key), reports)
        self.assertIs(reader.deadline(item), deadline)
        self.assertEqual(tuple(x[0] for x in calls), ('reports', 'deadline'))
        self.assertTrue(calls[0][1] is key and calls[1][1] is item)
        self.assertFalse(bool(self.http.calls))
        self.assertFalse(bool(reader.receipts))

    def test_f25_route_and_permission_gates_run_before_transport(self):
        for url in (API + '/repos/' + REPOSITORY + '/issues/1/comments/55',
                    API + '/repos/' + REPOSITORY + '/pulls',
                    API + '/repos/' + REPOSITORY + '/issues?token=unknown',
                    API + '/repos/foreign/repo/issues',
                    'http://api.github.com/repos/' + REPOSITORY,
                    'https://api.github.com@invalid.example/repos/' + REPOSITORY):
            with self.subTest(url=url):
                self.failed(self.driver._run(lambda: self.driver._get(url)))
        self.assertEqual(self.http.calls, [])
        limited = driver(self.http, allowed_reads=frozenset({'user'}))
        self.failed(limited.issues(BASE_LABEL, 'all'), ReadClass.UNAVAILABLE)
        self.assertEqual(self.http.calls, [])

    def test_f25_binding_wrong_repository_and_boolean_id_are_refused(self):
        for value in ({'id': REPO_ID + 1, 'full_name': REPOSITORY},
                      {'id': True, 'full_name': REPOSITORY},
                      {'id': REPO_ID, 'full_name': 'another/repository'}):
            with self.subTest(value=value):
                self.http.rules[''] = lambda req, count: self.http.response(req, value)
                self.failed(self.driver.issues(BASE_LABEL, 'all'), ReadClass.CONFLICT)
                self.assertNotIn('/issues', self.http.counts)

    def test_f25_invalid_configuration_cannot_become_a_request(self):
        for repository in ('../factory', 'example/..', 'https://invalid.example/repo',
                           'gh' + 'p_' + 'x' * 36 + '/factory'):
            with self.subTest(repository=repository):
                with self.assertRaisesRegex(ValueError, 'invalid reading configuration'):
                    GithubHealthDelivery(repository, REPO_ID, self.http, lambda: T)
        with self.assertRaisesRegex(ValueError, 'credential must be opaque'):
            driver(self.http, credential='not-an-opaque-handle')
        self.assertEqual(self.http.calls, [])

    def test_f25_opaque_credential_and_transport_errors_never_leak(self):
        class Opaque:
            def __repr__(self):
                raise AssertionError('opaque credential was rendered')
        self.driver = driver(self.http, credential=Opaque())
        self.concluded(self.driver.readback(1))
        self.assertNotIn('credential=', repr(self.http.calls[0]))
        self.assertNotIn('Authorization', repr(self.driver.receipts))
        self.http.rules[''] = lambda req, count: RuntimeError('private transport text')
        self.failed(self.driver.readback(1))
        self.assertNotIn('private transport text', repr(self.driver.failure))

    def test_f25_redirect_and_unsafe_header_or_link_never_expand_scope(self):
        for headers, status, url in (({'Location': 'https://invalid.example/'}, 302, None),
                                     ({}, 200, 'https://invalid.example/'),
                                     ({'ETag': 'gh' + 'p_' + 'x' * 36}, 200, None),
                                     ({'Link': '<https://invalid.example/?token=value>; rel="next"'}, 200, None)):
            with self.subTest(status=status, headers=tuple(headers)):
                self.http = HttpFixture()
                self.driver = driver(self.http)
                self.http.rules[''] = lambda req, count: self.http.response(req, {}, status=status, headers=headers, url=url)
                self.failed(self.driver.issues(BASE_LABEL, 'all'))
                self.assertEqual(len(self.http.calls), 1)

    def test_f25_unsafe_machine_body_never_enters_projected_evidence(self):
        item = self.http.data['/issues/1/comments'][0]
        item['body'] += ' gh' + 'p_' + 'x' * 36
        self.assertTrue(credential_shape(item['body']))
        self.failed(self.driver.readback(1), ReadClass.CONFLICT)
        self.assertFalse(credential_shape(repr(self.driver.records)))

    def test_base_label_missing_is_not_successful_absence(self):
        self.http.data['/labels'] = []
        self.http.data['/issues'] = []
        self.failed(self.driver.issues(BASE_LABEL, 'all'))
        self.assertEqual(self.driver.failure.reason, 'base-label-not-installed')

    def test_observed_prefix_memory_detects_removal_but_is_not_durable(self):
        self.concluded(self.driver.readback(1))
        self.http.data['/issues/1/comments'] = []
        self.failed(self.driver.readback(1), ReadClass.CONFLICT)
        self.assertEqual(self.driver.failure.reason, 'observed-history-prefix-changed')

    def test_process_real_core_with_incomplete_evidence_and_disabled_writer(self):
        self.http.rules['/issues'] = lambda req, count: self.http.response(req, {}, status=500)
        result = process(occurrence(), self.driver, self.driver)
        self.assertIs(result.delivery, Delivery.NOT_PROVEN)
        self.assertEqual(result.effects, ())
        self.http.rules.clear()
        self.http.data['/issues'] = []
        result = process(occurrence(), self.driver, self.driver)
        self.assertIs(result.delivery, Delivery.NOT_PROVEN)
        self.assertEqual(result.reason, 'write-not-confirmed')
        self.assertTrue(all(x.method == 'GET' for x in self.http.calls))

    def test_imports_and_ast_do_not_add_network_io_or_domain_implementations(self):
        tree = ast.parse(SOURCE.read_text())
        imports = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imports.update(x.name for x in node.names)
            elif isinstance(node, ast.ImportFrom):
                imports.add(node.module)
                if node.module.startswith('distroless_factory'):
                    self.assertTrue(all(not x.name.startswith('_') for x in node.names))
        stdlib = {x for x in imports if not x.startswith('distroless_factory')}
        self.assertEqual(stdlib, {'dataclasses', 'datetime', 'enum', 'hashlib', 'json', 're', 'typing', 'urllib.parse'})
        prohibited = {'open', 'print', 'eval', 'exec', 'compile', '__import__', 'input'}
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                self.assertNotIn(node.func.id, prohibited)
            if isinstance(node, (ast.FunctionDef, ast.ClassDef)):
                self.assertNotIn(node.name, {'process', 'process_many', 'incident_key'})
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                self.assertNotIn(node.func.attr, {'utcnow', 'today'})

    def test_transport_runs_with_socket_creation_forbidden(self):
        with patch.object(socket, 'socket', side_effect=AssertionError('network forbidden')):
            self.concluded(self.driver.issues(BASE_LABEL, 'all'))
            self.concluded(self.driver.readback(1))
            self.concluded(self.driver.identity(OWNER.login))


if __name__ == '__main__':
    unittest.main()
