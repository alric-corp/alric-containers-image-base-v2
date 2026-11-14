"""OS-3b/160: leitura REST por transporte e relógio injetados, sem rede própria.

Implementa EvidenceProvider e recusa todas as operações de DeliveryClient.
Não implementa process, incident_key, a cadeia de transições ou a máquina de
estados do OS-3a. O núcleo continua decidindo ACK, entrega, resolução e prazo.

Issuer é somente uma hipótese explícita de teste/configuração injetada: não
instala identidade e não resolve D-1. Sem ela, registros de máquina não são
concluídos. Recibos preservam autoria observada; não provam gesto humano.
Cache e memória do prefixo são locais à instância, não são intent durável nem
exclusão entre runners. Duas passagens iguais detectam algumas mudanças, mas
não fornecem snapshot transacional, retenção ou consistência forte do serviço.
"""
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import StrEnum
import hashlib
import json
import re
from typing import Callable, Protocol
from urllib.parse import parse_qsl, quote, urlencode, urlsplit

from distroless_factory.adapters.health_classification import Listing, Read, ReadClass
from distroless_factory.adapters.health_contract import credential_shape
from distroless_factory.adapters.health_delivery import (
    Actor, BASE_LABEL, HistoryEntry, Issue, Snapshot, TimelineEvent,
)

API = 'https://api.github.com'
VERSION = '2022-11-28'
_MARKER = re.compile(r'<!-- factory-health:delivery:v1 incident_key=([0-9a-f]{64}) event_id=([0-9a-f]{64}) -->')
_NAMESPACE = 'factory-health:'
_READS = frozenset({'repository', 'issues', 'issue', 'comments', 'events', 'issue-labels', 'labels', 'user'})
_IGNORED_EVENTS = frozenset({
    'assigned', 'unassigned', 'milestoned', 'demilestoned', 'renamed',
    'added_to_project_v2', 'project_v2_item_status_changed',
    'parent_issue_added', 'parent_issue_removed', 'sub_issue_added', 'sub_issue_removed',
    'referenced', 'mentioned', 'subscribed', 'unsubscribed', 'locked', 'unlocked',
})


class Provenance(StrEnum):
    UNKNOWN = 'UNKNOWN'


class WritesDisabled(RuntimeError):
    """Nenhuma mutação é habilitada por esta fatia, mesmo com credencial injetada."""


@dataclass(frozen=True)
class Request:
    method: str
    url: str
    headers: tuple[tuple[str, str], ...]
    credential: object = field(default=None, repr=False, compare=False)


@dataclass(frozen=True)
class Response:
    status: int
    url: str
    headers: dict[str, str]
    body: bytes = field(repr=False)


class Transport(Protocol):
    """Uma chamada, sem retry, redirect ou autenticação implícitos.

    A implementação real desta porta não faz parte desta entrega. Credenciais
    são opacas; o transporte de teste não abre sockets nem interpreta o handle.
    """
    def request(self, request: Request) -> Response: ...


@dataclass(frozen=True)
class Issuer:
    id: int
    type: str
    app_id: int | None

    def __post_init__(self):
        if not _integer(self.id) or self.type not in ('User', 'Bot'):
            raise ValueError('invalid issuer')
        if self.app_id is not None and not _integer(self.app_id):
            raise ValueError('invalid issuer app')


@dataclass(frozen=True)
class Limits:
    requests: int = 200
    pages: int = 100
    bytes: int = 4_000_000
    seconds: int = 120

    def __post_init__(self):
        if not all(_integer(x) for x in (self.requests, self.pages, self.bytes, self.seconds)):
            raise ValueError('invalid reading budget')


@dataclass(frozen=True)
class PageReceipt:
    requested_url: str
    effective_url: str
    status: int
    version: str | None
    link: str | None
    links: tuple[tuple[str, str], ...]
    etag: str | None
    date: datetime
    started_at: datetime
    finished_at: datetime
    body_sha256: str
    ids: tuple[int, ...]
    raw_count: int
    request_id: str | None
    from_cache: bool
    retry_after: str | None


@dataclass(frozen=True)
class RecordReceipt:
    collection: str
    id: int
    author_id: object
    author_type: str | None
    app_id: int | None | Provenance
    projected: bool
    reason: str
    body_sha256: str | None = None


@dataclass(frozen=True)
class ProjectionReceipt:
    collection: str
    raw_ids: tuple[int, ...]
    projected_ids: tuple[int, ...]
    discarded: tuple[tuple[int, str], ...]


@dataclass(frozen=True)
class Failure:
    status: ReadClass
    reason: str


class _Stop(Exception):
    def __init__(self, reason, status=ReadClass.INDETERMINATE):
        self.reason, self.status = reason, status


def _need(condition, reason, status=ReadClass.INDETERMINATE):
    if not condition:
        raise _Stop(reason, status)


def _integer(value):
    return type(value) is int and value > 0


def _moment(value):
    _need(isinstance(value, datetime) and value.utcoffset() is not None, 'invalid-instant')
    return value.astimezone(timezone.utc)


def _instant(value):
    _need(type(value) is str, 'missing-timestamp')
    return _moment(datetime.fromisoformat(value))


def _date(value):
    _need(type(value) is str, 'missing-date')
    return datetime.strptime(value, '%a, %d %b %Y %H:%M:%S GMT').replace(tzinfo=timezone.utc)


def _unique(pairs):
    result = {}
    for key, value in pairs:
        _need(key not in result, 'duplicate-json-key', ReadClass.CONFLICT)
        result[key] = value
    return result


def _constant(value):
    raise _Stop('nonfinite-json')


def _json(body):
    return json.loads(body, object_pairs_hook=_unique, parse_constant=_constant)


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True, allow_nan=False)


def _page_position(url):
    query = dict(parse_qsl(urlsplit(url).query))
    return query.get('page', '1'), query.get('after'), query.get('before')


def _app(raw):
    if 'performed_via_github_app' not in raw:
        return Provenance.UNKNOWN
    app = raw['performed_via_github_app']
    if app is None:
        return None
    _need(type(app) is dict and _integer(app.get('id')), 'invalid-app')
    return app['id']


def _identity(raw):
    _need(type(raw) is dict, 'invalid-user')
    _need(type(raw.get('login')) is str and _integer(raw.get('id'))
          and type(raw.get('type')) is str, 'invalid-user')
    _need(not credential_shape(raw['login']) and not credential_shape(raw['type']), 'unsafe-user')
    return raw['login'], raw['id'], raw['type']


def _labels(raw):
    _need(type(raw) is list, 'invalid-labels')
    names = tuple(item['name'] for item in raw if type(item) is dict and type(item.get('name')) is str)
    _need(len(names) == len(raw) and len(set(names)) == len(names)
          and all(name and not credential_shape(name) for name in names), 'invalid-labels')
    return tuple(sorted(names))


def _envelope(body, record):
    # Only the wire envelope is inspected here. Semantics, incident_key and the
    # before/after chain remain exclusively the responsibility of OS-3a.
    _need(type(body) is str and not credential_shape(body) and '\n' in body,
          'invalid-machine-body', ReadClass.CONFLICT)
    marker, raw = body.split('\n', 1)
    match = _MARKER.fullmatch(marker)
    _need(match is not None, 'invalid-marker', ReadClass.CONFLICT)
    value = _json(raw)
    _need(type(value) is dict and value.get('record') == record
          and type(value.get('schema_version')) is int and value['schema_version'] == 1,
          'unknown-record-schema', ReadClass.CONFLICT)
    _need((value.get('incident_key'), value.get('event_id')) == match.groups(),
          'marker-payload-diverges', ReadClass.CONFLICT)
    _need(_canonical(value) == raw, 'noncanonical-record', ReadClass.CONFLICT)
    return value


class GithubHealthDelivery:
    """EvidenceProvider com cliente mutável permanentemente recusado.

    allowed_reads é allowlist local do consumidor, não atestado de IAM/token.
    reports e deadline são fontes existentes injetadas, sem I/O acrescentado.
    Instância por execução; não é thread-safe nem exclusão distribuída.
    """
    def __init__(self, repository: str, repository_id: int, transport: Transport,
                 clock: Callable[[], datetime], *, issuers: tuple[Issuer, ...] = (),
                 reports=None, deadline=None, credential=None, limits=Limits(),
                 allowed_reads=_READS):
        if not (type(repository) is str and re.fullmatch(r'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+', repository)
                and all(part not in ('.', '..') for part in repository.split('/'))
                and not credential_shape(repository)
                and _integer(repository_id) and callable(clock) and isinstance(limits, Limits)):
            raise ValueError('invalid reading configuration')
        if not (type(issuers) is tuple and all(isinstance(x, Issuer) for x in issuers)):
            raise ValueError('invalid issuer configuration')
        if credential is not None and isinstance(credential, (str, bytes, dict)):
            raise ValueError('credential must be opaque')
        if not (isinstance(allowed_reads, frozenset) and allowed_reads <= _READS):
            raise ValueError('invalid read allowlist')
        self.repository, self.repository_id = repository, repository_id
        self._base = '/repos/' + repository
        self._numeric = '/repositories/' + str(repository_id)
        self._transport, self._clock = transport, clock
        self._issuers, self._reports, self._deadline = issuers, reports, deadline
        self._credential, self._limits, self._allowed = credential, limits, allowed_reads
        self._cache, self._prefixes, self._observed_at = {}, {}, {}
        self.receipts, self.records, self.projections, self.failure = (), (), (), None

    def _run(self, action):
        self._receipts, self._records, self._projections = [], [], []
        self._calls = self._bytes = self._pages = 0
        self._began = None
        self.failure = None
        try:
            result = action()
            return result if isinstance(result, (Read, Listing)) else Read.of(result)
        except _Stop as error:
            self.failure = Failure(error.status, error.reason)
            return Read(error.status)
        except Exception:
            # Never echo transport exceptions or raw payloads: either can carry
            # credentials. Unknown/malformed evidence is not confirmed absence.
            self.failure = Failure(ReadClass.INDETERMINATE, 'malformed-or-unavailable-evidence')
            return Read.indeterminate()
        finally:
            self.receipts, self.records = tuple(self._receipts), tuple(self._records)
            self.projections = tuple(self._projections)

    def _route(self, url):
        _need(type(url) is str and not any(c in url for c in ('\r', '\n', '\\')), 'unsafe-url')
        parsed = urlsplit(url)
        _need(parsed.scheme == 'https' and parsed.netloc == 'api.github.com'
              and not parsed.fragment, 'foreign-url')
        path = parsed.path
        query = parse_qsl(parsed.query, keep_blank_values=True, strict_parsing=True)
        _need(len({k for k, _ in query}) == len(query), 'duplicate-query')
        _need(all(k in {'per_page', 'page', 'after', 'before', 'state', 'labels', 'sort', 'direction'}
                  and v and len(v) <= 2048 and not credential_shape(v) for k, v in query), 'unsafe-query')
        for prefix in (self._base, self._numeric):
            if path == prefix:
                _need(prefix == self._base and not query, 'invalid-repository-query')
                route, suffix = 'repository', ''
                break
            if path.startswith(prefix + '/'):
                suffix = path[len(prefix):]
                if suffix == '/issues':
                    route = 'issues'
                elif suffix == '/labels':
                    route = 'labels'
                else:
                    match = re.fullmatch(r'/issues/([1-9][0-9]*)(?:/(comments|events|labels))?', suffix)
                    _need(match is not None, 'path-not-allowed')
                    route = {None: 'issue', 'comments': 'comments', 'events': 'events', 'labels': 'issue-labels'}[match[2]]
                break
        else:
            _need(re.fullmatch(r'/users/[A-Za-z0-9][A-Za-z0-9-]{0,38}', path) is not None,
                  'path-not-allowed')
            route, suffix = 'user', path
        _need(route in self._allowed, 'operation-not-allowed', ReadClass.UNAVAILABLE)
        _need(not query or route in ('issues', 'comments', 'events', 'labels', 'issue-labels'), 'query-not-allowed')
        return route, suffix, tuple(sorted((k, v) for k, v in query if k not in ('page', 'after', 'before')))

    def _links(self, raw, current):
        if raw is None:
            return ()
        _need(type(raw) is str and raw != '', 'malformed-link')
        parts = re.findall(r'<([^<>]+)>;\s*rel="(next|prev|first|last)"', raw)
        residue = re.sub(r'<([^<>]+)>;\s*rel="(next|prev|first|last)"', '', raw)
        _need(parts and not residue.replace(',', '').strip(), 'malformed-link')
        _need(len({rel for _, rel in parts}) == len(parts), 'ambiguous-link')
        scope = self._route(current)
        for target, _ in parts:
            _need(self._route(target) == scope, 'link-query-or-scope-changed')
        return tuple(parts)

    def _get(self, url):
        self._route(url)  # Gate before calling any injected code.
        _need(self._calls < self._limits.requests, 'request-budget')
        started = _moment(self._clock())
        if self._began is None:
            self._began = started
        _need(started >= self._began, 'local-clock-regressed')
        headers = [('Accept', 'application/vnd.github+json'), ('X-GitHub-Api-Version', VERSION)]
        cache_key = (url, VERSION, id(self._credential))
        cached = self._cache.get(cache_key)
        if cached is not None:
            headers.append(('If-None-Match', cached[0]))
        self._calls += 1
        reply = self._transport.request(Request('GET', url, tuple(headers), self._credential))
        finished = _moment(self._clock())
        _need(finished >= started and (finished - self._began).total_seconds() <= self._limits.seconds,
              'local-time-budget')
        _need(isinstance(reply, Response) and reply.url == url, 'implicit-redirect-or-invalid-response')
        _need(type(reply.status) is int and type(reply.headers) is dict and type(reply.body) is bytes, 'invalid-response')
        h = {}
        for key, value in reply.headers.items():
            _need(type(key) is str and type(value) is str and key.lower() not in h,
                  'invalid-response-headers')
            h[key.lower()] = value
        at = _date(h.get('date'))
        _need(h.get('x-github-api-version-selected') == VERSION, 'version-not-confirmed')
        for name in ('etag', 'x-github-request-id', 'retry-after'):
            _need(name not in h or (len(h[name]) <= 2048 and not credential_shape(h[name])
                                   and '\r' not in h[name] and '\n' not in h[name]), 'unsafe-response-header')
        links = self._links(h.get('link'), url)
        self._bytes += len(reply.body)
        _need(self._bytes <= self._limits.bytes, 'byte-budget')
        from_cache = reply.status == 304
        if from_cache:
            _need(cached is not None and not reply.body and h.get('etag', cached[0]) == cached[0],
                  'unvalidated-cache')
            body, prior_links = cached[1], cached[2]
            _need(not links or links == prior_links, 'cache-links-diverge')
            links = prior_links
            raw_link = cached[3]
        else:
            body, raw_link = reply.body, h.get('link')
        value = _json(body) if reply.status in (200, 304) else None
        ids = tuple(x['id'] for x in value if type(x) is dict and _integer(x.get('id'))) if type(value) is list else ()
        self._receipts.append(PageReceipt(url, reply.url, reply.status, VERSION, raw_link, links,
                                         h.get('etag'), at, started, finished, hashlib.sha256(body).hexdigest(),
                                         ids, len(value) if type(value) is list else 1,
                                         h.get('x-github-request-id'), from_cache, h.get('retry-after')))
        if reply.status in (401, 403, 404, 410):
            status = ReadClass.INDETERMINATE if reply.status == 403 and (
                h.get('x-ratelimit-remaining') == '0' or 'retry-after' in h) else ReadClass.UNAVAILABLE
            raise _Stop('http-access-or-limit', status)
        _need(reply.status in (200, 304), 'http-not-concluded')
        if reply.status == 200 and 'etag' in h:
            self._cache[cache_key] = (h['etag'], body, links, raw_link)
        return value, at, links

    def _all(self, suffix, **query):
        url = API + self._base + suffix + '?' + urlencode({'per_page': 100, **query})
        visited, seen, items = set(), set(), []
        while True:
            _need(url not in visited, 'cyclic-next')
            visited.add(url)
            self._pages += 1
            _need(self._pages <= self._limits.pages, 'page-budget')
            value, at, links = self._get(url)
            _need(type(value) is list and len(value) <= 100, 'invalid-page')
            for item in value:
                _need(type(item) is dict and _integer(item.get('id')), 'invalid-page-item')
                _need(item['id'] not in seen, 'repeated-page-item', ReadClass.CONFLICT)
                seen.add(item['id'])
                items.append(item)
            next_url = next((target for target, rel in links if rel == 'next'), None)
            if next_url is None:
                _need(all(_page_position(target) == _page_position(url)
                          for target, rel in links if rel == 'last'), 'terminal-link-contradiction')
                return items, at
            url = next_url

    def _binding(self):
        raw, _, _ = self._get(API + self._base)
        _need(type(raw) is dict and _integer(raw.get('id')) and raw['id'] == self.repository_id
              and raw.get('full_name') == self.repository, 'repository-binding', ReadClass.CONFLICT)

    def _author(self, raw, collection, ident, body):
        user = raw.get('user')
        app = _app(raw)
        user_id = user.get('id') if type(user) is dict else None
        user_type = user.get('type') if type(user) is dict else None
        if type(user_id) not in (int, bool):
            user_id = None
        if type(user_type) is not str or credential_shape(user_type):
            user_type = None
        valid = (_integer(user_id) and app is not Provenance.UNKNOWN
                 and any((user_id, user_type, app) == (x.id, x.type, x.app_id) for x in self._issuers))
        self._records.append(RecordReceipt(collection, ident, user_id, user_type, app, valid,
                                           'issuer-matched' if valid else 'issuer-not-proven',
                                           hashlib.sha256(body.encode()).hexdigest() if type(body) is str else None))
        _need(valid, 'issuer-not-proven')

    def _issue(self, raw, expected=None):
        _need(type(raw) is dict and 'pull_request' not in raw and _integer(raw.get('id'))
              and _integer(raw.get('number')), 'invalid-issue')
        number = raw['number']
        _need(expected is None or number == expected, 'issue-number-changed', ReadClass.CONFLICT)
        _need(raw.get('repository_url') == API + self._base, 'issue-target', ReadClass.CONFLICT)
        body = raw.get('body')
        self._author(raw, 'issue', raw['id'], body)
        header = _envelope(body, 'health-incident')
        _need(header.get('repository') == self.repository, 'marker-repository', ReadClass.CONFLICT)
        labels = _labels(raw.get('labels'))
        _need(BASE_LABEL in labels, 'base-label-not-confirmed')
        _need(raw.get('state') in ('open', 'closed'), 'invalid-issue-state')
        created = _instant(raw.get('created_at'))
        _instant(raw.get('updated_at'))
        return Issue(number, self.repository, body, labels, raw['state'], created)

    def issues(self, label, state):
        def read():
            _need((label, state) == (BASE_LABEL, 'all'), 'unsupported-inventory-query')
            self._binding()
            _need(bool(self._issuers), 'issuer-not-configured')
            labels, _ = self._all('/labels')
            _need(BASE_LABEL in _labels(labels), 'base-label-not-installed')
            first, _ = self._all('/issues', state='all', labels=BASE_LABEL, sort='created', direction='asc')
            second, _ = self._all('/issues', state='all', labels=BASE_LABEL, sort='created', direction='asc')
            a, b = self._inventory(first), self._inventory(second)
            _need(a == b, 'inventory-reread-diverges', ReadClass.CONFLICT)
            return a
        return self._run(read)

    def _inventory(self, items):
        projected = []
        discarded = []
        for raw in items:
            if 'pull_request' in raw:
                discarded.append((raw['id'], 'pull-request'))
                self._records.append(RecordReceipt('issues', raw['id'], None, None,
                                                   Provenance.UNKNOWN, False, 'pull-request'))
            else:
                projected.append(self._issue(raw))
        _need(len({x.number for x in projected}) == len(projected), 'repeated-issue-number', ReadClass.CONFLICT)
        self._projections.append(ProjectionReceipt('issues', tuple(x['id'] for x in items),
                                                   tuple(x['id'] for x in items if 'pull_request' not in x),
                                                   tuple(discarded)))
        return tuple(projected)

    def _comments(self, rows, number, key):
        result = []
        discarded = []
        previous = 0
        for raw in rows:
            _need(raw['id'] > previous, 'comments-order', ReadClass.CONFLICT)
            previous = raw['id']
            body = raw.get('body')
            _need(type(body) is str and raw.get('issue_url') == API + self._base + '/issues/' + str(number),
                  'comment-target-or-body', ReadClass.CONFLICT)
            if _NAMESPACE not in body:
                discarded.append((raw['id'], 'ordinary-comment'))
                user = raw.get('user')
                author_id = user.get('id') if type(user) is dict and type(user.get('id')) in (int, bool) else None
                self._records.append(RecordReceipt('comments', raw['id'], author_id, None, _app(raw),
                                                   False, 'ordinary-comment', hashlib.sha256(body.encode()).hexdigest()))
                continue
            self._author(raw, 'comments', raw['id'], body)
            _need(raw.get('created_at') == raw.get('updated_at'), 'machine-comment-edited', ReadClass.CONFLICT)
            value = _envelope(body, 'health-transition')
            _need(value['incident_key'] == key, 'history-incident-diverges', ReadClass.CONFLICT)
            result.append(HistoryEntry(raw['id'], body, _instant(raw.get('created_at'))))
        self._projections.append(ProjectionReceipt('comments', tuple(x['id'] for x in rows),
                                                   tuple(x.id for x in result), tuple(discarded)))
        return tuple(result)

    def _events(self, rows):
        result = []
        discarded = []
        previous = None
        for raw in rows:
            kind, at = raw.get('event'), _instant(raw.get('created_at'))
            _need(previous is None or at >= previous, 'events-order', ReadClass.CONFLICT)
            previous = at
            if kind in _IGNORED_EVENTS:
                discarded.append((raw['id'], 'non-state-event'))
                self._records.append(RecordReceipt('events', raw['id'], None, None, _app(raw), False, 'non-state-event'))
                continue
            _need(kind in ('labeled', 'unlabeled', 'closed', 'reopened'), 'unknown-event')
            label = None
            if kind in ('labeled', 'unlabeled'):
                _need(type(raw.get('label')) is dict and type(raw['label'].get('name')) is str
                      and raw['label']['name'] != '' and not credential_shape(raw['label']['name']), 'event-label')
                label = raw['label']['name']
            actor = None
            if raw.get('actor') is not None:
                login, ident, actor_type = _identity(raw['actor'])
                actor = Actor(login, ident, actor_type, _app(raw))
            result.append(TimelineEvent(raw['id'], kind, at, label, actor))
            self._records.append(RecordReceipt('events', raw['id'], None if actor is None else actor.id,
                                               None if actor is None else actor.type, _app(raw), True, kind))
        self._projections.append(ProjectionReceipt('events', tuple(x['id'] for x in rows),
                                                   tuple(x.id for x in result), tuple(discarded)))
        return tuple(result)

    def readback(self, number):
        def read():
            _need(_integer(number), 'invalid-issue-number')
            self._binding()
            url = API + self._base + '/issues/' + str(number)
            before_raw, _, _ = self._get(url)
            before = self._issue(before_raw, number)
            key = _envelope(before.body, 'health-incident')['incident_key']
            collections = []
            instants = [_instant(before_raw['updated_at'])]
            for _ in range(2):
                comments, _ = self._all('/issues/' + str(number) + '/comments')
                events, _ = self._all('/issues/' + str(number) + '/events')
                labels, _ = self._all('/issues/' + str(number) + '/labels')
                instants.extend(_instant(raw[field]) for raw in comments + events
                                for field in ('created_at', 'updated_at') if field in raw)
                collections.append((self._comments(comments, number, key), self._events(events), _labels(labels)))
            _need(collections[0] == collections[1], 'snapshot-reread-diverges', ReadClass.CONFLICT)
            after_raw, at, _ = self._get(url)
            after = self._issue(after_raw, number)
            _need(before == after and before_raw['id'] == after_raw['id']
                  and before_raw['updated_at'] == after_raw['updated_at'], 'issue-reread-diverges', ReadClass.CONFLICT)
            history, timeline, labels = collections[1]
            _need(labels == after.labels, 'label-reread-diverges', ReadClass.CONFLICT)
            _need(at >= max((after.created_at, _instant(after_raw['updated_at']), *instants,
                             *(receipt.date for receipt in self._receipts))),
                  'snapshot-date-before-evidence')
            _need(number not in self._observed_at or at >= self._observed_at[number], 'snapshot-date-regressed')
            old = self._prefixes.get(number, ())
            _need(history[:len(old)] == old, 'observed-history-prefix-changed', ReadClass.CONFLICT)
            self._prefixes[number], self._observed_at[number] = history, at
            return Snapshot(after, Read.of(history), Read.of(timeline), at)
        return self._run(read)

    def identity(self, login):
        def read():
            _need(type(login) is str and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9-]{0,38}', login)
                  and not credential_shape(login), 'invalid-login')
            raw, _, _ = self._get(API + '/users/' + quote(login, safe=''))
            name, ident, kind = _identity(raw)
            _need(name == login and kind == 'User', 'owner-not-verified')
            return Actor(name, ident, kind)
        return self._run(read)

    def reports(self, key):
        def read():
            _need(self._reports is not None, 'reports-source-unavailable', ReadClass.UNAVAILABLE)
            result = self._reports(key)
            _need(isinstance(result, (Read, Listing)), 'invalid-reports-source')
            return result
        return self._run(read)

    def deadline(self, occurrence):
        def read():
            _need(self._deadline is not None, 'deadline-source-unavailable', ReadClass.UNAVAILABLE)
            result = self._deadline(occurrence)
            _need(isinstance(result, Read), 'invalid-deadline-source')
            return result
        return self._run(read)

    def create_issue(self, body, labels):
        raise WritesDisabled('github-writes-disabled')

    def comment(self, number, body):
        raise WritesDisabled('github-writes-disabled')

    def add_label(self, number, label):
        raise WritesDisabled('github-writes-disabled')

    def remove_label(self, number, label):
        raise WritesDisabled('github-writes-disabled')

    def reopen(self, number):
        raise WritesDisabled('github-writes-disabled')

    def close(self, number):
        raise WritesDisabled('github-writes-disabled')
