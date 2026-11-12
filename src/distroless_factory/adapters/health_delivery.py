"""OS-3a, sem escrita real; formato v1 (emenda R-3/R-4 da KI-34).

process(Occurrence, EvidenceProvider, DeliveryClient) decide entrega, ACK,
ciclo, resolução e prazo. As seis operações do cliente são injetadas: este
módulo não implementa transporte, credencial, relógio, rede ou escalonamento.
O chamador serializa execuções por destino; não há trava distribuída aqui.

Marcador: ``<!-- factory-health:delivery:v1 incident_key=<64hex> event_id=<64hex> -->``
seguido de newline e JSON ASCII canônico (_dump). O corpo principal tem record
health-incident; comentários têm health-transition, kind, before, after e
evidence. A sequência e o estado anterior formam uma cadeia: registros antigos
nunca são editados. Só OCORRENCIA consome um event_id; transições de ciclo/ACK
não são uma segunda ocorrência. C-4 reconcilia um fechamento externo no mesmo
ciclo, inclusive quando a ocorrência já estava registrada (sem duplicá-la).

O provedor entrega Read/Listing/Page, snapshots completos, identidades e
evidências de relatório/prazo. Ele deve extrair comentários e eventos integrais,
na ordem fornecida, sem omitir registros. O módulo confere paginação, cadeia,
identidades e read-back; não autentica a origem dessas evidências. Premissas
reais de actor.type/id, apps, ordenação e retenção aguardam o OS-3b.

Occurrence carrega os metadados do relatório de origem, sem mudar Event ou
qualquer schema existente. ReportEvidence usa HealthReport e Confirmation
existentes; complete declara a integralidade da coleta. Resolução exige saúde
global integral: outra falha pode manter esta condição aberta. SM-02 não se
resolve por leitura. Fontes de escrita/janela/agendamento são apenas evidência
injetada nesta fatia. Prazo desconhecido nunca significa cumprimento.
"""
from dataclasses import dataclass
from datetime import date, datetime, timezone
from enum import StrEnum
import hashlib
import json
import re
from typing import Protocol

from distroless_factory.adapters.health_classification import (
    Confirmation, HealthReport, Listing, Read, ReadClass, Result, Written, listing_read, render,
)
from distroless_factory.adapters.health_contract import (
    Deadline, Event, Outcome, Severity, credential_shape, event_id,
)
from distroless_factory.adapters.json_records import _dump, _reject_constant, _unique_object, _validate_strings
from distroless_factory.lifecycle.model import Environment

BASE_LABEL = 'factory-alert'
ACK_LABEL = 'factory-alert-ack'
_HEX = re.compile(r'[0-9a-f]{64}')
_MARKER = re.compile(r'<!-- factory-health:delivery:v1 incident_key=([0-9a-f]{64}) event_id=([0-9a-f]{64}) -->')
_HEADER = {'record', 'schema_version', 'incident_key', 'event_id', 'environment', 'signal', 'subject',
           'repository', 'owner', 'owner_id', 'source'}
_TRANSITION = {'record', 'schema_version', 'incident_key', 'event_id', 'kind', 'at', 'before', 'after', 'evidence'}
_SOURCE = {'event_id', 'contract_sha256', 'started_at', 'finished_at', 'date',
           'owner', 'outcome', 'severity', 'deadline'}
_STATE = {'sequence', 'cycle', 'began_at', 'authority_at', 'authority_changed', 'owner', 'owner_id',
          'contract_sha256', 'last', 'resolution', 'ack'}
_PROOF = {'environment', 'contract_sha256', 'started_at', 'finished_at', 'complete', 'coherent',
          'catalog_read', 'result', 'written', 'confirmation_result', 'report_sha256'}
_ACK_PROOF = {'timeline_id', 'created_at', 'owner_id', 'contract_sha256', 'cycle'}
_TIME = frozenset({Deadline.IMMEDIATE, Deadline.REVIEW_CYCLE, Deadline.NO_TIME_THRESHOLD})
_NO_EVENT = frozenset({Deadline.EACH_READING, Deadline.NONE_BY_DATE, Deadline.INPUT_DEFINED})
_READING = frozenset({Deadline.BEFORE_NEXT_READING, Deadline.COHERENT_CONFIRMATION})


class DeliveryRefused(ValueError):
    """Argumento de entrada inválido; não produz carga nem efeito de entrega."""


class Delivery(StrEnum):
    CONFIRMED = 'CONFIRMED'
    NOT_PROVEN = 'NOT_PROVEN'
    CONFLICT = 'CONFLICT'


class Ack(StrEnum):
    ACKED = 'ACKED'
    NOT_ACKED = 'NOT_ACKED'
    NOT_PROVEN = 'NOT_PROVEN'


class Lifecycle(StrEnum):
    OPEN = 'OPEN'
    RESOLVED = 'RESOLVED'
    NEW_CYCLE = 'NEW_CYCLE'
    REOPENED_SAME_CYCLE = 'REOPENED_SAME_CYCLE'
    NOT_EVALUATED = 'NOT_EVALUATED'
    NOT_PROVEN = 'NOT_PROVEN'


class Resolution(StrEnum):
    PROVEN = 'PROVEN'
    NOT_PROVEN = 'NOT_PROVEN'


class DeadlineClass(StrEnum):
    READING = 'EVENT_READING'
    EXTERNAL = 'EVENT_SOURCE_NOT_DEFINED'
    TIME = 'TIME_THRESHOLD'
    NO_EVENT = 'NO_EVENT'


class Verdict(StrEnum):
    OVERDUE = 'VENCIDO_PROVADO'
    MET = 'CUMPRIDO_PROVADO'
    UNKNOWN = 'NAO_PROVADO_VENCIDO'


@dataclass(frozen=True)
class Occurrence:
    event: Event
    contract_sha256: str
    started_at: datetime
    finished_at: datetime


@dataclass(frozen=True)
class Actor:
    login: str
    id: int
    type: str = 'User'
    performed_via_github_app: object = None


@dataclass(frozen=True)
class Issue:
    number: int
    repository: str
    body: str
    labels: tuple[str, ...]
    state: str
    created_at: datetime

    @property
    def identity(self):
        return self.number


@dataclass(frozen=True)
class HistoryEntry:
    id: int
    body: str
    created_at: datetime

    @property
    def identity(self):
        return self.id


@dataclass(frozen=True)
class TimelineEvent:
    id: int
    kind: str
    created_at: datetime
    label: str | None = None
    actor: Actor | None = None

    @property
    def identity(self):
        return self.id


@dataclass(frozen=True)
class Snapshot:
    issue: Issue
    history: Listing | Read
    timeline: Listing | Read
    read_at: datetime


@dataclass(frozen=True)
class ReportEvidence:
    report: HealthReport
    confirmation: Confirmation
    complete: bool

    @property
    def identity(self):
        return self.confirmation.report_sha256


@dataclass(frozen=True)
class DeadlineEvidence:
    deadline: Deadline
    environment: Environment | None
    contract_sha256: str
    at: datetime
    complete: bool
    confirmed: bool
    reading: ReportEvidence | None = None


@dataclass(frozen=True)
class AckDecision:
    state: Ack
    reason: str
    labeled_at: datetime | None = None
    proof: dict | None = None


@dataclass(frozen=True)
class DeadlineDecision:
    deadline: Deadline
    category: DeadlineClass
    verdict: Verdict
    acompanhamento_humano: bool


@dataclass(frozen=True)
class Decision:
    event: Event
    incident_key: str
    issue_number: int | None
    delivery: Delivery
    ack: AckDecision
    lifecycle: Lifecycle
    resolution: Resolution
    deadline: DeadlineDecision
    cycle: int | None
    reason: str
    effects: tuple[str, ...] = ()


class EvidenceProvider(Protocol):
    repository: str

    def issues(self, label: str, state: str) -> Listing | Read: ...
    def readback(self, number: int) -> Read: ...
    def identity(self, login: str) -> Read: ...
    def reports(self, key: str) -> Listing | Read: ...
    def deadline(self, occurrence: Occurrence) -> Read: ...


class DeliveryClient(Protocol):
    repository: str

    def create_issue(self, body: str, labels: tuple[str, ...]) -> int: ...
    def comment(self, number: int, body: str) -> None: ...
    def add_label(self, number: int, label: str) -> None: ...
    def remove_label(self, number: int, label: str) -> None: ...
    def reopen(self, number: int) -> None: ...
    def close(self, number: int) -> None: ...


class _Stop(Exception):
    def __init__(self, reason, conflict=False):
        self.reason, self.conflict = reason, conflict


def _require(condition, reason, conflict=True):
    if not condition:
        raise _Stop(reason, conflict)


def _integer(value):
    return type(value) is int and value > 0


def _moment(value):
    return isinstance(value, datetime) and value.utcoffset() is not None


def _instant(value):
    _require(_moment(value), 'invalid-instant')
    return value.astimezone(timezone.utc).isoformat(timespec='microseconds').replace('+00:00', 'Z')


def _time(value):
    _require(type(value) is str, 'invalid-instant')
    parsed = datetime.fromisoformat(value)
    _require(_instant(parsed) == value, 'noncanonical-instant')
    return parsed


def _hash(value):
    return type(value) is str and _HEX.fullmatch(value) is not None


def _safe(value):
    _validate_strings(value)
    if isinstance(value, str):
        _require(not credential_shape(value), 'unsafe-payload')
    elif isinstance(value, dict):
        for key, item in value.items():
            _safe(key)
            _safe(item)
    elif isinstance(value, (list, tuple)):
        for item in value:
            _safe(item)


def _clone(value):
    return json.loads(_dump(value))


def incident_key(event: Event) -> str:
    """Hash canônico da condição, sem data; event_id permanece intacto."""
    if not isinstance(event, Event):
        raise DeliveryRefused('expected Event')
    try:
        event_id(event.signal, event.subject, event.date, event.environment)
        return hashlib.sha256(_dump({'environment': None if event.environment is None else event.environment.value,
                                     'signal': event.signal, 'subject': event.subject})).hexdigest()
    except (ValueError, TypeError) as error:
        raise DeliveryRefused('invalid event identity') from error


def _source(occurrence):
    return {'event_id': occurrence.event.event_id, 'contract_sha256': occurrence.contract_sha256,
            'started_at': _instant(occurrence.started_at), 'finished_at': _instant(occurrence.finished_at),
            'date': None if occurrence.event.date is None else occurrence.event.date.isoformat(),
            'owner': occurrence.event.owner, 'outcome': occurrence.event.outcome.value,
            'severity': occurrence.event.severity.value, 'deadline': occurrence.event.deadline.value}


def _source_valid(value, header):
    _require(type(value) is dict and value.keys() == _SOURCE, 'invalid-source')
    _require(_hash(value['contract_sha256']) and _hash(value['event_id']), 'invalid-source-hash')
    _require(type(value['owner']) is str and Outcome(value['outcome']) in (Outcome.FAILURE, Outcome.INCONCLUSIVE)
             and Severity(value['severity']) not in (Severity.INFORMATIONAL, Severity.PENDING), 'invalid-source-event')
    Deadline(value['deadline'])
    _require(_time(value['started_at']) <= _time(value['finished_at']), 'invalid-source-order')
    day = None if value['date'] is None else date.fromisoformat(value['date'])
    env = None if header['environment'] is None else Environment(header['environment'])
    _require(event_id(header['signal'], header['subject'], day, env) == value['event_id'], 'source-identity-differs')


def _pack(payload):
    _safe(payload)
    return ('<!-- factory-health:delivery:v1 incident_key=' + payload['incident_key']
            + ' event_id=' + payload['event_id'] + ' -->\n' + _dump(payload).decode('ascii'))


def _unpack(body, fields):
    _require(type(body) is str and '\n' in body, 'marker-missing')
    marker, raw = body.split('\n', 1)
    match = _MARKER.fullmatch(marker)
    _require(match is not None, 'marker-invalid')
    value = json.loads(raw, object_pairs_hook=_unique_object, parse_constant=_reject_constant)
    _require(type(value) is dict and value.keys() == fields, 'marker-fields')
    _require(type(value['schema_version']) is int and value['schema_version'] == 1, 'marker-version')
    _require((value['incident_key'], value['event_id']) == match.groups(), 'marker-identity')
    _require(_pack(value) == body, 'noncanonical-marker')
    return value


def _header(issue):
    _require(isinstance(issue, Issue) and _integer(issue.number), 'invalid-issue')
    _require(type(issue.labels) is tuple and len(set(issue.labels)) == len(issue.labels), 'invalid-labels')
    _require(issue.state in ('open', 'closed') and _moment(issue.created_at), 'invalid-issue-state')
    value = _unpack(issue.body, _HEADER)
    _require(value['record'] == 'health-incident' and value['repository'] == issue.repository, 'incident-target')
    env = None if value['environment'] is None else Environment(value['environment'])
    expected = hashlib.sha256(_dump({'environment': None if env is None else env.value,
                                     'signal': value['signal'], 'subject': value['subject']})).hexdigest()
    _require(value['incident_key'] == expected, 'incident-key-differs')
    _require(type(value['owner']) is str and _integer(value['owner_id']), 'incident-authority')
    _source_valid(value['source'], value)
    _require(value['event_id'] == value['source']['event_id'], 'incident-event-differs')
    return value


def _initial(header, issue):
    return {'sequence': 0, 'cycle': 1, 'began_at': _instant(issue.created_at),
            'authority_at': _instant(issue.created_at), 'authority_changed': False,
            'owner': header['owner'], 'owner_id': header['owner_id'],
            'contract_sha256': header['source']['contract_sha256'], 'last': None, 'resolution': None, 'ack': None}


def _proof(reading):
    if not isinstance(reading, ReportEvidence) or not isinstance(reading.report, HealthReport):
        return None
    report, confirmation = reading.report, reading.confirmation
    if not isinstance(confirmation, Confirmation):
        return None
    digest = hashlib.sha256(render(report)).hexdigest()
    if confirmation.report_sha256 != digest:
        return None
    if confirmation.written is Written.CONFIRMED and confirmation.result is not report.result:
        return None
    return {'environment': report.environment.value, 'contract_sha256': report.contract_sha256,
            'started_at': _instant(report.started_at), 'finished_at': _instant(report.finished_at),
            'complete': reading.complete, 'coherent': report.coherent, 'catalog_read': report.catalog_read,
            'result': report.result.value, 'written': confirmation.written.value,
            'confirmation_result': confirmation.result.value, 'report_sha256': digest}


def _resolves(proof, source, header):
    return (type(proof) is dict and proof.keys() == _PROOF and source is not None
            and header['signal'] != 'SM-02' and header['environment'] is not None
            and proof['environment'] == header['environment']
            and proof['contract_sha256'] == source['contract_sha256']
            and _time(proof['started_at']) > _time(source['finished_at'])
            and _time(proof['finished_at']) >= _time(proof['started_at'])
            and proof['complete'] is True and proof['coherent'] is True and proof['catalog_read'] is True
            and proof['result'] == Result.HEALTHY.value and proof['written'] == Written.CONFIRMED.value
            and proof['confirmation_result'] == Result.HEALTHY.value and _hash(proof['report_sha256']))


def _transition(kind, before, evidence, at, ident, header):
    _require(type(before) is dict and before.keys() == _STATE, 'invalid-before-state')
    after = _clone(before)
    after['sequence'] += 1
    _require(_time(at) >= _time(before['began_at']), 'transition-before-cycle')
    if kind == 'OCORRENCIA':
        _source_valid(evidence, header)
        _require(evidence['event_id'] == ident and before['resolution'] is None, 'occurrence-cycle')
        _require(evidence['owner'] == before['owner'] and evidence['contract_sha256'] == before['contract_sha256'],
                 'occurrence-authority-differs')
        if before['last'] is None or _time(evidence['finished_at']) > _time(before['last']['finished_at']):
            after['last'] = evidence
    elif kind == 'RESOLVIDO':
        _require(before['resolution'] is None and _resolves(evidence, before['last'], header), 'resolution-not-proven')
        after['resolution'] = evidence
    elif kind == 'NOVO_CICLO':
        _source_valid(evidence, header)
        _require(before['resolution'] is not None
                 and _time(evidence['started_at']) > _time(before['resolution']['finished_at']), 'recurrence-order')
        after.update(cycle=before['cycle'] + 1, began_at=at, authority_at=at, authority_changed=False,
                     contract_sha256=evidence['contract_sha256'], last=None, resolution=None, ack=None)
    elif kind == 'RESPONSAVEL_ALTERADO':
        _require(type(evidence) is dict and evidence.keys() == {'owner', 'owner_id', 'contract_sha256'}, 'authority-fields')
        _require(type(evidence['owner']) is str and _integer(evidence['owner_id']) and _hash(evidence['contract_sha256']),
                 'authority-invalid')
        _require(any(before[key] != value for key, value in evidence.items()), 'authority-unchanged')
        after.update(evidence)
        after.update(authority_at=at, authority_changed=True, ack=None)
    elif kind == 'ACK_PROVADO':
        _require(type(evidence) is dict and evidence.keys() == _ACK_PROOF, 'ack-fields')
        _require(_integer(evidence['timeline_id']) and evidence['cycle'] == before['cycle']
                 and evidence['owner_id'] == before['owner_id'] and type(evidence['owner_id']) is int
                 and evidence['contract_sha256'] == before['contract_sha256']
                 and _time(evidence['created_at']) >= _time(before['began_at'])
                 and (not before['authority_changed']
                      or _time(evidence['created_at']) > _time(before['authority_at'])), 'ack-binding')
        after['ack'] = evidence
    elif kind == 'ACK_REMOVIDO':
        _require(before['resolution'] is not None and evidence == {'present_before': True, 'present_after': False},
                 'ack-removal-without-resolution')
        after['ack'] = None
    elif kind in ('REABERTO', 'REABERTO_SEM_PROVA'):
        _require(evidence == {'state_before': 'closed', 'state_after': 'open'}, 'reopen-evidence')
        _require((before['resolution'] is not None) == (kind == 'REABERTO'), 'reopen-resolution')
    else:
        raise _Stop('unknown-transition', True)
    return after


def _call(method, *args):
    try:
        return method(*args)
    except Exception:
        return Read.indeterminate()


def _listed(value, reason):
    try:
        result = listing_read(value)
        _require(result.status is ReadClass.CONCLUDED and type(result.value) is tuple, reason, False)
        return result.value
    except (ValueError, TypeError, AttributeError):
        raise _Stop(reason, False) from None


def _read(value, kind, reason):
    _require(isinstance(value, Read) and value.status is ReadClass.CONCLUDED and isinstance(value.value, kind), reason, False)
    return value.value


class _Journal:
    def __init__(self, snapshot):
        self.header = _header(snapshot.issue)
        self.entries = _listed(snapshot.history, 'history-incomplete')
        self.timeline = _listed(snapshot.timeline, 'timeline-incomplete')
        self.state = _initial(self.header, snapshot.issue)
        self.seen = set()
        self.acked_cycles = set()
        previous_time = snapshot.issue.created_at
        for entry in self.entries:
            _require(isinstance(entry, HistoryEntry) and _integer(entry.id) and _moment(entry.created_at), 'history-entry')
            _require(previous_time <= entry.created_at <= snapshot.read_at, 'history-order')
            previous_time = entry.created_at
            record = _unpack(entry.body, _TRANSITION)
            _require(record['record'] == 'health-transition' and record['incident_key'] == self.header['incident_key'],
                     'history-incident-differs')
            _require(record['before'] == self.state and _time(record['at']) <= entry.created_at, 'history-contradictory')
            if record['kind'] == 'OCORRENCIA':
                _require(record['event_id'] not in self.seen, 'occurrence-repeated')
                self.seen.add(record['event_id'])
            if record['kind'] == 'ACK_PROVADO':
                self.acked_cycles.add(self.state['cycle'])
            expected = _transition(record['kind'], self.state, record['evidence'], record['at'], record['event_id'], self.header)
            _require(record['after'] == expected, 'history-after-differs')
            self.state = expected
        self._timeline(snapshot)

    def _timeline(self, snapshot):
        state, present, previous_time = 'open', False, snapshot.issue.created_at
        ack_events = []
        for entry in self.timeline:
            _require(isinstance(entry, TimelineEvent) and _integer(entry.id) and _moment(entry.created_at), 'timeline-entry')
            _require(previous_time <= entry.created_at <= snapshot.read_at, 'timeline-order')
            previous_time = entry.created_at
            _require(entry.kind in ('labeled', 'unlabeled', 'reopened', 'closed'), 'timeline-kind')
            if entry.kind in ('closed', 'reopened'):
                wanted = 'closed' if entry.kind == 'closed' else 'open'
                _require(wanted != state, 'timeline-state-contradictory')
                state = wanted
            else:
                _require(type(entry.label) is str and entry.label != '', 'timeline-label')
                if entry.label == ACK_LABEL:
                    if ack_events:
                        _require(entry.created_at > ack_events[-1].created_at, 'ack-order-ambiguous')
                    wanted = entry.kind == 'labeled'
                    _require(wanted != present, 'ack-events-contradictory')
                    present = wanted
                    ack_events.append(entry)
        _require(state == snapshot.issue.state, 'issue-state-diverges')
        self.ack_consistent = present == (ACK_LABEL in snapshot.issue.labels)
        self.ack_events = ack_events


def _identity(value, owner):
    if not isinstance(value, Actor):
        return False
    return (value.login == owner and _integer(value.id) and value.type == 'User'
            and value.performed_via_github_app is None)


def _ack(snapshot, journal, owner):
    if not journal.ack_consistent:
        return AckDecision(Ack.NOT_PROVEN, 'label-readback-diverges')
    if ACK_LABEL not in snapshot.issue.labels:
        return AckDecision(Ack.NOT_ACKED, 'label-absent-or-revoked')
    if not journal.ack_events or journal.ack_events[-1].kind != 'labeled':
        return AckDecision(Ack.NOT_PROVEN, 'labeled-missing')
    event, state = journal.ack_events[-1], journal.state
    if event.created_at < _time(state['began_at']):
        return AckDecision(Ack.NOT_ACKED, 'previous-cycle')
    actor = event.actor
    if not (isinstance(actor, Actor) and _integer(actor.id) and actor.id == owner.id
            and actor.type == 'User' and actor.performed_via_github_app is None):
        return AckDecision(Ack.NOT_PROVEN, 'actor-not-authorized')
    if (state['owner_id'] != owner.id or state['owner'] != owner.login
            or (state['authority_changed'] and event.created_at <= _time(state['authority_at']))):
        return AckDecision(Ack.NOT_PROVEN, 'authority-changed')
    proof = {'timeline_id': event.id, 'created_at': _instant(event.created_at), 'owner_id': owner.id,
             'contract_sha256': state['contract_sha256'], 'cycle': state['cycle']}
    return AckDecision(Ack.ACKED, 'authorized-labeled', event.created_at, proof)


def _category(deadline):
    if deadline in _TIME:
        return DeadlineClass.TIME
    if deadline in _NO_EVENT:
        return DeadlineClass.NO_EVENT
    return DeadlineClass.READING if deadline in _READING else DeadlineClass.EXTERNAL


def _deadline(occurrence, provider, ack, snapshot, resolved):
    deadline = occurrence.event.deadline
    category = _category(deadline)
    human = not resolved or category is DeadlineClass.TIME
    verdict = Verdict.UNKNOWN
    if category in (DeadlineClass.TIME, DeadlineClass.NO_EVENT):
        return DeadlineDecision(deadline, category, verdict, human)
    read = _call(provider.deadline, occurrence)
    if not (isinstance(read, Read) and read.status is ReadClass.CONCLUDED and isinstance(read.value, DeadlineEvidence)):
        return DeadlineDecision(deadline, category, verdict, human)
    evidence = read.value
    valid = (evidence.deadline is deadline and evidence.environment is occurrence.event.environment
             and evidence.contract_sha256 == occurrence.contract_sha256 and evidence.complete is True
             and evidence.confirmed is True and _moment(evidence.at) and evidence.at > occurrence.finished_at)
    if valid and deadline in _READING:
        proof = _proof(evidence.reading)
        valid = (proof is not None and proof['complete'] is True and proof['written'] == Written.CONFIRMED.value
                 and proof['environment'] == (None if evidence.environment is None else evidence.environment.value)
                 and proof['contract_sha256'] == occurrence.contract_sha256
                 and _time(proof['started_at']) == evidence.at
                 and (deadline is not Deadline.COHERENT_CONFIRMATION or proof['coherent'] is True))
    if valid:
        if ack.state is Ack.NOT_ACKED and snapshot.read_at > evidence.at:
            verdict = Verdict.OVERDUE
        elif ack.state is Ack.ACKED and ack.labeled_at < evidence.at:
            verdict = Verdict.MET
    return DeadlineDecision(deadline, category, verdict, human)


def _resolution(provider, key, source, header):
    try:
        readings = _listed(_call(provider.reports, key), 'reports-incomplete')
    except _Stop:
        return None, False
    candidates = []
    for reading in readings:
        try:
            proof = _proof(reading)
            if _resolves(proof, source, header):
                candidates.append(proof)
        except (ValueError, TypeError, AttributeError, _Stop):
            continue
    if not candidates:
        return None, True
    return min(candidates, key=lambda item: (item['started_at'], item['finished_at'], item['report_sha256'])), True


class _Session:
    def __init__(self, occurrence, provider, client, key, owner):
        self.occurrence, self.provider, self.client = occurrence, provider, client
        self.key, self.owner, self.effects = key, owner, []
        self.snapshot = self.journal = None
        self.number = None

    def open(self):
        occurrence, provider, key, owner = self.occurrence, self.provider, self.key, self.owner
        issues = _listed(_call(provider.issues, BASE_LABEL, 'all'), 'issue-search-incomplete')
        matches = []
        for issue in issues:
            header = _header(issue)
            _require(issue.repository == provider.repository and BASE_LABEL in issue.labels, 'issue-search-target')
            if header['incident_key'] == key:
                matches.append(issue)
        _require(len(matches) <= 1, 'duplicate-incident')
        if matches:
            self.number = matches[0].number
            self.refresh()
            _require(self.snapshot.issue.body == matches[0].body, 'search-readback-differs')
        else:
            event = occurrence.event
            header = {'record': 'health-incident', 'schema_version': 1, 'incident_key': key,
                      'event_id': event.event_id, 'environment': None if event.environment is None else event.environment.value,
                      'signal': event.signal, 'subject': event.subject, 'repository': provider.repository,
                      'owner': owner.login, 'owner_id': owner.id, 'source': _source(occurrence)}
            body = _pack(header)
            self.number = self.write('create_issue', body, (BASE_LABEL,))
            _require(_integer(self.number), 'creation-not-confirmed', False)
            self.refresh()
            _require(self.snapshot.issue.body == body, 'creation-readback-differs', False)

    def write(self, operation, *args):
        self.effects.append(operation)
        try:
            return getattr(self.client, operation)(*args)
        except Exception:
            raise _Stop('write-not-confirmed', False) from None

    def refresh(self):
        snapshot = _read(_call(self.provider.readback, self.number), Snapshot, 'readback-not-concluded')
        _require(_moment(snapshot.read_at) and snapshot.read_at >= snapshot.issue.created_at, 'readback-instant')
        _require(snapshot.issue.number == self.number and snapshot.issue.repository == self.provider.repository,
                 'readback-target-differs')
        _require(BASE_LABEL in snapshot.issue.labels, 'base-label-not-confirmed', False)
        journal = _Journal(snapshot)
        _require(journal.header['incident_key'] == self.key, 'readback-incident-differs')
        if self.snapshot is not None:
            old = self.journal.entries
            _require(snapshot.issue.body == self.snapshot.issue.body
                     and snapshot.issue.created_at == self.snapshot.issue.created_at, 'incident-edited')
            _require(journal.entries[:len(old)] == old, 'previous-history-edited')
            _require(snapshot.read_at >= self.snapshot.read_at, 'readback-went-backward')
        self.snapshot, self.journal = snapshot, journal

    def append(self, kind, evidence):
        before = _clone(self.journal.state)
        at = _instant(self.snapshot.read_at)
        ident = self.occurrence.event.event_id
        after = _transition(kind, before, evidence, at, ident, self.journal.header)
        record = {'record': 'health-transition', 'schema_version': 1, 'incident_key': self.key,
                  'event_id': ident, 'kind': kind, 'at': at, 'before': before, 'after': after, 'evidence': evidence}
        body = _pack(record)
        self.write('comment', self.number, body)
        self.refresh()
        _require(sum(entry.body == body for entry in self.journal.entries) == 1, 'history-readback-missing', False)

    def change_state(self, operation, expected):
        self.write(operation, self.number)
        self.refresh()
        _require(self.snapshot.issue.state == expected, 'issue-state-not-confirmed', False)

    def remove_ack(self):
        if ACK_LABEL in self.snapshot.issue.labels:
            self.write('remove_label', self.number, ACK_LABEL)
            self.refresh()
            _require(ACK_LABEL not in self.snapshot.issue.labels, 'ack-removal-not-confirmed', False)
            self.append('ACK_REMOVIDO', {'present_before': True, 'present_after': False})


def _validate(occurrence):
    if not isinstance(occurrence, Occurrence):
        raise DeliveryRefused('expected Occurrence')
    event = occurrence.event
    key = incident_key(event)
    try:
        _require(event.event_id == event_id(event.signal, event.subject, event.date, event.environment), 'event-id-differs')
        _require(event.outcome in (Outcome.FAILURE, Outcome.INCONCLUSIVE) and isinstance(event.outcome, Outcome), 'not-an-alert')
        _require(isinstance(event.severity, Severity) and isinstance(event.deadline, Deadline), 'invalid-event')
        _require(event.severity not in (Severity.INFORMATIONAL, Severity.PENDING), 'not-alerting-severity')
        _require(_hash(occurrence.contract_sha256) and _moment(occurrence.started_at) and _moment(occurrence.finished_at)
                 and occurrence.started_at <= occurrence.finished_at, 'invalid-source')
        _safe({'signal': event.signal, 'subject': event.subject, 'owner': event.owner})
        if event.destination is not None:
            _safe(event.destination.repository)
    except (_Stop, ValueError, TypeError, AttributeError) as error:
        raise DeliveryRefused('invalid or unsafe occurrence') from error
    return key


def _unknown(occurrence, key, reason, conflict=False, number=None, effects=()):
    number = number if _integer(number) else None
    return Decision(occurrence.event, key, number, Delivery.CONFLICT if conflict else Delivery.NOT_PROVEN,
                    AckDecision(Ack.NOT_PROVEN, reason), Lifecycle.NOT_PROVEN, Resolution.NOT_PROVEN,
                    DeadlineDecision(occurrence.event.deadline, _category(occurrence.event.deadline), Verdict.UNKNOWN, True),
                    None, reason, tuple(effects))


def process(occurrence: Occurrence, provider: EvidenceProvider, client: DeliveryClient) -> Decision:
    """Uma condição, seis operações simuláveis; intenção nunca confirma a entrega.

    Dados inválidos levantam DeliveryRefused. Evidências ausentes/inconclusivas
    devolvem eixos não provados; conflitos impedem adoção arbitrária. Interrupção
    após efeito parcial permanece não provada e requer nova evidência completa.
    """
    key = _validate(occurrence)
    session = None
    try:
        event = occurrence.event
        _require(event.owner is not None and event.destination is not None
                 and event.destination.kind == 'github-issue', 'destination-or-owner-unavailable', False)
        _require(provider.repository == event.destination.repository == client.repository, 'destination-differs')
        owner_read = _call(provider.identity, event.owner)
        owner = _read(owner_read, Actor, 'owner-not-verified')
        _require(_identity(owner, event.owner), 'owner-not-verified', False)
        session = _Session(occurrence, provider, client, key, owner)
        session.open()
        state = session.journal.state
        source = _source(occurrence)
        seen = event.event_id in session.journal.seen
        lifecycle = Lifecycle.OPEN
        same_cycle_reopened = False
        had_ack = state['cycle'] in session.journal.acked_cycles
        if state['resolution'] is not None and not seen:
            if occurrence.started_at <= _time(state['resolution']['finished_at']):
                return Decision(event, key, session.number, Delivery.NOT_PROVEN,
                                AckDecision(Ack.NOT_PROVEN, 'recurrence-order-not-proven'), Lifecycle.NOT_EVALUATED,
                                Resolution.NOT_PROVEN,
                                DeadlineDecision(event.deadline, _category(event.deadline), Verdict.UNKNOWN, True),
                                state['cycle'], 'recurrence-order-not-proven', tuple(session.effects))
        if (state['owner'], state['owner_id'], state['contract_sha256']) != (owner.login, owner.id, occurrence.contract_sha256):
            session.append('RESPONSAVEL_ALTERADO', {'owner': owner.login, 'owner_id': owner.id,
                                                   'contract_sha256': occurrence.contract_sha256})
        state = session.journal.state
        if state['resolution'] is not None and not seen:
            if session.snapshot.issue.state == 'closed':
                session.change_state('reopen', 'open')
                session.append('REABERTO', {'state_before': 'closed', 'state_after': 'open'})
            session.remove_ack()
            session.append('NOVO_CICLO', source)
            lifecycle = Lifecycle.NEW_CYCLE
        state = session.journal.state
        latest = state['last']
        if not seen and (latest is None or occurrence.finished_at > _time(latest['finished_at'])):
            latest = source
        proof, reports_complete = _resolution(provider, key, latest, session.journal.header)
        if session.snapshot.issue.state == 'closed' and state['resolution'] is None and proof is None:
            _require(reports_complete, 'resolution-search-incomplete', False)
            session.change_state('reopen', 'open')
            session.append('REABERTO_SEM_PROVA', {'state_before': 'closed', 'state_after': 'open'})
            same_cycle_reopened = True
            lifecycle = Lifecycle.REOPENED_SAME_CYCLE
        if not seen:
            session.append('OCORRENCIA', source)
        if proof is not None and session.journal.state['resolution'] is None:
            session.append('RESOLVIDO', proof)
        resolved = session.journal.state['resolution'] is not None
        if resolved:
            _require(_resolves(session.journal.state['resolution'], session.journal.state['last'], session.journal.header),
                     'registered-resolution-invalid')
            if session.snapshot.issue.state == 'open':
                session.change_state('close', 'closed')
            lifecycle = Lifecycle.RESOLVED
        ack = _ack(session.snapshot, session.journal, owner)
        if same_cycle_reopened and had_ack and ack.state is not Ack.ACKED:
            ack = AckDecision(Ack.NOT_PROVEN, 'same-cycle-ack-not-proven')
        if ack.state is Ack.ACKED and session.journal.state['ack'] != ack.proof:
            session.append('ACK_PROVADO', ack.proof)
            ack = _ack(session.snapshot, session.journal, owner)
        _require(event.event_id in session.journal.seen and BASE_LABEL in session.snapshot.issue.labels,
                 'delivery-not-confirmed', False)
        deadline = _deadline(occurrence, provider, ack, session.snapshot, resolved)
        return Decision(event, key, session.number, Delivery.CONFIRMED, ack, lifecycle,
                        Resolution.PROVEN if resolved else Resolution.NOT_PROVEN, deadline,
                        session.journal.state['cycle'], 'readback-confirmed', tuple(session.effects))
    except _Stop as error:
        return _unknown(occurrence, key, error.reason, error.conflict,
                        None if session is None else session.number, () if session is None else session.effects)
    except (ValueError, TypeError, AttributeError, KeyError, OverflowError):
        return _unknown(occurrence, key, 'evidence-malformed', True,
                        None if session is None else session.number, () if session is None else session.effects)


def process_many(occurrences, provider: EvidenceProvider, client: DeliveryClient) -> tuple[Decision, ...]:
    """Deduplica event_id no lote antes de qualquer efeito; sem estado global."""
    values = tuple(occurrences)
    keys, events = [_validate(item) for item in values], {}
    for occurrence, key in zip(values, keys):
        ident = occurrence.event.event_id
        if ident in events and (events[ident][0] != key or events[ident][1].event != occurrence.event):
            return tuple(_unknown(item, item_key, 'batch-event-conflict', True) for item, item_key in zip(values, keys))
        events[ident] = key, occurrence
    completed = {}
    results = []
    for occurrence in values:
        ident = occurrence.event.event_id
        if ident not in completed:
            completed[ident] = process(occurrence, provider, client)
        results.append(completed[ident])
    return tuple(results)
