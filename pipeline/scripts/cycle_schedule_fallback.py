"""Offline model of the second schedule opportunity (P6, #179). No I/O."""
from dataclasses import asdict, dataclass, replace
from datetime import UTC, datetime
from hashlib import sha256
import json
import re
from threading import Lock

from pipeline.scripts import cycle_schedule as schedule


FALLBACK_CRON, = schedule.SECOND_OPPORTUNITY
REF = f'refs/heads/{schedule.adapter.ADMITTED_REF}'
OBSERVATION_WINDOW = schedule.LATE_START_SECONDS - schedule.SECOND_OPPORTUNITY[FALLBACK_CRON]
MAX_READS = schedule.SCHEDULE_AUTHORIZED['max_requests']
MAX_SECONDS = schedule.DEFAULT_DEADLINE_SECONDS
MAX_UTC = 253402300799
HASH = re.compile(r'[a-f0-9]{64}')
NATIVE_STATES = ('ABSENT', 'REFUSED_BEFORE_ADMISSION', 'PENDING', 'ADMITTED', 'FAILED', 'NOTHING_TO_DO', 'UNKNOWN')
NATIVE_CONSUMED = ('ADMITTED', 'FAILED', 'NOTHING_TO_DO')
WRITER_STATES = ('FREE', 'BUSY', 'HOLD', 'EFFECT_UNKNOWN', 'UNKNOWN')
BUDGET_STATES = ('WITHIN', 'EXHAUSTED', 'UNKNOWN')
TERMINAL_STATES = ('ADMITTED', 'DUPLICATE', 'REFUSED_BEFORE_EFFECT', 'FAILED', 'NOTHING_TO_DO')
OBSERVATION_STATES = ('COMPLETE', 'UNAVAILABLE', 'AMBIGUOUS')
EMITTER_STATES = ('UNKNOWN', 'NO_HEARTBEAT', 'NO_EMISSION', 'EMITTED')


@dataclass(frozen=True)
class Delivery:
    repository: str
    workflow: str
    ref: str
    sha: str
    nominal_at: int
    arrived_at: int
    resource_sha256: str
    correlation_sha256: str


@dataclass(frozen=True)
class Observation:
    """One normalized reading of this slot, with aggregate counters including its reread."""
    slot: int
    at: int
    sha: str
    evidence_sha256: str
    native: str
    writer: str
    budget: str
    reads: int
    seconds: int
    rereads: int = 0
    state: str = 'COMPLETE'
    emitter: str = 'UNKNOWN'


@dataclass(frozen=True)
class Intent:
    delivery: Delivery
    slot: int
    recorded_at: int
    expires_at: int
    observation_sha256: str

    @property
    def sha256(self):
        data = json.dumps(asdict(self), sort_keys=True, separators=(',', ':')).encode('utf-8')
        return sha256(data).hexdigest()


@dataclass(frozen=True)
class ReadBack:
    """Definitive receiver result, authenticated upstream and bound to the intent."""
    intent_sha256: str
    sha: str
    at: int
    evidence_sha256: str
    state: str
    run: int
    attempt: int


def _utc(value):
    return type(value) is int and 0 < value <= MAX_UTC


def _digest(value, pattern=HASH):
    return type(value) is str and pattern.fullmatch(value) is not None


def _whole(value, lower, upper):
    return type(value) is int and lower <= value <= upper


def _state(value, states):
    return type(value) is str and value in states


def _stamp(value):
    return datetime.fromtimestamp(value, UTC).isoformat().replace('+00:00', 'Z')


def slot_of(nominal_at):
    """Use the native logical slot for the nominal second opportunity, never arrival time."""
    if not _utc(nominal_at) or schedule.previous_slot(FALLBACK_CRON, nominal_at) != nominal_at:
        raise ValueError('not a nominal second opportunity')
    return schedule.logical_slot(FALLBACK_CRON, nominal_at)


def _delivery_matches(delivery, nominal_at, now):
    return (type(delivery) is Delivery
            and all(type(value) is str for value in (delivery.repository, delivery.workflow, delivery.ref))
            and (delivery.repository, delivery.workflow, delivery.ref, delivery.nominal_at)
            == (schedule.REPOSITORY, schedule.WORKFLOW_PATH, REF, nominal_at)
            and _utc(delivery.nominal_at) and _utc(delivery.arrived_at)
            and nominal_at <= delivery.arrived_at <= now
            and _digest(delivery.sha, schedule.SHA)
            and _digest(delivery.resource_sha256) and _digest(delivery.correlation_sha256))


def _observation_matches(snapshot, slot, now):
    return (type(snapshot) is Observation and type(snapshot.slot) is int and snapshot.slot == slot
            and _utc(snapshot.at) and slot <= snapshot.at <= now and _digest(snapshot.sha, schedule.SHA)
            and _digest(snapshot.evidence_sha256) and _state(snapshot.native, NATIVE_STATES)
            and _state(snapshot.writer, WRITER_STATES) and _state(snapshot.budget, BUDGET_STATES)
            and _state(snapshot.state, OBSERVATION_STATES) and _state(snapshot.emitter, EMITTER_STATES)
            and all(type(count) is int and count >= 0 for count in (snapshot.reads, snapshot.rereads, snapshot.seconds)))


def _observation_code(snapshot, now):
    if not _whole(snapshot.reads, 1, MAX_READS) or not _whole(snapshot.rereads, 0, min(1, snapshot.reads - 1)):
        return 'READ_BUDGET'
    if snapshot.seconds + now - snapshot.at >= MAX_SECONDS:
        return 'DEADLINE'
    if snapshot.state != 'COMPLETE':
        return 'OBSERVATION_' + snapshot.state
    if snapshot.native == 'UNKNOWN':
        return 'NATIVE_STATE_UNKNOWN'
    return None


def _receipt(state, code, *, nominal_at=None, slot=None, now=None, delivery=None,
             snapshot=None, intent=None, read_back=None):
    record = {'schema_version': 1, 'kind': 'cycle-schedule-fallback', 'mode': 'OFFLINE',
              'state': state, 'code': code, 'posts': 0, 'repository': schedule.REPOSITORY,
              'workflow': schedule.WORKFLOW_PATH, 'ref': REF, 'origin': 'INDEPENDENT_CLOCK'}
    if slot is not None:
        record.update(nominal_at=_stamp(nominal_at), slot=_stamp(slot), slot_key=schedule.slot_key(slot),
                      admission_name=schedule.admission_name(slot), decided_at=_stamp(now))
    if delivery is not None:
        record.update(arrived_at=_stamp(delivery.arrived_at), sha=delivery.sha,
                      delay_seconds=delivery.arrived_at - nominal_at, resource_sha256=delivery.resource_sha256,
                      correlation_sha256=delivery.correlation_sha256)
    if snapshot is not None:
        record.update(observed_at=_stamp(snapshot.at), observation_sha256=snapshot.evidence_sha256,
                      observation_state=snapshot.state, native=snapshot.native, writer=snapshot.writer,
                      budget=snapshot.budget, emitter=snapshot.emitter,
                      reads=snapshot.reads, seconds=snapshot.seconds, rereads=snapshot.rereads)
    if intent is not None:
        record.update(intent_sha256=intent.sha256, intent_recorded_at=_stamp(intent.recorded_at),
                      intent_expires_at=_stamp(intent.expires_at))
    if read_back is not None:
        record.update(run=read_back.run, attempt=read_back.attempt, read_back_at=_stamp(read_back.at),
                      read_back_sha256=read_back.evidence_sha256, receiver_state=read_back.state)
    return record


class Ledger:
    """Process-local model of create-once intent and write-once reconciliation by slot.

    The model records a decision, never issues a permit or sends a request. A lost
    response, an unknown effect or a restart in a future emitter all require a
    durable read-back protocol before that emitter can be installed.
    """

    def __init__(self):
        self._lock = Lock()
        self._intents = {}
        self._results = {}
        self._native = {}
        self._observed_deliveries = set()

    def decide(self, nominal_at, now, snapshot, *, delivery=None, enabled=False):
        """One decision from a complete observation or an explicit diagnostic."""
        try:
            slot = slot_of(nominal_at)
        except ValueError:
            return _receipt('HOLD', 'NOMINAL_TIME_INVALID')
        if not _utc(now):
            return _receipt('HOLD', 'CLOCK_INVALID')
        context = dict(nominal_at=nominal_at, slot=slot, now=now)
        if delivery is not None and not _delivery_matches(delivery, nominal_at, now):
            return _receipt('HOLD', 'DELIVERY_INVALID', **context)
        context['delivery'] = delivery
        expires_at = nominal_at + OBSERVATION_WINDOW

        with self._lock:
            intent = self._intents.get(slot)
            if intent is not None:
                result = self._results.get(slot)
                if delivery is not None and replace(delivery, arrived_at=intent.delivery.arrived_at) != intent.delivery:
                    return _receipt('HOLD', 'INTENT_CONFLICT', intent=intent, **context)
                context['delivery'] = intent.delivery
                if result is not None:
                    return _receipt('DUPLICATE', 'INTENT_CONSUMED', intent=intent, read_back=result, **context)
                return _receipt('HOLD', 'RECONCILE_INTENT', intent=intent, **context)

            native = self._native.get(slot)
            if native is not None and native.native in NATIVE_CONSUMED:
                return _receipt('DUPLICATE', 'NATIVE_' + native.native, snapshot=native, **context)
            if delivery is not None and enabled is True and now < expires_at:
                if slot in self._observed_deliveries:
                    return _receipt('HOLD', 'SECOND_OPPORTUNITY_ALREADY_OBSERVED', **context)
                self._observed_deliveries.add(slot)
            if snapshot is None:
                return _receipt('HOLD', 'OBSERVATION_UNAVAILABLE', **context)
            if not _observation_matches(snapshot, slot, now):
                return _receipt('HOLD', 'OBSERVATION_INVALID', **context)
            context['snapshot'] = snapshot
            if delivery is not None and now >= expires_at:
                return _receipt('HOLD', 'DELIVERY_EXPIRED', **context)
            code = _observation_code(snapshot, now)
            if code is not None:
                return _receipt('HOLD', code, **context)
            if native is not None and (snapshot.at < native.at or snapshot.native == 'ABSENT'):
                return _receipt('HOLD', 'NATIVE_HISTORY_CONFLICT', **context)
            if snapshot.native != 'ABSENT':
                self._native[slot] = snapshot
            if snapshot.native == 'PENDING':
                return _receipt('HOLD', 'NATIVE_PENDING', **context)
            if snapshot.native in NATIVE_CONSUMED:
                return _receipt('DUPLICATE', 'NATIVE_' + snapshot.native, **context)
            if delivery is not None and (snapshot.at - snapshot.seconds < delivery.arrived_at or snapshot.sha != delivery.sha
                    or snapshot.emitter in ('NO_HEARTBEAT', 'NO_EMISSION')):
                return _receipt('HOLD', 'OBSERVATION_BINDING', **context)
            if snapshot.writer != 'FREE':
                return _receipt('HOLD', 'WRITER_' + snapshot.writer, **context)
            if now < nominal_at:
                return _receipt('OBSERVED', 'BEFORE_SECOND_OPPORTUNITY', **context)
            if now >= expires_at:
                if snapshot.at - snapshot.seconds < expires_at:
                    return _receipt('HOLD', 'OBSERVATION_BEFORE_TOLERANCE', **context)
                code = 'CRON_AUSENTE' if snapshot.native == 'ABSENT' else 'NATIVE_REFUSED_BEFORE_ADMISSION'
                return _receipt('OBSERVED', code, **context)
            if enabled is not True:
                return _receipt('OBSERVED', 'FALLBACK_DISABLED', **context)
            if delivery is None:
                return _receipt('HOLD', 'DELIVERY_UNAVAILABLE', **context)
            if snapshot.budget != 'WITHIN':
                return _receipt('HOLD', 'BUDGET_' + snapshot.budget, **context)
            intent = Intent(delivery, slot, now, expires_at, snapshot.evidence_sha256)
            self._intents[slot] = intent
            return _receipt('INTENT_RECORDED', 'SECOND_OPPORTUNITY', intent=intent, **context)

    def reconcile(self, nominal_at, now, read_back):
        """Record a definite result once. A missing or conflicting result is HOLD."""
        try:
            slot = slot_of(nominal_at)
        except ValueError:
            return _receipt('HOLD', 'NOMINAL_TIME_INVALID')
        if not _utc(now):
            return _receipt('HOLD', 'CLOCK_INVALID')
        context = dict(nominal_at=nominal_at, slot=slot, now=now)
        with self._lock:
            intent = self._intents.get(slot)
            if intent is None:
                return _receipt('HOLD', 'INTENT_UNKNOWN', **context)
            context.update(delivery=intent.delivery, intent=intent)
            if read_back is None:
                return _receipt('HOLD', 'RECONCILIATION_UNAVAILABLE', **context)
            if (type(read_back) is not ReadBack
                    or not _digest(read_back.intent_sha256) or read_back.intent_sha256 != intent.sha256
                    or not _digest(read_back.sha, schedule.SHA) or read_back.sha != intent.delivery.sha
                    or not _utc(read_back.at)
                    or not intent.recorded_at <= read_back.at <= now or not _digest(read_back.evidence_sha256)
                    or not _state(read_back.state, TERMINAL_STATES) or not _whole(read_back.run, 1, 10**19 - 1)
                    or type(read_back.attempt) is not int or read_back.attempt != 1):
                return _receipt('HOLD', 'RECONCILIATION_INVALID', **context)
            prior = self._results.get(slot)
            if prior is not None:
                if prior != replace(read_back, at=prior.at):
                    return _receipt('HOLD', 'RECONCILIATION_CONFLICT', read_back=prior, **context)
                return _receipt('DUPLICATE', 'INTENT_CONSUMED', read_back=prior, **context)
            self._results[slot] = read_back
            return _receipt('RECONCILED', 'RECEIVER_' + read_back.state, read_back=read_back, **context)
