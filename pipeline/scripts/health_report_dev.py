"""Hosted health report of DEV (KI-34, #49): the collection of the job, classified into three states.

One step of ``health-collect-dev.yml``, after the three readings and their verdict. It reads the files the
readings wrote in ``--reports`` (``plan.json`` and ``plan.exit``, ``inspect.json``, ``collection.json`` and
``catalog.capture.json``), reads the Actions of the repository by GET (A-6 to A-9, ``actions_sources``), and
composes them with the code that already exists: ``collect`` (#151), ``read_capture`` (HC-1) and ``render``
with ``confirm_written``. The state is only what ``read_capture`` returns: SAUDAVEL (HEALTHY), FALHA (FAILURE)
or INCONCLUSIVO (INCONCLUSIVE). Nothing here classifies, alerts, delivers, writes to GitHub or reads AWS.

Exit code: 0 HEALTHY, 1 FAILURE, 2 INCONCLUSIVE, 3 refused. The workflow step records the code and fails only on
3 (a refused contract, a refused collection or a report that was not read back identical): a state does not change
the conclusion of the job (#49, #36/7429750151).

The readings of the Actions have a wall-clock deadline (``DEADLINE``, 240 s, monotonic clock, injectable), below the
5 minutes of the step. Spent, no further request is sent, each remaining source is a reading that did not conclude
(INDETERMINATE), the state is INCONCLUSIVE (exit 2) and ``health-report.meta.json`` says ``actions_deadline_exceeded``.

Never HEALTHY by lack of data:

- a reading file that is missing or does not parse is a reading that did not conclude (INDETERMINATE);
- a collection that is not ``complete`` for this operation and window (a failed reading, a refused guard,
  a missing record) drops the inspect and the catalog to INDETERMINATE and withdraws ``coherent``;
- a catalog that is missing or cannot be decoded becomes a catalog whose every reading is INDETERMINATE, never
  ``catalog=None``: None is the choice not to read it (D-KI33-5 (c)), which the classifier accepts as HEALTHY;
- a report that does not read back identical is not written: exit 3.

What this does not cover (shortcut notes, each with its upgrade):

- The contract is the reference contract (``contract_source: reference``), kept in this file as ``REFERENCE_CONTRACT``:
  a privileged workflow reads only protected paths (identity gate), and ``tests/fixtures`` is not one. A test pins the
  constant to ``tests/fixtures/health/contract-reference.json`` byte for byte. The official contract comes from the
  Owner (D-KI33-1) and then replaces the constant.
- ``head_sha_of`` gives ``None``: the job has no record of the head of a promote run, so the run status of a
  hold cannot be bound and a hold reads as FAILURE (``not-concluded``). Upgrade when the window record carries it.
- The Actions are read after the inspect, so a run status is never read before it (KI-33 §6).
- Only the runs created in the last 24 hours are listed (the unfiltered listing of a long-lived workflow
  exceeds any request budget). Upgrade when the contract defines the window of the reading.
- ``coherent`` is the claim that the three readings ran under the concurrency group of the DEV destination,
  which the workflow sets. It does not prove that no other writer exists (D-KI33-5 and D-KI33-6 are open).

Run with ``python -I``: ``distroless_factory`` comes from the venv of the job.
"""
import argparse
from dataclasses import replace
from datetime import datetime, timedelta, timezone
import hashlib
import json
import pathlib
import re
import sys
import time
import urllib.error
import urllib.request

from distroless_factory.adapters.health_actions import Response, actions_sources
from distroless_factory.adapters.health_capture import CaptureRefused, decode_capture, read_capture
from distroless_factory.adapters.health_classification import (
    ArtifactEntry, CatalogReading, Invocation, Listing, Read, Result, Written, confirm_written, render,
)
from distroless_factory.adapters.health_collection import CatalogSources, CliSources, CollectionRefused, collect
from distroless_factory.adapters.health_contract import ContractRefused
from distroless_factory.lifecycle.identity import OperationId
from distroless_factory.lifecycle.model import Environment

ENVIRONMENT = Environment.DEV
STATE_EXIT = {Result.HEALTHY: 0, Result.FAILURE: 1, Result.INCONCLUSIVE: 2}
REFUSED = 3
API = 'https://api.github.com'
WRITE_WORKFLOW = '.github/workflows/promote-dev.yml'
REPORT_ARTIFACT = 'operation-report'
PROMOTE_ARTIFACT = 'factory-v2-dev-promote-reports-r{run}-a{attempt}'
LOOKBACK = timedelta(hours=24)
# The job of ``health-collect-dev.yml`` cannot run longer than its ``timeout-minutes``: the readings it wrote began
# at most this long before the report step (a test pins it to the workflow).
JOB_TIMEOUT = timedelta(minutes=225)
_INSTANT = '%Y-%m-%dT%H:%M:%S.%fZ'
BUDGET = 60
REQUEST_TIMEOUT = 30
# The wall-clock deadline of the Actions readings, in seconds, below the 5 minutes of the step: a slow API ends in
# INCONCLUSIVE (code 2) and never in a step killed by its timeout (P2-1 of #49/7431046815).
DEADLINE = 240
CHUNK = 65536
_PATH = re.compile(r'/repos/[A-Za-z0-9._-]+/[A-Za-z0-9._-]+/actions/[A-Za-z0-9/_?&=%.:-]*')
_OP = re.compile(r'op-promote-r[1-9][0-9]*-a[1-9][0-9]*')
_WINDOW = re.compile(r'[a-z0-9][a-z0-9-]{2,62}')
_SHA256 = re.compile(r'[0-9a-f]{64}')
_REPOSITORY = re.compile(r'[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9._-]+')


class Refused(Exception):
    """The report was not produced; a refusal is never a health state."""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None   # a redirect is a status the reader classifies, never followed to another host


class Deadline:
    """A total wall-clock budget on a monotonic clock (injectable). Once it is spent, ``exceeded`` stays true."""

    def __init__(self, seconds, clock=time.monotonic):
        self.clock, self.end, self.exceeded = clock, clock() + seconds, False

    def left(self):
        remaining = self.end - self.clock()
        if remaining <= 0:
            self.exceeded = True
        return remaining


def _socket(answer):
    """The socket under an open response, or None. A 2xx answer is an ``HTTPResponse`` (``fp.raw._sock``); the
    ``HTTPError`` of urllib wraps one (``fp.fp.raw._sock``). shortcut: private attributes; upgrade when urllib exposes
    a per-read timeout."""
    for path in (('fp', 'raw', '_sock'), ('fp', 'fp', 'raw', '_sock')):
        found = answer
        try:
            for name in path:
                found = getattr(found, name)
        except AttributeError:
            continue
        if hasattr(found, 'settimeout'):
            return found
    return None


def _tighten(answer, seconds):
    """Best effort: bound the next blocking socket operation of an open response to ``seconds``. ``urlopen``
    fixes its timeout at connection; the deadline moves on while the body is read, so each chunk is bound to what
    is left; True when the socket was reached. When it is not (a fake, another opener) the chunk check below still holds."""
    sock = _socket(answer)
    if sock is None:
        return False
    sock.settimeout(seconds)
    return True


def _reader(answer):
    """What reads the body one socket operation at a time. ``read(n)`` of a real response loops on ``recv`` until it
    has ``n`` bytes or the body ends, so a body that arrives in drops keeps one call alive far past the deadline;
    ``read1(n)`` does at most one ``recv``, which ``_tighten`` bounds. The ``HTTPError`` of urllib hides ``read1``
    behind its wrapper, so it is taken from the response it wraps. Anything without it (a fake) is read with ``read``."""
    source = answer.fp if isinstance(answer, urllib.error.HTTPError) else answer
    if source is not None and hasattr(type(source), 'read1'):
        return source.read1
    return answer.read


def _read_body(answer, deadline):
    """The whole body of ``answer``, one socket operation at a time. Before each read the deadline is read and the
    socket bound to what is left; after the last one it is read once more, so a body that ends past the deadline is
    a reading that did not conclude (``TimeoutError``), never a late answer handed to the classifier. A read that the
    socket cuts at the bound it was given is the deadline itself."""
    read = _reader(answer)
    chunks = []
    while True:
        bound = False
        if deadline is not None:
            left = deadline.left()
            if left <= 0:
                raise TimeoutError('the deadline of the Actions readings is spent while reading the body')
            bound = _tighten(answer, left)
        try:
            chunk = read(CHUNK)
        except TimeoutError:
            if bound:
                deadline.exceeded = True
            raise
        if not chunk:
            break
        chunks.append(chunk)
    if deadline is not None and deadline.left() <= 0:
        raise TimeoutError('the deadline of the Actions readings is spent while reading the body')
    return b''.join(chunks)


def github_transport(token, opener=None, deadline=None):
    """GET only, ``api.github.com`` only, never a redirect. The token is in the header of the request and
    nowhere else. A status that is not 2xx comes back as a ``Response``; only a failed connection raises.
    Past the ``deadline`` no request is sent: the reading raises, and the reader takes it as a reading that did
    not conclude. A request never waits longer than what is left of the deadline: not to connect, not to read the
    body in chunks, and not on the HTTP error path (a body that ends past the deadline raises)."""
    if not (isinstance(token, str) and token):
        raise ValueError('a token is required')
    opener = opener or urllib.request.build_opener(_NoRedirect)

    def get(path):
        if not isinstance(path, str) or _PATH.fullmatch(path) is None or '..' in path:
            raise ValueError('the path is not a GET of the Actions API of a repository')
        allowed = REQUEST_TIMEOUT
        if deadline is not None:
            allowed = min(REQUEST_TIMEOUT, deadline.left())
            if allowed <= 0:
                raise TimeoutError('the deadline of the Actions readings is spent')
        request = urllib.request.Request(API + path, method='GET', headers={
            'Authorization': f'Bearer {token}', 'Accept': 'application/vnd.github+json',
            'X-GitHub-Api-Version': '2022-11-28', 'User-Agent': 'factory-v2-health-report'})
        try:
            with opener.open(request, timeout=allowed) as answer:
                return Response(answer.status, {name.lower(): value for name, value in answer.headers.items()},
                                _read_body(answer, deadline))
        except urllib.error.HTTPError as error:
            return Response(error.code, {name.lower(): value for name, value in error.headers.items()},
                            _read_body(error, deadline))
    return get


def _named(source):
    """The promote report artifact is named per run (``factory-v2-dev-promote-reports-r<run>-a<attempt>``), and the
    classifier looks for one fixed name. The run and the attempt are in the ``op_id``, so the name of each
    operation is exact: that artifact is given the fixed name, and every other artifact keeps its own."""
    def artifacts():
        named = {}
        for op_id, listing in source().items():
            if isinstance(listing, Listing):
                expected = PROMOTE_ARTIFACT.format(run=op_id.run.run, attempt=op_id.run.attempt)
                listing = Listing(tuple(
                    replace(page, items=tuple(replace(item, name=REPORT_ARTIFACT)
                                              if isinstance(item, ArtifactEntry) and item.name == expected else item
                                              for item in page.items))
                    for page in listing.pages), listing.filtered)
            named[op_id] = listing
        return named
    return artifacts


def github_actions(transport, *, repository, now):
    """A-6 to A-9 of the write workflow of DEV over ``transport``, the runs of the last 24 hours."""
    since = (now - LOOKBACK).strftime('%Y-%m-%dT%H:%M:%SZ')
    sources = actions_sources(
        transport, repository=repository, write_workflow_path=WRITE_WORKFLOW, report_artifact=REPORT_ARTIFACT,
        budget=BUDGET, moment=lambda: datetime.now(timezone.utc), head_sha_of=lambda op_id: None,
        op_ids=lambda: (), run_filters={'created': f'>={since}'})
    return replace(sources, artifacts=_named(sources.artifacts))


def _file(reports, name):
    try:
        return (reports / name).read_bytes()
    except OSError:
        return None


def _json(body):
    try:
        value = json.loads(body)
    except (TypeError, ValueError):
        return None
    return value if isinstance(value, dict) else None


def _report_read(body):
    """The reading of one CLI report: its bytes when they are one JSON object, else it did not conclude."""
    return Read.of(body) if _json(body) is not None else Read.indeterminate()


def _complete(reports, op_id, window):
    """True only for a ``collection.json`` of this operation and window that says complete and lists no problem."""
    collection = _json(_file(reports, 'collection.json'))
    return (collection is not None and collection.get('record') == 'health-collection'
            and collection.get('op_id') == str(op_id) and collection.get('window') == window
            and collection.get('complete') is True and collection.get('problems') == [])


def _plan(reports, op_id):
    body = _file(reports, 'plan.json')
    try:
        code = int(_file(reports, 'plan.exit').decode('ascii').strip())
    except (AttributeError, ValueError):
        return Invocation(1, op_id, -1, Read.indeterminate())
    return Invocation(1, op_id, code, _report_read(body))


def _unread_catalog():
    """The catalog of this commit with every reading INDETERMINATE. ``catalog=None`` is the choice not to read it
    (D-KI33-5 (c)), which the classifier accepts as HEALTHY; a catalog that was to be read and was not is this."""
    from distroless_factory.catalog.units import canonical_units
    from distroless_factory.lifecycle.identity import UnitId
    units = tuple(UnitId.of(unit) for unit in canonical_units())
    members = [artifact for unit in units for artifact in unit.unit.members]
    return CatalogReading(units, {name: Read.indeterminate() for name in members},
                          {name: Read.indeterminate() for name in members},
                          {unit: Read.indeterminate() for unit in units}, None, None)


def _catalog(reports):
    """The catalog the third reading encoded; unread (INDETERMINATE) when it is missing or does not decode."""
    body = _file(reports, 'catalog.capture.json')
    try:
        catalog = None if body is None else decode_capture(body, lambda path: b'{}').catalog
    except CaptureRefused:
        catalog = None
    return _unread_catalog() if catalog is None else catalog


def _readings_began(reports, now):
    """When the first of the plan and the inspect of this job began, from the ``started_at`` they carry; None when
    either does not give one, or one is older than the job can be (``JOB_TIMEOUT``). A later one is no start: ``_opening`` keeps the earlier of it and ``now``.

    The observation of the classifier is the interval the readings ran in (KI-33 §6: a report whose own interval is
    not inside it is INDETERMINATE). The hosted job reads the plan and the inspect in earlier steps and runs this
    report after them, so an interval that opens when this step starts leaves both outside it, and a complete DEV
    never reaches HEALTHY (#49, run 47542849490/a1). The interval opens at the first reading instead.
    shortcut: the bound is the report's own ``started_at``, limited to the job timeout. The report is tied to this
    operation by ``op_id``, ``config_sha256`` and the ``collection.json`` of this operation and window, which the
    classifier checks; a start from outside the job is refused here. Upgrade when the workflow passes the start of
    the job to the step."""
    starts = []
    for name in ('plan.json', 'inspect.json'):
        try:
            started = datetime.strptime(_json(_file(reports, name))['provenance']['started_at'],
                                        _INSTANT).replace(tzinfo=timezone.utc)
        except (TypeError, KeyError, ValueError):
            return None
        starts.append(started)
    began = min(starts)
    return began if now - JOB_TIMEOUT <= began else None


def _opening(moment, reports):
    """``moment`` whose first answer (the start of the observation) is the start of the readings of ``reports``
    when that is earlier; the later answers are untouched."""
    calls = []

    def opening():
        now = moment()
        calls.append(now)
        began = _readings_began(reports, now) if len(calls) == 1 else None
        return began if began is not None and began < now else now
    return opening


def observe(reports, contract_body, *, op_id, window, config_sha256, actions, moment):
    """The ``HealthReport`` of the files in ``reports`` and the Actions given. Raises ``Refused``."""
    complete = _complete(reports, op_id, window)
    if complete:
        moment = _opening(moment, reports)
    plan = _plan(reports, op_id)
    inspect = _report_read(_file(reports, 'inspect.json')) if complete else Read.indeterminate()
    catalog = _catalog(reports) if complete else _unread_catalog()
    cli = CliSources(lambda: plan, lambda: inspect, dict)
    sources = CatalogSources(
        catalog.units, lambda: dict(catalog.states), lambda: dict(catalog.stable), lambda: dict(catalog.histories),
        lambda: catalog.approval, lambda: catalog.policy)
    try:
        collection = collect(
            environment=ENVIRONMENT, config_sha256=config_sha256, coherent=complete, moment=moment, cli=cli,
            catalog=sources, actions=actions, scenario='hosted-health-report',
            story=f'window {window}, operation {op_id}')
        return read_capture(contract_body, collection.capture, collection.resolve), collection, complete
    except (CollectionRefused, CaptureRefused, ContractRefused) as error:
        raise Refused(type(error).__name__) from error


def produce(reports, contract_body, *, op_id, window, config_sha256, actions, moment, contract_source,
            deadline=None):
    """Write ``health-report.json`` and ``health-report.meta.json`` in ``reports``; returns (exit code, summary)."""
    health, collection, complete = observe(reports, contract_body, op_id=op_id, window=window,
                                           config_sha256=config_sha256, actions=actions, moment=moment)
    if not complete and health.result is Result.HEALTHY:
        raise Refused('HEALTHY_WITHOUT_COMPLETE_COLLECTION')   # unreachable by construction; fail closed
    body = render(health)
    path = reports / 'health-report.json'
    path.write_bytes(body)
    confirmation = confirm_written(health, Read.of(path.read_bytes()))
    if confirmation.written is not Written.CONFIRMED or confirmation.result is not health.result:
        path.unlink(missing_ok=True)
        raise Refused('REPORT_NOT_READ_BACK')
    summary = {'state': health.result.value, 'environment': ENVIRONMENT.value, 'op_id': str(op_id), 'window': window,
               'collection_complete': complete, 'contract_source': contract_source,
               'contract_sha256': hashlib.sha256(contract_body).hexdigest(),
               'report_sha256': confirmation.report_sha256,
               'capture_sha256': hashlib.sha256(collection.capture).hexdigest(),
               'actions_deadline_exceeded': bool(deadline and deadline.exceeded)}
    (reports / 'health-report.meta.json').write_text(json.dumps(summary, sort_keys=True, indent=2) + '\n',
                                                     encoding='ascii')
    return STATE_EXIT[health.result], summary


# The reference contract of the health report (KI-33, D-KI33-1 pending), byte for byte the fixture
# tests/fixtures/health/contract-reference.json: test_health_report_dev compares them.
REFERENCE_CONTRACT = r'''{
  "record": "health-contract",
  "schema_version": 1,
  "owner": "TomasAlric",
  "environments": [
    "DEV"
  ],
  "signals": [
    {
      "id": "SA-01",
      "source": "cli-report:write",
      "criterion": "exit_code 3 ou 70 no relatório de um promote ou de um repair",
      "severity": "high",
      "owner": "TomasAlric",
      "destination": {
        "kind": "github-issue",
        "repository": "alric-corp/alric-containers-image-base-v2"
      },
      "ack_deadline": "before-next-write",
      "action": "reconcile --mode inspect antes de tudo; nova janela para qualquer reparo"
    },
    {
      "id": "SA-02",
      "source": "actions:artifacts",
      "criterion": "run completed cujo relatório não aparece na listagem completa dos artifacts do run; um artifact com expired verdadeiro é o SD-03",
      "severity": "high",
      "owner": "TomasAlric",
      "destination": {
        "kind": "github-issue",
        "repository": "alric-corp/alric-containers-image-base-v2"
      },
      "ack_deadline": "before-next-write",
      "action": "tratar como invocação interrompida: inspect com --operation do run"
    },
    {
      "id": "SA-03",
      "source": "actions:runs",
      "criterion": "nenhum run criado no intervalo da D-KI33-3 depois do horário esperado",
      "severity": "medium",
      "owner": "TomasAlric",
      "destination": {
        "kind": "github-issue",
        "repository": "alric-corp/alric-containers-image-base-v2"
      },
      "ack_deadline": "no-time-threshold",
      "action": "conferir o SA-04; o schedule pode atrasar ou descartar jobs sob carga"
    },
    {
      "id": "SA-04",
      "source": "actions:workflows",
      "criterion": "state em disabled_manually, disabled_inactivity ou disabled_fork",
      "severity": "high",
      "owner": "TomasAlric",
      "destination": {
        "kind": "github-issue",
        "repository": "alric-corp/alric-containers-image-base-v2"
      },
      "ack_deadline": "before-next-schedule",
      "action": "decidir: reabilitar o workflow ou registrar o estado como conhecido"
    },
    {
      "id": "SA-05",
      "source": "actions:runs",
      "criterion": "conclusion cancelled ou timed_out num workflow de escrita",
      "severity": "high",
      "owner": "TomasAlric",
      "destination": {
        "kind": "github-issue",
        "repository": "alric-corp/alric-containers-image-base-v2"
      },
      "ack_deadline": "before-next-write",
      "action": "holds e efeitos desconhecidos: inspect com o op_id do run"
    },
    {
      "id": "SH-01",
      "source": "cli-report:inspect",
      "criterion": "classe INCOMPLETE, PROMOTED_INCOMPLETE, PROMOTED_UNVERIFIED ou FAILED, e o run do op_id, lido antes do inspect, não está in_progress",
      "severity": "high",
      "owner": "TomasAlric",
      "destination": {
        "kind": "github-issue",
        "repository": "alric-corp/alric-containers-image-base-v2"
      },
      "ack_deadline": "before-next-write",
      "action": "seguir a classe: repair só em janela; INCOMPLETE só por operação nova ou recovery"
    },
    {
      "id": "SH-02",
      "source": "cli-report:inspect",
      "criterion": "classe V1_HOLD",
      "severity": "critical",
      "owner": "TomasAlric",
      "destination": {
        "kind": "github-issue",
        "repository": "alric-corp/alric-containers-image-base-v2"
      },
      "ack_deadline": "immediate",
      "action": "parar escritas; um hold sem operação não tem origem legítima na V2: investigar o escritor"
    },
    {
      "id": "SH-03",
      "source": "cli-report:inspect",
      "criterion": "classe CONFLICT sob observação coerente, ou RecordIntegrityError numa leitura",
      "severity": "critical",
      "owner": "TomasAlric",
      "destination": {
        "kind": "github-issue",
        "repository": "alric-corp/alric-containers-image-base-v2"
      },
      "ack_deadline": "immediate",
      "action": "parar; nenhum reparo"
    },
    {
      "id": "SH-04",
      "source": "any-reading",
      "criterion": "leitura INDISPONÍVEL ou INDETERMINADA",
      "severity": "medium",
      "owner": "TomasAlric",
      "destination": {
        "kind": "github-issue",
        "repository": "alric-corp/alric-containers-image-base-v2"
      },
      "ack_deadline": "review-cycle",
      "action": "repetir; com INDISPONÍVEL, conferir identidade e permissão"
    },
    {
      "id": "SH-05",
      "source": "ports:catalog",
      "criterion": "estado sem hold cuja current precede a release do recibo PROMOTED mais novo da unidade, sob observação coerente",
      "severity": "critical",
      "owner": "TomasAlric",
      "destination": {
        "kind": "github-issue",
        "repository": "alric-corp/alric-containers-image-base-v2"
      },
      "ack_deadline": "immediate",
      "action": "escritor estranho provável: inspect --operation da operação do recibo; nenhum reparo sem decisão"
    },
    {
      "id": "SC-01",
      "source": "ports:catalog",
      "criterion": "estado sem hold com digest diferente do stable lido, sob observação coerente",
      "severity": "critical",
      "owner": "TomasAlric",
      "destination": {
        "kind": "github-issue",
        "repository": "alric-corp/alric-containers-image-base-v2"
      },
      "ack_deadline": "immediate",
      "action": "um escritor fora da serialização mudou o estado ou o stable; a V2 bloqueia, não adota"
    },
    {
      "id": "SC-02",
      "source": "ports:catalog",
      "criterion": "estado ausente com stable presente ou recibo PROMOTED da unidade, sob observação coerente",
      "severity": "critical",
      "owner": "TomasAlric",
      "destination": {
        "kind": "github-issue",
        "repository": "alric-corp/alric-containers-image-base-v2"
      },
      "ack_deadline": "immediate",
      "action": "possível exclusão: listar as versões da chave numa leitura autorizada"
    },
    {
      "id": "SC-03",
      "source": "ports:catalog",
      "criterion": "stable com imageStatus ARCHIVED ou ACTIVATING, que o read_stable recusa com RecordIntegrityError",
      "severity": "critical",
      "owner": "TomasAlric",
      "destination": {
        "kind": "github-issue",
        "repository": "alric-corp/alric-containers-image-base-v2"
      },
      "ack_deadline": "immediate",
      "action": "a V2 exclui o arquivamento (P-ARC)"
    },
    {
      "id": "SC-04",
      "source": "ports:catalog",
      "criterion": "cada artefato do catálogo classificado como coerente, em hold, ausente esperado ou com sinal; nenhum sem classe",
      "severity": "informational",
      "owner": "TomasAlric",
      "destination": {
        "kind": "github-issue",
        "repository": "alric-corp/alric-containers-image-base-v2"
      },
      "ack_deadline": "each-reading",
      "action": "um artefato sem classe é defeito da leitura, não do destino"
    },
    {
      "id": "SL-01",
      "source": "cli-report:plan",
      "criterion": "plano EXECUTABLE e a idade desde o fim do soak, approved_at mais o soak da política vigente, lidos pelas portas; sem limiar na primeira fatia",
      "severity": "medium",
      "owner": "TomasAlric",
      "destination": {
        "kind": "github-issue",
        "repository": "alric-corp/alric-containers-image-base-v2"
      },
      "ack_deadline": "no-time-threshold",
      "action": "conferir por que a release não foi promovida e registrar o motivo; a idade não é a espera elegível nem um limite dela"
    },
    {
      "id": "SL-02",
      "source": "cli-report:plan",
      "criterion": "plan.status BLOCKED com STABLE_DIVERGED, WATERMARK_AHEAD ou PRODUCER_ORDER_UNDEFINED na release mais nova, ou AMBIGUOUS",
      "severity": "high",
      "owner": "TomasAlric",
      "destination": {
        "kind": "github-issue",
        "repository": "alric-corp/alric-containers-image-base-v2"
      },
      "ack_deadline": "before-next-window",
      "action": "seguir o SC-01 ou o SH-05; AMBIGUOUS não se desempata"
    },
    {
      "id": "SL-03",
      "source": "cli-report:plan",
      "criterion": "plano DISABLED, ou motivo POLICY_DISABLED, APPROVAL_MISSING, QUARANTINED ou OUTSIDE_POLICY_SCOPE",
      "severity": "informational",
      "owner": "TomasAlric",
      "destination": {
        "kind": "github-issue",
        "repository": "alric-corp/alric-containers-image-base-v2"
      },
      "ack_deadline": "none-by-date",
      "action": "só visível; DISABLED sai com 1 de propósito"
    },
    {
      "id": "SL-04",
      "source": "cli-report:write",
      "criterion": "REFUSED ou FAILED numa unidade do relatório de um promote",
      "severity": "medium",
      "owner": "TomasAlric",
      "destination": {
        "kind": "github-issue",
        "repository": "alric-corp/alric-containers-image-base-v2"
      },
      "ack_deadline": "review-cycle",
      "action": "ler o gate; consumir o estado de suporte da KI-18 e o resultado da KI-17, se adotados"
    },
    {
      "id": "SL-05",
      "source": "cli-report:gates",
      "criterion": "um check com result FAILED no bloco gates do plan da leitura ou de um promote ou repair do mesmo job, num relatório válido e correspondente à invocação (seis conferências do §6)",
      "severity": "high",
      "owner": "TomasAlric",
      "destination": {
        "kind": "github-issue",
        "repository": "alric-corp/alric-containers-image-base-v2"
      },
      "ack_deadline": "before-next-window",
      "action": "não abrir janela (GO/NO_GO dá NO_GO); o owner confere se a mudança foi dele ou da fundação e corrige a configuração fora da fábrica, ou investiga quem a mudou; um plan novo com todos os checks PASSED encerra o sinal"
    },
    {
      "id": "SM-01",
      "source": "health:reading-log",
      "criterion": "nenhuma leitura de saúde concluída no intervalo da D-KI33-3",
      "severity": "high",
      "owner": "TomasAlric",
      "destination": {
        "kind": "github-issue",
        "repository": "alric-corp/alric-containers-image-base-v2"
      },
      "ack_deadline": "no-time-threshold",
      "action": "o job não detecta a própria ausência; quem observa é a conferência periódica do owner"
    },
    {
      "id": "SM-02",
      "source": "health:contract",
      "criterion": "um sinal sem dono, destino ou prazo, ou com severidade ou fonte desconhecida",
      "severity": "high",
      "owner": "TomasAlric",
      "destination": {
        "kind": "github-issue",
        "repository": "alric-corp/alric-containers-image-base-v2"
      },
      "ack_deadline": "before-next-reading",
      "action": "corrigir o contrato; nenhuma leitura roda com contrato inválido"
    },
    {
      "id": "SD-01",
      "source": "input:KI-17",
      "criterion": "o resultado do monitor marca retirada anunciada ou APK sem cópia retida numa imagem aprovada",
      "severity": "pending",
      "owner": "TomasAlric",
      "destination": {
        "kind": "github-issue",
        "repository": "alric-corp/alric-containers-image-base-v2"
      },
      "ack_deadline": "input-defined",
      "action": "consumir; sem o insumo, o sinal fica não aplicável e nunca falha"
    },
    {
      "id": "SD-02",
      "source": "input:KI-18",
      "criterion": "o estado de suporte da unidade promovida não é suportado, ou a evidência datada falta",
      "severity": "pending",
      "owner": "TomasAlric",
      "destination": {
        "kind": "github-issue",
        "repository": "alric-corp/alric-containers-image-base-v2"
      },
      "ack_deadline": "input-defined",
      "action": "consumir; o teste de review_by é da KI-18, não deste job"
    },
    {
      "id": "SD-03",
      "source": "input:KI-41",
      "criterion": "relatório de run ausente antes do fim da retenção declarada",
      "severity": "pending",
      "owner": "TomasAlric",
      "destination": {
        "kind": "github-issue",
        "repository": "alric-corp/alric-containers-image-base-v2"
      },
      "ack_deadline": "input-defined",
      "action": "sem a política, usar só expired e expires_at do GitHub, sem inferir retenção"
    }
  ],
  "known": [
    {
      "reason": "POLICY_DISABLED",
      "owner": "TomasAlric",
      "motive": "kill switch da política de promoção do ambiente, decisão do owner"
    },
    {
      "reason": "APPROVAL_MISSING",
      "owner": "TomasAlric",
      "motive": "release sem aprovação registrada para o ambiente"
    },
    {
      "reason": "QUARANTINED",
      "owner": "TomasAlric",
      "motive": "digest na quarentena das políticas, decisão do owner"
    },
    {
      "reason": "OUTSIDE_POLICY_SCOPE",
      "owner": "TomasAlric",
      "motive": "unidade fora do escopo da política do ambiente, decisão do owner"
    }
  ],
  "inputs": {
    "KI-17": {
      "adopted": false
    },
    "KI-18": {
      "adopted": false
    },
    "KI-41": {
      "adopted": false
    }
  },
  "budget": {
    "github_requests": null
  }
}
'''.encode('utf-8')


def _arguments(argv):
    parser = argparse.ArgumentParser(prog='health_report_dev.py')
    parser.add_argument('--reports', required=True)
    parser.add_argument('--contract-source', required=True, choices=('reference',))
    parser.add_argument('--op-id', required=True)
    parser.add_argument('--window', required=True)
    parser.add_argument('--config-sha256', required=True)
    parser.add_argument('--repository', required=True)
    args = parser.parse_args(argv)
    if _OP.fullmatch(args.op_id) is None:
        parser.error('--op-id is not op-promote-r<run>-a<attempt>')
    if _WINDOW.fullmatch(args.window) is None:
        parser.error('--window does not match ^[a-z0-9][a-z0-9-]{2,62}$')
    if _SHA256.fullmatch(args.config_sha256) is None:
        parser.error('--config-sha256 is not a lowercase SHA-256')
    if _REPOSITORY.fullmatch(args.repository) is None:
        parser.error('--repository is not owner/repo')
    return args


def main(argv=None, *, token=None, opener=None, clock=time.monotonic):
    """``token`` is the GitHub token of the step, read from the standard input by ``__main__``: never from argv."""
    args = _arguments(argv)
    reports = pathlib.Path(args.reports)
    try:
        contract_body = REFERENCE_CONTRACT
        now = datetime.now(timezone.utc)
        deadline = Deadline(DEADLINE, clock)
        actions = github_actions(github_transport(token, opener, deadline), repository=args.repository, now=now)
        code, summary = produce(reports, contract_body, op_id=OperationId.parse(args.op_id), window=args.window,
                                config_sha256=args.config_sha256, actions=actions,
                                moment=lambda: datetime.now(timezone.utc), contract_source=args.contract_source,
                                deadline=deadline)
    except (Refused, OSError, ValueError) as error:
        print(json.dumps({'refused': type(error).__name__ if not isinstance(error, Refused) else str(error)},
                         sort_keys=True))
        return REFUSED
    print(json.dumps(summary, sort_keys=True))
    return code


if __name__ == '__main__':
    sys.exit(main(token=sys.stdin.read().strip()))
