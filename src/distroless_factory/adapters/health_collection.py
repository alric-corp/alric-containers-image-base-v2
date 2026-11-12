"""Coletor de capturas de saúde: fontes injetadas, só de leitura, no formato v1 do HC-1.

``collect`` chama as fontes que recebe e devolve uma ``Collection``: os bytes da captura no
formato de ``health_capture`` (as doze chaves dos cenários do KI-33 §7, sem campo novo), os
relatórios por caminho relativo e um ``resolve`` pronto. ``read_capture(contract_body,
collection.capture, collection.resolve)`` funciona sem adaptação. Aqui não há regra de saúde:
o resultado só sai de ``read_health`` e ``classify``, que já existem.

O que entra, e de quem é cada afirmação:

- **Fontes**, uma por grupo do KI-33 §9: ``cli`` (A-4 e A-5), ``catalog`` (A-1 a A-3, mais a
  aprovação e a política da D-KI33-7 (b)) e ``actions`` (A-6 a A-9). Cada fonte é um chamável
  sem argumento que devolve valores já tipados de ``health_classification``. A classe de cada
  leitura é a que a fonte deu: este módulo não vê código de resposta, não converte exceção em
  classe de leitura, não completa nem encerra listagem e não acrescenta chave a um mapa. A
  leitura A-10 não tem campo no formato e não é coletada. ``catalog`` é ``None`` só quando quem
  chama escolhe não ler o catálogo, a alternativa (c) da D-KI33-5; nunca por falha de leitura.
- **Contexto**, de quem chama: ``environment``, ``config_sha256``, ``scenario``, ``story`` e
  ``coherent``. ``coherent`` é a afirmação dele de que toda leitura rodou dentro da serialização
  do destino (KI-33 §6). O coletor não a deduz da ordem das chamadas nem da falta de erro, não
  a confere e não prova que não há outro escritor. A D-KI33-5 e a D-KI33-6 continuam abertas.
- **Instantes**: ``moment`` é chamado antes da primeira fonte e depois da última, e os dois
  valores saem como ``started_at`` e ``finished_at``. O módulo não lê relógio.
- **Caminhos**: ``report_path`` recebe ``plan``, ``inspect`` ou o ``op_id`` de uma escrita e
  devolve o caminho relativo do relatório. O padrão é ``reports/<rótulo>.json``.

Ordem das chamadas: ``moment``; workflows, runs e status de run; ``plan`` e ``inspect``;
estados, ``stable``, históricos, aprovação e política; artifacts; escritas; ``moment``. O status
de run vem antes do ``inspect`` (KI-33 §6, SH-01). Ela só é a ordem das leituras se cada fonte
ler quando é chamada, o que este módulo não vê.

Recusa: ``CollectionRefused``, com o motivo em ``reason``. Nenhuma recusa devolve captura
parcial nem vira resultado de saúde.

- ``SOURCE_RAISED``: uma fonte, ``moment`` ou ``report_path`` levantou. A exceção nunca vira
  ``UNAVAILABLE``: quem classifica uma leitura é a fonte.
- ``OUT_OF_DOMAIN``: um valor que não é do tipo contratado, ou que os tipos de
  ``health_classification`` e de ``lifecycle`` recusam. Inclui a listagem dada como leitura
  concluída sem as páginas: lista sem a evidência de completude não é leitura completa. Um mapa
  é copiado na hora em que a fonte o entrega; os outros valores tipados são imutáveis.
- ``REPORT_PATH`` e ``REPORT_CONFLICT``: caminho que não é relativo pela mesma conferência
  lexical do HC-1, ou um caminho com bytes diferentes.
- ``SECRET_SHAPE``: um texto da captura tem uma das formas de ``credential_shape`` (prefixo de
  ARN, chave de acesso, parâmetro ``X-Amz-``, token do GitHub ou qualquer URL).
- ``NOT_READ_BACK``: o ``decode_capture`` do HC-1 recusa a captura ou não a lê de volta igual
  aos valores coletados. É a conferência final de toda coleta: o formato não carregou o valor
  sem perda, como um soak com fração de segundo.
- ``UNKNOWN_REPORT``: ``resolve`` de um caminho que não foi coletado.

O que isto não cobre. A captura não prova a origem dos bytes, a completude da coleta nem
``coherent``: são afirmações das fontes e de quem chama. Os bytes dos relatórios ficam opacos
e não passam por ``credential_shape``: um relatório da CL-09 traz o ARN de quem chamou.
``credential_shape`` confere formas, não é detector de segredo. ``record_sha256`` é o SHA-256
do registro canônico do recibo recebido (``encode_receipt``), não uma releitura do objeto
gravado. ``collect`` não recebe o contrato de saúde: para que nenhuma leitura rode com contrato
inválido (R-1, SM-02), quem chama carrega o contrato antes, ou chama ``collect`` de dentro do
``observe`` de ``read_health``.

Puro: nenhuma E/S, relógio, ambiente, rede ou credencial.
"""
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import timedelta, timezone
from enum import StrEnum
import hashlib
import json
import re

from distroless_factory.adapters.health_capture import CaptureRefused, decode_capture
from distroless_factory.adapters.health_classification import (
    ActionsReading, ArtifactEntry, CatalogReading, Invocation, Listing, Observation, Read, ReadClass, RunStatus,
    WorkflowRun, WorkflowState,
)
from distroless_factory.adapters.health_contract import credential_shape
from distroless_factory.adapters.receipt_codec import encode_receipt
from distroless_factory.lifecycle.identity import OperationId, UnitId
from distroless_factory.lifecycle.model import (
    Approval, ArtifactState, Environment, PromotionPolicy, StableObservation, TerminalReceipt,
)

# A conferência lexical de caminho do HC-1 (``health_capture``), que não a exporta.
_PATH = re.compile(r'[A-Za-z0-9._/-]+')


class Refusal(StrEnum):
    """Por que uma coleta foi recusada."""

    SOURCE_RAISED = 'SOURCE_RAISED'
    OUT_OF_DOMAIN = 'OUT_OF_DOMAIN'
    REPORT_PATH = 'REPORT_PATH'
    REPORT_CONFLICT = 'REPORT_CONFLICT'
    SECRET_SHAPE = 'SECRET_SHAPE'
    NOT_READ_BACK = 'NOT_READ_BACK'
    UNKNOWN_REPORT = 'UNKNOWN_REPORT'


class CollectionRefused(Exception):
    """Coleta recusada: nenhuma captura, nem parcial, é devolvida. A mensagem nunca copia um valor."""

    def __init__(self, reason, detail):
        super().__init__(f'{reason.value}: {detail}')
        self.reason = reason


@dataclass(frozen=True)
class CliSources:
    """A-4 e A-5: o ``plan`` da leitura como o job o rodou, o relatório do ``inspect`` e as
    invocações de ``promote`` ou ``repair`` que a leitura consome, por ``op_id``."""

    plan: Callable[[], Invocation]
    inspect: Callable[[], Read]
    writes: Callable[[], Mapping[OperationId, Invocation]]


@dataclass(frozen=True)
class CatalogSources:
    """A-1 a A-3, mais a aprovação e a política. ``units`` vem do catálogo, por valor. ``states``
    e ``stable`` por artefato, ``histories`` por unidade; ``approval`` e ``policy`` devolvem
    ``None`` quando não foram lidas."""

    units: tuple[UnitId, ...]
    states: Callable[[], Mapping[str, Read]]
    stable: Callable[[], Mapping[str, Read]]
    histories: Callable[[], Mapping[UnitId, Read]]
    approval: Callable[[], Read | None]
    policy: Callable[[], Read | None]


@dataclass(frozen=True)
class ActionsSources:
    """A-6 a A-9. ``report_artifact`` é o nome do artifact do relatório, por valor."""

    runs: Callable[[], Listing | Read]
    run_status: Callable[[], Mapping[OperationId, Read]]
    artifacts: Callable[[], Mapping[OperationId, Listing | Read]]
    workflows: Callable[[], Listing | Read]
    report_artifact: str


@dataclass(frozen=True)
class Collection:
    """Uma coleta: os bytes da captura e os relatórios, em pares (caminho, bytes) ordenados
    pelo caminho. ``dict(collection.reports)`` é o mapa caminho → bytes."""

    capture: bytes
    reports: tuple[tuple[str, bytes], ...]

    def resolve(self, path) -> bytes:
        """Os bytes do relatório de ``path``; um caminho que não foi coletado é recusado."""
        for name, body in self.reports:
            if name == path:
                return body
        raise CollectionRefused(Refusal.UNKNOWN_REPORT, 'the report path was not collected')


def default_report_path(label) -> str:
    """``reports/plan.json``, ``reports/inspect.json`` e ``reports/<op_id>.json``."""
    return f'reports/{label}.json'


def _need(condition, reason, detail):
    if not condition:
        raise CollectionRefused(reason, detail)


def _typed(value, kind):
    _need(isinstance(value, kind), Refusal.OUT_OF_DOMAIN, f'expected {kind.__name__}')
    return value


def _ask(source, *arguments):
    _need(callable(source), Refusal.OUT_OF_DOMAIN, 'a source must be callable')
    try:
        return source(*arguments)
    except Exception as error:
        raise CollectionRefused(Refusal.SOURCE_RAISED, 'a source raised') from error


def _domain(build):
    try:
        return build()
    except (ValueError, TypeError, OverflowError) as error:
        raise CollectionRefused(Refusal.OUT_OF_DOMAIN, 'a value is outside the domain') from error


def _ask_map(source):
    """O mapa copiado na hora em que a fonte o deu: uma chamada posterior não muda uma leitura já feita."""
    return _ask(dict, _typed(_ask(source), Mapping))


def _optional(value, encode):
    return None if value is None else encode(value)


def _instant(moment):
    return moment.astimezone(timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.%fZ')


def _release(ref):
    producer = ref.producer
    return {'producer': {'owner_id': producer.owner_id, 'repository': producer.repository,
                         'repository_id': producer.repository_id},
            'release_id': str(ref.release_id)}


def _hold(hold):
    return {'cause': hold.cause.value, 'detail': hold.detail, 'pending': _optional(hold.pending, _release),
            'operation': _optional(hold.operation, str)}


def _state(value):
    """``None`` é a ausência confirmada da porta; só o estado e a aprovação a têm."""
    if value is None:
        return None
    state = _typed(value, ArtifactState)
    return {'environment': state.environment.value, 'artifact': state.artifact,
            'current': _optional(state.current, _release), 'digest': state.digest,
            'watermark': _optional(state.watermark, lambda mark: _release(mark.release)),
            'hold': _optional(state.hold, _hold)}


def _stable(value):
    stable = _typed(value, StableObservation)
    return {'environment': stable.environment.value, 'artifact': stable.artifact, 'digest': stable.digest}


def _receipt(value):
    receipt = _typed(value, TerminalReceipt)
    return {'unit': str(receipt.unit), 'op_id': str(receipt.op_id), 'environment': receipt.environment.value,
            'release': _release(receipt.release), 'status': receipt.status.value,
            'completed_at': _instant(receipt.completed_at), 'digests': [list(pair) for pair in receipt.digests],
            'failed_phase': _optional(receipt.failed_phase, lambda phase: phase.value), 'detail': receipt.detail,
            'record_sha256': hashlib.sha256(encode_receipt(receipt)).hexdigest()}


def _history(value):
    return [_receipt(item) for item in _typed(value, tuple)]


def _approval(value):
    if value is None:
        return None
    approval = _typed(value, Approval)
    return {'release': _release(approval.release), 'environment': approval.environment.value,
            'approved_at': _instant(approval.approved_at)}


def _policy(value):
    policy = _typed(value, PromotionPolicy)
    return {'environment': policy.environment.value, 'enabled': policy.enabled,
            'units': [str(unit) for unit in policy.units], 'soak_seconds': policy.soak // timedelta(seconds=1)}


def _run_status(value):
    run = _typed(value, RunStatus)
    return {'op_id': str(run.op_id), 'status': run.status, 'read_at': _instant(run.read_at)}


def _run(value):
    run = _typed(value, WorkflowRun)
    return {'op_id': str(run.op_id), 'status': run.status, 'conclusion': run.conclusion}


def _artifact(value):
    artifact = _typed(value, ArtifactEntry)
    return {'artifact_id': artifact.artifact_id, 'name': artifact.name, 'expired': artifact.expired}


def _workflow(value):
    workflow = _typed(value, WorkflowState)
    return {'path': workflow.path, 'state': workflow.state}


def _read(read, encode):
    """A classe de uma leitura que não concluiu, ou o valor da que concluiu; nunca um pelo outro."""
    if read.status is not ReadClass.CONCLUDED:
        return {'read': read.status.value}
    return {'value': encode(read.value)}


def _listing(value, encode):
    """As páginas como vieram. Uma listagem só chega como ``Read`` quando não concluiu."""
    if isinstance(value, Read):
        _need(value.status is not ReadClass.CONCLUDED, Refusal.OUT_OF_DOMAIN,
              'a concluded listing arrives with its pages')
        return {'read': value.status.value}
    return {'filtered': value.filtered,
            'pages': [{'items': [encode(item) for item in page.items], 'total_count': page.total_count,
                       'next_link': page.next_link} for page in value.pages]}


def _texts(value):
    """Todo texto que a captura carrega como valor. As chaves são nomes de campo ou identificadores
    que os tipos do domínio já validaram: artefato e unidade do catálogo, e ``op_id``."""
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for item in value.values():
            yield from _texts(item)
    elif isinstance(value, list):
        for item in value:
            yield from _texts(item)


class _Encoder:
    def __init__(self, report_path):
        self.report_path = report_path
        self.reports = {}

    def report(self, label, read, entry):
        """Um relatório entra pelo caminho, e os bytes vão para o ``resolve``."""
        if read.status is not ReadClass.CONCLUDED:
            return entry | {'read': read.status.value}
        body = _typed(read.value, bytes)
        path = _ask(self.report_path, label)
        _need(isinstance(path, str) and _PATH.fullmatch(path) is not None
              and all(part not in ('', '.', '..') for part in path.split('/')),
              Refusal.REPORT_PATH, 'expected a relative report path')
        _need(self.reports.setdefault(path, body) == body, Refusal.REPORT_CONFLICT,
              'one report path with different bytes')
        return entry | {'report': path}

    def invocation(self, label, invocation):
        return self.report(label, invocation.report, {'step': invocation.step, 'op_id': str(invocation.op_id),
                                                      'exit_code': invocation.exit_code})

    def catalog(self, catalog):
        return {'units': [str(unit) for unit in catalog.units],
                'states': {name: _read(read, _state) for name, read in catalog.states.items()},
                'stable': {name: _read(read, _stable) for name, read in catalog.stable.items()},
                'histories': {str(unit): _read(read, _history) for unit, read in catalog.histories.items()},
                'approval': _optional(catalog.approval, lambda read: _read(read, _approval)),
                'policy': _optional(catalog.policy, lambda read: _read(read, _policy))}

    def actions(self, actions):
        return {'runs': _listing(actions.runs, _run),
                'run_status': {str(op_id): _read(read, _run_status) for op_id, read in actions.run_status.items()},
                'artifacts': {str(op_id): _listing(value, _artifact) for op_id, value in actions.artifacts.items()},
                'report_artifact': actions.report_artifact, 'workflows': _listing(actions.workflows, _workflow)}

    def document(self, observation, scenario, story):
        return {'scenario': scenario, 'story': story, 'environment': observation.environment.value,
                'started_at': _instant(observation.started_at), 'finished_at': _instant(observation.finished_at),
                'coherent': observation.coherent, 'config_sha256': observation.config_sha256,
                'plan': self.invocation('plan', observation.plan),
                'inspect': self.report('inspect', observation.inspect, {}),
                'writes': {str(op_id): self.invocation(str(op_id), invocation)
                           for op_id, invocation in observation.writes.items()},
                'catalog': _optional(observation.catalog, self.catalog),
                'actions': self.actions(observation.actions)}


def _observed(environment, config_sha256, coherent, moment, cli, catalog, actions):
    """Chama as fontes na ordem do módulo e monta a ``Observation`` com os tipos existentes."""
    started = _ask(moment)
    workflows, runs = _ask(actions.workflows), _ask(actions.runs)
    run_status = _ask_map(actions.run_status)
    plan, inspect = _ask(cli.plan), _ask(cli.inspect)
    read = None
    if catalog is not None:
        read = (_ask_map(catalog.states), _ask_map(catalog.stable), _ask_map(catalog.histories),
                _ask(catalog.approval), _ask(catalog.policy))
    artifacts = _ask_map(actions.artifacts)
    writes = _ask_map(cli.writes)
    finished = _ask(moment)

    def build():
        reading = None if read is None else CatalogReading(catalog.units, *read)
        return Observation(environment, started, finished, coherent, plan, inspect, reading,
                           ActionsReading(runs, run_status, artifacts, actions.report_artifact, workflows),
                           writes, config_sha256=config_sha256)

    return _domain(build)


def collect(*, environment: Environment, config_sha256: str, coherent: bool, moment: Callable, cli: CliSources,
            catalog: CatalogSources | None, actions: ActionsSources, scenario: str, story: str,
            report_path: Callable = default_report_path) -> Collection:
    """Chama as fontes, monta a captura e só a devolve se o HC-1 a lê de volta igual ao coletado.

    Todo argumento é obrigatório, menos ``report_path``. Toda recusa é ``CollectionRefused``, sem
    captura parcial. ``catalog=None`` é a escolha de não ler o catálogo, nunca uma falha.
    """
    _typed(cli, CliSources)
    _typed(actions, ActionsSources)
    if catalog is not None:
        _typed(catalog, CatalogSources)
    _typed(scenario, str)
    _typed(story, str)
    observation = _observed(environment, config_sha256, coherent, moment, cli, catalog, actions)
    encoder = _Encoder(report_path)
    document = _domain(lambda: encoder.document(observation, scenario, story))
    _need(not any(credential_shape(text) for text in _texts(document)), Refusal.SECRET_SHAPE,
          'a capture text has a credential shape')
    body = _domain(lambda: json.dumps(document, sort_keys=True, indent=2, ensure_ascii=True, allow_nan=False))
    collection = Collection((body + '\n').encode('ascii'), tuple(sorted(encoder.reports.items())))
    try:
        read_back = decode_capture(collection.capture, collection.resolve)
    except CaptureRefused as error:
        raise CollectionRefused(Refusal.NOT_READ_BACK, 'the capture decoder refuses the capture') from error
    _need(read_back == observation, Refusal.NOT_READ_BACK, 'the capture does not decode to what was collected')
    return collection
