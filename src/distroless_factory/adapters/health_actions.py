"""OS-2a-2 (KI-34): leitor offline das leituras A-6 a A-9 do Actions, com transporte injetado.

``actions_sources(transport, ...)`` devolve exatamente o ``ActionsSources`` de ``health_collection``. Cada
uma das quatro fontes, quando chamada, pede páginas da API REST do GitHub ao ``transport`` e as decodifica
nos tipos de ``health_classification``. O transporte é a única saída: este módulo não abre conexão, não
monta cabeçalho, não conhece credencial e não lê ambiente nem relógio. O instante e os vínculos da janela
entram por parâmetro.

As leituras (KI-33 §9; campos das cópias D01, D03 e D04 do KI-33 §2.3):

- ``workflows`` (A-9): ``GET /repos/{repo}/actions/workflows``. Cada item dá um ``WorkflowState`` (``path``
  e ``state``) e o ``id``, que só serve para achar o workflow de escrita.
- ``runs`` (A-6): ``GET /repos/{repo}/actions/workflows/{id}/runs`` com os ``run_filters`` (``event``,
  ``branch``, ``created``), do único ``id`` que o A-9 deu ao ``path`` ``write_workflow_path``. Sem esse
  workflow, ou com dois ``id`` para ele, a leitura é INDETERMINADA e nada é pedido. Cada run dá um
  ``WorkflowRun`` com ``op_id`` ``op-promote-r<id>-a<run_attempt>`` (CL-09 §7.5), derivado só assim; o
  D01 não torna ``run_attempt`` obrigatório, e um run sem ele não tem ``op_id``. Um run de outro ``path``
  é registro de outro contexto.
- ``run_status`` (A-7): para cada ``op_id`` da listagem de runs e, depois, de ``op_ids()``,
  ``GET …/actions/runs/{run}`` e ``GET …/actions/runs/{run}/attempts/{attempt}``. As duas respostas só
  valem com o ``id`` do run, ``path`` igual a ``write_workflow_path`` e ``head_sha`` igual a
  ``head_sha_of(op_id)``; a do attempt, também com o ``run_attempt`` do ``op_id``. ``head_sha_of`` ``None``
  e um ``op_id`` que não é ``promote`` são INDETERMINADOS sem requisição. O ``status`` é o do attempt, e
  ``read_at`` é ``moment()`` chamado depois da resposta do attempt: o fim da leitura, nunca um instante
  anterior a ela.
- ``artifacts`` (A-8): para cada ``op_id`` da listagem de runs, ``GET …/actions/runs/{run}/artifacts``.
  Cada item dá um ``ArtifactEntry``. O D03 diz ``workflow_run`` "object or null", com ``id`` não
  obrigatório: um ``id`` presente e diferente do run é registro de outro contexto; sem ele, o vínculo é
  só o caminho pedido. Os ``op_ids()`` não entram aqui, porque o run deles só se vincula ao workflow de
  escrita pelo A-7.

O A-10 (jobs) não é lido: o formato do HC-1 não tem campo para ele.

Paginação (D05): ``per_page=100`` e ``page`` 1, 2, … A página seguinte só é pedida quando o cabeçalho
``link`` tem ``rel="next"`` no formato do D05 e essa URL pede, em ``page``, a próxima. Um ``link`` em outro
formato, dois ``rel="next"`` ou uma continuação para outra página não permitem concluir. As páginas saem
como vieram, cada uma com ``total_count`` e ``next_link``, e ``filtered`` é verdadeiro quando há filtro:
sem completar, cortar nem deduplicar. Se a listagem está completa, só ``listing_read`` (§7.3) diz, quando
quem classifica a chama.

Classes (KI-33 §4.1 e §4.2, linha "runs e artifacts do Actions"). Uma leitura que não conclui sai inteira
como ``Read`` da sua classe, nunca como listagem parcial:

- 401, 403 e 429 são INDISPONÍVEL. [PREM] 429 como limite de taxa vem do D06, que diz que os limites
  primário e secundário respondem 403 ou 429; que estes endpoints respondam assim, e o que um 404
  significa neles, é a N-04.
- outro status, corpo que não é JSON em UTF-8 (com chave repetida ou ``NaN``, por exemplo), exceção do
  transporte, resposta que não é ``Response``, campo ausente, valor que os tipos recusam, continuação
  inválida, registro de outro contexto e orçamento esgotado são INDETERMINADO.

Só os campos citados acima são lidos; os outros são ignorados.

Orçamento: uma instância é uma coleta. Toda requisição conta, inclusive a que falha, e nenhuma passa de
``budget``. Cada fonte lê na primeira chamada, dela ou de uma fonte que precise dela (``runs`` precisa do
A-9; ``run_status`` e ``artifacts``, do A-6), e devolve a mesma leitura depois; um mapa sai copiado. Na
ordem do coletor (``workflows``, ``runs``, ``run_status``, ``artifacts``), cada fonte lê só as suas
páginas, na hora em que é chamada.

Uma exceção de ``moment``, ``head_sha_of`` ou ``op_ids``, ou um valor deles fora do contrato, não vira
classe de leitura: sobe para quem chamou.

[PREM] Permissão: a leitura pela credencial do job precisaria de ``actions: read`` (KI-33 §9, N-05). As
cópias D01, D03 e D04 dizem só que quem tem leitura no repositório usa estes endpoints e que tokens
clássicos precisam do escopo ``repo`` num repositório privado. A permissão da credencial do job não é
confirmada aqui.

O que isto não cobre: transporte real, autenticação e escolha de credencial (D-1); o A-10; workflow;
``coherent``, que nenhuma leitura daqui afirma; a ligação com o OS-2a-1; a N-04 e a N-05; leitura
consistente sob escrita concorrente (uma listagem pode mudar entre páginas, e ``listing_read`` só vê a
contagem que muda e o item repetido). O vínculo de ambiente é o de quem chama: ``write_workflow_path`` é o
workflow de escrita do destino, e ``head_sha_of`` vem do registro da janela.

Puro: nenhuma E/S, relógio, ambiente, rede ou credencial.
"""
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import datetime
import json
import re

from distroless_factory.adapters.health_classification import (
    PAGE_MAXIMUM, ArtifactEntry, Listing, Page, Read, RunStatus, WorkflowRun, WorkflowState,
)
from distroless_factory.adapters.health_collection import ActionsSources
from distroless_factory.lifecycle.identity import OperationAction, OperationId, RunAttempt

# KI-33 §4.2: 401, 403 e limite de taxa. [PREM] 429 é o limite de taxa pelo D06; nestes endpoints, N-04.
UNAVAILABLE = frozenset({401, 403, 429})
# Os filtros do A-6 que este leitor aceita; com qualquer um, a listagem tem o teto de 1.000 (D01, §7.3).
RUN_FILTERS = frozenset({'branch', 'created', 'event'})
_REPOSITORY = re.compile(r'[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9._-]+')
_UNRESERVED = re.compile(r'[A-Za-z0-9._~-]')
# O cabeçalho ``link`` no formato do D05: ``<url>; rel="..."``, separados por vírgula.
_LINKS = re.compile(r'\s*<[^<>]*>;\s*rel="[^"]*"(?:\s*,\s*<[^<>]*>;\s*rel="[^"]*")*\s*')
_LINK = re.compile(r'<([^<>]*)>;\s*rel="([^"]*)"')


def _need(condition, message):
    if not condition:
        raise ValueError(message)


@dataclass(frozen=True)
class Response:
    """O que o transporte devolve a um GET: o status, os cabeçalhos com nome em minúsculas (só ``link`` é
    lido) e o corpo em bytes."""

    status: int
    headers: Mapping[str, str]
    body: bytes

    def __post_init__(self):
        _need(type(self.status) is int, 'the status is an integer')
        _need(isinstance(self.headers, Mapping), 'the headers are a mapping')
        _need(all(isinstance(name, str) and isinstance(value, str) for name, value in self.headers.items()),
              'the headers map text to text')
        _need(all(name == name.lower() for name in self.headers), 'header names are lowercase')
        _need(isinstance(self.body, bytes), 'the body is bytes')


Transport = Callable[[str], Response]


class _NotConcluded(Exception):
    """Uma leitura que não concluiu, com a sua classe."""

    def __init__(self, read):
        super().__init__(read.status.value)
        self.read = read


def _decoded(build):
    """O que a resposta não sustenta não é leitura concluída: INDETERMINADO (KI-33 §4.1)."""
    try:
        return build()
    except (ValueError, TypeError, KeyError) as error:
        raise _NotConcluded(Read.indeterminate()) from error


def _unique(pairs):
    document = dict(pairs)
    _need(len(document) == len(pairs), 'a repeated key')
    return document


def _constant(name):
    raise ValueError(f'{name} is not JSON')


def _json(body):
    return json.loads(body.decode('utf-8'), object_pairs_hook=_unique, parse_constant=_constant)


def _quote(text):
    """O valor de um parâmetro de query: os caracteres não reservados ficam, os outros vão em UTF-8 e %XX."""
    return ''.join(char if _UNRESERVED.fullmatch(char) else ''.join(f'%{byte:02X}' for byte in char.encode())
                   for char in text)


def _following(link, number):
    """Se a página ``number`` tem a seguinte, pelo cabeçalho ``link`` (D05)."""
    if link is None:
        return False
    _need(_LINKS.fullmatch(link) is not None, 'a link header out of the D05 form')
    following = [url for url, rel in _LINK.findall(link) if 'next' in rel.split()]
    if not following:
        return False
    _need(len(following) == 1, 'two next links')
    query = following[0].partition('?')[2]
    pages = [value for name, _, value in (pair.partition('=') for pair in query.split('&')) if name == 'page']
    _need(pages == [str(number + 1)], 'the next link asks for another page')
    return True


def _identifier(value):
    _need(type(value) is int and value > 0, 'a positive integer id')
    return value


def _operation(entry):
    """``op-promote-r<id>-a<run_attempt>`` (CL-09 §7.5): a única derivação de ``op_id`` de um run."""
    return OperationId(OperationAction.PROMOTE, RunAttempt(entry['id'], entry['run_attempt']))


class _Collection:
    """Uma coleta: o orçamento compartilhado e as leituras já feitas."""

    def __init__(self, transport, repository, write_workflow_path, budget, moment, head_sha_of, op_ids, filters):
        self.transport = transport
        self.base = f'/repos/{repository}/actions'
        self.write = write_workflow_path
        self.left = budget
        self.moment = moment
        self.head_sha_of = head_sha_of
        self.op_ids = op_ids
        self.query = ''.join(f'&{name}={_quote(value)}' for name, value in sorted(filters.items()))
        self.filtered = bool(filters)
        self.done = {}

    def once(self, name, read):
        if name not in self.done:
            self.done[name] = read()
        return self.done[name]

    def get(self, path):
        """Uma requisição dentro do orçamento: o JSON do corpo e o cabeçalho ``link``."""
        if self.left < 1:
            raise _NotConcluded(Read.indeterminate())
        self.left -= 1
        try:
            response = self.transport(path)
        except Exception as error:
            raise _NotConcluded(Read.indeterminate()) from error
        if not isinstance(response, Response):
            raise _NotConcluded(Read.indeterminate())
        if response.status in UNAVAILABLE:
            raise _NotConcluded(Read.unavailable())
        if response.status != 200:
            raise _NotConcluded(Read.indeterminate())
        return _decoded(lambda: _json(response.body)), response.headers.get('link')

    def listing(self, path, field, item, query='', filtered=False):
        """Todas as páginas, como vieram; a primeira que não conclui encerra a leitura com a sua classe."""
        pages, number = [], 1
        while True:
            document, link = self.get(f'{path}?per_page={PAGE_MAXIMUM}&page={number}{query}')
            pages.append(_decoded(lambda: _page(document, field, item, _following(link, number))))
            if not pages[-1].next_link:
                return Listing(tuple(pages), filtered)
            number += 1

    def workflows(self):
        return self.once('workflows', self.read_workflows)[0]

    def read_workflows(self):
        """A-9, mais os ``id`` que os itens lidos dão ao workflow de escrita."""
        found = []

        def item(entry):
            state = WorkflowState(entry['path'], entry['state'])
            identifier = _identifier(entry['id'])
            if state.path == self.write:
                found.append(identifier)
            return state

        try:
            return self.listing(f'{self.base}/workflows', 'workflows', item), tuple(found)
        except _NotConcluded as failure:
            return failure.read, ()

    def runs(self):
        return self.once('runs', self.read_runs)

    def read_runs(self):
        """A-6 do único workflow de escrita que o A-9 leu."""
        found = set(self.once('workflows', self.read_workflows)[1])
        if len(found) != 1:
            return Read.indeterminate()
        (workflow,) = found

        def item(entry):
            _need(entry['path'] == self.write, 'a run of another workflow')
            return WorkflowRun(_operation(entry), entry['status'], entry['conclusion'])

        try:
            return self.listing(f'{self.base}/workflows/{workflow}/runs', 'workflow_runs', item, self.query,
                                self.filtered)
        except _NotConcluded as failure:
            return failure.read

    def listed(self):
        """Os ``op_id`` da listagem de runs, na ordem em que vieram, sem repetição."""
        runs = self.runs()
        if isinstance(runs, Read):
            return ()
        return tuple(dict.fromkeys(run.op_id for page in runs.pages for run in page.items))

    def run_status(self):
        return dict(self.once('run_status', self.read_run_status))

    def read_run_status(self):
        listed = self.listed()
        extra = self.op_ids()
        _need(isinstance(extra, tuple) and all(isinstance(op_id, OperationId) for op_id in extra),
              'op_ids gives a tuple of OperationId')
        return {op_id: self.status(op_id) for op_id in dict.fromkeys(listed + extra)}

    def status(self, op_id):
        """A-7 de um ``op_id``: o run e o attempt, vinculados ao workflow de escrita e ao ``head_sha`` da janela."""
        if op_id.action is not OperationAction.PROMOTE:
            return Read.indeterminate()
        head_sha = self.head_sha_of(op_id)
        if head_sha is None:
            return Read.indeterminate()
        _need(isinstance(head_sha, str) and head_sha != '', 'head_sha_of gives text or None')
        run = op_id.run
        try:
            self.bound(self.get(f'{self.base}/runs/{run.run}')[0], run.run, head_sha)
            attempt = self.bound(self.get(f'{self.base}/runs/{run.run}/attempts/{run.attempt}')[0], run.run,
                                 head_sha)
            _decoded(lambda: _need(_operation(attempt) == op_id, 'another attempt'))
            read_at = self.moment()
            _need(isinstance(read_at, datetime) and read_at.utcoffset() is not None,
                  'moment gives a timezone-aware datetime')
            return Read.of(_decoded(lambda: RunStatus(op_id, attempt['status'], read_at)))
        except _NotConcluded as failure:
            return failure.read

    def bound(self, document, run, head_sha):
        """Um run do A-7 só vale com o ``id`` pedido, o workflow de escrita e o ``head_sha`` da janela (KI-33 §9)."""
        def check():
            _need(_identifier(document['id']) == run, 'another run')
            _need(document['path'] == self.write, 'a run of another workflow')
            _need(document['head_sha'] == head_sha, 'a run of another head_sha')

        _decoded(check)
        return document

    def artifacts(self):
        return dict(self.once('artifacts', self.read_artifacts))

    def read_artifacts(self):
        return {op_id: self.artifact_listing(op_id.run.run) for op_id in self.listed()}

    def artifact_listing(self, run):
        """A-8 de um run."""
        def item(entry):
            origin = entry['workflow_run'] if 'workflow_run' in entry else None
            if origin is not None:
                _need(type(origin) is dict, 'workflow_run is an object or null')
                _need('id' not in origin or _identifier(origin['id']) == run, 'an artifact of another run')
            return ArtifactEntry(entry['id'], entry['name'], entry['expired'])

        try:
            return self.listing(f'{self.base}/runs/{run}/artifacts', 'artifacts', item)
        except _NotConcluded as failure:
            return failure.read


def _page(document, field, item, following):
    items = document[field]
    _need(type(items) is list, 'the items are a list')
    return Page(tuple(item(entry) for entry in items), document['total_count'], following)


def actions_sources(transport: Transport, *, repository: str, write_workflow_path: str, report_artifact: str,
                    budget: int, moment: Callable[[], datetime], head_sha_of: Callable[[OperationId], str | None],
                    op_ids: Callable[[], tuple[OperationId, ...]],
                    run_filters: Mapping[str, str] | None = None) -> ActionsSources:
    """As fontes do A-6 ao A-9 sobre ``transport``. Nenhuma requisição sai antes de uma fonte ser chamada.

    Um parâmetro fora do contrato levanta ``ValueError``: é defeito de quem chama, não leitura.
    """
    for name, value in (('transport', transport), ('moment', moment), ('head_sha_of', head_sha_of),
                        ('op_ids', op_ids)):
        _need(callable(value), f'{name} is callable')
    _need(isinstance(repository, str) and _REPOSITORY.fullmatch(repository) is not None
          and repository.split('/')[1] not in ('.', '..'), 'repository is owner/repo')
    WorkflowState(write_workflow_path, 'active')  # o caminho tem a forma do de um item do A-9
    _need(isinstance(report_artifact, str) and report_artifact != '', 'report_artifact is text')
    _need(type(budget) is int and budget > 0, 'budget is a positive integer')
    filters = {} if run_filters is None else run_filters
    _need(isinstance(filters, Mapping) and set(filters) <= RUN_FILTERS, 'run_filters are event, branch, created')
    _need(all(isinstance(value, str) and value != '' for value in filters.values()), 'a run filter is text')
    collection = _Collection(transport, repository, write_workflow_path, budget, moment, head_sha_of, op_ids,
                             dict(filters))
    return ActionsSources(collection.runs, collection.run_status, collection.artifacts, collection.workflows,
                          report_artifact)
