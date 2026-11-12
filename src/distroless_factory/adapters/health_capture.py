"""HC-1: formato v1 dos cenários do KI-33 §7, sem campo novo.

``decode_capture(capture, resolve)`` recebe bytes JSON UTF-8 e devolve uma
``Observation`` completa ou levanta ``CaptureRefused``. Objetos têm chaves
fechadas; inteiros não aceitam booleanos; instantes exigem seis casas e Z.
``scenario`` e ``story`` são textos descritivos ignorados. ``record_sha256``
do histórico é validado como SHA-256 minúsculo e não entra em TerminalReceipt.

Só ``resolve(path) -> bytes``, injetado pelo chamador, obtém os relatórios.
O caminho usa segmentos relativos separados por /, sem segmento vazio, . ou
.., barra invertida ou dois-pontos. Isso é conferência lexical: não verifica
symlinks, origem dos bytes, completude da coleta nem a afirmação ``coherent``.
Os bytes de relatório ficam opacos para os leitores já existentes da CL-09.

``read_capture`` reutiliza ``read_health``: carrega o contrato antes de chamar
o resolver, decodifica e classifica. ContractRefused continua sendo a recusa
do contrato; CaptureRefused é a única recusa de captura, inclusive para erros
dos tipos de domínio e do resolver. Nenhuma recusa vira resultado de saúde.
O chamador usa render e confirm_written; a captura não comprova uma releitura.

Puro: nenhuma E/S, relógio, ambiente, rede ou escolha de D-KI33-5 ou da #90.
"""
from datetime import datetime, timedelta
import json
import re

from distroless_factory.adapters.health_classification import (
    ActionsReading, ArtifactEntry, CatalogReading, Invocation, Listing, Observation,
    Page, Read, ReadClass, RunStatus, WorkflowRun, WorkflowState, read_health,
)
from distroless_factory.adapters.json_records import (
    _parse_release, _reject_constant, _unique_object, _validate_strings,
)
from distroless_factory.lifecycle.identity import OperationId, UnitId
from distroless_factory.lifecycle.model import (
    Approval, ArtifactState, Environment, Hold, HoldCause, OperationPhase,
    PromotionPolicy, StableObservation, TerminalReceipt, TerminalStatus, Watermark,
)

_CAPTURE = {'actions', 'catalog', 'coherent', 'config_sha256', 'environment',
            'finished_at', 'inspect', 'plan', 'scenario', 'started_at', 'story', 'writes'}
_INVOCATION = {'step', 'op_id', 'exit_code'}
_INSTANT = re.compile(r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}Z')
_SHA256 = re.compile(r'[0-9a-f]{64}')
_PATH = re.compile(r'[A-Za-z0-9._/-]+')


class CaptureRefused(ValueError):
    """Captura recusada: nenhum resultado nem Observation parcial é devolvido."""


def _need(condition, message):
    if not condition:
        raise CaptureRefused(message)


def _object(value, fields):
    _need(type(value) is dict, 'expected an object')
    _need(not value.keys() - fields, 'unknown capture field')
    _need(not fields - value.keys(), 'missing capture field')
    return value


def _scalar(value, kind):
    _need(type(value) is kind, f'expected {kind.__name__}')
    return value


def _array(value, decode):
    _scalar(value, list)
    return tuple(decode(item) for item in value)


def _mapping(value, key, decode):
    _scalar(value, dict)
    return {key(name): decode(item) for name, item in value.items()}


def _text(value):
    return _scalar(value, str)


def _instant(value):
    _need(_INSTANT.fullmatch(_text(value)) is not None, 'expected a fixture UTC instant with microseconds and Z')
    return datetime.fromisoformat(value)


def _sha256(value):
    _need(_SHA256.fullmatch(_text(value)) is not None, 'expected a lowercase SHA-256')
    return value


def _optional(value, decode):
    return None if value is None else decode(value)


def _release(value):
    return _parse_release(value)


def _hold(value):
    _object(value, {'cause', 'detail', 'pending', 'operation'})
    return Hold(HoldCause(_text(value['cause'])), _text(value['detail']),
                _optional(value['pending'], _release), _optional(value['operation'], OperationId.parse))


def _state(value):
    if value is None:
        return None
    _object(value, {'environment', 'artifact', 'current', 'digest', 'watermark', 'hold'})
    return ArtifactState(Environment(_text(value['environment'])), _text(value['artifact']),
                         _optional(value['current'], _release), _optional(value['digest'], _text),
                         _optional(value['watermark'], lambda item: Watermark(_release(item))),
                         _optional(value['hold'], _hold))


def _stable(value):
    _object(value, {'environment', 'artifact', 'digest'})
    return StableObservation(Environment(_text(value['environment'])), _text(value['artifact']),
                             _optional(value['digest'], _text))


def _receipt(value):
    _object(value, {'unit', 'op_id', 'environment', 'release', 'status', 'completed_at',
                    'digests', 'failed_phase', 'detail', 'record_sha256'})
    _sha256(value['record_sha256'])

    def pair(item):
        _scalar(item, list)
        _need(len(item) == 2, 'a digest pair has two texts')
        return tuple(_text(part) for part in item)

    return TerminalReceipt(UnitId(_text(value['unit'])), OperationId.parse(value['op_id']),
                           Environment(_text(value['environment'])), _release(value['release']),
                           TerminalStatus(_text(value['status'])), _instant(value['completed_at']),
                           _array(value['digests'], pair),
                           _optional(value['failed_phase'], lambda item: OperationPhase(_text(item))),
                           _text(value['detail']))


def _approval(value):
    if value is None:
        return None
    _object(value, {'release', 'environment', 'approved_at'})
    return Approval(_release(value['release']), Environment(_text(value['environment'])),
                    _instant(value['approved_at']))


def _policy(value):
    _object(value, {'environment', 'enabled', 'units', 'soak_seconds'})
    return PromotionPolicy(Environment(_text(value['environment'])), _scalar(value['enabled'], bool),
                           _array(value['units'], UnitId), timedelta(seconds=_scalar(value['soak_seconds'], int)))


def _read(value, decode):
    _scalar(value, dict)
    if 'read' in value:
        _object(value, {'read'})
        return Read(ReadClass(_text(value['read'])))
    _object(value, {'value'})
    return Read.of(decode(value['value']))


def _run(value):
    _object(value, {'op_id', 'status', 'conclusion'})
    return WorkflowRun(OperationId.parse(value['op_id']), _optional(value['status'], _text),
                       _optional(value['conclusion'], _text))


def _artifact(value):
    _object(value, {'artifact_id', 'name', 'expired'})
    return ArtifactEntry(_scalar(value['artifact_id'], int), _text(value['name']), _scalar(value['expired'], bool))


def _workflow(value):
    _object(value, {'path', 'state'})
    return WorkflowState(_text(value['path']), _text(value['state']))


def _listing(value, decode):
    _scalar(value, dict)
    if 'read' in value:
        return _read(value, decode)
    _object(value, {'filtered', 'pages'})

    def page(item):
        _object(item, {'items', 'total_count', 'next_link'})
        return Page(_array(item['items'], decode), _scalar(item['total_count'], int),
                    _scalar(item['next_link'], bool))

    return Listing(_array(value['pages'], page), _scalar(value['filtered'], bool))


def _run_status(value):
    _object(value, {'op_id', 'status', 'read_at'})
    return RunStatus(OperationId.parse(value['op_id']), _optional(value['status'], _text), _instant(value['read_at']))


def _catalog(value):
    if value is None:
        return None
    _object(value, {'units', 'states', 'stable', 'histories', 'approval', 'policy'})
    return CatalogReading(
        _array(value['units'], UnitId),
        _mapping(value['states'], _text, lambda item: _read(item, _state)),
        _mapping(value['stable'], _text, lambda item: _read(item, _stable)),
        _mapping(value['histories'], UnitId, lambda item: _read(item, lambda items: _array(items, _receipt))),
        _optional(value['approval'], lambda item: _read(item, _approval)),
        _optional(value['policy'], lambda item: _read(item, _policy)))


def _actions(value):
    _object(value, {'runs', 'run_status', 'artifacts', 'report_artifact', 'workflows'})
    return ActionsReading(
        _listing(value['runs'], _run),
        _mapping(value['run_status'], OperationId.parse, lambda item: _read(item, _run_status)),
        _mapping(value['artifacts'], OperationId.parse, lambda item: _listing(item, _artifact)),
        _text(value['report_artifact']), _listing(value['workflows'], _workflow))


def _convert(decode):
    try:
        return decode()
    except CaptureRefused:
        raise
    except (ValueError, TypeError, OverflowError, RecursionError) as error:
        raise CaptureRefused('invalid capture encoding or domain value') from error


def _document(capture):
    _scalar(capture, bytes)
    value = json.loads(capture.decode('utf-8'), object_pairs_hook=_unique_object, parse_constant=_reject_constant)
    _validate_strings(value)
    return _object(value, _CAPTURE)


class _Decoder:
    def __init__(self, resolve):
        _need(callable(resolve), 'resolve must be callable')
        self.resolve = resolve

    def report(self, value, metadata=frozenset()):
        _scalar(value, dict)
        if 'read' in value:
            _object(value, metadata | {'read'})
            return Read(ReadClass(_text(value['read'])))
        _object(value, metadata | {'report'})
        path = _text(value['report'])
        _need(_PATH.fullmatch(path) is not None
              and all(part not in ('', '.', '..') for part in path.split('/')), 'expected a relative report path')
        try:
            body = self.resolve(path)
        except Exception as error:
            raise CaptureRefused('report resolution failed') from error
        _need(type(body) is bytes, 'resolve must return bytes')
        return Read.of(body)

    def invocation(self, value):
        report = self.report(value, _INVOCATION)
        return Invocation(_scalar(value['step'], int), OperationId.parse(value['op_id']),
                          _scalar(value['exit_code'], int), report)

    def observation(self, value):
        _text(value['scenario'])
        _text(value['story'])
        return Observation(
            Environment(_text(value['environment'])), _instant(value['started_at']), _instant(value['finished_at']),
            _scalar(value['coherent'], bool), self.invocation(value['plan']), self.report(value['inspect']),
            _catalog(value['catalog']), _actions(value['actions']),
            _mapping(value['writes'], OperationId.parse, self.invocation), config_sha256=_sha256(value['config_sha256']))


def decode_capture(capture: bytes, resolve) -> Observation:
    """Decodifica bytes UTF-8; toda recusa é CaptureRefused, sem resultado parcial.

    Mapas podem omitir leituras: só o classificador decide a saúde de dados
    ausentes, incoerentes ou inconclusivos. Relatórios permanecem bytes opacos.
    """
    return _convert(lambda: _Decoder(resolve).observation(_document(capture)))


def read_capture(contract_body, capture: bytes, resolve):
    """Reutiliza read_health; o contrato é validado antes de resolver relatórios.

    O envelope JSON e seu ambiente são lidos sem E/S para chamar read_health.
    ContractRefused não é convertida em CaptureRefused nem em saúde inconclusiva.
    """
    def read():
        value = _document(capture)
        environment = Environment(_text(value['environment']))
        return read_health(contract_body, environment,
                           lambda contract, target: _Decoder(resolve).observation(value))

    return _convert(read)
