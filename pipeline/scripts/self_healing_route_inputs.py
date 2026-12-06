#!/usr/bin/env python3
"""The link of the self-healing (#214, #216): the finding of a unit and the evidence of its route, as the inputs of ``decide``.

``route_decision.decide(unidade, origem, achado, rota)`` takes a finding and a boolean (``rota['evidencia_validacao']``) and
trusts both. This module is the one that produces them from files that the caller already downloaded and authenticated, and it
delivers evidence only when its provenance can be checked. It is pure and deterministic: it reads files, never reaches the
network, writes nothing and reads no clock (``now`` is the caller's). It decides nothing: it is not a selector and not a second
D36 verifier. The D36 verdict is ``route_ci_build.route_readiness`` and the state of the route folder is
``route_decision.estado_da_rota``; both are called, none is copied.

``route_inputs(...)`` answers ``{'estado', 'unidade', 'entradas', 'evidencia', 'razoes', 'proveniencia'}``:

* ``estado`` ``PRONTO``: ``entradas`` is ``{'achado', 'rota'}``, to be passed to ``decide`` as they are (the origin is read by the
  caller from the declaration). ``estado`` ``HOLD``: the finding itself has no provenance and ``entradas`` is None: ``decide`` must
  not be called with a guess.
* ``evidencia`` is the verdict of the D36 reader, or ``NO_EVIDENCE``. ``rota['evidencia_validacao']`` is True only when the reader
  said ``VALIDATED`` for this unit, both architectures passed, and every check below held. Anything else is False: without
  evidence ``decide`` answers ``AVISAR``, never ``TROCAR``.

Provenance of the evidence (each failure is ``NO_EVIDENCE`` with its reason; none is a default):

* the SHA-256 of ``summary.json`` is the one the caller authenticated;
* ``max_age`` is required (a positive ``timedelta``, no default and no "none") and ``now`` is an aware instant: the reader refuses a
  run past that age or in the future;
* the run is the push run of ``ci.yml`` on ``develop`` (the reader refuses a pull request, another branch or another workflow) and
  its ``head_sha`` is the ``revisao`` the caller says the tree is at;
* the reader binds every leg and readiness file to the run and attempt, the summary to its legs, and the inputs of the route
  (``inputs_sha256``) to the bytes they had in the run: a changed input is ``NO_EVIDENCE``;
* both architectures are in the answer, each ``PASS``.

Provenance of the finding: the report of the detector (``deteccao.json``) arrives as bytes with the SHA-256 the caller
authenticated, is read as strict JSON, is no older than ``max_age``, and names the unit asked for. The finding is the most urgent
trigger of the unit (a removed recipe or a CRITICAL/HIGH fix at the vendor, then a MEDIUM/LOW window with a proven start, then the
rest); with no trigger it is the finding of Wolfi's fix or of no fix anywhere. A unit whose action the link does not map
(``INDETERMINADO``, an unknown action) is ``HOLD``, never "no finding".

``sem_correcao_desde``: for the trigger ``SEM_CORRECAO`` the elapsed time needs a start. The caller gives the instant since which
no fix is proven in any origin (a proven start, or the monitor's first sighting, which is an upper bound of the start); the
elapsed seconds are then a lower bound of the real time, so the 30-day warning is never early. Without it the unit is ``HOLD``.

Race on ``summary.json`` (R22 P2-1): the reader opens the file by itself, so the bytes it parses are not the ones hashed here.
The module therefore looks at the file before and after the reader: the SHA-256 and the stat signature (device, inode, size,
mtime and ctime) must be the same in both looks, otherwise the evidence is ``NO_EVIDENCE``. This reduces the window, it does not
close it: a writer that replaces the bytes and puts them back inside the call is seen only through the stat signature, and that
cannot tell a write from the original when the file system stamps times coarsely. The integrated reader takes a path, not bytes,
so a full fix needs the reader to accept the verified bytes. The evidence folder must be the caller's own and not writable by
anyone else during the call. The leg reports and readiness files are read by the reader only (the readiness ones are bound by the
hashes in the summary).

Nothing the files hold raises out of ``route_inputs``: a finding that cannot be read is ``HOLD`` and a route that cannot be read is
``NO_EVIDENCE`` or ``HOLD`` with its reason. Only a wrong argument of the caller (``max_age``, ``now``, ``unidade``, the digests,
``revisao``) raises ``ValueError``, and a programming error is not caught.

What it does not prove: that the checkout at ``root`` is the commit ``revisao`` (the inputs digest binds the route's bytes, not
the commit), that the caller authenticated the downloads, the ``severidade_nivel`` accepted by the Owner, the application of a
switch, or any gate by family.
"""
from datetime import datetime, timedelta, timezone
import hashlib
import importlib.util
import math
from pathlib import Path
import sys

NO_EVIDENCE = 'NO_EVIDENCE'
VALIDATED = 'VALIDATED'
PRONTO, HOLD = 'PRONTO', 'HOLD'
DETECTOR = 'tools/wolfi_monitor/detecta_diaria'
FILE_LIMIT = 16 * 1024 * 1024


def _sibling(name, filename):
    """A module of this folder by file, so ``python -I`` needs no import path (as ``route_certification`` loads its own)."""
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(filename))
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    try:
        spec.loader.exec_module(module)
    except BaseException:
        del sys.modules[name]
        raise
    return module


def _rcb():
    return _sibling('route_ci_build', 'route_ci_build.py')


def _rd():
    return _sibling('route_decision', 'route_decision.py')


class Hold(Exception):
    """The finding has no provenance, or the detector says what the link does not map."""


def _require(condition, reason):
    if not condition:
        raise Hold(reason)


def _sha256(value):
    return isinstance(value, str) and len(value) == 64 and all(c in '0123456789abcdef' for c in value)


def _instant(text):
    try:
        return datetime.fromisoformat(text.replace('Z', '+00:00'))
    except (AttributeError, ValueError):
        return None


def _aware(value):
    return isinstance(value, datetime) and value.tzinfo is not None and value.utcoffset() is not None


# --- the finding -----------------------------------------------------------------------------------
def _read_detection(raw, expected_sha256, unidade, now, max_age):
    """The unit's entry of ``deteccao.json`` from its authenticated bytes (Hold when anything about it is not proved)."""
    _require(isinstance(raw, bytes) and len(raw) <= FILE_LIMIT, 'o relatório do detector não chegou como bytes dentro do limite')
    _require(hashlib.sha256(raw).hexdigest() == expected_sha256, 'o SHA-256 do relatório do detector não é o autenticado')
    rcb = _rcb()
    try:
        document = rcb.strict_json(raw.decode('utf-8'), 'detection')
    except (UnicodeDecodeError, rcb.Failure, ValueError, RecursionError):
        raise Hold('o relatório do detector não é JSON estrito') from None
    _require(isinstance(document, dict) and type(document.get('esquema')) is int and document['esquema'] == 1 and document.get('ferramenta') == DETECTOR
             and isinstance(document.get('unidades'), list), 'o relatório não é o do detector #215')
    instant = _instant(document.get('agora'))
    _require(_aware(instant) and timedelta(0) <= now - instant <= max_age, f'o relatório do detector não está dentro de {max_age}')
    own = [item for item in document['unidades'] if isinstance(item, dict) and item.get('unidade') == unidade]
    _require(len(own) == 1, f'o relatório não traz {unidade} exatamente uma vez')
    return own[0], instant


def _urgency(trigger):
    """0 a move at once, 1 a 72 h window started and past, 2 any other window past, 3 the rest (the order of D21-R1)."""
    rd = _rd()
    if trigger['tipo'] == rd.RECEITA_REMOVIDA or trigger.get('severidade_oficial') in rd.IMEDIATAS:
        return 0
    if trigger.get('prazo_72h') == rd.VENCIDO:
        return 1 if trigger.get('janela') == 'INICIADA' else 2
    return 3


def _finding(unit, instant, now, sem_correcao_desde):
    """The ``achado`` of ``decide`` from one unit of the detector, or None when the unit has nothing; Hold when it cannot be mapped."""
    rd = _rd()
    triggers = unit.get('gatilhos_seletor')
    items = unit.get('achados')
    _require(isinstance(triggers, list) and isinstance(items, list) and all(isinstance(i, dict) for i in triggers + items),
             'a unidade não traz achados e gatilhos no formato do detector')
    supplier = unit.get('fornecedor')
    _require(supplier is None or isinstance(supplier, dict), 'o fornecedor da unidade não está no formato do detector')
    achado = None
    if triggers:
        _require(all(t.get('tipo') in (rd.CORRECAO_SO_NO_FORNECEDOR, rd.RECEITA_REMOVIDA) for t in triggers),
                 'gatilho que o elo não conhece')
        trigger = min(enumerate(triggers), key=lambda pair: (_urgency(pair[1]), pair[0]))[1]
        count = {key: trigger.get(key) for key in rd.CONTAGEM_CHAVES}
        _require(None not in (count['tipo'], count['regra'], count['base'], count['agora']), 'gatilho sem a contagem do dado_seletor')
        _require(all(type(count[key]) in (int, float) and math.isfinite(count[key]) for key in ('horas_min', 'horas_max')
                     if count[key] is not None), 'a contagem do gatilho traz horas que não são números finitos')
        _require(_instant(count['agora']) == instant, 'a contagem do gatilho não é do instante do relatório')
        achado = {'gatilho': trigger['tipo'], 'contagem': count}
        if trigger['tipo'] == rd.CORRECAO_SO_NO_FORNECEDOR:
            _require(trigger.get('severidade_oficial') in rd.SEVERIDADES, 'gatilho sem severidade oficial conhecida')
            achado['severidade'] = trigger['severidade_oficial']
    elif unit.get('acao') in ('NENHUMA', 'RELEASE_NOVA', 'REGISTRAR', 'SAIDA'):
        fixed = [i for i in items if i.get('acao') == 'RELEASE_NOVA']
        pending = [i for i in items if i.get('acao') == 'REGISTRAR']
        _require(all(i.get('wolfi') == 'SEM_CORRECAO' for i in pending), 'REGISTRAR que não é falta de correção em toda origem')
        if fixed:
            achado = {'gatilho': rd.WOLFI_CORRIGIU, 'severidade': _policy(fixed)}
        elif pending:
            achado = {'gatilho': rd.SEM_CORRECAO, 'severidade': _policy(pending)}
            _require(_aware(sem_correcao_desde) and sem_correcao_desde <= now,
                     'sem correção em nenhuma origem exige o instante de início (sem_correcao_desde)')
            achado['segundos_sem_correcao'] = int((now - sem_correcao_desde).total_seconds())
    else:
        raise Hold(f'ação da unidade que o elo não mapeia: {unit.get("acao")!r}')
    if achado is not None and (supplier or {}).get('suportada') is False:
        achado['versao_sem_suporte'] = True
    return achado


def _policy(items):
    """The highest official severity among ``items`` (CRITICAL first); Hold when any is not one of the four."""
    rd = _rd()
    severities = [item.get('severidade_politica') for item in items]
    _require(all(s in rd.SEVERIDADES for s in severities), 'achado sem severidade oficial conhecida')
    return min(severities, key=rd.SEVERIDADES.index)


# --- the evidence of the route ---------------------------------------------------------------------
def _signature(path):
    """What the file system says of a file: it changes when the file is written or replaced (ctime cannot be set by a writer)."""
    stat = path.stat()
    return stat.st_dev, stat.st_ino, stat.st_size, stat.st_mtime_ns, stat.st_ctime_ns


def _evidence(unidade, evidence, root, run, summary_sha256, revisao, max_age, now):
    """``(readiness answer or None, reasons, provenance)``: the D36 reader called over files whose provenance was checked first."""
    rcb = _rcb()
    provenance = {'summary_sha256': summary_sha256, 'revisao': revisao}
    if not (isinstance(run, dict) and type(run.get('id')) is int and type(run.get('attempt')) is int and run['id'] > 0
            and run['attempt'] > 0):
        return None, ['o run autenticado não traz id e tentativa'], provenance
    if run.get('head_sha') != revisao:
        return None, ['o head_sha do run não é a revisão da árvore'], provenance
    summary = Path(evidence) / f'{rcb.SUMMARY_ARTIFACT}r{run["id"]}-a{run["attempt"]}' / 'summary.json'
    try:
        if summary.is_symlink() or not summary.is_file():
            return None, ['o summary.json da execução não está lá'], provenance
        before = _signature(summary)
        if before[2] > FILE_LIMIT:
            return None, ['o summary.json da execução não está lá'], provenance
        digest = hashlib.sha256(summary.read_bytes()).hexdigest()
    except OSError:
        return None, ['o summary.json da execução não pôde ser lido'], provenance
    if digest != summary_sha256:
        return None, ['o SHA-256 do summary.json não é o autenticado'], provenance
    try:
        answer = rcb.route_readiness(Path(evidence), Path(root), unidade, run, max_age=max_age, now=now)
        route = rcb.discover(Path(root)).get(unidade)
        provenance['inputs_sha256'] = rcb.inputs_digest(Path(root), route) if route is not None else None
    except (OSError, ValueError, KeyError, TypeError, RecursionError, rcb.Failure) as error:
        return None, [f'a leitura da evidência falhou: {type(error).__name__}'], provenance
    try:
        unchanged = _signature(summary) == before and hashlib.sha256(summary.read_bytes()).hexdigest() == summary_sha256
    except OSError:
        unchanged = False
    if not unchanged:
        return None, ['o summary.json mudou durante a leitura da evidência'], provenance
    provenance.update(run_id=run['id'], attempt=run['attempt'], event=run.get('event'), head_branch=run.get('head_branch'))
    return answer, list(answer.get('reasons', [])), provenance


def _validated(answer, unidade, run):
    """True only for what the reader calls validated, for this unit, this run, with both architectures passing."""
    rcb = _rcb()
    if not isinstance(answer, dict) or answer.get('verdict') != VALIDATED or answer.get('validated') is not True:
        return False
    found = answer.get('evidence') or {}
    legs = found.get('legs')
    return (answer.get('unit') == unidade and (found.get('run_id'), found.get('attempt')) == (run['id'], run['attempt'])
            and isinstance(legs, dict) and set(legs) == set(rcb.ARCHES)
            and all(isinstance(leg, dict) and leg.get('result') == 'PASS' for leg in legs.values()))


def route_inputs(unidade, *, detection, detection_sha256, evidence, root, run, summary_sha256, revisao, max_age, now,
                 sem_correcao_desde=None):
    """The inputs of ``route_decision.decide`` for ``unidade`` (see the module docstring).

    ``detection``: the bytes of ``deteccao.json``; ``detection_sha256`` and ``summary_sha256``: the digests the caller authenticated.
    ``evidence``: the folder where the artifacts of the D36 run were downloaded. ``root``: the checkout of the tree at ``revisao``.
    ``run``: the run as the caller authenticated it from the API (``path``, ``event``, ``head_branch``, ``head_sha``, ``id``,
    ``attempt``, ``completed_at``). ``max_age``: a positive ``timedelta``, required. ``now``: an aware instant."""
    rd = _rd()
    if not (isinstance(max_age, timedelta) and max_age > timedelta(0)):
        raise ValueError('max_age é obrigatório: um timedelta positivo, sem padrão')
    if not _aware(now):
        raise ValueError('now é o instante do chamador, com fuso')
    if not (isinstance(unidade, str) and rd.UNIDADE.fullmatch(unidade)):
        raise ValueError('unidade fora da forma')
    if not (_sha256(detection_sha256) and _sha256(summary_sha256)):
        raise ValueError('os SHA-256 autenticados são obrigatórios')
    if not (isinstance(revisao, str) and len(revisao) == 40 and all(c in '0123456789abcdef' for c in revisao)):
        raise ValueError('revisao é um SHA de 40 hexadecimais')
    now = now.astimezone(timezone.utc)
    result = {'unidade': unidade, 'estado': HOLD, 'entradas': None, 'evidencia': NO_EVIDENCE, 'razoes': [], 'proveniencia': {}}
    try:
        unit, instant = _read_detection(detection, detection_sha256, unidade, now, max_age)
        achado = _finding(unit, instant, now, sem_correcao_desde.astimezone(timezone.utc) if _aware(sem_correcao_desde) else sem_correcao_desde)
    except OverflowError:
        result['razoes'].append('sem_correcao_desde não cabe no calendário')
        return result
    except Hold as hold:
        result['razoes'].append(str(hold))
        return result
    answer, reasons, provenance = _evidence(unidade, evidence, root, run, summary_sha256, revisao, max_age, now)
    validated = _validated(answer, unidade, run)
    if answer is not None and not validated and not reasons:
        reasons = ['a evidência não é VALIDATED para as duas arquiteturas']
    try:
        pasta = rd.estado_da_rota(root, unidade, evidencia_validacao=validated)
    except (OSError, UnicodeDecodeError) as error:
        result['razoes'] += [f'a pasta de release da unidade não pôde ser lida: {type(error).__name__}']
        return result
    verdict = VALIDATED if validated else answer['verdict'] if answer is not None and answer.get('verdict') != VALIDATED \
        else NO_EVIDENCE
    result.update(estado=PRONTO, entradas={'achado': achado, 'rota': pasta}, evidencia=verdict, razoes=reasons,
                  proveniencia=dict(provenance, detection_sha256=detection_sha256, detection_at=instant.isoformat()))
    return result
