#!/usr/bin/env python3
"""Plan a self-healing decision from authenticated detector and D36 evidence (#214, #216).

``route_decision.decide(unidade, origem, achado, rota)`` takes a finding and a boolean (``rota['evidencia_validacao']``) and
trusts both. ``route_inputs`` produces them from bytes that its caller already authenticated. Its only effects are local
reads and it takes ``now`` from its caller. ``plan_daily`` uses the existing GitHub evidence readers and
returns a read-only plan. The D36 verdict is ``route_ci_build.route_readiness`` and the state of the route folder is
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

``sem_correcao_desde``: the Actions planner obtains this from the existing D49 state and the current detection.
The elapsed time ends at the confirmed detection instant. Without an authenticated observation the unit is ``HOLD``.

The verifier receives one immutable snapshot of the summary, leg reports and readiness files. The summary hash is
checked on the same bytes the verifier parses. The path interface captures bounded regular-file bytes without following
symlinks and refuses a file that changes while read. The Actions interface authenticates the ZIPs before capturing
their members directly in memory.

Nothing the files hold raises out of ``route_inputs``: a finding that cannot be read is ``HOLD`` and a route that cannot be read is
``NO_EVIDENCE`` or ``HOLD`` with its reason. Only a wrong argument of the caller (``max_age``, ``now``, ``unidade``, the digests,
``revisao``) raises ``ValueError``, and a programming error is not caught.

The Actions planner is for a trusted checkout of the protected revision. D36 binds its route inputs to that tree.
Applying an origin transition still requires admission by D19 and the operational gates.
"""
import base64
from datetime import datetime, timedelta, timezone
import hashlib
import importlib.util
from http.client import HTTPException
import math
import os
from pathlib import Path
import stat
import sys
from types import MappingProxyType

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


def _detector():
    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'src'))
    try:
        return _sibling('self_healing_detection_inputs', 'self_healing_detection_inputs.py')
    finally:
        sys.path.pop(0)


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
    return document, own[0], instant


def _urgency(trigger):
    """0 a move at once, 1 a 72 h window started and past, 2 any other window past, 3 the rest (the order of D21-R1)."""
    rd = _rd()
    if trigger['tipo'] == rd.RECEITA_REMOVIDA or trigger.get('severidade_oficial') in rd.IMEDIATAS:
        return 0
    if trigger.get('prazo_72h') == rd.VENCIDO:
        return 1 if trigger.get('janela') == 'INICIADA' else 2
    return 3


def _finding(unit, instant, sem_correcao_desde):
    """The ``achado`` of ``decide`` from one unit of the detector, or None when the unit has nothing; Hold when it cannot be mapped."""
    rd = _rd()
    _require(unit.get('acao') in ('NENHUMA', 'RELEASE_NOVA', 'REGISTRAR', 'SAIDA', 'ROTA_ALTERNATIVA'),
             f'ação da unidade que o elo não mapeia: {unit.get("acao")!r}')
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
            _require(_aware(sem_correcao_desde) and sem_correcao_desde <= instant,
                     'sem correção em nenhuma origem exige o instante de início (sem_correcao_desde)')
            achado['segundos_sem_correcao'] = int((instant - sem_correcao_desde).total_seconds())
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
def _signature(info):
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def _artifact_members(unidade, run):
    rcb = _rcb()
    suffix = f'r{run["id"]}-a{run["attempt"]}'
    artifacts = {f'{rcb.SUMMARY_ARTIFACT}{suffix}': ('summary.json',)}
    for arch in rcb.ARCHES:
        leg = f'{unidade}-{arch}'
        artifacts[f'{rcb.LEG_ARTIFACT}{leg}-{suffix}'] = (f'route-ci-{leg}.json', f'route-ci-readiness-{leg}.json')
    return artifacts


def _read_member(folder, name):
    before = os.stat(name, dir_fd=folder, follow_symlinks=False)
    _require(stat.S_ISREG(before.st_mode) and 0 < before.st_size <= FILE_LIMIT,
             f'{name} não é um arquivo regular dentro do limite')
    expected = _signature(before)
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=folder)
    with os.fdopen(fd, 'rb') as stream:
        opened = os.fstat(stream.fileno())
        _require(stat.S_ISREG(opened.st_mode) and _signature(opened) == expected,
                 f'{name} mudou antes da leitura da evidência')
        body = stream.read(FILE_LIMIT + 1)
        _require(len(body) == before.st_size and _signature(os.fstat(stream.fileno())) == expected
                 and _signature(os.stat(name, dir_fd=folder, follow_symlinks=False)) == expected,
                 f'{name} mudou durante a leitura da evidência')
    return body


def _local_snapshot(evidence, artifacts):
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    root = os.open(evidence, flags)
    captured = {}
    try:
        for artifact, names in artifacts.items():
            folder = os.open(artifact, flags, dir_fd=root)
            try:
                for name in names:
                    captured[f'{artifact}/{name}'] = _read_member(folder, name)
            finally:
                os.close(folder)
    finally:
        os.close(root)
    return captured


def _evidence(unidade, evidence, root, run, summary_sha256, revisao, max_age, now, snapshot):
    """``(readiness answer or None, reasons, provenance)``: the D36 reader called over files whose provenance was checked first."""
    rcb = _rcb()
    provenance = {'summary_sha256': summary_sha256, 'revisao': revisao}
    if not (isinstance(run, dict) and type(run.get('id')) is int and type(run.get('attempt')) is int and run['id'] > 0
            and run['attempt'] > 0):
        return None, ['o run autenticado não traz id e tentativa'], provenance
    if run.get('head_sha') != revisao:
        return None, ['o head_sha do run não é a revisão da árvore'], provenance
    try:
        members = _artifact_members(unidade, run)
        snapshot = MappingProxyType(_local_snapshot(evidence, members) if snapshot is None else dict(snapshot))
        summary = snapshot.get(f'{next(iter(members))}/summary.json')
        _require(isinstance(summary, bytes) and 0 < len(summary) <= FILE_LIMIT,
                 'o summary.json da execução não está disponível dentro do limite')
        _require(hashlib.sha256(summary).hexdigest() == summary_sha256,
                 'o SHA-256 do summary.json não é o autenticado')
        answer = rcb.route_readiness(None, Path(root), unidade, run, max_age=max_age, now=now, snapshot=snapshot)
    except Hold as error:
        return None, [str(error)], provenance
    except FileNotFoundError:
        return None, ['summary.json ou membro de perna ausente (FileNotFoundError)'], provenance
    except (OSError, ValueError, KeyError, TypeError, RecursionError, rcb.Failure) as error:
        return None, [f'a leitura da evidência falhou: {type(error).__name__}'], provenance
    provenance['inputs_sha256'] = answer.get('evidence', {}).get('inputs_sha256')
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
                 sem_correcao_desde=None, snapshot=None):
    """The inputs of ``route_decision.decide`` for ``unidade`` (see the module docstring).

    ``detection``: the bytes of ``deteccao.json``; ``detection_sha256`` and ``summary_sha256``: the digests the caller authenticated.
    ``evidence``: the folder of downloaded D36 artifacts, or None when ``snapshot`` carries their bytes.
    ``root``: the checkout of the tree at ``revisao``.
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
        _, unit, instant = _read_detection(detection, detection_sha256, unidade, now, max_age)
        achado = _finding(unit, instant, sem_correcao_desde.astimezone(timezone.utc) if _aware(sem_correcao_desde) else sem_correcao_desde)
    except OverflowError:
        result['razoes'].append('sem_correcao_desde não cabe no calendário')
        return result
    except Hold as hold:
        result['razoes'].append(str(hold))
        return result
    answer, reasons, provenance = _evidence(unidade, evidence, root, run, summary_sha256, revisao, max_age, now, snapshot)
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


def _actions_attempt(github, publication, run, attempt, workflow, events, source):
    _require(type(run) is int and run > 0 and type(attempt) is int and attempt > 0,
             f'{source}: identidade da tentativa inválida')
    row = publication.factory_run(github.json('GET', f'/actions/runs/{run}/attempts/{attempt}'),
                                  workflow, events, source)
    _require((row['id'], row['run_attempt'], row.get('status')) == (run, attempt, 'completed'),
             f'{source}: tentativa divergente ou não concluída')
    return row


def _no_fix_start(publication, document, unit, seen, now, history):
    if unit['gatilhos_seletor'] or any(item.get('acao') == 'RELEASE_NOVA' for item in unit['achados']):
        return None, None
    pending = {item['id'] for item in unit['achados']
               if item.get('acao') == 'REGISTRAR' and item.get('wolfi') == 'SEM_CORRECAO'}
    if not pending:
        return None, None
    previous, comment, invalid = history
    _require(not invalid, 'o estado publicado da contagem D49 não pôde ser autenticado')
    summary = publication.rd.summarize(document, now=publication.rd._text(now), previous=previous)
    candidates = [item for item in summary['contagens']
                  if item['unidade'] == unit['unidade'] and item['achado'] in pending
                  and item['estado'] == publication.rd.COUNT_CONFIRMED and _instant(item['confirmado_em']) == seen]
    _require(candidates, 'a D49 não confirmou uma contagem para o achado atual')
    count = min(candidates, key=lambda item: (_instant(item['desde']), item['achado']))
    return _instant(count['desde']), {'issue': publication.ISSUE, 'comment': comment, 'achado': count['achado'],
                                     'desde': count['desde'], 'confirmado_em': count['confirmado_em']}


def _stable_proof(document, unit, seen, now, max_age, publication):
    evidence = document['disponibilidade'].get('evidencias')
    own = [item for item in evidence if isinstance(item, dict) and item.get('unidade') == unit['unidade']] \
        if isinstance(evidence, list) else []
    _require(len(own) == 1 and isinstance(unit.get('release'), str) and own[0].get('release') == unit['release'],
             'o detector não vincula uma única leitura stable à release da unidade')
    proof = own[0]
    read = proof.get('leitura')
    promotion = proof.get('promocao')
    observed = _instant(read.get('observada_em')) if isinstance(read, dict) else None
    _require(_aware(observed) and observed <= seen and now - observed <= max_age,
             'a observação stable da unidade está ausente ou fora da janela')
    _require(isinstance(promotion, dict) and isinstance(promotion.get('operacao'), str)
             and _sha256(proof.get('registro_da_release_sha256')),
             'a procedência da leitura, promoção ou registro da release está incompleta')
    for item, member in ((read, 'independent-read.json'), (promotion, '3-promote.json')):
        zipped = item.get('zip')
        _require(item.get('membro') == member and _sha256(item.get('sha256'))
                 and isinstance(item.get('sha'), str) and publication.COMMIT.fullmatch(item['sha'])
                 and isinstance(zipped, dict) and type(zipped.get('id')) is int and zipped['id'] > 0
                 and isinstance(zipped.get('digest'), str) and publication.ZIP_DIGEST.fullmatch(zipped['digest']),
                 f'a procedência de {member} está incompleta')
    return {'release': unit['release'], 'leitura': read, 'promocao': promotion,
            'registro_da_release_sha256': proof['registro_da_release_sha256']}


def _protected_declaration(github, selector, revisao):
    remote = github.json('GET', '/contents/pipeline/route-origins.json', {'ref': revisao})
    _require(isinstance(remote, dict) and remote.get('type') == 'file' and remote.get('encoding') == 'base64'
             and remote.get('path') == 'pipeline/route-origins.json' and isinstance(remote.get('content'), str)
             and type(remote.get('size')) is int and 0 < remote['size'] <= selector.DECLARATION_LIMIT,
             'declaração protegida de origens indisponível')
    raw = base64.b64decode(remote['content'].replace('\n', ''), validate=True)
    _require(len(raw) == remote['size'], 'declaração protegida de origens incompleta')
    return raw


def _result(unidade, revisao):
    return {'registro': 'self-healing-route-plan/v1', 'unidade': unidade, 'estado': HOLD, 'codigo': 'ENTRADAS_RECUSADAS',
            'evidencia': NO_EVIDENCE, 'decisao': None, 'proposta': None, 'proveniencia': {'revisao': revisao}, 'razoes': []}


def _check_revision(github, publication, revisao):
    _require(isinstance(revisao, str) and publication.COMMIT.fullmatch(revisao), 'revisão protegida inválida')
    ref = github.json('GET', '/git/ref/heads/develop')
    _require(ref.get('ref') == 'refs/heads/develop' and ref.get('object', {}).get('sha') == revisao,
             'a revisão não é a ponta protegida de develop')


def _read_detector(github, artifacts, publication, producer, run, attempt, digest, now):
    _require(isinstance(digest, str) and publication.ZIP_DIGEST.fullmatch(digest), 'digest do ZIP do detector obrigatório')
    row = _actions_attempt(github, publication, run, attempt, publication.DETECTION_WORKFLOW,
                           publication.ACCEPTED_EVENTS, 'DETECCAO')
    name = f'{publication.DETECTION_ARTIFACT}{run}-a{attempt}'
    archive, artifact = artifacts.artifact(row, name, 2 * publication.DETECTION_LIMIT)
    _require(artifact['digest'] == digest, 'o ZIP do detector diverge do pin')
    member = publication.DETECTION_MEMBER
    raw = producer.zip_members(archive, (member,), publication.DETECTION_LIMIT)[member]
    try:
        document = _rcb().strict_json(raw.decode('utf-8'), 'detection')
    except (UnicodeDecodeError, _rcb().Failure, ValueError, RecursionError):
        raise Hold('o relatório do detector não é JSON estrito') from None
    available = publication.detection_availability(document, row, now)
    return raw, document, available, dict(publication.reference(row), **artifact)


def _plan_unit(artifacts, publication, producer, origins, detection, row, root, now, unidade, revisao,
               cache, history):
    result = _result(unidade, revisao)
    proof = result['proveniencia']
    raw, document, available, proof['detector'] = detection
    max_age = producer.MAX_AGE
    try:
        raw_sha = hashlib.sha256(raw).hexdigest()
        _, unit, seen = _read_detection(raw, raw_sha, unidade, now, max_age)
        _require(available['estado'] != 'INDISPONIVEL' and unidade not in available['unidades']
                 and unit.get('acao') != 'INDETERMINADO', 'o detector não concluiu para esta unidade')
        proof['stable'] = _stable_proof(document, unit, seen, now, max_age, publication)
        start, clock = _no_fix_start(publication, document, unit, seen, now, history)
        if clock is not None:
            proof['contagem_d49'] = clock
        certifier = _sibling('route_certification', 'route_certification.py')
        run = certifier.run_of(row)
        members = _artifact_members(unidade, run)
        if unidade not in _rcb().discover(root):
            # A unit without a D36 leg can still be kept or warned about by the selector.
            summary_name = next(iter(members))
            members = {summary_name: members[summary_name]}
        snapshot = {}
        proof['d36_artifacts'] = []
        for name, expected in members.items():
            if name not in cache:
                archive, artifact = artifacts.artifact(row, name, FILE_LIMIT)
                cache[name] = producer.zip_members(archive, expected, FILE_LIMIT), artifact
            captured, artifact = cache[name]
            snapshot.update({f'{name}/{key}': value for key, value in captured.items()})
            proof['d36_artifacts'].append(artifact)
        summary = snapshot[f'{next(iter(members))}/summary.json']
        inputs = route_inputs(unidade, detection=raw, detection_sha256=raw_sha, evidence=None, root=root, run=run,
                              summary_sha256=hashlib.sha256(summary).hexdigest(), revisao=revisao, max_age=max_age,
                              now=now, sem_correcao_desde=start, snapshot=snapshot)
        proof.update(inputs['proveniencia'])
        result.update(evidencia=inputs['evidencia'], razoes=inputs['razoes'])
        if inputs['estado'] == HOLD:
            return result
        rd = _rd()
        declaration, declared_origins = origins
        origin = rd.origem_de(declared_origins, unidade)
        decision = rd.decide(unidade, origin, **inputs['entradas'])
        result['decisao'] = decision
        origins_sha = hashlib.sha256(declaration).hexdigest()
        proof['origens_sha256'] = origins_sha
        if decision['decisao'] == rd.TROCAR:
            proposal = {'change_class': 'origin_transition', 'unidade': unidade, 'base_sha': revisao,
                        'origem': origin, 'destino': decision['origem_destino'], 'origens_sha256': origins_sha}
            result.update(codigo='CHANGE_CLASS_NOT_SUPPORTED', proposta=proposal)
        elif decision['motivo'] not in ('ROTA_NAO_VALIDADA', 'SEM_ROTA'):
            result.update(estado=PRONTO, codigo='SEM_ALTERACAO')
        else:
            result.update(codigo=decision['motivo'])
    except (Hold, producer.Unavailable) as error:
        result['razoes'].append(str(error))
    except (publication.ReadFailed, publication.Refused, publication.rd.InvalidInput, HTTPException, OSError,
            ValueError, KeyError, TypeError, AttributeError, RecursionError, _rcb().Failure) as error:
        result['razoes'].append(getattr(error, 'code', type(error).__name__))
    return result


def _evidence_client(github, producer):
    repo = github.json('GET', '')
    owner = repo.get('owner')
    _require(repo.get('full_name') == producer.REPOSITORY and type(repo.get('id')) is int and repo['id'] > 0
             and isinstance(owner, dict) and type(owner.get('id')) is int and owner['id'] > 0,
             'repositório de evidência divergente')
    identity = producer.ProducerIdentity(producer.REPOSITORY, repo['id'], owner['id'])
    return producer.GitHubEvidence(identity, github.transport.token)


def plan_daily(github, capture, *, root, revisao, now, history):
    """Compute the diagnostic plans before publishing the existing daily D49 state."""
    result = {'estado': HOLD, 'codigo': 'ENTRADAS_RECUSADAS', 'planos': []}
    if capture.get('estado') == 'INDISPONIVEL':
        return dict(result, codigo=capture.get('codigo', 'DETECCAO_INDISPONIVEL'))
    publication = _sibling('resumo_diario_publicacao', 'resumo_diario_publicacao.py')
    producer = _detector()
    selector = _sibling('route_select', 'route_select.py')
    try:
        _check_revision(github, publication, revisao)
        listing = github.json('GET', '/actions/workflows/ci.yml/runs',
                              {'head_sha': revisao, 'branch': 'develop', 'event': 'push', 'per_page': 2})
        runs = listing.get('workflow_runs')
        _require(type(listing.get('total_count')) is int and listing['total_count'] == 1
                 and isinstance(runs, list) and len(runs) == 1, 'push da D36 ausente ou ambíguo na revisão')
        found = publication.factory_run(runs[0], 'ci.yml', ('push',), 'D36')
        row = _actions_attempt(github, publication, found['id'], found['run_attempt'], 'ci.yml', ('push',), 'D36')
        _require(row['head_sha'] == revisao, 'o push da D36 diverge da revisão protegida')
        completed = publication.run_instant(row.get('updated_at'), 'D36')
        _require(timedelta(0) <= now - completed <= producer.MAX_AGE, 'o push da D36 está fora da janela')
        artifacts = _evidence_client(github, producer)
        detection = _read_detector(github, artifacts, publication, producer, capture['run'], capture['tentativa'],
                                   capture['zip_digest'], now)
        _require(detection[3]['id'] == capture['artifact_id'] and detection[3]['source_sha'] == capture['source_sha'],
                 'a leitura do plano diverge do artifact consumido pelo resumo')
        declaration = _protected_declaration(github, selector, revisao)
        origins = (declaration, selector.parse_declaration(declaration))
        cache = {}
        units = detection[1]['unidades']
        allowed = {item.unit_id for item in producer.canonical_units()}
        _require(all(unit['unidade'] in allowed for unit in units), 'o detector contém unidade fora do catálogo')
        result['planos'] = [_plan_unit(artifacts, publication, producer, origins, detection, row, root, now,
                                      unit['unidade'], revisao, cache, history)
                            for unit in units]
        if all(row['estado'] == PRONTO for row in result['planos']):
            result.update(estado=PRONTO, codigo='SEM_ALTERACAO')
        else:
            result['codigo'] = 'PLANOS_EM_HOLD'
    except (Hold, producer.Unavailable, publication.ReadFailed, publication.Refused, HTTPException, OSError,
            ValueError, KeyError, TypeError, AttributeError, RecursionError) as error:
        result['razoes'] = [str(error) if isinstance(error, (Hold, producer.Unavailable))
                            else getattr(error, 'code', type(error).__name__)]
    return result
