"""Daily summary of the D21 self-healing in DEV, and the rule of the owner's notice (#220, item f of #214).

Pure: data in, data out. This module reads no file, clock, environment, network or AWS, writes nothing
and starts no process. The caller gives every input, the instant included, and publishes the result;
publishing and the daily trigger are outside #220 (reservation 7021492642; scheduling is #179's).

Inputs of ``summarize``:
- ``detection``: the document of the daily detection of #215 (``tools/wolfi_monitor/detecta_diaria``,
  ``esquema`` 1), as written by that tool. Its per-unit ``acao`` and per-finding ``acao`` are used as
  they come: ``REGISTRAR`` is that tool's reading of "no fix anywhere" (D21), never decided here.
- ``previous``: the summary of the previous run (this module's own output), or None on the first day.
- ``failures``: the chain failures of the day, each ``{'unidade', 'tipo', 'etapa', 'detalhe'}`` with
  ``tipo`` GATE_REPROVADO or CADEIA_PARADA (D21: a failed gate stops the chain and tells the owner).
- ``origins``: optional ``{unit: 'WOLFI' | 'ROTA_ALTERNATIVA'}`` from b) #216; a unit without it
  shows ``NAO_INFORMADA``.
- ``now``: the instant of the summary, ``YYYY-MM-DDThh:mm:ssZ``.

The notice (D21; body of #220): only on a failure of the day, or on a finding with no fix anywhere for
more than 30 days; with neither, no notice. Each run repeats the notice while its condition holds
(question P2 of #220, alternative a). The 30 days count from ``desde``: the detection instant of the
first run in which the finding was ``REGISTRAR``, carried from ``previous`` while it stays so. It is a
lower bound: the finding may be older than the first summary that saw it. A finding that leaves
``REGISTRAR`` drops out, and if it comes back its count starts again.

The 72 hours are the detection's own reading (``gatilhos_seletor``): this module shows the deadline,
``inicio + 72 h`` (or ``inicio`` for an immediate rule), and the detection's state of it.
"""
from datetime import datetime, timedelta, timezone
import re

RECORD, SCHEMA = 'resumo-diario', 1
DETECTION_TOOL, DETECTION_SCHEMA = 'tools/wolfi_monitor/detecta_diaria', 1
ACTIONS = ('SAIDA', 'ROTA_ALTERNATIVA', 'RELEASE_NOVA', 'INDETERMINADO', 'REGISTRAR', 'NENHUMA',
           'SEM_RELEASE_STABLE')
DEADLINE_STATES = ('VENCIDO', 'NAO_VENCIDO', 'INDETERMINADO')
RULES = {'72h': timedelta(hours=72), 'imediata': timedelta(0)}
FAILURE_TYPES = ('GATE_REPROVADO', 'CADEIA_PARADA')
ORIGINS = ('WOLFI', 'ROTA_ALTERNATIVA')
# D21, "me avisa se passar de 30 dias": strictly more than 30 days (question P1 of #220, alternative a).
NOTICE_AFTER = timedelta(days=30)
# The summary of a day reads the detection of that day: at most this old, and never later than ``now``.
DETECTION_MAX_AGE = timedelta(hours=24)
INSTANT = re.compile(r'([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})Z')
UNIT = re.compile(r'[a-z0-9]+(?:-[a-z0-9]+)*')


class InvalidInput(ValueError):
    """An input that is not what this module reads; nothing is summarized from it."""


def _instant(value, what):
    found = INSTANT.fullmatch(value) if isinstance(value, str) else None
    if found is None:
        raise InvalidInput(f'{what}: not an instant YYYY-MM-DDThh:mm:ssZ')
    try:   # the constructor, not strptime: no lazy import of _strptime, and no locale
        return datetime(*(int(part) for part in found.groups()), tzinfo=timezone.utc)
    except ValueError:
        raise InvalidInput(f'{what}: not a calendar instant') from None


def _text(value):
    return value.strftime('%Y-%m-%dT%H:%M:%SZ')


def _require(condition, message):
    if not condition:
        raise InvalidInput(message)


def _units(detection, now):
    """The detection's units, checked, and its instant."""
    _require(isinstance(detection, dict), 'detection: not an object')
    _require(detection.get('esquema') == DETECTION_SCHEMA and detection.get('ferramenta') == DETECTION_TOOL,
             'detection: not the #215 detection, esquema 1')
    seen = _instant(detection.get('agora'), 'detection.agora')
    _require(seen <= now, 'detection: later than the summary')
    _require(now - seen <= DETECTION_MAX_AGE, 'detection: older than one day')
    units = detection.get('unidades')
    _require(isinstance(units, list) and units, 'detection: no unit')
    names = set()
    for unit in units:
        _require(isinstance(unit, dict) and isinstance(unit.get('unidade'), str)
                 and UNIT.fullmatch(unit['unidade']) is not None, 'detection: a unit without a name')
        _require(unit['unidade'] not in names, f'detection: unit {unit["unidade"]} twice')
        names.add(unit['unidade'])
        _require(unit.get('acao') in ACTIONS, f'{unit["unidade"]}: unknown action')
        for key in ('achados', 'gatilhos_seletor'):
            _require(isinstance(unit.get(key, []), list), f'{unit["unidade"]}.{key}: not a list')
        for finding in unit.get('achados', []):
            _require(isinstance(finding, dict) and isinstance(finding.get('id'), str) and finding['id']
                     and finding.get('acao') in ACTIONS, f'{unit["unidade"]}: a finding without id or action')
        for trigger in unit.get('gatilhos_seletor', []):
            _require(isinstance(trigger, dict) and trigger.get('regra') in RULES
                     and trigger.get('prazo_72h') in DEADLINE_STATES, f'{unit["unidade"]}: an unknown trigger')
    return seen, units


def _carried(previous, seen, now, names):
    """``{(unit, finding): desde}`` from the previous summary, checked to come before this one."""
    if previous is None:
        return {}
    _require(isinstance(previous, dict) and previous.get('registro') == RECORD
             and previous.get('esquema') == SCHEMA, 'previous: not a daily summary, esquema 1')
    _require(_instant(previous.get('agora'), 'previous.agora') < now, 'previous: not before this summary')
    _require(_instant(previous.get('deteccao_agora'), 'previous.deteccao_agora') < seen,
             'previous: its detection is not before this one')
    carried = {}
    for unit in previous.get('unidades', []):
        for item in unit.get('sem_correcao', []):
            desde = _instant(item.get('desde'), 'previous.sem_correcao.desde')
            _require(desde < seen, 'previous: a count that starts after this detection')
            carried[(unit.get('unidade'), item.get('achado'))] = desde
    return {key: value for key, value in carried.items() if key[0] in names}


def _failures(failures, names):
    found = {}
    _require(isinstance(failures, (list, tuple)), 'failures: not a list')
    for item in failures:
        _require(isinstance(item, dict) and item.get('unidade') in names, 'failures: a unit outside the detection')
        _require(item.get('tipo') in FAILURE_TYPES, 'failures: unknown type')
        _require(isinstance(item.get('etapa'), str) and item['etapa'].strip() != '', 'failures: no step')
        _require(isinstance(item.get('detalhe', ''), str), 'failures: detail not text')
        found.setdefault(item['unidade'], []).append(
            {'tipo': item['tipo'], 'etapa': item['etapa'], 'detalhe': item.get('detalhe', '')})
    return found


def _origins(origins, names):
    if origins is None:
        return {}
    _require(isinstance(origins, dict) and set(origins) <= names, 'origins: a unit outside the detection')
    _require(all(value in ORIGINS for value in origins.values()), 'origins: unknown origin')
    return dict(origins)


def _deadlines(unit):
    found = []
    for trigger in unit.get('gatilhos_seletor', []):
        rule = RULES[trigger['regra']]
        earliest, latest = trigger.get('inicio_mais_cedo'), trigger.get('inicio_mais_tarde')
        found.append({
            'achado': trigger.get('achado'), 'membro': trigger.get('membro'),
            'arquitetura': trigger.get('arquitetura'), 'tipo': trigger.get('tipo'), 'regra': trigger['regra'],
            'prazo_mais_cedo': None if earliest is None else _text(_instant(earliest, 'trigger.inicio') + rule),
            'prazo_mais_tarde': None if latest is None else _text(_instant(latest, 'trigger.inicio') + rule),
            'situacao': trigger['prazo_72h']})
    return found


def _without_fix(unit, seen, carried):
    """Each finding of the unit the detection marks REGISTRAR, once per id, with its count of days."""
    found = {}
    for finding in unit.get('achados', []):
        if finding['acao'] == 'REGISTRAR' and finding['id'] not in found:
            desde = carried.get((unit['unidade'], finding['id']), seen)
            found[finding['id']] = {
                'achado': finding['id'], 'desde': _text(desde),
                'dias': round((seen - desde) / timedelta(days=1), 3),
                'aviso_apos': _text(desde + NOTICE_AFTER),
                'avisa': seen - desde > NOTICE_AFTER}
    return [found[key] for key in sorted(found)]


def _state(unit, failures, without_fix, deadlines):
    if failures:
        return 'FALHA'
    action = unit['acao']
    if action == 'SAIDA':
        return 'SAIDA_POR_DATA'
    if action == 'ROTA_ALTERNATIVA':
        states = {item['situacao'] for item in deadlines}
        if 'VENCIDO' in states:
            return 'PRAZO_72H_VENCIDO'
        if not states or 'INDETERMINADO' in states:
            return 'PRAZO_72H_INDETERMINADO'      # no trigger is never inside the tolerance
        return 'DENTRO_DA_TOLERANCIA_72H'
    if action == 'REGISTRAR':
        return 'SEM_CORRECAO_ALEM_DE_30_DIAS' if any(item['avisa'] for item in without_fix) else 'SEM_CORRECAO'
    return {'RELEASE_NOVA': 'CORRECAO_NO_WOLFI', 'INDETERMINADO': 'INDETERMINADO', 'NENHUMA': 'SEM_PENDENCIA',
            'SEM_RELEASE_STABLE': 'SEM_RELEASE_STABLE'}[action]


def summarize(detection, *, now, previous=None, failures=(), origins=None):
    """The summary of one run: every unit of the detection, and the notices of the day."""
    now = _instant(now, 'now')
    seen, units = _units(detection, now)
    names = {unit['unidade'] for unit in units}
    carried = _carried(previous, seen, now, names)
    by_unit = _failures(failures, names)
    origin = _origins(origins, names)
    rows, notices = [], []
    for unit in sorted(units, key=lambda item: item['unidade']):
        name = unit['unidade']
        deadlines = _deadlines(unit)
        without_fix = _without_fix(unit, seen, carried)
        failed = by_unit.get(name, [])
        support = unit.get('fornecedor') or {}
        recipes = (unit.get('receitas') or {}).get('removidas') or []
        rows.append({
            'unidade': name, 'release': unit.get('release'), 'origem': origin.get(name, 'NAO_INFORMADA'),
            'acao': unit['acao'], 'estado': _state(unit, failed, without_fix, deadlines),
            'prazo_72h': deadlines, 'sem_correcao': without_fix, 'falhas': failed,
            'saida': ({'fim_suporte': support.get('fim_suporte'),
                       'remocao_estimada': sorted({day for item in recipes
                                                   for day in item.get('remocao_estimada') or []})}
                      if unit['acao'] == 'SAIDA' else None),
            'acoes': dict(unit.get('acoes') or {})})
        notices += [{'motivo': 'FALHA', 'unidade': name, **item} for item in failed]
        notices += [{'motivo': 'SEM_CORRECAO_ALEM_DE_30_DIAS', 'unidade': name, 'achado': item['achado'],
                     'desde': item['desde'], 'dias': item['dias']} for item in without_fix if item['avisa']]
    return {'registro': RECORD, 'esquema': SCHEMA, 'agora': _text(now), 'dia': now.date().isoformat(),
            'deteccao_agora': _text(seen), 'avisar': bool(notices), 'avisos': notices, 'unidades': rows}


def _deadline_cell(row):
    if row['saida'] is not None:
        return f"fim do suporte {row['saida']['fim_suporte'] or '?'}"
    dated = [item['prazo_mais_cedo'] for item in row['prazo_72h'] if item['prazo_mais_cedo']]
    if dated:
        return f"72 h: {min(dated)}"
    notice = [item['aviso_apos'] for item in row['sem_correcao']]
    if notice:
        return f"30 dias: {min(notice)}"
    return '—'


def text(summary):
    """The summary as Markdown, for a comment: one row per unit, then the notices."""
    lines = [f"## Resumo diário do self-healing (DEV) — {summary['dia']}", '',
             f"Detecção de {summary['deteccao_agora']}; resumo de {summary['agora']}.", '',
             '| Unidade | Origem | Ação | Estado | Prazo |', '| --- | --- | --- | --- | --- |']
    lines += [f"| {row['unidade']} | {row['origem']} | {row['acao']} | {row['estado']} | {_deadline_cell(row)} |"
              for row in summary['unidades']]
    lines.append('')
    if not summary['avisos']:
        lines.append('Nenhum aviso: nenhuma falha e nenhum achado sem correção há mais de 30 dias.')
    else:
        lines.append(f"### Avisos ao Owner ({len(summary['avisos'])})")
        for item in summary['avisos']:
            if item['motivo'] == 'FALHA':
                lines.append(f"- {item['unidade']}: {item['tipo']} em {item['etapa']}. {item['detalhe']}".rstrip())
            else:
                lines.append(f"- {item['unidade']}: {item['achado']} sem correção desde {item['desde']} "
                             f"({item['dias']:.1f} dias)")
    return '\n'.join(lines) + '\n'
