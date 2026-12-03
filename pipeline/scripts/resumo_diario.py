"""Daily summary of the D21 self-healing in DEV, and the rule of the owner's notice (#220, item f of #214).

Pure: data in, data out. This module reads no file, clock, environment, network or AWS, writes nothing
and starts no process. The caller gives every input, the instant included, and publishes the result;
the reading of the inputs and the publication are ``resumo_diario_publicacao.py``'s.

Inputs of ``summarize``:
- ``detection``: the document of the daily detection of #215 (``tools/wolfi_monitor/detecta_diaria``,
  ``esquema`` 1), as written by that tool. Its per-unit ``acao`` and per-finding ``acao`` are used as
  they come: ``REGISTRAR`` is that tool's reading of "no fix anywhere" (D21), never decided here.
- ``previous``: the state of the previous run (``state`` of this module's own output), or None on the
  first day.
- ``failures``: the chain failures of the day, each ``{'unidade', 'tipo', 'etapa', 'detalhe'}`` with
  ``tipo`` GATE_REPROVADO or CADEIA_PARADA (D21: a failed gate stops the chain and tells the owner).
- ``read_failures``: what the caller could not read, each ``{'fonte', 'codigo'}``; each one is a notice.
- ``origins``: optional ``{unit: 'WOLFI' | 'ROTA_ALTERNATIVA'}`` from b) #216; a unit without it
  shows ``NAO_INFORMADA``.
- ``now``: the instant of the summary, ``YYYY-MM-DDThh:mm:ssZ``.

The notice (D21; D49): only on a failure of the day, a reading that failed, or a finding with no fix
anywhere for more than 30 days; with none of them, no notice. Each run repeats the notice while its
condition holds (D49, P2 a), and the 30 days are strictly passed (D49, P1 a).

The count of the 30 days (the rule this module owns). Each finding with no fix anywhere has two marks:
``desde``, the detection instant of the first run that proved ``REGISTRAR`` for it, and
``confirmado_em``, the detection instant of the last run that proved it. The days counted are
``confirmado_em - desde``; ``desde`` is a lower bound (the finding may be older than the first summary
that saw it). What each detection does to a count:

- it proves ``REGISTRAR`` for the finding: ``desde`` stays, ``confirmado_em`` moves to this detection;
- it proves a fix (``RELEASE_NOVA`` or ``ROTA_ALTERNATIVA``), or the finding is gone while the unit's
  reading is conclusive: the count ends, and if the finding comes back it starts again;
- it proves neither (the finding or its unit is ``INDETERMINADO``, an action or severity this module does
  not know, the unit has no stable release, the unit is missing from the document, or there is no
  detection at all): the count is *held*. Neither mark moves, so the day does not advance the count as
  if "no fix" had been proven, and it does not reset it either; the count stays ``INDETERMINADA`` until a
  detection proves one of the two cases above. An indeterminate count already past 30 days still
  notifies: those days were proven before the hole.

When a later detection proves ``REGISTRAR`` again, the days of the hole are counted (a fix announced in
between would have shown in this detection). Not covered: a fix that is announced and then withdrawn
inside a hole.

The state travels in the published comment (``marker`` / ``read_marker``): the canonical JSON of the
counts and the instants, with its SHA-256, in one HTML comment line. A comment of the repository does not
expire, a GitHub artifact does. A marker that is not exactly what this module wrote is refused.

The consumption (D60 section 8, #238): the FinOps alert of the cycle (``finops.alert`` of the cycle record: the level
reached, 50, 75 or 90 by default, the date of the reading and the unit) is reported in its own section, one row per unit
of each cycle of the day. It is information, never a notice (the default policy is "report": D21 and D49 fix when the owner
is told, and this adds no rule), and it never carries an amount of money. A cycle whose record has no usable alert is
``SEM_DADO`` ("sem dado de consumo"), with its code: a missing figure is never shown as a level or as zero. It is not state:
it is not in the marker.

The 72 hours are the detection's own reading (``gatilhos_seletor``), and only for the rule ``72h``: this module shows the
deadline, ``inicio + 72 h``, and the detection's state of it. The rule ``imediata`` (D21-R1: CRITICAL or HIGH, and a removed
recipe) has no tolerance: it is due from its start, its state is ``ACAO_IMEDIATA_VENCIDA`` (never a 72-hour label, never
"inside the tolerance") and its cell says "imediato desde <start>".

Severity (``tools/wolfi_monitor/DETECTOR.md``, section 3): a finding's ``severidade`` is the feed's, informative, and it is
``null`` for every finding a subpackage received from the origin's secdb; the policy reads ``severidade_politica``
(``CRITICAL|HIGH|MEDIUM|LOW``, or ``INDETERMINADA`` when it was not read). A ``null`` is "not informed", not unknown. Unknown
is only a value that is not null and is outside the vocabulary of its field (``categoria_severidade``: ``GRAVE|LEVE|INDETERMINADA``).
The action of the finding comes from the detector as it is: this module never reads the severity to decide a count.

Nothing is published that names an account, an ARN, a role, a bucket, a login or a path: free text is
cut, put in a code span, and replaced by a fixed text when it matches ``FORBIDDEN``; ``compose`` refuses a
whole body that matches it.
"""
from datetime import datetime, timedelta, timezone
import hashlib
import json
import re

RECORD, SCHEMA = 'resumo-diario', 2
DETECTION_TOOL, DETECTION_SCHEMA = 'tools/wolfi_monitor/detecta_diaria', 1
ACTIONS = ('SAIDA', 'ROTA_ALTERNATIVA', 'RELEASE_NOVA', 'INDETERMINADO', 'REGISTRAR', 'NENHUMA',
           'SEM_RELEASE_STABLE')
# The actions of a finding that prove a fix somewhere; any other action of a finding proves nothing.
FIX_ACTIONS = ('RELEASE_NOVA', 'ROTA_ALTERNATIVA')
SEVERITIES = ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW')
POLICY_SEVERITIES = SEVERITIES + ('INDETERMINADA',)           # ``severidade_politica``: INDETERMINADA is a known value
SEVERITY_CATEGORIES = ('GRAVE', 'LEVE', 'INDETERMINADA')
DEADLINE_STATES = ('VENCIDO', 'NAO_VENCIDO', 'INDETERMINADO')
RULES = {'72h': timedelta(hours=72), 'imediata': timedelta(0)}
FAILURE_TYPES = ('GATE_REPROVADO', 'CADEIA_PARADA')
ORIGINS = ('WOLFI', 'ROTA_ALTERNATIVA')
COUNT_CONFIRMED, COUNT_HELD = 'CONFIRMADA', 'INDETERMINADA'
HOLD_REASONS = ('ACHADO_INDETERMINADO', 'UNIDADE_INCONCLUSIVA', 'UNIDADE_AUSENTE', 'DETECCAO_INDISPONIVEL')
READ_SOURCES = ('DETECCAO', 'CADEIA', 'ESTADO', 'ORIGEM', 'AGENDAMENTO')
CONSUMPTION_STATES = ('LIDO', 'SEM_DADO')
CONSUMPTION_BASES = ('COBRANCA_REAL', 'ESTIMADO')       # what the level was read from (the report module of #244)
CONSUMPTION_LIMIT = 200
# D21, "me avisa se passar de 30 dias": strictly more than 30 days (D49, P1 a).
NOTICE_AFTER = timedelta(days=30)
# The summary of a day reads the detection of that day: at most this old, and never later than ``now``.
DETECTION_MAX_AGE = timedelta(hours=24)
COUNT_LIMIT = 5000
TEXT_LIMIT = 200
INSTANT = re.compile(r'([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})Z')
UNIT = re.compile(r'[a-z0-9]+(?:-[a-z0-9]+)*')
FINDING = re.compile(r'[A-Za-z0-9][A-Za-z0-9._:+-]{0,127}')
CODE = re.compile(r'[A-Z0-9_]{1,48}')
MARKER_NAME = 'factory-distroless:resumo-diario:v2'
MARKER = re.compile(r'<!-- ' + re.escape(MARKER_NAME) + r' sha256=([0-9a-f]{64}) state=([^>\r\n]+) -->(?:\r?\n|\Z)')
# What a published text must never carry: an account number, an ARN, a bucket address, a login mention, a
# local path, a credential shape. The text is replaced, never "cleaned": a doubt is an omission.
FORBIDDEN = re.compile(
    r'(?<![\w#])[0-9]{12}(?![\w])|arn:|s3://|amazonaws|\.s3[.-]|(?<![\w])@[A-Za-z0-9]|/Users/|/home/|/private/|'
    r'/tmp/|/var/|/etc/|/root/|(?<![\w])~/|[A-Za-z]:\\|AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|ghp_|ghs_|github_pat_|'
    r'BEGIN [A-Z ]*PRIVATE KEY|Authorization:|Bearer ')
OMITTED = '[omitido: texto fora do que se publica]'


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


def safe_text(value, limit=TEXT_LIMIT):
    """Free text for a published line: one line, cut, no backtick, or OMITTED when it names more than it
    should. The caller puts it in a code span (``text``)."""
    flat = ' '.join(''.join(char if char.isprintable() else ' ' for char in str(value)).split())
    flat = flat.replace('`', "'")[:limit].strip()
    return OMITTED if FORBIDDEN.search(flat) else flat


def _units(detection, now):
    """The detection's units, checked, and its instant."""
    _require(isinstance(detection, dict), 'detection: not an object')
    _require(type(detection.get('esquema')) is int and detection['esquema'] == DETECTION_SCHEMA
             and detection.get('ferramenta') == DETECTION_TOOL,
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
        for key in ('achados', 'gatilhos_seletor'):
            _require(isinstance(unit.get(key, []), list), f'{unit["unidade"]}.{key}: not a list')
        for key in ('acoes', 'fornecedor', 'receitas'):
            _require(unit.get(key) is None or isinstance(unit[key], dict), f'{unit["unidade"]}.{key}: not an object')
        _require(unit.get('release') is None or isinstance(unit['release'], str), f'{unit["unidade"]}.release: not text')
        support = unit.get('fornecedor') or {}
        _require(support.get('fim_suporte') is None or isinstance(support['fim_suporte'], str),
                 f'{unit["unidade"]}.fornecedor.fim_suporte: not text')
        removed = (unit.get('receitas') or {}).get('removidas')
        _require(removed is None or (isinstance(removed, list) and all(
            isinstance(item, dict) and (item.get('remocao_estimada') is None or (
                isinstance(item['remocao_estimada'], list) and all(isinstance(day, str) for day in item['remocao_estimada'])))
            for item in removed)), f'{unit["unidade"]}.receitas.removidas: not the list of removals')
        for finding in unit.get('achados', []):
            _require(isinstance(finding, dict) and isinstance(finding.get('id'), str)
                     and FINDING.fullmatch(finding['id']) is not None,
                     f'{unit["unidade"]}: a finding without a valid id')
        for trigger in unit.get('gatilhos_seletor', []):
            _require(isinstance(trigger, dict), f'{unit["unidade"]}: a trigger that is not an object')
            _require((trigger.get('regra') is None or isinstance(trigger['regra'], str))
                     and (trigger.get('prazo_72h') is None or isinstance(trigger['prazo_72h'], str)),
                     f'{unit["unidade"]}: a trigger with a rule or a state that is not text')
    return seen, units


def _unit_action(unit, flags):
    """The unit's action, or INDETERMINADO (and a flag) for a value this module does not know."""
    if unit.get('acao') in ACTIONS:
        return unit['acao']
    flags.add('ACAO_DA_UNIDADE_DESCONHECIDA')
    return 'INDETERMINADO'


def _finding_states(unit, flags):
    """``{id: 'REGISTRAR' | 'INDETERMINADO' | 'CORRIGIDO'}`` for the findings of a unit, once per id.

    One id may come from several members and architectures: REGISTRAR wins (one instance proved without a
    fix is a finding without a fix), then INDETERMINADO, and only a finding whose every instance proves a
    fix is CORRIGIDO. Unknown actions and severities, and the actions that prove no fix, are INDETERMINADO.
    """
    rank = {'REGISTRAR': 0, 'INDETERMINADO': 1, 'CORRIGIDO': 2}
    states = {}
    for finding in unit.get('achados', []):
        action = finding.get('acao')
        if action == 'REGISTRAR':
            state = 'REGISTRAR'
        elif action in FIX_ACTIONS:
            state = 'CORRIGIDO'
        else:
            state = 'INDETERMINADO'
            if action not in ACTIONS:
                flags.add('ACAO_DO_ACHADO_DESCONHECIDA')
        for field, vocabulary in (('severidade', SEVERITIES), ('severidade_politica', POLICY_SEVERITIES),
                                  ('categoria_severidade', SEVERITY_CATEGORIES)):
            if finding.get(field) is not None and finding[field] not in vocabulary:   # null is "not informed"
                state = 'INDETERMINADO'
                flags.add('SEVERIDADE_DESCONHECIDA')
        known = states.get(finding['id'])
        if known is None or rank[state] < rank[known]:
            states[finding['id']] = state
    return states


def _conclusive(unit, action, flags):
    """True when the unit's reading proves what it says: the absence of a finding is then a finding gone."""
    if action in ('INDETERMINADO', 'SEM_RELEASE_STABLE') or flags:
        return False
    counts = unit.get('acoes') or {}
    return isinstance(counts, dict) and set(counts) <= set(ACTIONS) and 'INDETERMINADO' not in counts


def _count_item(value, where):
    _require(isinstance(value, dict), f'{where}: not an object')
    _require(isinstance(value.get('unidade'), str) and UNIT.fullmatch(value['unidade']) is not None,
             f'{where}: no valid unit')
    _require(isinstance(value.get('achado'), str) and FINDING.fullmatch(value['achado']) is not None,
             f'{where}: no valid finding')
    since = _instant(value.get('desde'), f'{where}.desde')
    confirmed = _instant(value.get('confirmado_em'), f'{where}.confirmado_em')
    _require(since <= confirmed, f'{where}: counted since after its last confirmation')
    state = value.get('estado')
    _require(state in (COUNT_CONFIRMED, COUNT_HELD), f'{where}: unknown state')
    held_since, reason = value.get('indeterminado_desde'), value.get('motivo')
    if state == COUNT_CONFIRMED:
        _require(held_since is None and reason is None, f'{where}: a confirmed count with a hold')
        held = None
    else:
        held = _instant(held_since, f'{where}.indeterminado_desde')
        _require(reason in HOLD_REASONS, f'{where}: unknown hold reason')
        _require(held >= confirmed, f'{where}: held before its last confirmation')
    return {'unidade': value['unidade'], 'achado': value['achado'], 'desde': since, 'confirmado_em': confirmed,
            'estado': state, 'indeterminado_desde': held, 'motivo': reason}


def _carried(previous, seen, now):
    """``{(unit, finding): count}`` from the previous state, checked to come before this run."""
    if previous is None:
        return {}
    _require(isinstance(previous, dict) and previous.get('registro') == RECORD
             and previous.get('esquema') == SCHEMA, f'previous: not a daily summary state, esquema {SCHEMA}')
    before = _instant(previous.get('agora'), 'previous.agora')
    _require(before < now, 'previous: not before this summary')
    last = previous.get('deteccao_agora')
    last = None if last is None else _instant(last, 'previous.deteccao_agora')
    if seen is not None and last is not None:
        _require(last < seen, 'previous: its detection is not before this one')
    counts = previous.get('contagens')
    _require(isinstance(counts, list) and len(counts) <= COUNT_LIMIT, 'previous: no valid list of counts')
    carried = {}
    for index, value in enumerate(counts):
        item = _count_item(value, f'previous.contagens[{index}]')
        _require(last is not None and item['confirmado_em'] <= last, 'previous: a count confirmed after its detection')
        _require(item['indeterminado_desde'] is None or item['indeterminado_desde'] <= before,
                 'previous: a hold that starts after the previous summary')
        key = (item['unidade'], item['achado'])
        _require(key not in carried, 'previous: a count twice')
        carried[key] = item
    return carried


def _confirmed(unit, finding, since, seen):
    return {'unidade': unit, 'achado': finding, 'desde': since, 'confirmado_em': seen, 'estado': COUNT_CONFIRMED,
            'indeterminado_desde': None, 'motivo': None}


def _held(item, reason, instant):
    return dict(item, estado=COUNT_HELD, motivo=reason, indeterminado_desde=item['indeterminado_desde'] or instant)


def _counts(units, flagged, actions, seen, carried, now):
    """The counts after this detection: ``{(unit, finding): count}``; see the module text for the rule."""
    result, pending = {}, dict(carried)
    for unit in units:
        name = unit['unidade']
        flags = flagged[name]
        states = _finding_states(unit, flags)
        conclusive = _conclusive(unit, actions[name], flags)
        for finding, state in states.items():
            key, before = (name, finding), pending.pop((name, finding), None)
            if state == 'REGISTRAR':
                result[key] = _confirmed(name, finding, before['desde'] if before else seen, seen)
            elif state == 'INDETERMINADO' and before is not None:
                result[key] = _held(before, 'ACHADO_INDETERMINADO', now)
            # CORRIGIDO ends the count; an indeterminate finding with no count starts none (nothing was proven)
        for key in [key for key in pending if key[0] == name]:      # counted, and not in this detection
            before = pending.pop(key)
            if not conclusive:
                result[key] = _held(before, 'UNIDADE_INCONCLUSIVA', now)
    for key, before in pending.items():                              # the unit left the document altogether
        result[key] = _held(before, 'UNIDADE_AUSENTE', now)
    return result


def _derived(item):
    """The count as published: the marks, and what the rule derives from them."""
    elapsed = item['confirmado_em'] - item['desde']
    return {'unidade': item['unidade'], 'achado': item['achado'], 'desde': _text(item['desde']),
            'confirmado_em': _text(item['confirmado_em']), 'estado': item['estado'],
            'indeterminado_desde': None if item['indeterminado_desde'] is None else _text(item['indeterminado_desde']),
            'motivo': item['motivo'], 'dias': round(elapsed / timedelta(days=1), 3),
            'aviso_apos': _text(item['desde'] + NOTICE_AFTER), 'avisa': elapsed > NOTICE_AFTER}


def _failures(failures):
    found = {}
    _require(isinstance(failures, (list, tuple)), 'failures: not a list')
    for item in failures:
        _require(isinstance(item, dict) and isinstance(item.get('unidade'), str)
                 and UNIT.fullmatch(item['unidade']) is not None, 'failures: a failure without a valid unit')
        _require(item.get('tipo') in FAILURE_TYPES, 'failures: unknown type')
        _require(isinstance(item.get('etapa'), str) and item['etapa'].strip() != '', 'failures: no step')
        _require(isinstance(item.get('detalhe', ''), str), 'failures: detail not text')
        found.setdefault(item['unidade'], []).append(
            {'tipo': item['tipo'], 'etapa': safe_text(item['etapa'], 80), 'detalhe': safe_text(item.get('detalhe', ''))})
    return found


def _reads(read_failures):
    _require(isinstance(read_failures, (list, tuple)), 'read_failures: not a list')
    found = []
    for item in read_failures:
        _require(isinstance(item, dict) and item.get('fonte') in READ_SOURCES
                 and isinstance(item.get('codigo'), str) and CODE.fullmatch(item['codigo']) is not None,
                 'read_failures: not a known source and a code')
        found.append({'fonte': item['fonte'], 'codigo': item['codigo']})
    return found


def _consumption(items):
    """The consumption rows, checked and sorted by unit and run. A row is ``LIDO`` (a level, or None below the first
    threshold, with the instant of the reading and what it was read from) or ``SEM_DADO`` (a code, and no figure)."""
    _require(isinstance(items, (list, tuple)) and len(items) <= CONSUMPTION_LIMIT, 'consumption: not a list')
    found, seen = [], set()
    for item in items:
        _require(isinstance(item, dict) and isinstance(item.get('unidade'), str)
                 and UNIT.fullmatch(item['unidade']) is not None, 'consumption: a row without a valid unit')
        run = item.get('run')
        _require(type(run) is int and run > 0, 'consumption: a row without a run')
        _require((item['unidade'], run) not in seen, 'consumption: a row twice')
        seen.add((item['unidade'], run))
        state = item.get('estado')
        _require(state in CONSUMPTION_STATES, 'consumption: unknown state')
        if state == 'LIDO':
            level = item.get('nivel')
            _require(level is None or (type(level) is int and 1 <= level <= 100), 'consumption: not a level')
            _require(item.get('base') in CONSUMPTION_BASES and item.get('codigo') is None, 'consumption: no base')
            found.append({'unidade': item['unidade'], 'run': run, 'estado': state, 'nivel': level,
                          'observado_em': _text(_instant(item.get('observado_em'), 'consumption.observado_em')),
                          'base': item['base'], 'codigo': None})
        else:
            _require(item.get('nivel') is None and item.get('base') is None and item.get('observado_em') is None
                     and isinstance(item.get('codigo'), str) and CODE.fullmatch(item['codigo']) is not None,
                     'consumption: a row without data carries a code and no figure')
            found.append({'unidade': item['unidade'], 'run': run, 'estado': state, 'nivel': None,
                          'observado_em': None, 'base': None, 'codigo': item['codigo']})
    return sorted(found, key=lambda row: (row['unidade'], row['run']))


def _origins(origins, names):
    if origins is None:
        return {}
    _require(isinstance(origins, dict) and set(origins) <= names, 'origins: a unit outside the detection')
    _require(all(value in ORIGINS for value in origins.values()), 'origins: unknown origin')
    return dict(origins)


def _deadlines(unit, flags):
    found = []
    for trigger in unit.get('gatilhos_seletor', []):
        rule = RULES.get(trigger.get('regra'))
        state = trigger.get('prazo_72h')
        if rule is None or state not in DEADLINE_STATES:
            flags.add('GATILHO_DESCONHECIDO')
            found.append({'achado': trigger.get('achado'), 'membro': trigger.get('membro'),
                          'arquitetura': trigger.get('arquitetura'), 'tipo': trigger.get('tipo'),
                          'regra': None, 'prazo_mais_cedo': None, 'prazo_mais_tarde': None,
                          'situacao': 'INDETERMINADO'})
            continue
        earliest, latest = trigger.get('inicio_mais_cedo'), trigger.get('inicio_mais_tarde')
        found.append({
            'achado': trigger.get('achado'), 'membro': trigger.get('membro'),
            'arquitetura': trigger.get('arquitetura'), 'tipo': trigger.get('tipo'), 'regra': trigger['regra'],
            'prazo_mais_cedo': None if earliest is None else _text(_instant(earliest, 'trigger.inicio') + rule),
            'prazo_mais_tarde': None if latest is None else _text(_instant(latest, 'trigger.inicio') + rule),
            'situacao': _situation(trigger['regra'], state, earliest)})
    return found


def _situation(rule, detected, earliest):
    """The rule ``72h`` keeps the detection's state of its window. The rule ``imediata`` has no window: it is due from
    its start, so with a start and a reading the detection did not call indeterminate it is ``IMEDIATO_VENCIDO``,
    whatever 72-hour state the detection computed for it, and otherwise ``INDETERMINADO``."""
    if rule != 'imediata':
        return detected
    return 'INDETERMINADO' if detected == 'INDETERMINADO' or earliest is None else 'IMEDIATO_VENCIDO'


def _state(action, failures, counts, deadlines):
    if failures:
        return 'FALHA'
    if action == 'SAIDA':
        return 'SAIDA_POR_DATA'
    if action == 'ROTA_ALTERNATIVA':
        states = {item['situacao'] for item in deadlines}
        if 'IMEDIATO_VENCIDO' in states:
            return 'ACAO_IMEDIATA_VENCIDA'            # no tolerance at all (D21-R1), whatever the 72-hour triggers say
        if 'VENCIDO' in states:
            return 'PRAZO_72H_VENCIDO'
        if any(item['regra'] == 'imediata' and item['situacao'] == 'INDETERMINADO' for item in deadlines):
            return 'ACAO_IMEDIATA_INDETERMINADA'
        if not states or 'INDETERMINADO' in states:
            return 'PRAZO_72H_INDETERMINADO'      # no trigger is never inside the tolerance
        return 'DENTRO_DA_TOLERANCIA_72H'
    if action == 'REGISTRAR':
        return 'SEM_CORRECAO_ALEM_DE_30_DIAS' if any(item['avisa'] for item in counts) else 'SEM_CORRECAO'
    return {'RELEASE_NOVA': 'CORRECAO_NO_WOLFI', 'INDETERMINADO': 'INDETERMINADO', 'NENHUMA': 'SEM_PENDENCIA',
            'SEM_RELEASE_STABLE': 'SEM_RELEASE_STABLE'}[action]


def _notices(failures, counts, reads):
    notices = [{'motivo': 'LEITURA', **item} for item in reads]
    for name in sorted(failures):
        notices += [{'motivo': 'FALHA', 'unidade': name, **item} for item in failures[name]]
    notices += [{'motivo': 'SEM_CORRECAO_ALEM_DE_30_DIAS', 'unidade': item['unidade'], 'achado': item['achado'],
                 'desde': item['desde'], 'confirmado_em': item['confirmado_em'], 'dias': item['dias'],
                 'estado': item['estado']}
                for item in counts if item['avisa']]
    return notices


def summarize(detection, *, now, previous=None, failures=(), origins=None, read_failures=(), consumption=()):
    """The summary of one run: every unit of the detection, the counts and the notices of the day."""
    now = _instant(now, 'now')
    seen, units = _units(detection, now)
    names = {unit['unidade'] for unit in units}
    carried = _carried(previous, seen, now)
    by_unit = _failures(failures)
    reads = _reads(read_failures)
    use = _consumption(consumption)
    origin = _origins(origins, names)
    flagged = {unit['unidade']: set() for unit in units}
    actions = {unit['unidade']: _unit_action(unit, flagged[unit['unidade']]) for unit in units}
    deadlines_of = {unit['unidade']: _deadlines(unit, flagged[unit['unidade']]) for unit in units}
    counts = _counts(units, flagged, actions, seen, carried, now)
    derived = [_derived(counts[key]) for key in sorted(counts)]
    rows = []
    for unit in sorted(units, key=lambda item: item['unidade']):
        name = unit['unidade']
        flags, action, deadlines = flagged[name], actions[name], deadlines_of[name]
        mine = [item for item in derived if item['unidade'] == name]
        failed = by_unit.get(name, [])
        support = unit.get('fornecedor') or {}
        recipes = (unit.get('receitas') or {}).get('removidas') or []
        rows.append({
            'unidade': name, 'release': safe_text(unit.get('release') or '', 80) or None,
            'origem': origin.get(name, 'NAO_INFORMADA'),
            'acao': action, 'estado': _state(action, failed, mine, deadlines),
            'prazo_72h': deadlines, 'sem_correcao': mine, 'falhas': failed,
            'indeterminacoes': sorted(flags),
            'saida': ({'fim_suporte': support.get('fim_suporte'),
                       'remocao_estimada': sorted({day for item in recipes
                                                   for day in item.get('remocao_estimada') or []})}
                      if action == 'SAIDA' else None),
            'acoes': dict(unit.get('acoes') or {})})
    notices = _notices(by_unit, derived, reads)
    return {'registro': RECORD, 'esquema': SCHEMA, 'agora': _text(now), 'dia': now.date().isoformat(),
            'deteccao_agora': _text(seen), 'avisar': bool(notices), 'avisos': notices, 'unidades': rows,
            'contagens': derived, 'consumo': use}


def unavailable(*, now, previous, read_failures, failures=(), consumption=()):
    """The summary of a run with no detection to read: nothing is invented, every count is held.

    The detection instant of the previous state is kept, so the next detection must be newer than it, and
    each count keeps its marks. The reading that failed is a notice, and so is a count already past 30 days.
    """
    now = _instant(now, 'now')
    carried = _carried(previous, None, now)
    reads = _reads(read_failures)
    use = _consumption(consumption)
    _require(reads, 'unavailable: the reason of the missing detection is the notice, give at least one')
    held = {key: _held(item, 'DETECCAO_INDISPONIVEL', now) for key, item in carried.items()}
    derived = [_derived(held[key]) for key in sorted(held)]
    notices = _notices(_failures(failures), derived, reads)
    return {'registro': RECORD, 'esquema': SCHEMA, 'agora': _text(now), 'dia': now.date().isoformat(),
            'deteccao_agora': None if previous is None else previous.get('deteccao_agora'),
            'avisar': True, 'avisos': notices, 'unidades': [], 'contagens': derived, 'consumo': use}


# --- the durable state: one marker line in the published comment -----------------------------------
def state(summary):
    """What the next run needs from this one: the instants and the marks of each count, nothing derived."""
    keys = ('unidade', 'achado', 'desde', 'confirmado_em', 'estado', 'indeterminado_desde', 'motivo')
    return {'registro': RECORD, 'esquema': SCHEMA, 'agora': summary['agora'],
            'deteccao_agora': summary['deteccao_agora'],
            'contagens': [{key: item[key] for key in keys} for item in summary['contagens']]}


def _canonical(value):
    raw = json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True)
    return raw.replace('<', '\\u003c').replace('>', '\\u003e').replace('&', '\\u0026')


def marker(summary):
    """The first line of the published body: the state and its SHA-256 in one HTML comment."""
    raw = _canonical(state(summary))
    return f'<!-- {MARKER_NAME} sha256={hashlib.sha256(raw.encode("ascii")).hexdigest()} state={raw} -->'


def _strict(raw):
    """The JSON text of a marker. A key twice, or any spelling other than the canonical one, is caught by the
    comparison with ``_canonical`` in ``read_marker``, which is why there is no hook for duplicates here."""
    def constant(value):
        raise InvalidInput(f'marker: constant {value} is not JSON')
    try:
        return json.loads(raw, parse_constant=constant)
    except InvalidInput:
        raise
    except ValueError:
        raise InvalidInput('marker: not JSON') from None


def read_marker(body):
    """The state a published body carries, verified against its own SHA-256 and re-serialized exactly."""
    _require(isinstance(body, str), 'marker: no text')
    found = MARKER.match(body)
    _require(found is not None, 'marker: none on the first line')
    digest, raw = found.groups()
    _require(hashlib.sha256(raw.encode('ascii', 'replace')).hexdigest() == digest, 'marker: the SHA-256 does not match')
    parsed = _strict(raw)
    _require(isinstance(parsed, dict) and _canonical(parsed) == raw, 'marker: not the canonical form')
    _require(parsed.get('registro') == RECORD and parsed.get('esquema') == SCHEMA, 'marker: not this state')
    return parsed


def _deadline_cell(row):
    if row['saida'] is not None:
        return f"fim do suporte {safe_text(row['saida']['fim_suporte'] or '?', 40)}"
    immediate = [item['prazo_mais_cedo'] for item in row['prazo_72h']
                 if item['regra'] == 'imediata' and item['situacao'] == 'IMEDIATO_VENCIDO' and item['prazo_mais_cedo']]
    if immediate:
        return f"imediato desde {min(immediate)}"
    dated = [item['prazo_mais_cedo'] for item in row['prazo_72h'] if item['regra'] == '72h' and item['prazo_mais_cedo']]
    if dated:
        return f"72 h: {min(dated)}"
    notice = [item['aviso_apos'] for item in row['sem_correcao']]
    if notice:
        return f"30 dias: {min(notice)}"
    return '—'


def _code(value):
    return f'`{safe_text(value)}`'


def _consumption_text(rows):
    if not rows:
        return []
    lines = ['### Consumo dos ciclos do dia (FinOps; só relato, não é aviso)', '',
             '| Unidade | Ciclo | Nível | Observado em | Base |', '| --- | --- | --- | --- | --- |']
    for row in rows:
        if row['estado'] == 'SEM_DADO':
            lines.append(f"| {row['unidade']} | r{row['run']} | sem dado de consumo ({row['codigo']}) | — | — |")
        else:
            level = 'abaixo do primeiro limiar' if row['nivel'] is None else f"{row['nivel']}%"
            lines.append(f"| {row['unidade']} | r{row['run']} | {level} | {row['observado_em']} | {row['base']} |")
    return lines + ['']


def _input_sources_text(detection, cadence):
    lines = []
    if detection:
        identity = f" · `r{detection['run']}-a{detection['tentativa']}`" if 'run' in detection else ''
        archive = (f" · ZIP `artifact#{detection['artifact_id']}` · {_code(detection['zip_digest'])}"
                   if 'artifact_id' in detection else '')
        reason = f" · {_code(detection['codigo'])}" if detection.get('codigo') else ''
        lines += [f"Detecção **{detection['estado']}**{identity}{archive}{reason}."]
        if detection.get('monitor') == 'INDISPONIVEL':
            lines.append('Monitor de receitas Wolfi indisponível.')
        if detection.get('unidades'):
            reasons = ', '.join(f"{name} ({_code(code)})" for name, code in sorted(detection['unidades'].items()))
            lines.append(f'Unidades sem captura. {reasons}.')
        lines.append('')
    if cadence:
        lines += [f"Cadência da avaliação DEV **{cadence['estado']}** · slot `{cadence['slot_devido']}`.", '']
        if cadence.get('avaliacoes'):
            lines += ['| Avaliação do cron | Slot UTC | Resultado | Atraso | ZIP |',
                      '| --- | --- | --- | ---: | --- |']
            for row in cadence['avaliacoes']:
                lines.append(f"| `r{row['run']}-a{row['tentativa']}` | {row['slot']} | {row['resultado']} | "
                             f"{row['atraso_segundos']} s | `artifact#{row['artifact_id']}` |")
            lines.append('')
    return lines


def text(summary):
    """The summary as Markdown, for a comment: one row per unit, the counts, then the notices."""
    lines = [f"## Resumo diário do self-healing (DEV) — {summary['dia']}", '',
             f"Detecção de {summary['deteccao_agora'] or 'nenhuma lida'}; resumo de {summary['agora']}.", '']
    lines += _input_sources_text(summary.get('deteccao'), summary.get('agendamento'))
    if summary['unidades']:
        lines += ['| Unidade | Origem | Ação | Estado | Prazo |', '| --- | --- | --- | --- | --- |']
        lines += [f"| {row['unidade']} | {row['origem']} | {row['acao']} | {row['estado']} | {_deadline_cell(row)} |"
                  for row in summary['unidades']]
        lines.append('')
    if summary['contagens']:
        lines += ['### Contagem dos 30 dias (sem correção em lugar nenhum)', '',
                  '| Unidade | Achado | Desde | Confirmado em | Dias | Estado |', '| --- | --- | --- | --- | ---: | --- |']
        lines += [f"| {item['unidade']} | {item['achado']} | {item['desde']} | {item['confirmado_em']} | "
                  f"{item['dias']:.1f} | {item['estado']}{'' if item['motivo'] is None else ' (' + item['motivo'] + ')'} |"
                  for item in summary['contagens']]
        lines.append('')
    lines += _consumption_text(summary.get('consumo') or [])
    if not summary['avisos']:
        lines.append('Nenhum aviso: nenhuma falha, nenhuma leitura que falhou e nenhum achado sem correção '
                     'há mais de 30 dias.')
    else:
        lines.append(f"### Avisos ao Owner ({len(summary['avisos'])})")
        for item in summary['avisos']:
            if item['motivo'] == 'LEITURA':
                lines.append(f"- leitura falhou: {item['fonte']}, {item['codigo']}")
            elif item['motivo'] == 'FALHA':
                lines.append(f"- {item['unidade']}: {item['tipo']} em {_code(item['etapa'])}. "
                             f"{_code(item['detalhe']) if item['detalhe'] else ''}".rstrip())
            else:
                lines.append(f"- {item['unidade']}: {item['achado']} sem correção desde {item['desde']} "
                             f"({item['dias']:.1f} dias, {item['estado']})")
    return '\n'.join(lines) + '\n'


def compose(summary):
    """The body to publish: the marker line, then the text; refused whole if it names what it must not."""
    body = marker(summary) + '\n' + text(summary)
    _require(FORBIDDEN.search(body.split('\n', 1)[1]) is None, 'compose: the text carries what is never published')
    return body
