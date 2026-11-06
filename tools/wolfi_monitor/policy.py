"""The missing-recipe clause of the Wolfi removal policy, as a fixed reference (KI-17, slice 1b).

Notice 78666 says the latest version of a package also leaves the public
repository when its recipe is no longer in ``wolfi-dev/os``. The monthly
notices never repeat this; they only describe non-latest versions. Nothing
here reads the network: the texts below were read by GET in the session H
addendum of 2026-11-04, and each source keeps its URL, read window and SHA-256.
The tests check every quote against the recorded texts.

What this module derives, and how:

- **The build time** is the ``t:`` field of the index record, "UNIX timestamp
  when the package was built" (apk-package(5)). The monthly notices measure the
  age from the build: "Were built more than 6 months ago".
- **The removal dates** are the second Wednesday of each month (78666 and the
  monthly notices), from the first one after 2026-06-13, when the 6-month window
  started. Two planned dates have already moved one week later (75618, 78713).
- **The cut** of each removal is an inference from a single list, the one of
  2026-11-11: its youngest build is 2026-05-12T13:50:58Z, and no build after it
  is listed. The cut of every other removal is taken at the same distance
  before the removal date. The policy states "6 months" and no rule of its own
  for the latest version without recipe.

So the estimated removal is the first planned removal whose cut reaches the
build. It is an estimate, not a deadline: the removal is possible, not certain,
because the exceptions of the policy cannot be checked from public data, and
the date can move earlier or later (see ``METHOD``).
"""
import datetime

UTC = datetime.timezone.utc
_SECONDS_PER_DAY = 86400


def _instant(text):
    return datetime.datetime.strptime(text, '%Y-%m-%dT%H:%M:%SZ').replace(tzinfo=UTC)


def iso(instant):
    return instant.astimezone(UTC).strftime('%Y-%m-%dT%H:%M:%SZ')


CLAUSE = {
    'source': 'aviso 78666, "Update to Wolfi Package Archive Policy: Retention Window Reducing to 6 Months"',
    'url': 'https://github.com/orgs/wolfi-dev/discussions/78666',
    'posted_at': '2026-04-08T16:37:28Z',
    'read': {'started_at': '2026-11-04T07:19:11.883688Z', 'finished_at': '2026-11-04T07:19:12.428276Z',
             'method': 'GET', 'body_sha256': 'b460b3187a69d80705aad2bd965b67a5b1070f62ee9f8b3f58ffed4f913331d7',
             # the text extracted from the body by the addendum (textos_politica.py), without its final newline
             'text_sha256': '5ce9f31fad0aa24b00796491bf9f1c9595fd939b37020f000690ec02a52a8bc0'},
    'quote': 'The latest version of a package will also be removed if the package definition is no longer '
             'present in the wolfi-dev/os repository, unless it meets the exception conditions listed above.',
    'non_latest_quote': 'Chainguard will remove any non-latest package version that is more than 6 months old '
                        'from Wolfi, unless it is a dependency for other packages in Wolfi, a dependency for '
                        'Chainguard Container images, or has been pulled by a Chainguard customer through their '
                        'virtual apk repository endpoint within the previous 90 days.',
    'start_quote': 'Starting June 13, the retention window for non-latest package versions in public Wolfi APK '
                   'repositories will be reduced from 12 months to 6 months.',
    'cadence_quote': 'Removals will continue to occur monthly on the second Wednesday of each month.',
}

# The 15 monthly notices and the June 2026 update, all read in the addendum. None repeats the clause.
MONTHLY_NOTICES = {
    'numbers': [63043, 65849, 68395, 71844, 75618, 78574, 78621, 78651, 78671, 78705, 78713, 78719, 78726,
                78732, 78740, 78775],
    'scope_quote': 'Chainguard is scheduled to remove non-latest versions of Wolfi APK packages older than 6 months '
                   'from public Wolfi repositories',
    'age_quote': 'Were built more than 6 months ago',
    'cadence_quote': 'Removals occur monthly on the second Wednesday.',
    'first_six_month_notice': 78719,
    'moved': [
        {'planned': '2026-01-14', 'actual': '2026-01-21', 'notice': 75618,
         'quote': 'we have moved the January package archival date to January 21, 2026 (1 week later)'},
        {'planned': '2026-06-10', 'actual': '2026-06-17', 'notice': 78713,
         'quote': 'The planned removal date has been updated to Wednesday, June 17, 2026.'},
    ],
}

FAQ = {
    'source': 'FAQ do Wolfi, wolfi-dev/.github, profile/README.md (blob 9cb397127555a69fa9c78b69c1d267a5339bea6c)',
    'url': 'https://api.github.com/repos/wolfi-dev/.github/contents/profile/README.md',
    'read': {'started_at': '2026-11-04T07:27:33.204377Z', 'finished_at': '2026-11-04T07:27:33.476012Z',
             'method': 'GET', 'body_sha256': '01e932eac62763fd14eedffd2685bc96b91f14049f31c168f5e025c702372be4',
             # the file decoded from the API's base64, whose git blob id is the one above
             'decoded_sha256': 'b672bdf60b963843520da5040f2eaa350006ba14f9791858f5a474461e9149e6'},
    'quote': 'Existing MariaDB 11 packages in Wolfi APK repositories became stale and were removed according to '
             'the Wolfi package retention policy (currently 6 months after initial publication).',
    'move_quote': 'MariaDB 11 package definitions were [moved from Wolfi to Chainguard OS enterprise packages]',
}

BUILD_TIME = {
    'field': 't',
    'source': 'apk-package(5), doc/apk-package.5.scd do apk-tools no commit 84f46aecf4100b943c55eeab327da9ba28aff1d1',
    'sha256': '36d6b46a87064e41cc469eedaf7a90629473241a07275d0d030a18fe86e6c164',
    'quote': 'UNIX timestamp when the package was built.',
}

OBSERVED_CUT = {
    'removal': '2026-11-11',
    'list': {'url': 'https://github.com/user-attachments/files/34030887/wolfi-withdrawn-packages-20261111.txt',
             'sha256': '24ee75e6529aca6f929fbb6d636b97364ee9d3718dce9e49867a465c6ace1d91'},
    'indexes': {'x86_64': 'efc63560828938c0664ef7f6c45f2fafcf6ce6ce0cfca710850031e30a38e428',
                'aarch64': 'c9510a87f762956e43012fc57cf3e59e34d92667a204178c1d4dfda3b38ca756',
                'read': '2026-11-04T07:19:47.070019Z a 2026-11-04T07:19:51.055619Z'},
    'youngest_listed_build': {'at': '2026-05-12T13:50:58Z', 'apk': 'py3.14-cryptography-46.0.7-r3.apk'},
    'next_build_after_it': {'at': '2026-05-12T14:15:33Z', 'apk': 'libcmis-0.6.2-r8.apk', 'listed': False},
    'around_it': 'nas duas arquiteturas: 392 de 424 builds de 2026-05-12 até 13:50:58Z estão na lista; nenhum dos '
                 '603 builds depois disso no mesmo dia está',
}

_REMOVAL_OBSERVED = datetime.datetime(2026, 11, 11, tzinfo=UTC)
# The distance the 11/11 list shows between the removal date (00:00Z) and its youngest build: 182 days 10:09:02.
OFFSET = _REMOVAL_OBSERVED - _instant(OBSERVED_CUT['youngest_listed_build']['at'])
# 6-month window from June 13 (78666); the June list still used 12 months (78705), the July one 6 (78719).
WINDOW_START = datetime.date(2026, 6, 13)
# The longest span of six calendar months is 184 days, the shortest 181 (both computed in the tests).
CALENDAR_SPREAD = datetime.timedelta(days=3)

METHOD = {
    'kind': 'inferência',
    'estimate': 'primeira remoção planejada (segunda quarta-feira do mês, a partir de 2026-06-13) cujo corte '
                'alcança o build: build <= data da remoção às 00:00Z menos a distância observada em 11/11',
    'offset': f'{OFFSET.days} dias e {OFFSET.seconds // 3600:02d}:{OFFSET.seconds % 3600 // 60:02d}:'
              f'{OFFSET.seconds % 60:02d} (2026-11-11T00:00:00Z menos 2026-05-12T13:50:58Z)',
    'sources': ['build: campo t: do índice (apk-package(5)); idade contada do build: "Were built more than 6 months '
                'ago" (avisos mensais)',
                'datas: "Removals will continue to occur monthly on the second Wednesday of each month." (78666)',
                'corte: só a lista de 11/11 (SHA-256 24ee75e6…); o 78666 não dá idade própria para a versão mais nova, '
                'e o FAQ diz "6 months after initial publication"'],
    'can_move_earlier': [
        'o build listado mais novo é de 13:50:58Z, e o seguinte, de 14:15:33Z, não está na lista; só se esse '
        'seguinte não for exceção ele limita o corte por cima. Sua ausência não garante esse limite; a '
        'estimativa usa o build listado mais novo',
        'se o Wolfi contar seis meses de calendário, e não uma distância fixa, o corte de outras remoções fica no '
        'mesmo instante ou até 3 dias depois: comparar build_time < previous_cut + 72 horas, sem usar a margem '
        'arredondada, identifica o gatilho abaixo de três dias para a remoção anterior à estimada',
    ],
    'date_can_move': [
        'a data planejada já mudou depois da lista publicada: 75618 adiou janeiro de 2026 para o dia 21 e 78713 '
        'adiou junho de 2026 para o dia 17, uma semana cada',
    ],
    'can_move_later_or_never': [
        'as exceções do 78666 (dependência de outro pacote do Wolfi, uso em imagens da Chainguard, pull de cliente '
        'nos últimos 90 dias) não são verificáveis com dados públicos',
        'na lista de 11/11, das 556 últimas construções sem receita até 2026-05-11 (por origem e arquitetura), 370 '
        'ficaram fora e 43 entraram só em parte',
    ],
    'not_covered': [
        'a regra de 12 meses, anterior a 2026-06-13: nenhuma remoção antes de 2026-07-08 é estimada',
        'a execução e a data efetiva da remoção: a lista confirma o anúncio e a data planejada, não a execução; '
        'nos 15 avisos mensais lidos, a lista saiu de 15 a 35 dias antes da data planejada',
        'ja_passou significa apenas leitura posterior ao dia estimado; não comprova execução, exceção ou '
        'causa da permanência do pacote no índice',
    ],
}

# For each recipe_state of recipes.map_package: does the clause apply to the locked APK?
APPLIES, NOT_APPLICABLE, UNDETERMINED = 'aplica', 'nao_se_aplica', 'indeterminado'
RULE_BY_STATE = {
    'direct': (NOT_APPLICABLE, 'a origem tem <origem>.yaml na árvore lida'),
    'subpackage': (NOT_APPLICABLE, 'a origem o: tem <origem>.yaml na árvore lida'),
    'successor_by_provides': (APPLIES, 'a origem do APK travado não tem receita, e o APK travado pode sair; o '
                                       'sucessor demonstrado tem receita e provê o nome; conferir no lock '
                                       'resultante se ele foi selecionado. Sem escalar'),
    'successor_unproven': (APPLIES, 'a origem não tem receita, e nenhum provedor tem vínculo demonstrado: o '
                                    'candidato não protege o APK travado. Escalar como not_found'),
    'not_found': (APPLIES, 'a origem não tem receita, nem sucessor. Escalar'),
    'origin_unknown': (UNDETERMINED, 'sem origem mapeada, não se sabe qual receita procurar'),
    'tree_truncated': (UNDETERMINED, 'a árvore truncada não prova a ausência da receita'),
    'tree_unavailable': (UNDETERMINED, 'sem árvore lida, não se sabe se a receita existe'),
    'index_unavailable': (UNDETERMINED, 'sem índice verificado, não há origem nem data de build'),
}
ACTION_RELOCK, ACTION_ESCALATE = 'refazer_lock_pelo_sucessor', 'escalar_ao_owner'


def second_wednesday(year, month):
    first = datetime.date(year, month, 1)
    return first + datetime.timedelta(days=(2 - first.weekday()) % 7 + 7)


def planned_removals():
    """Second Wednesdays from the start of the 6-month window on, without end."""
    year, month = WINDOW_START.year, WINDOW_START.month
    while True:
        day = second_wednesday(year, month)
        if day >= WINDOW_START:
            yield day
        year, month = (year + 1, 1) if month == 12 else (year, month + 1)


def cut_of(removal):
    """The estimated cut of a removal date: the 11/11 distance before 00:00Z of that day."""
    return datetime.datetime.combine(removal, datetime.time(), UTC) - OFFSET


def build_time(record):
    """The build instant of an index record, or None with the reason."""
    value = (record or {}).get('t')
    if not isinstance(value, str) or not value.isascii() or not value.isdigit():
        return None, 'registro sem t: numérico'
    try:
        instant = datetime.datetime.fromtimestamp(int(value), UTC)
    except (OverflowError, OSError, ValueError):
        return None, 't: fora do intervalo de datas'
    if instant.year > 9000:
        return None, 't: fora do intervalo de datas'
    return instant, None


def _days(delta):
    return round(delta.total_seconds() / _SECONDS_PER_DAY, 2)


def estimate(built):
    """The first planned removal whose cut reaches ``built``, with the previous one and the margins."""
    previous = None
    for removal in planned_removals():
        cut = cut_of(removal)
        if built <= cut:
            return {'kind': 'inferência', 'removal': removal.isoformat(), 'cut': iso(cut),
                    'days_before_cut': _days(cut - built),
                    'previous_removal': previous[0].isoformat() if previous else None,
                    'previous_cut': iso(previous[1]) if previous else None,
                    'days_after_previous_cut': _days(built - previous[1]) if previous else None}
        previous = (removal, cut)
    raise AssertionError('unreachable')  # the generator never ends and the cut grows without bound


def status_at_read(removal, read):
    """Where the estimated removal falls against the index read: future, same day or already past.

    ``read`` has ``started_at`` and ``finished_at`` (observed) or ``declared`` (a declared copy). The
    removal day counts as a whole day in UTC, because the hour of the removal is not published.
    """
    observed = bool(read.get('started_at') and read.get('finished_at'))
    start = read.get('started_at') if observed else read.get('declared')
    end = read.get('finished_at') if observed else read.get('declared')
    if not start or not end:
        return {'status': None, 'basis': None}
    try:
        start, end = (datetime.datetime.fromisoformat(v.replace('Z', '+00:00')) for v in (start, end))
    except (TypeError, ValueError):
        return {'status': None, 'basis': 'instante ilegível'}
    if start.tzinfo is None or end.tzinfo is None:
        return {'status': None, 'basis': 'instante sem fuso'}
    day = datetime.datetime.combine(datetime.date.fromisoformat(removal), datetime.time(), UTC)
    if end < day:
        status = 'futura'
    elif start >= day + datetime.timedelta(days=1):
        status = 'ja_passou'
    else:
        status = 'no_dia'
    return {'status': status, 'basis': 'leitura observada' if observed else 'data declarada'}


def assess(row, index, read):
    """The clause block of one mapping row, or None when the clause does not apply to its state.

    ``index`` is the ``apkindex.Index`` of the row's architecture; ``read`` is the window of that
    index read. The block never changes ``level``, ``reasons`` or the verdict.
    """
    rule = RULE_BY_STATE.get(row.get('recipe_state'))
    if rule is None or rule[0] != APPLIES:
        return None
    block = {'applies': True, 'recipe_state': row['recipe_state'], 'clause': CLAUSE['url'],
             'version_rule': None, 'build_time': None, 'build_time_reason': None, 'newer_builds_of_name': [],
             'estimate': None,
             'certainty': 'remoção possível, não certa: as exceções do 78666 não são verificáveis publicamente',
             'action': ACTION_RELOCK if row['recipe_state'] == 'successor_by_provides' else ACTION_ESCALATE}
    record = index.exact(row['name'], row['version']) if index is not None else None
    if record is None:
        block['build_time_reason'] = 'versão travada fora do índice lido'
        return block
    built, reason = build_time(record)
    block['build_time_reason'] = reason
    others = []
    for version, other in sorted(index.versions.get(row['name'], {}).items()):
        if version == row['version']:
            continue
        when, _ = build_time(other)
        if when is None:
            others.append({'version': version, 'build_time': None})
        elif built is not None and when > built:
            others.append({'version': version, 'build_time': iso(when)})
    block['newer_builds_of_name'] = others
    if built is None:
        return block
    block['build_time'] = iso(built)
    if any(o['build_time'] is None for o in others):
        block['version_rule'] = None
    else:
        block['version_rule'] = 'versao_anterior' if others else 'versao_mais_nova'
    found = estimate(built)
    block['estimate'] = {**found, **status_at_read(found['removal'], read or {})}
    return block


VERSION_RULE_TEXT = {
    'versao_mais_nova': 'nenhum outro build do mesmo nome é mais novo no índice lido: vale a cláusula do 78666',
    'versao_anterior': 'há build mais novo do mesmo nome: vale a regra das versões que não são a mais nova, que '
                       'não depende da receita; a cláusula não muda a data',
    None: 'não determinada: algum registro do nome não tem t: válido',
}


def reference():
    """The fixed reference that goes into the report, once."""
    return {'clause': CLAUSE, 'monthly_notices': {**MONTHLY_NOTICES, 'repeat_the_clause': False},
            'faq': FAQ, 'build_time': BUILD_TIME, 'observed_cut': OBSERVED_CUT, 'method': METHOD,
            'version_rule': {'reading': 'mais nova = nenhum outro registro do mesmo nome com t: maior no índice '
                                        'lido; o 78666 não define "latest". A data estimada não depende dessa '
                                        'leitura: o modelo supõe o mesmo corte para as duas regras; isso não é '
                                        'uma regra expressa do 78666',
                             'texts': {str(k): v for k, v in VERSION_RULE_TEXT.items()}},
            'by_state': {state: {'rule': rule, 'why': why} for state, (rule, why) in sorted(RULE_BY_STATE.items())},
            'actions': {ACTION_ESCALATE: 'escalar ao owner depois de confirmar numa coleta posterior (RUNBOOK §10)',
                        ACTION_RELOCK: 'depois de confirmar o vínculo numa coleta posterior, encaminhar o lock '
                                       'pelo sucessor e conferir sua seleção no lock resultante; sem escalar '
                                       '(RUNBOOK §10)'}}
