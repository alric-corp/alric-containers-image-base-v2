"""Offline verification: announced withdrawals x locks, and the recipe mapping.

Inputs are collections already on disk (``coleta.json`` plus bodies), the lock
manifest and, optionally, the previous report. Nothing here touches the network.

Alarm rule (KI-17 slice 1): an announced withdrawal that reaches a locked APK
is a finding (``ACHADO``). A missing recipe alone is never a finding: with the
origin mapped to a recipe there is nothing to report, and without it the result
is ``INCONCLUSIVO``, never "no risk".

Slice 1b: a mapping row whose origin has no recipe in the tree read also gets
``missing_recipe``, the clause of notice 78666 with the build date and an
estimated removal, marked as an inference (``policy.py``). It changes no
verdict, reason, level or exit status.
"""
import collections
import hashlib
import json
import os
import re

from . import __version__, apkindex, fetch, locks, observations, policy, recipes, withdrawals
from .observations import READ, STATE_FAILED, STATE_READ, STATE_UNORDERED

REPORT_SCHEMA = 1
FINDING, INCONCLUSIVE, CLEAR, NOT_REQUESTED = 'ACHADO', 'INCONCLUSIVO', 'SEM_ACHADO', 'NAO_SOLICITADO'
EXIT = {CLEAR: 0, FINDING: 10, INCONCLUSIVE: 11}
KEY_SUFFIX = 'wolfi-signing.rsa.pub'
KINDS = frozenset({'withdrawal_list', 'discussion', 'discussions_page', 'apkindex', 'signing_key', 'recipe_branch',
                   'recipe_tree'})
_SHA256 = re.compile(r'[0-9a-f]{64}')

BINDING = {
    'reads': [
        {'what': 'fontes públicas do Wolfi (listas de retirada, páginas das Discussions, APKINDEX, chave '
                 'pública, ramo e árvore de wolfi-dev/os)',
         'where': 'internet pública, só os hosts de fetch.ALLOWED_HOSTS, por GET sem credencial',
         'verified_by': 'host conferido antes de cada GET e de cada redirecionamento; existência, posição dentro '
                        'da coleta e SHA-256 de cada corpo lido conferidos de novo aqui, antes do veredito; '
                        'APKINDEX pela assinatura com a chave fixada; repetições de uma fonte escolhidas pelos '
                        'instantes observados (observations.py)'},
        {'what': 'locks apko das imagens',
         'where': 'arquivos locais indicados no manifesto de locks',
         'verified_by': 'SHA-256 de cada lock contra o expected_sha256 obrigatório do manifesto'},
        {'what': 'política de remoção do Wolfi (aviso 78666, avisos mensais, FAQ e o corte da lista de 11/11)',
         'where': 'referência fixa em policy.py, lida por GET no adendo de 2026-11-04; nenhuma leitura nesta '
                  'execução',
         'verified_by': 'URL, janela e SHA-256 de cada leitura no relatório (mapping.missing_recipe_rule); os testes '
                        'conferem cada trecho contra os textos gravados'},
    ],
    'writes': [{'what': 'relatório e entradas', 'where': 'diretório local --saida', 'verified_by': 'SHA-256 '
                'de entradas.jsonl no próprio relatório; cada arquivo gravado por arquivo temporário e os.replace, '
                'que substitui um link simbólico em vez de segui-lo'}],
    'factory_environments': 'nenhum: DEV, HOM e recovery, em S3 e ECR, não são lidos nem escritos; '
                            'a publicação vigente das imagens não é verificada',
}

NOT_COVERED = [
    'imagens publicadas (ECR/S3 de DEV, HOM e recovery): só os locks fornecidos são cruzados',
    'retiradas não anunciadas em lista: aparecem só como versão ou pacote fora do índice',
    'canais que não o público do Wolfi (pacotes locais e outros repositórios)',
    'retenção ou cópia de APK (fatia 2, depois da DEC-24)',
    'a lista não traz arquitetura: um nome na lista vale para todas as arquiteturas do lock',
    'frescor do índice: a assinatura prova origem e integridade, não que o índice seja o mais recente',
    'um manifesto de locks sem nenhum lock não prova cobertura de imagens (ver lock_manifest.locks)',
    'repeated: true diz que o estado já estava no relatório anterior, não que a coleta é posterior '
    '(ver source_window dos dois relatórios)',
    'remoção pela cláusula da receita ausente (78666): a data é estimativa a partir de uma única lista, e as '
    'exceções da política não são verificáveis publicamente; a lista confirma o anúncio e a data planejada, '
    'não a execução; ja_passou significa apenas leitura posterior ao dia estimado; não comprova execução, '
    'exceção ou causa da permanência do pacote no índice',
]


class InputError(ValueError):
    """An input cannot be used (missing file, hash mismatch, bad format)."""


def _body_path(base, record):
    """The body file of a record, which must stay inside the collection directory."""
    name = record.get('file')
    if not isinstance(name, str) or not name or os.path.isabs(name):
        raise InputError(f'registro sem corpo válido: {record["label"]}')
    root = os.path.realpath(base)
    path = os.path.realpath(os.path.join(root, name))
    if path == root or os.path.commonpath([root, path]) != root:
        raise InputError(f'corpo fora do diretório da coleta: {record["label"]}')
    return path


def _read_record_body(base, record):
    """The body of a read record, checked against the SHA-256 the collection recorded."""
    expected = record.get('sha256')
    if not isinstance(expected, str) or not _SHA256.fullmatch(expected):
        raise InputError(f'SHA-256 do registro ausente ou inválido: {record["label"]}')
    try:
        with open(_body_path(base, record), 'rb') as handle:
            body = handle.read()
    except OSError as exc:
        raise InputError(f'corpo da coleta ausente: {record["label"]}: {exc}') from None
    if hashlib.sha256(body).hexdigest() != expected:
        raise InputError(f'SHA-256 do corpo diverge do registro da coleta: {record["label"]}')
    return body


def _check_record(base, record, labels):
    """Refuse a record that does not have the form the collector writes."""
    if not isinstance(record, dict) or not isinstance(record.get('label'), str) or not record['label']:
        raise InputError(f'registro sem rótulo em {base}')
    label = record['label']
    if label in labels:
        raise InputError(f'rótulo repetido na coleta {base}: {label}')
    labels.add(label)
    if record.get('kind') not in KINDS:
        raise InputError(f'tipo de fonte desconhecido no registro {label}: {record.get("kind")!r}')
    for name in ('url', 'outcome'):
        if not isinstance(record.get(name), str) or not record[name]:
            raise InputError(f'registro {label} sem {name}')
    method = record.get('method')
    if method == 'GET':
        start, end = observations.window(record)
        if start is None or end is None or end < start or record['outcome'] == 'declared':
            raise InputError(f'registro GET {label} sem instantes UTC válidos (started_at <= finished_at)')
    elif method == 'declared':
        if record['outcome'] != 'declared' or not isinstance(record.get('obtained_at_declared'), str) \
                or not record['obtained_at_declared']:
            raise InputError(f'cópia declarada {label} sem resultado declared ou sem instante declarado')
    else:
        raise InputError(f'método desconhecido no registro {label}: {method!r}')
    if record['outcome'] in READ:
        _read_record_body(base, record)


def load_collections(dirs):
    """Every record of every collection, each checked before any verdict.

    A read record (``ok`` or ``declared``) must have its body inside the
    collection directory, with the recorded SHA-256; a GET record must have
    valid UTC instants. Any deviation is an input error (exit 3).
    """
    out, seen = [], set()
    for base in dirs:
        if os.path.realpath(base) in seen:
            raise InputError(f'coleta repetida nos argumentos: {base}')
        seen.add(os.path.realpath(base))
        try:
            with open(os.path.join(base, 'coleta.json'), encoding='utf-8') as handle:
                document = json.load(handle)
        except (OSError, ValueError) as exc:
            raise InputError(f'coleta ilegível em {base}: {exc}') from None
        if not isinstance(document, dict) or document.get('schema') != 1 \
                or not isinstance(document.get('records'), list):
            raise InputError(f'coleta fora do esquema 1: {base}')
        labels = set()
        for record in document['records']:
            _check_record(base, record, labels)
            out.append((base, record))
    return out


def _notice_id(record):
    """The number of a notice: ``meta.number``, or the last segment of its URL; the URL otherwise."""
    number = (record.get('meta') or {}).get('number')
    if isinstance(number, int) and not isinstance(number, bool):
        return number
    tail = record['url'].rstrip('/').rsplit('/', 1)[-1]
    return int(tail) if tail.isdigit() else record['url']


def _index_id(record):
    """The architecture of an index read (``meta.arch``); without it, the URL, so distinct indexes never merge."""
    return (record.get('meta') or {}).get('arch') or record['url']


def _grouped(items, key):
    groups = collections.defaultdict(list)
    for item in items:
        groups[key(item[2])].append(item)
    return sorted(groups.items(), key=lambda kv: str(kv[0]))


def _source_entry(base_index, record):
    keys = ('label', 'kind', 'method', 'url', 'outcome', 'status', 'sha256', 'bytes', 'started_at',
            'finished_at', 'obtained_at_declared', 'registered_at', 'final_url', 'redirects', 'headers', 'meta',
            'error')
    return {'collection': base_index, **{k: record[k] for k in keys if k in record}}


def _window(sources):
    starts = [s['started_at'] for s in sources if s.get('started_at')]
    ends = [s['finished_at'] for s in sources if s.get('finished_at')]
    declared = [s['obtained_at_declared'] for s in sources if s.get('obtained_at_declared')]
    return {'observed_start': min(starts) if starts else None, 'observed_end': max(ends) if ends else None,
            'declared': sorted(set(declared))}


def _state_text(result):
    """Short text of a source that is not read now, for a reason."""
    if result['state'] == STATE_FAILED:
        return f'leitura mais recente: {result["current"][2]["outcome"]}'
    return f'ordem das leituras não demonstrada: {result["reason"]}'


def _lists(records, ids):
    """Every withdrawal list, resolved per URL by the order of its observations.

    Each distinct content is parsed once. A content is ``current`` when it is the
    current read of at least one URL; only a current content can make a finding.
    Earlier contents, and contents of URLs whose order is unshown, are still
    crossed: what they reach is inconclusive, never a finding and never "no risk".
    """
    contents, failures, sources, divergences = {}, [], [], []
    for url, items in _grouped(records, lambda r: r['url']):
        result = observations.resolve(items, ids)
        sources.append(observations.summary('withdrawal_list', url, result))
        current = result['current'] if result['state'] == STATE_READ else None
        roles = {(o['collection'], o['label']): o['role'] for o in result['observations']}
        seen = []
        for base, _, record in sorted(items, key=observations.sort_key):
            role = roles[(ids.get(base), record['label'])]
            if record['outcome'] not in READ:
                failures.append({'label': record['label'], 'url': url, 'outcome': record['outcome'],
                                 'collection': ids.get(base), 'superseded': role == 'superseded',
                                 'superseded_by': current[2]['label'] if role == 'superseded' else None})
                continue
            body = _read_record_body(base, record)
            item = contents.get(record['sha256'])
            if item is None:
                try:
                    parsed = withdrawals.parse_list(body)
                except withdrawals.ListError as exc:
                    raise InputError(f'{record["label"]}: {exc}') from None
                item = {'url': url, 'urls': [], 'sha256': record['sha256'], 'records': [], 'current_for': [],
                        'date_in_name': (record.get('meta') or {}).get('date_in_name'),
                        'discussions': (record.get('meta') or {}).get('discussions') or [],
                        'status': parsed['status'], 'counts': parsed['counts'],
                        'unparsed_samples': parsed['unparsed_samples'], '_parsed': parsed}
                contents[record['sha256']] = item
            item['records'].append(record['label'])
            if url not in item['urls']:
                item['urls'].append(url)
            if current is not None and current[2] is record and url not in item['current_for']:
                item['current_for'].append(url)
            if all(item is not other for other in seen):
                seen.append(item)
        if len(seen) > 1:
            names = [i['_parsed']['exact'] for i in seen]
            divergences.append({'url': url, 'state': result['state'], 'contents': [
                {'sha256': i['sha256'], 'current': url in i['current_for'],
                 'exact_only_here': len(n - set().union(*(m for m in names if m is not n)))}
                for i, n in zip(seen, names)]})
    parsed_lists = sorted(contents.values(), key=lambda i: (i['urls'][0], i['sha256']))
    for item in parsed_lists:
        item['current'] = bool(item['current_for'])
    return parsed_lists, failures, divergences, sources


def _notice_reasons(collected, list_records, acknowledged, ids):
    """Collection-level gaps: the listing page or a notice not read now, or a notice with no list.

    Each page (by URL) and each notice (by number) is resolved by the order of
    its observations, and the body of the current one is checked again before
    use. A notice the operator read and declared to have no list to cross
    (``acknowledged``) is reported as such instead of being a reason; a notice
    that was not read, or whose reads are unordered, never is.
    """
    reasons, noted, sources = [], [], []
    linked = {n for _, _, r in list_records if r['outcome'] in READ
              for n in (r.get('meta') or {}).get('discussions') or []}
    pages = [item for item in collected if item[2]['kind'] == 'discussions_page']
    for url, items in _grouped(pages, lambda r: r['url']):
        result = observations.resolve(items, ids)
        sources.append(observations.summary('discussions_page', url, result))
        if result['state'] == STATE_READ:
            _read_record_body(result['current'][0], result['current'][2])
        else:
            reasons.append(f'página de discussões não lida ({_state_text(result)}): avisos novos não detectados')
    notices = [item for item in collected if item[2]['kind'] == 'discussion']
    for number, items in _grouped(notices, _notice_id):
        result = observations.resolve(items, ids)
        sources.append(observations.summary('discussion', number, result))
        if result['state'] != STATE_READ:
            reasons.append(f'aviso {number} não lido ({_state_text(result)})')
            continue
        _read_record_body(result['current'][0], result['current'][2])
        if number not in linked:
            if number in acknowledged:
                noted.append(number)
            else:
                reasons.append(f'aviso {number} sem lista anexada reconhecida')
    return reasons, noted, sources


def _trust_anchor(loaded_locks, key_path, key_sha):
    if key_path:
        with open(key_path, 'rb') as handle:
            data = handle.read()
        if hashlib.sha256(data).hexdigest() != key_sha:
            raise InputError('SHA-256 da chave fixada não confere')
        return {'source': 'argumento --chave', 'sha256': key_sha, 'text': data.decode('ascii')}
    contents = {k['content'] for entry in loaded_locks if entry['status'] == 'read'
                for k in entry['keyring'] if k.get('content') and (k.get('name') or '').endswith(KEY_SUFFIX)}
    if len(contents) != 1:
        return {'source': 'keyring dos locks', 'sha256': None, 'text': None,
                'reason': f'{len(contents)} conteúdos distintos de {KEY_SUFFIX} nos locks; use --chave'}
    text = contents.pop()
    return {'source': 'keyring dos locks (chave usada nos builds)',
            'sha256': hashlib.sha256(text.encode('ascii')).hexdigest(), 'text': text}


def _normalized_key(text):
    return ''.join(text.split())


def _index_attempt(record):
    return {'label': record['label'], 'url': record['url'], 'outcome': record['outcome'],
            'sha256': record.get('sha256'), 'last_modified': (record.get('headers') or {}).get('last-modified'),
            'fetched_at': record.get('finished_at') or record.get('obtained_at_declared')}


def _verified_index(base, record, arch, anchor, attempt):
    """The index of the current observation, or None with the reason recorded in ``attempt``."""
    raw = _read_record_body(base, record)
    try:
        parsed = apkindex.read(raw)
    except apkindex.IndexFormatError as exc:
        attempt['verification'] = {'verified': False, 'reason': str(exc)}
        return None
    attempt['verification'] = (apkindex.verify(raw, parsed, anchor['text']) if anchor['text']
                               else {'verified': False, 'reason': 'sem chave fixada'})
    attempt['description'] = parsed['description']
    if not attempt['verification']['verified']:
        return None
    records = apkindex.parse_records(parsed['apkindex'])
    foreign = sum(1 for r in records if r.get('A') and r.get('A') != arch)
    attempt['records'] = len(records)
    attempt['records_of_other_architecture'] = foreign
    if foreign:
        attempt['verification'] = {**attempt['verification'], 'binding': 'falhou',
                                   'reason': 'arquitetura dos registros'}
        return None
    return apkindex.Index(records, arch)


def _mapping(collected, loaded_locks, key_path, key_sha, previous, generated_at, ids):
    reasons, indexes, index_info, sources = [], {}, {}, []
    anchor = _trust_anchor(loaded_locks, key_path, key_sha)
    anchor_public = {k: anchor.get(k) for k in ('source', 'sha256', 'reason')}
    if anchor['text'] is None:
        reasons.append(anchor['reason'])
    key_check = []
    keys = [item for item in collected if item[2]['kind'] == 'signing_key']
    for url, items in _grouped(keys, lambda r: r['url']):
        result = observations.resolve(items, ids)
        sources.append(observations.summary('signing_key', url, result))
        if result['state'] == STATE_FAILED:
            key_check.append({'label': result['current'][2]['label'], 'outcome': result['current'][2]['outcome']})
            continue
        chosen = [result['current']] if result['state'] == STATE_READ else \
            [i for i in sorted(items, key=observations.sort_key) if i[2]['outcome'] in READ]
        for base, _, record in chosen:
            body = _read_record_body(base, record).decode('ascii', 'replace')
            same = anchor['text'] is not None and _normalized_key(body) == _normalized_key(anchor['text'])
            key_check.append({'label': record['label'], 'sha256': record['sha256'], 'equals_anchor': same,
                              'state': result['state']})
            if anchor['text'] is not None and not same:
                reasons.append('a chave publicada hoje difere da chave fixada' if result['state'] == STATE_READ
                               else 'chave publicada com leituras sem ordem demonstrada, e uma delas difere '
                                    'da chave fixada')
    index_reads = {}
    indexes_seen = [item for item in collected if item[2]['kind'] == 'apkindex']
    for arch, items in _grouped(indexes_seen, _index_id):
        result = observations.resolve(items, ids)
        sources.append(observations.summary('apkindex', arch, result))
        by_label = {(ids.get(b), r['label']): r for b, _, r in items}
        info = {'state': result['state'], 'order_reason': result['reason'], 'attempts': [
            {**_index_attempt(by_label[(o['collection'], o['label'])]), 'role': o['role']}
            for o in result['observations']]}
        current = result['current']
        if result['state'] == STATE_READ:
            attempt = next(a for a in info['attempts'] if a['role'] == 'current')
            index = _verified_index(current[0], current[2], arch, anchor, attempt)
            if index is not None:
                indexes[arch] = index
                index_reads[arch] = {'started_at': current[2].get('started_at'),
                                     'finished_at': current[2].get('finished_at'),
                                     'declared': current[2].get('obtained_at_declared')}
            info.update({k: attempt.get(k) for k in ('label', 'url', 'outcome', 'sha256', 'last_modified',
                                                     'fetched_at', 'verification', 'description', 'records')})
            if index is None:
                reasons.append(f'APKINDEX {arch} sem leitura verificada ({attempt["outcome"]}, '
                               f'{attempt["verification"].get("reason")})')
        else:
            if current is not None:
                info.update({k: v for k, v in _index_attempt(current[2]).items()})
            reasons.append(f'APKINDEX {arch} sem leitura verificada ({_state_text(result)})')
        index_info[arch] = info
    tree, tree_info, branches = None, {}, {}
    branch_reads = [item for item in collected if item[2]['kind'] == 'recipe_branch' and item[2]['outcome'] in READ]
    for base, _, record in sorted(branch_reads, key=observations.sort_key):
        branch = json.loads(_read_record_body(base, record))  # the latest read of each collection wins
        branches[base] = {'commit': (branch.get('commit') or {}).get('sha'),
                          'commit_date': (((branch.get('commit') or {}).get('commit') or {})
                                          .get('committer') or {}).get('date')}
    # The tree is read in two steps: branches/main gives the commit, and only then the tree is asked for. A
    # failed GET of the branch is a failed read of the tree in that window, because no tree could be asked
    # for; it takes part in the order like a failed tree GET (RUNBOOK §§4.2/6). A successful branch read is
    # not a read of the tree and stays out.
    trees = [item for item in collected if item[2]['kind'] == 'recipe_tree'
             or (item[2]['kind'] == 'recipe_branch' and item[2]['outcome'] not in READ)]
    if not trees:
        tree_info = {'state': 'ausente', 'outcome': 'ausente'}
        reasons.append('árvore de receitas não lida (nenhuma leitura)')
    else:
        result = observations.resolve(trees, ids)
        sources.append(observations.summary('recipe_tree', 'wolfi-dev/os', result))
        current = result['current']
        if result['state'] == STATE_READ:
            base, _, record = current
            tree = recipes.root_recipes(json.loads(_read_record_body(base, record)))
            branch = branches.get(base, {})
            tree_info = {'state': result['state'], 'label': record['label'], 'url': record['url'],
                         'outcome': record['outcome'], 'sha256': record.get('sha256'),
                         'commit': (record.get('meta') or {}).get('commit') or branch.get('commit'),
                         'commit_date': branch.get('commit_date'),
                         'fetched_at': record.get('finished_at') or record.get('obtained_at_declared'),
                         'tree_sha': tree['tree_sha'], 'truncated': tree['truncated'],
                         'recipes': len(tree['recipes'])}
        else:
            tree_info = {'state': result['state'], 'order_reason': result['reason'],
                         'outcome': current[2]['outcome'] if current is not None else None,
                         'label': current[2]['label'] if current is not None else None}
            step = ', no GET do ramo main' if current is not None and current[2]['kind'] == 'recipe_branch' else ''
            reasons.append(f'árvore de receitas não lida ({_state_text(result)}{step})')
    if tree is not None and tree['truncated']:
        reasons.append('árvore de receitas truncada')
    cache, rows = {}, []
    for entry in loaded_locks:
        if entry['status'] != 'read':
            continue
        for package in entry['packages']:
            if package['channel'] != 'wolfi':
                continue
            key = (package['name'], package['version'], package['architecture'])
            if key not in cache:
                cache[key] = recipes.map_package(key[0], key[1], indexes.get(key[2]), tree)
                cache[key]['architecture'] = key[2]
    rows = [cache[k] for k in sorted(cache)]
    for row in rows:
        block = policy.assess(row, indexes.get(row['architecture']), index_reads.get(row['architecture']))
        if block is not None:
            row['missing_recipe'] = block
    previous_first_seen = (previous or {}).get('mapping', {}).get('first_seen', {})
    first_seen = {}
    for row in rows:
        if row['level'] != 'ok':
            tag = f'{row["name"]}|{row["version"]}|{row["architecture"]}|{row["recipe_state"]}|{row["index_presence"]}'
            first_seen[tag] = previous_first_seen.get(tag, generated_at)
            row['first_seen'] = first_seen[tag]
            row['repeated'] = tag in previous_first_seen
    counts = collections.Counter(r['recipe_state'] for r in rows)
    presence = collections.Counter(r['index_presence'] for r in rows)
    naive = [r for r in rows if r['name_recipe_present'] is False]
    inconclusive = [r for r in rows if r['level'] != 'ok']
    verdict = INCONCLUSIVE if (inconclusive or reasons) else CLEAR
    return {
        'verdict': verdict, 'reasons': reasons, 'trust_anchor': anchor_public, 'published_key': key_check,
        'indexes': index_info, 'tree': tree_info, 'unique_packages': len(rows),
        'recipe_states': dict(sorted(counts.items())), 'index_presence': dict(sorted(presence.items())),
        'naive_404_without_alarm': sorted({(r['name'], r['recipe']) for r in naive if r['level'] == 'ok'}),
        'naive_404_count': len(naive),
        'inconclusive': inconclusive, 'rows': rows, 'first_seen': first_seen, 'sources': sources,
        'missing_recipe_rule': {**policy.reference(),
                                'rows': sum(1 for r in rows if 'missing_recipe' in r)},
    }


def _changes(current, previous):
    if not previous:
        return None
    prev_lists = {(i['url'], i['sha256']) for i in previous.get('lists', [])}
    prev_urls = {i['url'] for i in previous.get('lists', [])}
    lists_new = [i['url'] for i in current['lists'] if i['url'] not in prev_urls]
    lists_changed = [i['url'] for i in current['lists']
                     if i['url'] in prev_urls and (i['url'], i['sha256']) not in prev_lists]
    prev_hits = {(h['apk_filename'], h['lock_sha256']) for h in previous.get('withdrawal', {}).get('hits', [])}
    hits_new = [h for h in current['withdrawal']['hits'] if (h['apk_filename'], h['lock_sha256']) not in prev_hits]

    def per_name(report):
        out = collections.defaultdict(set)
        for row in (report.get('mapping') or {}).get('rows', []):
            out[row['name']].add((row.get('origin'), row.get('recipe_state'), row.get('recipe')))
        return out

    before, after = per_name(previous), per_name(current)
    recipe_changes = [{'name': n, 'before': sorted(map(list, before[n]), key=str),
                       'after': sorted(map(list, after[n]), key=str)}
                      for n in sorted(set(before) & set(after)) if before[n] != after[n]]
    return {'previous_generated_at': previous.get('generated_at'), 'lists_new': lists_new,
            'lists_changed': lists_changed, 'hits_new': hits_new, 'recipe_changes': recipe_changes}


def verify(collection_dirs, lock_manifest, out_dir, key_path=None, key_sha=None, previous_path=None,
           mapping=True, only_lists=None, acknowledged_notices=(), clock=fetch.utc_now):
    generated_at = fetch.iso(clock())
    collected = [(base, i, record) for i, (base, record) in enumerate(load_collections(collection_dirs))]
    base_ids = {base: n for n, base in enumerate(dict.fromkeys(b for b, _, _ in collected))}
    sources = [_source_entry(base_ids[b], r) for b, _, r in collected]
    previous = None
    if previous_path:
        with open(previous_path, encoding='utf-8') as handle:
            previous = json.load(handle)
    try:
        manifest, loaded = locks.load(lock_manifest)
    except locks.LockError as exc:
        raise InputError(str(exc)) from None
    list_records = [(b, i, r) for b, i, r in collected if r['kind'] == 'withdrawal_list']
    reasons, noted, resolved = ([], [], []) if only_lists else _notice_reasons(
        collected, list_records, set(acknowledged_notices), base_ids)
    if only_lists:
        missing = sorted(set(only_lists) - {r['url'] for _, _, r in list_records})
        if missing:
            raise InputError(f'lista pedida ausente das coletas: {", ".join(missing)}')
        list_records = [(b, i, r) for b, i, r in list_records if r['url'] in set(only_lists)]
    lists, list_failures, divergences, list_sources = _lists(list_records, base_ids)
    resolved = list_sources + resolved
    if not lists:
        reasons.append('nenhuma lista de retirada lida')
    for source in list_sources:
        if source['state'] == STATE_FAILED:
            outcome = next(o['outcome'] for o in source['observations'] if o['role'] == 'current')
            reasons.append(f'lista não lida: {source["source"]} (leitura mais recente: {outcome})')
        elif source['state'] == STATE_UNORDERED:
            reasons.append(f'lista não lida: {source["source"]} (ordem das leituras não demonstrada: '
                           f'{source["reason"]})')
    for item in lists:
        if not item['current']:
            continue
        if item['status'] != 'complete':
            reasons.append(f'lista parcialmente interpretada: {item["url"]} ({item["counts"]["unparsed"]} linhas)')
        elif item['counts']['exact'] == 0 and item['counts']['without_version'] == 0:
            reasons.append(f'lista sem nenhuma entrada: {item["url"]}')
    totals, causes = collections.Counter(), collections.Counter()
    per_lock, hits, ambiguous_rows, lines_out = [], [], [], []
    for entry in loaded:
        summary = {'image': entry['image'], 'variant': entry['variant'], 'build': entry['build'],
                   'status': entry['status']}
        if entry['status'] != 'read':
            summary['reason'] = entry['reason']
            reasons.append(f'lock ausente: {entry["image"]}/{entry["variant"]} ({entry["reason"]})')
            per_lock.append(summary)
            continue
        counts = collections.Counter()
        for package in entry['packages']:
            verdict, lines = package['channel'], []
            if package['channel'] == 'wolfi':
                results = [(item, *withdrawals.match(package['name'], package['version'], item['_parsed']))
                           for item in lists]
                stale_hit = any(res == 'hit' and not item['current'] for item, res, _ in results)
                ambiguous = any(res == 'inconclusive' for _, res, _ in results)
                if any(res == 'hit' and item['current'] for item, res, _ in results):
                    verdict = 'hit'
                elif stale_hit or ambiguous:
                    verdict = 'inconclusive'
                    causes.update(['stale'] * stale_hit + ['ambiguous'] * ambiguous)
                else:
                    verdict = 'miss'
                lines = [{'list_sha256': item['sha256'], 'list_current': item['current'], 'result': res,
                          'lines': ls} for item, res, ls in results if res != 'miss']
            filename = f'{package["name"]}-{package["version"]}.apk'
            row = {'image': entry['image'], 'variant': entry['variant'],
                   'build_commit': (entry['build'] or {}).get('commit'),
                   'build_artifact_id': (entry['build'] or {}).get('artifact_id'),
                   'architecture': package['architecture'], 'apk_filename': filename,
                   'channel': package['channel'], 'verdict': verdict, 'lock_sha256': entry['sha256']}
            if lines:
                row['matches'] = lines
            lines_out.append(json.dumps(row, ensure_ascii=False, sort_keys=True) + '\n')
            counts[verdict] += 1
            counts['entries'] += 1
            if verdict == 'hit':
                hits.append(row)
            elif verdict == 'inconclusive':
                ambiguous_rows.append(row)
        totals.update(counts)
        summary.update(sha256=entry['sha256'], pinned=True,
                       architectures=sorted({p['architecture'] for p in entry['packages']}),
                       counts=dict(sorted(counts.items())))
        per_lock.append(summary)
    os.makedirs(out_dir, exist_ok=True)
    entries_path = os.path.join(out_dir, 'entradas.jsonl')
    fetch.write_file(entries_path, ''.join(lines_out).encode('utf-8'))
    if causes['ambiguous']:
        reasons.append(f'{causes["ambiguous"]} entradas alcançadas por linha sem versão exata')
    if causes['stale']:
        reasons.append(f'{causes["stale"]} entradas alcançadas só por conteúdo de lista que não é a leitura '
                       f'atual (versão anterior, leitura mais recente falhou ou ordem não demonstrada)')
    withdrawal_verdict = FINDING if hits else (INCONCLUSIVE if reasons else CLEAR)
    report = {
        'schema': REPORT_SCHEMA, 'tool': 'tools/wolfi_monitor', 'tool_version': __version__,
        'generated_at': generated_at, 'binding': BINDING, 'not_covered': NOT_COVERED,
        'sources': sources, 'source_window': _window(sources),
        'lock_manifest': {'sha256': _sha_file(lock_manifest),
                          'locks': len(loaded), 'read': sum(1 for e in loaded if e['status'] == 'read')},
        'list_filter': sorted(only_lists) if only_lists else None,
        'acknowledged_notices': [{'discussion': n, 'note': 'aviso sem lista; conferido pelo operador '
                                  '(--aviso-conferido)'} for n in noted],
        'lists': [{k: v for k, v in item.items() if k != '_parsed'} for item in lists],
        'list_failures': list_failures, 'list_divergences': divergences,
        'withdrawal': {'verdict': withdrawal_verdict, 'reasons': reasons,
                       'totals': dict(sorted(totals.items())), 'hits': hits,
                       'affected_apks': sorted({h['apk_filename'] for h in hits}),
                       'inconclusive': ambiguous_rows, 'per_lock': per_lock},
    }
    if mapping:
        report['mapping'] = _mapping(collected, loaded, key_path, key_sha, previous, generated_at, base_ids)
        resolved += report['mapping'].pop('sources')
        mapping_verdict = report['mapping']['verdict']
    else:
        report['mapping'] = {'verdict': NOT_REQUESTED, 'reasons': ['mapeamento não solicitado (--sem-mapeamento)']}
        mapping_verdict = NOT_REQUESTED
    report['observations'] = resolved
    report['changes'] = _changes(report, previous)
    if withdrawal_verdict == FINDING:
        overall = FINDING
    elif INCONCLUSIVE in (withdrawal_verdict, mapping_verdict):
        overall = INCONCLUSIVE
    else:
        overall = CLEAR
    report['verdict'] = {'overall': overall, 'withdrawal': withdrawal_verdict, 'mapping': mapping_verdict}
    report['entries_file'] = {'file': 'entradas.jsonl', 'sha256': _sha_file(entries_path)}
    return report


def _sha_file(path):
    with open(path, 'rb') as handle:
        return hashlib.sha256(handle.read()).hexdigest()


def _missing_recipe_markdown(mapping):
    rule = mapping.get('missing_recipe_rule')
    if not rule:
        return []
    clause, method = rule['clause'], rule['method']
    rows = [r for r in mapping['rows'] if 'missing_recipe' in r]
    lines = ['', '## Receita ausente: cláusula do aviso 78666', '',
             f'> "{clause["quote"]}"', '',
             f'- Fonte: {clause["url"]}, lida por GET de {clause["read"]["started_at"]} a '
             f'{clause["read"]["finished_at"]}, corpo SHA-256 `{clause["read"]["body_sha256"]}`. Os avisos mensais '
             f'não repetem a cláusula: falam só de versões que não são a mais nova.',
             '- A remoção é possível, não certa: as exceções da política (dependência de outro pacote do Wolfi, uso '
             'em imagens da Chainguard, pull de cliente nos últimos 90 dias) não são verificáveis publicamente.',
             f'- **A data é estimativa (inferência):** {method["estimate"]}; distância {method["offset"]}. O corte foi '
             f'observado numa única lista, a de 11/11. A lista confirma o anúncio e a data planejada, não a execução.',
             '- Usar o mesmo corte para as duas regras é hipótese do modelo. O build seguinte ausente da lista só '
             'limita o corte por cima se não for exceção; sua ausência não garante esse limite.',
             '- Regra por estado: ' + '; '.join(f'`{s}` {v["rule"]}' for s, v in rule['by_state'].items()), '']
    if not rows:
        return lines + ['Nenhum pacote travado nesta situação.']
    lines += ['| pacote | versão | arq. | estado | build (`t:`) | regra da versão | remoção estimada (inferência) | '
              'dias depois do corte anterior | na leitura do índice | ação |',
              '| --- | --- | --- | --- | --- | --- | --- | ---: | --- | --- |']
    for row in rows:
        block, est = row['missing_recipe'], row['missing_recipe'].get('estimate') or {}
        after = est.get('days_after_previous_cut')
        lines.append(f'| {row["name"]} | {row["version"]} | {row["architecture"]} | {row["recipe_state"]} | '
                     f'{block["build_time"] or block["build_time_reason"]} | {block["version_rule"] or "—"} | '
                     f'{est.get("removal") or "—"} | {"—" if after is None else after} | '
                     f'{est.get("status") or "—"} | {block["action"]} |')
    return lines + ['', '"Dias depois do corte anterior" é uma apresentação arredondada a duas casas. Para o gatilho '
                        'abaixo de três dias, comparar os timestamps exatos: build_time < previous_cut + 72 horas '
                        '(RUNBOOK §10); o valor exibido 3.0 pode ocultar uma margem menor. É uma hipótese por meses '
                        'de calendário, sem comprovar remoção. "Na leitura do índice" compara o dia estimado com a '
                        'janela do índice: futura, no_dia ou ja_passou. ja_passou significa apenas leitura posterior '
                        'ao dia estimado; não comprova execução, exceção ou causa da permanência.']


def render_markdown(report):
    w, m, v = report['withdrawal'], report['mapping'], report['verdict']
    lines = [
        '# Monitor do canal Wolfi — relatório', '',
        f'- Gerado em: {report["generated_at"]} (ferramenta {report["tool_version"]})',
        f'- Veredito: **{v["overall"]}** (retiradas: {v["withdrawal"]}; mapeamento: {v["mapping"]})',
        f'- Janela das fontes observadas: {report["source_window"]["observed_start"]} a '
        f'{report["source_window"]["observed_end"]}; datas declaradas: '
        f'{", ".join(report["source_window"]["declared"]) or "nenhuma"}', '',
        '## Listas de retirada', '',
        '| URL | SHA-256 | linhas | exatas | sem versão | não interpretadas | estado |',
        '| --- | --- | ---: | ---: | ---: | ---: | --- |',
    ]
    for item in report['lists']:
        c = item['counts']
        lines.append(f'| {item["url"]} | `{item["sha256"][:16]}…` | {c["lines"]} | {c["exact_unique"]} | '
                     f'{c["without_version"]} | {c["unparsed"]} | {item["status"]} |')
    for d in report['list_divergences']:
        parts = '; '.join(f'`{c["sha256"][:12]}`{" (atual)" if c["current"] else ""}: {c["exact_only_here"]} nomes '
                          f'só nele' for c in d['contents'])
        lines.append(f'\nConteúdos diferentes em {d["url"]} ({d["state"]}): {parts}.')
    t = w['totals']
    lines += ['', '## Cruzamento com os locks', '',
              f'- Entradas de lock: {t.get("entries", 0)} (canal público: '
              f'{t.get("hit", 0) + t.get("miss", 0) + t.get("inconclusive", 0)}, locais: {t.get("local", 0)}, '
              f'outros canais: {t.get("other", 0)})',
              f'- Achados: {t.get("hit", 0)}; inconclusivas: {t.get("inconclusive", 0)}; sem achado: {t.get("miss", 0)}',
              f'- APKs afetados: {", ".join(w["affected_apks"]) or "nenhum"}', '',
              '| imagem/variante | build | entradas | achados | inconclusivas |', '| --- | --- | ---: | ---: | ---: |']
    for lock in w['per_lock']:
        c = lock.get('counts', {})
        build = (lock.get('build') or {})
        lines.append(f'| {lock["image"]}/{lock["variant"]} | {build.get("artifact_id")} '
                     f'{(build.get("commit") or "")[:8]} {(build.get("created_at") or "")[:10]} | '
                     f'{c.get("entries", lock.get("status"))} | {c.get("hit", 0)} | {c.get("inconclusive", 0)} |')
    lines += ['', '## Pacote → origem → receita', '']
    if m['verdict'] == NOT_REQUESTED:
        lines.append('Não solicitado nesta execução.')
    else:
        lines += [f'- Âncora de confiança: {m["trust_anchor"]["source"]}, SHA-256 `{m["trust_anchor"]["sha256"]}`']
        for arch, info in sorted(m['indexes'].items()):
            ver = info.get('verification') or {}
            lines.append(f'- APKINDEX {arch}: {info["outcome"]}, assinatura '
                         f'{"verificada" if ver.get("verified") else "NÃO verificada"} '
                         f'({ver.get("algorithm") or ver.get("reason")}), last-modified {info.get("last_modified")}, '
                         f'lido em {info.get("fetched_at")}')
        tree = m['tree']
        lines += [f'- Árvore wolfi-dev/os: commit `{tree.get("commit")}` ({tree.get("commit_date")}), '
                  f'{tree.get("recipes")} receitas na raiz, truncada: {tree.get("truncated")}',
                  f'- Pacotes únicos (nome, versão, arquitetura): {m["unique_packages"]}',
                  f'- Estados: {m["recipe_states"]}; presença no índice: {m["index_presence"]}',
                  f'- `<pacote>.yaml` ausente, sem alarme porque a origem tem receita: '
                  f'{len(m["naive_404_without_alarm"])} pacotes ({", ".join(f"{n} → {r}" for n, r in m["naive_404_without_alarm"][:12])})',
                  f'- Inconclusivos: {len(m["inconclusive"])}']
        for row in m['inconclusive'][:30]:
            lines.append(f'  - {row["name"]} {row["version"]} {row["architecture"]}: {row["recipe_state"]}, '
                         f'{row["index_presence"]} — {"; ".join(row["reasons"])}')
        lines += _missing_recipe_markdown(m)
    pending = [o for o in report.get('observations', []) if o['state'] != 'read']
    if pending:
        lines += ['', '## Fontes sem leitura atual', '']
        for o in pending:
            lines.append(f'- {o["kind"]} {o["source"]}: {o["state"]}'
                         f'{" — " + o["reason"] if o["reason"] else ""}')
    reasons = w['reasons'] + (m.get('reasons') or [])
    if reasons:
        lines += ['', '## Motivos de inconclusão', ''] + [f'- {r}' for r in reasons]
    changes = report.get('changes')
    if changes:
        lines += ['', '## Mudanças desde o relatório anterior', '',
                  f'- Anterior: {changes["previous_generated_at"]}',
                  f'- Listas novas: {len(changes["lists_new"])}; listas alteradas: {len(changes["lists_changed"])}; '
                  f'achados novos: {len(changes["hits_new"])}; mudanças de receita/origem: {len(changes["recipe_changes"])}']
        for change in changes['recipe_changes'][:30]:
            lines.append(f'  - {change["name"]}: {change["before"]} → {change["after"]}')
    lines += ['', '## Vínculo de ambiente', '', f'- {report["binding"]["factory_environments"]}', '',
              '## Fora da cobertura', ''] + [f'- {n}' for n in report['not_covered']]
    return '\n'.join(lines) + '\n'
