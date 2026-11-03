"""Offline verification: announced withdrawals x locks, and the recipe mapping.

Inputs are collections already on disk (``coleta.json`` plus bodies), the lock
manifest and, optionally, the previous report. Nothing here touches the network.

Alarm rule (KI-17 slice 1): an announced withdrawal that reaches a locked APK
is a finding (``ACHADO``). A missing recipe alone is never a finding: with the
origin mapped to a recipe there is nothing to report, and without it the result
is ``INCONCLUSIVO``, never "no risk".
"""
import collections
import hashlib
import json
import os

from . import __version__, apkindex, fetch, locks, recipes, withdrawals

REPORT_SCHEMA = 1
FINDING, INCONCLUSIVE, CLEAR, NOT_REQUESTED = 'ACHADO', 'INCONCLUSIVO', 'SEM_ACHADO', 'NAO_SOLICITADO'
EXIT = {CLEAR: 0, FINDING: 10, INCONCLUSIVE: 11}
READ = ('ok', 'declared')  # observed by GET in this run, or a declared local copy
KEY_SUFFIX = 'wolfi-signing.rsa.pub'

BINDING = {
    'reads': [
        {'what': 'fontes públicas do Wolfi (listas de retirada, páginas das Discussions, APKINDEX, chave '
                 'pública, ramo e árvore de wolfi-dev/os)',
         'where': 'internet pública, só os hosts de fetch.ALLOWED_HOSTS, por GET sem credencial',
         'verified_by': 'host conferido antes de cada GET e de cada redirecionamento; SHA-256 de cada corpo '
                        'gravado na coleta e conferido de novo aqui; APKINDEX pela assinatura com a chave fixada'},
        {'what': 'locks apko das imagens',
         'where': 'arquivos locais indicados no manifesto de locks',
         'verified_by': 'SHA-256 de cada lock contra o manifesto'},
    ],
    'writes': [{'what': 'relatório e entradas', 'where': 'diretório local --saida', 'verified_by': 'SHA-256 '
                'de cada arquivo listado no próprio relatório'}],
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
]


class InputError(ValueError):
    """An input cannot be used (missing file, hash mismatch, bad format)."""


def _read_record_body(base, record):
    path = os.path.join(base, record['file'])
    try:
        with open(path, 'rb') as handle:
            body = handle.read()
    except OSError as exc:
        raise InputError(f'corpo da coleta ausente: {record["label"]}: {exc}') from None
    if hashlib.sha256(body).hexdigest() != record.get('sha256'):
        raise InputError(f'SHA-256 do corpo diverge do registro da coleta: {record["label"]}')
    return body


def load_collections(dirs):
    out = []
    for base in dirs:
        try:
            with open(os.path.join(base, 'coleta.json'), encoding='utf-8') as handle:
                document = json.load(handle)
        except (OSError, ValueError) as exc:
            raise InputError(f'coleta ilegível em {base}: {exc}') from None
        if document.get('schema') != 1:
            raise InputError(f'coleta fora do esquema 1: {base}')
        for record in document['records']:
            out.append((base, record))
    return out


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


def _lists(records):
    """Parse every withdrawal list, grouped by URL; failed GETs are kept as failures."""
    parsed, failures = [], []
    by_sha = {}
    for base, index, record in records:
        if record['outcome'] not in READ:
            failures.append({'label': record['label'], 'url': record['url'], 'outcome': record['outcome']})
            continue
        body = _read_record_body(base, record)
        if record['sha256'] in by_sha:
            known = by_sha[record['sha256']]
            known['records'].append(record['label'])
            if record['url'] not in known['urls']:
                known['urls'].append(record['url'])
            continue
        try:
            result = withdrawals.parse_list(body)
        except withdrawals.ListError as exc:
            raise InputError(f'{record["label"]}: {exc}') from None
        item = {'url': record['url'], 'urls': [record['url']], 'sha256': record['sha256'], 'records': [record['label']],
                'date_in_name': (record.get('meta') or {}).get('date_in_name'),
                'discussions': (record.get('meta') or {}).get('discussions') or [],
                'status': result['status'], 'counts': result['counts'],
                'unparsed_samples': result['unparsed_samples'], '_parsed': result}
        by_sha[record['sha256']] = item
        parsed.append(item)
    read_urls = {u for item in parsed for u in item['urls']}
    for failure in failures:
        failure['superseded'] = failure['url'] in read_urls
    by_url = collections.defaultdict(list)
    for item in parsed:
        by_url[item['url']].append(item)
    divergences = []
    for url, items in sorted(by_url.items()):
        if len(items) > 1:
            base = items[0]['_parsed']['exact']
            for other in items[1:]:
                exact = other['_parsed']['exact']
                divergences.append({'url': url, 'sha256_a': items[0]['sha256'], 'sha256_b': other['sha256'],
                                    'only_in_a': len(base - exact), 'only_in_b': len(exact - base)})
    return parsed, failures, divergences


def _notice_reasons(collected, list_records, acknowledged):
    """Collection-level gaps: the listing page or a notice page not read, or a notice with no list.

    A notice the operator read and declared to have no list to cross (``acknowledged``)
    is reported as such instead of being a reason; a notice that was not read never is.
    """
    reasons, noted = [], []
    linked = {n for _, _, r in list_records if r['outcome'] in READ
              for n in (r.get('meta') or {}).get('discussions') or []}
    pages = [r for _, _, r in collected if r['kind'] == 'discussions_page']
    if pages and not any(r['outcome'] in READ for r in pages):
        reasons.append(f'página de discussões não lida ({pages[-1]["outcome"]}): avisos novos não detectados')
    notices = collections.defaultdict(list)
    for _, _, record in collected:
        if record['kind'] == 'discussion':
            notices[(record.get('meta') or {}).get('number')].append(record['outcome'])
    for number, outcomes in sorted(notices.items(), key=lambda kv: str(kv[0])):
        if not any(o in READ for o in outcomes):
            reasons.append(f'aviso {number} não lido ({outcomes[-1]})')
        elif number not in linked:
            if number in acknowledged:
                noted.append(number)
            else:
                reasons.append(f'aviso {number} sem lista anexada reconhecida')
    return reasons, noted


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


def _mapping(collected, loaded_locks, key_path, key_sha, previous, generated_at):
    reasons, indexes, index_info = [], {}, {}
    anchor = _trust_anchor(loaded_locks, key_path, key_sha)
    anchor_public = {k: anchor.get(k) for k in ('source', 'sha256', 'reason')}
    if anchor['text'] is None:
        reasons.append(anchor['reason'])
    fetched_keys = [(b, r) for b, _, r in collected if r['kind'] == 'signing_key']
    key_check = []
    for base, record in fetched_keys:
        if record['outcome'] not in READ:
            key_check.append({'label': record['label'], 'outcome': record['outcome']})
            continue
        body = _read_record_body(base, record).decode('ascii', 'replace')
        same = anchor['text'] is not None and _normalized_key(body) == _normalized_key(anchor['text'])
        key_check.append({'label': record['label'], 'sha256': record['sha256'], 'equals_anchor': same})
        if anchor['text'] is not None and not same:
            reasons.append('a chave publicada hoje difere da chave fixada')
    attempts = collections.defaultdict(list)
    for base, _, record in collected:
        if record['kind'] == 'apkindex':
            attempts[(record.get('meta') or {}).get('arch')].append((base, record))
    for arch, tried in sorted(attempts.items(), key=lambda kv: str(kv[0])):
        info = {'attempts': []}
        for base, record in reversed(tried):  # newest first; the first verified one is used
            attempt = {'label': record['label'], 'url': record['url'], 'outcome': record['outcome'],
                       'sha256': record.get('sha256'),
                       'last_modified': (record.get('headers') or {}).get('last-modified'),
                       'fetched_at': record.get('finished_at') or record.get('obtained_at_declared')}
            info['attempts'].append(attempt)
            if record['outcome'] not in READ or arch in indexes:
                continue
            raw = _read_record_body(base, record)
            try:
                parsed = apkindex.read(raw)
            except apkindex.IndexFormatError as exc:
                attempt['verification'] = {'verified': False, 'reason': str(exc)}
                continue
            attempt['verification'] = (apkindex.verify(raw, parsed, anchor['text']) if anchor['text']
                                       else {'verified': False, 'reason': 'sem chave fixada'})
            attempt['description'] = parsed['description']
            if not attempt['verification']['verified']:
                continue
            records = apkindex.parse_records(parsed['apkindex'])
            foreign = sum(1 for r in records if r.get('A') and r.get('A') != arch)
            attempt['records'] = len(records)
            attempt['records_of_other_architecture'] = foreign
            if foreign:
                attempt['verification'] = {**attempt['verification'], 'binding': 'falhou'}
                continue
            indexes[arch] = apkindex.Index(records, arch)
            info.update({k: attempt.get(k) for k in ('label', 'url', 'outcome', 'sha256', 'last_modified',
                                                     'fetched_at', 'verification', 'description', 'records')})
        if arch not in indexes:
            last = info['attempts'][0]
            info.update({k: last.get(k) for k in ('label', 'url', 'outcome', 'sha256', 'last_modified',
                                                  'fetched_at', 'verification')})
            reasons.append(f'APKINDEX {arch} sem leitura verificada ({last["outcome"]}, '
                           f'{(last.get("verification") or {}).get("reason") or "arquitetura dos registros"})')
        index_info[arch] = info
    tree, tree_info, branches = None, {}, {}
    for base, _, record in collected:
        if record['kind'] == 'recipe_branch' and record['outcome'] in READ:
            branch = json.loads(_read_record_body(base, record))
            branches[base] = {'commit': (branch.get('commit') or {}).get('sha'),
                              'commit_date': (((branch.get('commit') or {}).get('commit') or {})
                                              .get('committer') or {}).get('date')}
    trees = [(base, record) for base, _, record in collected if record['kind'] == 'recipe_tree']
    for base, record in reversed(trees):
        if record['outcome'] in READ:
            tree = recipes.root_recipes(json.loads(_read_record_body(base, record)))
            commit = (record.get('meta') or {}).get('commit') or branches.get(base, {}).get('commit')
            tree_info = {'label': record['label'], 'url': record['url'], 'outcome': record['outcome'],
                         'sha256': record.get('sha256'), 'commit': commit,
                         'commit_date': branches.get(base, {}).get('commit_date'),
                         'fetched_at': record.get('finished_at') or record.get('obtained_at_declared'),
                         'tree_sha': tree['tree_sha'], 'truncated': tree['truncated'],
                         'recipes': len(tree['recipes'])}
            break
    if tree is None:
        tree_info = {'outcome': trees[-1][1]['outcome'] if trees else 'ausente'}
        reasons.append('árvore de receitas não lida')
    elif tree['truncated']:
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
        'inconclusive': inconclusive, 'rows': rows, 'first_seen': first_seen,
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
    reasons, noted = ([], []) if only_lists else _notice_reasons(collected, list_records,
                                                                  set(acknowledged_notices))
    if only_lists:
        missing = sorted(set(only_lists) - {r['url'] for _, _, r in list_records})
        if missing:
            raise InputError(f'lista pedida ausente das coletas: {", ".join(missing)}')
        list_records = [(b, i, r) for b, i, r in list_records if r['url'] in set(only_lists)]
    lists, list_failures, divergences = _lists(list_records)
    if not lists:
        reasons.append('nenhuma lista de retirada lida')
    for failure in list_failures:
        if not failure['superseded']:
            reasons.append(f'lista não lida: {failure["url"]} ({failure["outcome"]})')
    for item in lists:
        if item['status'] != 'complete':
            reasons.append(f'lista parcialmente interpretada: {item["url"]} ({item["counts"]["unparsed"]} linhas)')
        elif item['counts']['exact'] == 0 and item['counts']['without_version'] == 0:
            reasons.append(f'lista sem nenhuma entrada: {item["url"]}')
    entries_path = os.path.join(out_dir, 'entradas.jsonl')
    os.makedirs(out_dir, exist_ok=True)
    totals = collections.Counter()
    per_lock, hits, ambiguous_rows = [], [], []
    with open(entries_path, 'w', encoding='utf-8') as out:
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
                    if any(r[1] == 'hit' for r in results):
                        verdict = 'hit'
                    elif any(r[1] == 'inconclusive' for r in results):
                        verdict = 'inconclusive'
                    else:
                        verdict = 'miss'
                    lines = [{'list_sha256': item['sha256'], 'result': res, 'lines': ls}
                             for item, res, ls in results if res != 'miss']
                filename = f'{package["name"]}-{package["version"]}.apk'
                row = {'image': entry['image'], 'variant': entry['variant'],
                       'build_commit': (entry['build'] or {}).get('commit'),
                       'build_artifact_id': (entry['build'] or {}).get('artifact_id'),
                       'architecture': package['architecture'], 'apk_filename': filename,
                       'channel': package['channel'], 'verdict': verdict, 'lock_sha256': entry['sha256']}
                if lines:
                    row['matches'] = lines
                out.write(json.dumps(row, ensure_ascii=False, sort_keys=True) + '\n')
                counts[verdict] += 1
                counts['entries'] += 1
                if verdict == 'hit':
                    hits.append(row)
                elif verdict == 'inconclusive':
                    ambiguous_rows.append(row)
            totals.update(counts)
            summary.update(sha256=entry['sha256'], pinned=bool(entry.get('expected_sha256')),
                           architectures=sorted({p['architecture'] for p in entry['packages']}),
                           counts=dict(sorted(counts.items())))
            per_lock.append(summary)
    if ambiguous_rows:
        reasons.append(f'{len(ambiguous_rows)} entradas alcançadas por linha sem versão exata')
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
        report['mapping'] = _mapping(collected, loaded, key_path, key_sha, previous, generated_at)
        mapping_verdict = report['mapping']['verdict']
    else:
        report['mapping'] = {'verdict': NOT_REQUESTED, 'reasons': ['mapeamento não solicitado (--sem-mapeamento)']}
        mapping_verdict = NOT_REQUESTED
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
        lines.append(f'\nDivergência em {d["url"]}: {d["only_in_a"]} nomes só em `{d["sha256_a"][:12]}`, '
                     f'{d["only_in_b"]} só em `{d["sha256_b"][:12]}`.')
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
