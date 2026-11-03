"""Command line: ``python -m tools.wolfi_monitor`` from the repository root.

Commands:
  coletar       GET of public Wolfi sources into a collection directory (the only network step)
  registrar     add a local copy of a source read earlier, with its declared URL, date and SHA-256
  montar-locks  lock manifest from KI-13 style artifact records and local files
  verificar     offline cross-match and recipe mapping; writes relatorio.json/.md and entradas.jsonl

Exit status: 0 SEM_ACHADO, 10 ACHADO, 11 INCONCLUSIVO (or a failed GET in ``coletar``),
2 usage error, 3 input error.
"""
import argparse
import json
import os
import sys

from . import __version__, fetch, locks, report, withdrawals

DISCUSSIONS_PAGE = 'https://github.com/orgs/wolfi-dev/discussions/categories/announcements'
DISCUSSION_URL = 'https://github.com/orgs/wolfi-dev/discussions/{number}'
INDEX_URL = 'https://packages.wolfi.dev/os/{arch}/APKINDEX.tar.gz'
KEY_URL = 'https://packages.wolfi.dev/os/wolfi-signing.rsa.pub'
BRANCH_URL = 'https://api.github.com/repos/wolfi-dev/os/branches/main'
TREE_URL = 'https://api.github.com/repos/wolfi-dev/os/git/trees/{sha}'
ARCHES = ('x86_64', 'aarch64')
INPUT_ERROR, FAILED_GET = 3, 11


def parser():
    root = argparse.ArgumentParser(prog='python -m tools.wolfi_monitor',
                                   description='Monitor do canal público do Wolfi (KI-17, fatia 1).')
    root.add_argument('--version', action='version', version=f'%(prog)s {__version__}')
    commands = root.add_subparsers(dest='command', required=True, metavar='COMANDO')
    collect = commands.add_parser('coletar', help='GET das fontes públicas do Wolfi')
    collect.add_argument('--saida', required=True, help='diretório novo da coleta')
    collect.add_argument('--descobrir', action='store_true',
                         help=f'ler {DISCUSSIONS_PAGE} e seguir os avisos de remoção')
    collect.add_argument('--pagina-discussoes', default=DISCUSSIONS_PAGE)
    collect.add_argument('--discussao', type=int, action='append', default=[], metavar='N')
    collect.add_argument('--anexo', action='append', default=[], metavar='URL',
                         help='URL de lista em github.com/user-attachments')
    collect.add_argument('--indice', action='store_true', help='APKINDEX x86_64 e aarch64 e a chave pública')
    collect.add_argument('--arvore', action='store_true', help='ramo main e árvore raiz de wolfi-dev/os')
    declare = commands.add_parser('registrar', help='registrar cópia local de fonte lida antes')
    declare.add_argument('--saida', required=True)
    declare.add_argument('--rotulo', required=True)
    declare.add_argument('--tipo', required=True,
                         choices=('withdrawal_list', 'apkindex', 'signing_key', 'recipe_branch', 'recipe_tree'))
    declare.add_argument('--arquivo', required=True)
    declare.add_argument('--url', required=True)
    declare.add_argument('--obtido-em', required=True, help='instante UTC declarado da leitura original')
    declare.add_argument('--sha256', required=True)
    declare.add_argument('--arch', choices=ARCHES)
    declare.add_argument('--discussao', type=int)
    build = commands.add_parser('montar-locks', help='manifesto de locks a partir de registros de artifacts')
    build.add_argument('--selecao', required=True)
    build.add_argument('--artefatos', required=True)
    build.add_argument('--layout', required=True, choices=('dirs', 'zips'))
    build.add_argument('--saida', required=True)
    check = commands.add_parser('verificar', help='cruzamento e mapeamento, sem rede')
    check.add_argument('--coleta', action='append', required=True, metavar='DIR')
    check.add_argument('--locks', required=True)
    check.add_argument('--saida', required=True)
    check.add_argument('--chave', help='chave pública fixada (padrão: a do keyring dos locks)')
    check.add_argument('--chave-sha256')
    check.add_argument('--anterior', help='relatorio.json da execução anterior')
    check.add_argument('--sem-mapeamento', action='store_true')
    check.add_argument('--aviso-conferido', type=int, action='append', default=[], metavar='N',
                       help='aviso N lido pelo operador e sem lista a cruzar (fica registrado); repetível')
    check.add_argument('--somente-lista', action='append', default=[], metavar='URL',
                       help='cruzar só esta lista (URL sem query); repetível')
    return root


def _collect(args):
    if os.path.exists(os.path.join(args.saida, 'coleta.json')):
        raise report.InputError(f'coleta já existe em {args.saida}')
    collector = fetch.Collector(args.saida)
    started = fetch.iso(fetch.utc_now())
    numbers, discovered = list(dict.fromkeys(args.discussao)), []
    if args.descobrir:
        _, body = collector.get('discussoes-pagina', 'discussions_page', args.pagina_discussoes)
        if body is not None:
            for item in withdrawals.discussions(body.decode('utf-8', 'replace')):
                item['notice'] = withdrawals.is_notice(item['title'])
                discovered.append(item)
                if item['notice'] and item['number'] not in numbers:
                    numbers.append(item['number'])
    lists = {}
    for number in numbers:
        _, body = collector.get(f'discussao-{number}', 'discussion', DISCUSSION_URL.format(number=number),
                                meta={'number': number})
        if body is None:
            continue
        page = body.decode('utf-8', 'replace')
        collector.records[-1]['meta']['title'] = withdrawals.page_title(page)
        for attachment in withdrawals.attachments(page):
            lists.setdefault(attachment['url'], {**attachment, 'discussions': []})['discussions'].append(number)
    for url in args.anexo:
        match = withdrawals.ATTACHMENT.fullmatch(url)
        if not match:
            raise report.InputError(f'--anexo não é um anexo de github.com/user-attachments: {url}')
        lists.setdefault(url, {'url': url, 'file_id': match.group('id'), 'filename': match.group('name'),
                               'date_in_name': None, 'discussions': []})
    for url, item in sorted(lists.items(), key=lambda kv: int(kv[1]['file_id'])):
        collector.get(f'lista-{item["file_id"]}-{item["filename"].lower()}', 'withdrawal_list', url,
                      meta={k: item[k] for k in ('discussions', 'date_in_name', 'filename')})
    if args.indice:
        for arch in ARCHES:
            collector.get(f'apkindex-{arch}.tar.gz', 'apkindex', INDEX_URL.format(arch=arch), meta={'arch': arch})
        collector.get('wolfi-signing.rsa.pub', 'signing_key', KEY_URL)
    if args.arvore:
        _, body = collector.get('wolfi-os-branch-main.json', 'recipe_branch', BRANCH_URL)
        if body is not None:
            branch = json.loads(body)
            commit = branch['commit']['sha']
            tree_sha = branch['commit']['commit']['tree']['sha']
            collector.get('wolfi-os-tree.json', 'recipe_tree', TREE_URL.format(sha=tree_sha),
                          meta={'commit': commit, 'tree_sha': tree_sha})
    document = collector.save({'started_at': started, 'finished_at': fetch.iso(fetch.utc_now()),
                               'discovered': discovered, 'selected_discussions': numbers})
    failed = [r for r in document['records'] if r['outcome'] != 'ok']
    for record in document['records']:
        print(f'{record["outcome"]:>16}  {record["label"]}  {record.get("sha256", "")}')
    return FAILED_GET if failed else 0


def _declare(args):
    path = os.path.join(args.saida, 'coleta.json')
    if os.path.islink(path):
        raise report.InputError(f'coleta.json em {args.saida} é um link simbólico')
    collector = fetch.Collector(args.saida)
    if os.path.exists(path):
        with open(path, encoding='utf-8') as handle:
            collector.records = json.load(handle)['records']
    meta = {}
    if args.arch:
        meta['arch'] = args.arch
    if args.discussao:
        meta['discussions'] = [args.discussao]
    try:
        record = collector.add_declared(args.rotulo, args.tipo, args.arquivo, args.url, args.obtido_em,
                                        args.sha256, meta)
    except ValueError as exc:
        raise report.InputError(str(exc)) from None
    collector.save()
    print(f'declared  {record["label"]}  {record["sha256"]}')
    return 0


def _build_locks(args):
    out_dir = os.path.dirname(os.path.abspath(args.saida))
    manifest = locks.build_manifest(args.selecao, args.artefatos, args.layout, out_dir)
    fetch.write_file(args.saida, (json.dumps(manifest, ensure_ascii=False, indent=1) + '\n').encode('utf-8'))
    missing = sum(1 for e in manifest['locks'] if e.get('missing'))
    print(f'{len(manifest["locks"])} locks, {missing} ausentes -> {args.saida}')
    return 0


def _verify(args):
    if bool(args.chave) != bool(args.chave_sha256):
        raise report.InputError('--chave e --chave-sha256 vão juntos')
    result = report.verify(args.coleta, args.locks, args.saida, key_path=args.chave, key_sha=args.chave_sha256,
                           previous_path=args.anterior, mapping=not args.sem_mapeamento,
                           only_lists=args.somente_lista or None, acknowledged_notices=args.aviso_conferido)
    text = json.dumps(result, ensure_ascii=False, indent=1, default=list) + '\n'
    fetch.write_file(os.path.join(args.saida, 'relatorio.json'), text.encode('utf-8'))
    fetch.write_file(os.path.join(args.saida, 'relatorio.md'), report.render_markdown(result).encode('utf-8'))
    v, t = result['verdict'], result['withdrawal']['totals']
    print(f'veredito={v["overall"]} retiradas={v["withdrawal"]} mapeamento={v["mapping"]} '
          f'entradas={t.get("entries", 0)} achados={t.get("hit", 0)} inconclusivas={t.get("inconclusive", 0)} '
          f'miss={t.get("miss", 0)} local={t.get("local", 0)} outros={t.get("other", 0)}')
    return report.EXIT[v['overall']]


def main(argv=None):
    args = parser().parse_args(argv)
    handler = {'coletar': _collect, 'registrar': _declare, 'montar-locks': _build_locks,
               'verificar': _verify}[args.command]
    try:
        return handler(args)
    except (report.InputError, locks.LockError, OSError, ValueError) as exc:
        print(f'erro de entrada: {exc}', file=sys.stderr)
        return INPUT_ERROR


if __name__ == '__main__':
    sys.exit(main())
