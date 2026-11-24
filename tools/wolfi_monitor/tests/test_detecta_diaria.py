"""#215: the daily read-only detection of D21, over the real cases of 2026-11-19 and the edges.

The classifier of #111 is not in this tree yet: the tests inject a table with the classes #111 published
for the same real findings (its IMPLEMENTATION_REPORT at d1368cbc), and the adapter is tested against a
double of the published contract. No test reaches the network or spawns a process (tests/__init__.py),
and the no-write tests record every write the code attempts.
"""
import contextlib
import copy
import datetime
import hashlib
import io
import json
import os
import sys
import tempfile
import types
import unittest

from tools.wolfi_monitor import detecta_diaria as dd
from tools.wolfi_monitor import sbom_dono
from tools.wolfi_monitor.tests import read_fixture

SBOMS = json.loads(read_fixture('sbom-dono-amostra.json'))
FEED = json.loads(read_fixture('feed-vigente-amostra.json'))
AGORA = dd.dado_seletor.instante('2026-11-19T16:00:00Z')
CATALOGO = {u: (u, f'{u}-dev') for u in ('dotnet10', 'go1-25', 'go1-26', 'java21', 'java25', 'nodejs22', 'nodejs24',
                                         'python3-13', 'python3-14')}
# the stable index digests of #209 (vinculo-sbom-stable.txt)
DIGEST = {'dotnet10': 'sha256:14737df684ead1e224ead6da8a1ff2abff142360a7f12a4658d96b22423dbd73',
          'dotnet10-dev': 'sha256:48e72a78744cf68be1bb932d707e5e12d8b781f28541217d400d87a68a35ce9e',
          'go1-25': 'sha256:85d4b4de4b2b7e1ff4de419c9d0154392939c67e8702c8fcf6f160f169342a44',
          'go1-25-dev': 'sha256:f717f99ea8a47bd72a09b1aa6fea45080854d6bd55482b7f6875e1f375a21d41'}
# the classes #111 (d1368cbc) gives these findings over the Wolfi index of 2026-11-19 (IR 7007479900)
# (and the real run of the package with d1368cbc gives the same for the nuget finding and its owner)
REAIS = {('dotnet-10', '10.0.115-r0'): ('ANUNCIADA_NAO_INSTALAVEL', None),
         ('stdlib', '*'): ('ANUNCIADA_SEM_PROVA', 'FORA_DA_FONTE'),
         ('go-1.25', '1.25.13-r0'): ('ANUNCIADA_NAO_INSTALAVEL', None),
         ('Microsoft.AspNetCore.WebUtilities', '*'): ('ANUNCIADA_SEM_PROVA', 'FORA_DA_FONTE'),
         ('aspnet-10-targeting-pack', '10.0.115-r0'): ('ANUNCIADA_NAO_INSTALAVEL', None),
         # the subpackages of the origin dotnet-10, found through its secdb (not installable either on that day)
         ('aspnet-10-runtime', '10.0.115-r0'): ('ANUNCIADA_NAO_INSTALAVEL', None),
         ('dotnet-10-runtime', '10.0.115-r0'): ('ANUNCIADA_NAO_INSTALAVEL', None),
         ('dotnet-10-sdk', '10.0.115-r0'): ('ANUNCIADA_NAO_INSTALAVEL', None),
         ('dotnet-10-targeting-pack', '10.0.115-r0'): ('ANUNCIADA_NAO_INSTALAVEL', None)}
PLATAFORMAS = ('x86_64', 'aarch64')
# the subpackages evaluated and nothing derived: these tests build the platform by hand, the mechanism of the
# subpackages has its own file (test_subpacotes_origem.py); a platform without it is undetermined
SUB_OK = {'estado': 'AVALIADO', 'apks_com_origem_diferente': 0, 'derivados': 0, 'problemas': [], 'mapa': []}
EM_LINHA = ('CVE-2026-33818', 'CVE-2026-39821', 'CVE-2026-56853', 'CVE-2026-56858', 'CVE-2026-56859',
            'CVE-2026-56860', 'CVE-2026-56862')
NAO_AFETADOS = ('CVE-2026-111943', 'CVE-2026-78667', 'CVE-2026-78669', 'CVE-2026-97031', 'CVE-2026-97054')

_ESCRITAS, _GRAVANDO = [], [False]
_EVENTOS_DE_ESCRITA = frozenset({'os.mkdir', 'os.rename', 'os.replace', 'os.remove', 'os.rmdir', 'os.truncate',
                                 'os.symlink', 'os.link', 'os.chmod', 'os.chown', 'shutil.copyfile', 'shutil.rmtree'})


def _gancho(evento, args):
    if not _GRAVANDO[0]:
        return
    if evento == 'open':
        caminho, modo, flags = args
        if isinstance(caminho, int):           # a write through a descriptor follows an open of its path, recorded
            return
        escreve = (isinstance(modo, str) and any(c in modo for c in 'wax+')) or (
            modo is None and isinstance(flags, int)
            and flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_APPEND | os.O_TRUNC))
        if escreve:
            _ESCRITAS.append(('open', os.fspath(caminho)))
    elif evento in _EVENTOS_DE_ESCRITA:
        _ESCRITAS.append((evento, str(args[0])))


if not getattr(sys, '_wolfi_monitor_escritas', False):
    sys.addaudithook(_gancho)
    sys._wolfi_monitor_escritas = True


@contextlib.contextmanager
def escritas():
    """Every write the code attempts inside the block (open for writing, mkdir, rename, remove...)."""
    del _ESCRITAS[:]
    _GRAVANDO[0] = True
    try:
        yield _ESCRITAS
    finally:
        _GRAVANDO[0] = False


class Tabela(dd.Classificador):
    """Classifier double: a fixed class per (package, fixed version); records every call."""

    def __init__(self, tabela, padrao=None):
        self.tabela, self.padrao, self.chamadas = tabela, padrao, []

    def classificar(self, membro, arquitetura, itens, sistema=None):
        self.chamadas.append((membro['membro'], arquitetura, tuple((i['pacote'], i['corrigida']) for i in itens),
                              sistema))
        saida = []
        for i in itens:
            chave = (i['pacote'], i['corrigida'] if i['classe_trivy'] == 'os-pkgs' else '*')
            saida.append(self.tabela.get(chave, self.padrao) if self.padrao else self.tabela[chave])
        return tuple(saida)


def plataforma(chave, membro, sbom=None, trivy=None, arquitetura='x86_64'):
    relatorio = trivy or FEED['trivy'][chave]
    return dd.Plataforma({'membro': membro, 'digest': DIGEST.get(membro, 'sha256:' + '0' * 64),
                          'tag': '191126-1600-r1-a1'}, arquitetura,
                         sbom_dono.IndiceSbom(sbom or SBOMS[chave]),
                         tuple(dd.achados(relatorio, '0.76.2')), dd.sistema(relatorio), SUB_OK)


def completa(unidade_):
    """Both members on both architectures, from the real fixtures of 2026-11-19."""
    return tuple(plataforma(f'{m}-{a}', m, arquitetura=a) for m in CATALOGO[unidade_] for a in PLATAFORMAS)


def fornecedores(**trocas):
    docs = copy.deepcopy(FEED['fornecedores'])
    for chave, valor in trocas.items():
        nome, doc = chave.split('__')
        docs[nome][doc] = valor
    return docs


def linha(nome, versao):
    return dd.linha_do_fornecedor(nome, versao, FEED['fornecedores'][nome], AGORA)


def reais(historico=None, classificador=None):
    unidades = {'dotnet10': ('r43075819645-a1', completa('dotnet10')),
                'go1-25': ('r43077803316-a1', completa('go1-25'))}
    return dd.detectar(CATALOGO, unidades, classificador or Tabela(REAIS), FEED['secdb'], FEED['fornecedores'],
                       FEED['monitor'], historico, AGORA)


def unidade(resultado, nome):
    return next(u for u in resultado['unidades'] if u['unidade'] == nome)


def apk(spdx, nome, versao, origem):
    return {'SPDXID': spdx, 'name': nome, 'versionInfo': versao, 'externalRefs': [
        {'referenceType': 'purl', 'referenceLocator': f'pkg:apk/wolfi/{nome}@{versao}?arch=x86_64&origin={origem}'}]}


def sbom(*pacotes, relacoes=()):
    return {'spdxVersion': 'SPDX-2.3', 'name': 'sintetico', 'packages': list(pacotes), 'relationships': list(relacoes)}


def trivy(*vulns, classe='os-pkgs', tipo='wolfi'):
    resultados = [{'Target': 'x', 'Class': classe, 'Type': tipo, 'Vulnerabilities': list(vulns)}]
    if classe != 'os-pkgs':
        resultados.insert(0, {'Target': 'x', 'Class': 'os-pkgs', 'Type': 'wolfi'})
    return {'SchemaVersion': 2, 'Trivy': {'Version': '0.76.2'}, 'ArtifactType': 'spdx', 'ArtifactName': 'x',
            'CreatedAt': '2026-11-19T12:00:00Z', 'Metadata': {'OS': {'Family': 'wolfi', 'Name': '20230201'}},
            'Results': resultados}


def vuln(cve, pacote, instalada, corrigida, purl, severidade='HIGH'):
    return {'VulnerabilityID': cve, 'PkgName': pacote, 'InstalledVersion': instalada, 'FixedVersion': corrigida,
            'Status': 'fixed' if corrigida else 'affected', 'Severity': severidade, 'PkgIdentifier': {'PURL': purl}}


JAVA_SBOM = sbom(apk('J', 'openjdk-21-jre', '21.0.13.1-r0', 'openjdk-21'), apk('G', 'glibc', '2.44-r16', 'glibc'),
                 {'SPDXID': 'L', 'name': 'lib', 'externalRefs': [
                     {'referenceType': 'purl', 'referenceLocator': 'pkg:maven/x/y@1'}]})
JAVA_MONITOR = {'generated_at': '2026-11-19T10:39:10Z', 'mapping': {'rows': [
    {'name': 'openjdk-21-jre', 'version': '21.0.13.1-r0', 'architecture': 'x86_64', 'origin': 'openjdk-21',
     'recipe_state': 'subpackage'}]}}


def java(*vulns, classificador=None, monitor=JAVA_MONITOR, forn=None):
    p = plataforma(None, 'java21', sbom=JAVA_SBOM, trivy=trivy(*vulns) if vulns else trivy())
    linha_lida = dd.linha_do_fornecedor('java', '21', (forn or FEED['fornecedores'])['java'], AGORA)
    return dd.avaliar_unidade('java21', 'r1-a1', (p,), classificador or Tabela({}, ('SEM_CORRECAO', None)),
                              FEED['secdb'], linha_lida, monitor, None, AGORA)


class FamilyTest(unittest.TestCase):
    def test_every_catalog_unit_and_the_d11_candidates_have_a_family(self):
        esperado = {'dotnet10': ('dotnet', '10.0', ('dotnet-10',)), 'go1-25': ('go', '1.25', ('go-1.25',)),
                    'java21': ('java', '21', ('openjdk-21',)),
                    'nodejs22': ('node', '22', ('nodejs-22',)),
                    'python3-14': ('python', '3.14', ('python-3.14',)), 'go1-27': ('go', '1.27', ('go-1.27',)),
                    'nodejs26': ('node', '26', ('nodejs-26',)),
                    'python3-15': ('python', '3.15', ('python-3.15',))}
        for nome in CATALOGO:
            self.assertIsNotNone(dd.familia(nome), nome)
        for nome, fam in esperado.items():
            self.assertEqual(dd.familia(nome), fam)

    def test_unknown_unit_has_no_family(self):
        for nome in ('ruby3-3', 'dotnet', 'go1', 'java', ''):
            self.assertIsNone(dd.familia(nome))


class VendorLineTest(unittest.TestCase):
    """Generalization of node_freshness over the real captures of 2026-11-19 (five families)."""

    def test_real_lines(self):
        casos = {('node', '22'): (True, '2027-04-30'), ('node', '24'): (True, '2028-04-30'),
                 ('go', '1.25'): (False, '2026-08-19'), ('go', '1.26'): (True, None), ('go', '1.27'): (True, None),
                 ('dotnet', '10.0'): (True, '2028-11-14'), ('python', '3.13'): (True, '2029-10'),
                 ('python', '3.14'): (True, '2030-10'), ('java', '21'): (True, None)}
        for (nome, versao), (suportada, fim) in casos.items():
            with self.subTest(f'{nome} {versao}'):
                lida = linha(nome, versao)
                self.assertEqual((lida['estado'], lida['suportada'], lida['fim_suporte']), ('LIDA', suportada, fim))
                self.assertTrue(lida['releases'])

    def test_real_release_details(self):
        node = {r['versao']: r for r in linha('node', '22')['releases']}
        self.assertEqual((node['22.23.5']['data'], node['22.23.5']['seguranca']), ('2026-11-11', True))
        go = {r['versao']: r for r in linha('go', '1.25')['releases']}
        self.assertEqual({v: (r['data'], r['seguranca']) for v, r in go.items()},
                         {'1.25.12': ('2026-07-07', True), '1.25.13': ('2026-08-13', True),
                          '1.25.14': ('2026-08-19', False)})
        self.assertEqual(linha('java', '21')['releases'][0]['versao'], '21.0.13.1')

    def test_capture_outside_24_hours_or_in_the_future(self):
        for agora in (AGORA + datetime.timedelta(days=2), dd.dado_seletor.instante('2026-11-19T09:00:00Z')):
            with self.subTest(agora):
                lida = dd.linha_do_fornecedor('node', '22', FEED['fornecedores']['node'], agora)
                self.assertEqual(lida['estado'], dd.INDETERMINADO)
                self.assertIn('fora da janela', lida['motivo'])

    def test_missing_or_unreadable_source(self):
        docs = FEED['fornecedores']['node']
        self.assertIn('ausente', dd.linha_do_fornecedor('node', '22', {'index': docs['index']}, AGORA)['motivo'])
        self.assertIn('ausente', dd.linha_do_fornecedor('node', '22', None, AGORA)['motivo'])
        quebrado = {**docs, 'schedule': {**docs['schedule'], 'documento': ['não é objeto']}}
        self.assertIn('ilegível', dd.linha_do_fornecedor('node', '22', quebrado, AGORA)['motivo'])
        sem_booleano = copy.deepcopy(docs)
        sem_booleano['index']['documento'][0]['security'] = 'true'
        major = sem_booleano['index']['documento'][0]['version'][1:].split('.')[0]
        self.assertEqual(dd.linha_do_fornecedor('node', major, sem_booleano, AGORA)['estado'], dd.INDETERMINADO)
        sem_canal = copy.deepcopy(FEED['fornecedores']['dotnet'])
        sem_canal['indice']['documento']['releases-index'] = []
        self.assertEqual(dd.linha_do_fornecedor('dotnet', '10.0', sem_canal, AGORA)['estado'], dd.INDETERMINADO)
        self.assertIn('nenhuma release', linha('python', '3.10')['motivo'])

    def test_a_document_of_the_line_replaces_the_generic_one(self):
        docs = copy.deepcopy(FEED['fornecedores']['java'])
        docs['latest:25'] = {**docs['latest'], 'documento': [{'release_name': 'jdk-25.0.5.1+2',
                                                              'binary': {'updated_at': '2026-11-18T07:00:00Z'}}]}
        lida = dd.linha_do_fornecedor('java', '25', docs, AGORA)
        self.assertEqual((lida['estado'], lida['releases'][0]['versao']), ('LIDA', '25.0.5.1'))
        self.assertEqual(dd.linha_do_fornecedor('java', '21', docs, AGORA)['releases'][0]['versao'], '21.0.13.1')

    def test_java_latest_of_another_line_is_refused(self):
        self.assertEqual(dd.linha_do_fornecedor('java', '25', FEED['fornecedores']['java'], AGORA)['estado'],
                         dd.INDETERMINADO)


class VendorFixTest(unittest.TestCase):
    def test_real_dotnet_fix_is_the_release_with_the_sdk_of_the_band(self):
        f = dd.correcao_no_fornecedor(linha('dotnet', '10.0'), (10, 0, 115), 'CVE-2026-114149')
        self.assertEqual((f['estado'], f['versao'], f['publicada'], f['seguranca'], f['cve_listada_pelo_fornecedor']),
                         (dd.CORRIGIDO, '10.0.15', '2026-11-10', True, True))

    def test_an_sdk_of_another_band_is_not_the_fix(self):
        # 10.0.404 is greater than 10.0.116 as numbers, but it is the 4xx band, not the 1xx of Wolfi
        self.assertEqual(dd.correcao_no_fornecedor(linha('dotnet', '10.0'), (10, 0, 116), 'X')['estado'],
                         dd.SEM_CORRECAO)

    def test_real_go_fix_of_the_line(self):
        f = dd.correcao_no_fornecedor(linha('go', '1.25'), (1, 25, 13), 'CVE-2026-33818')
        self.assertEqual((f['estado'], f['versao'], f['publicada'], f['seguranca']),
                         (dd.CORRIGIDO, '1.25.13', '2026-08-13', True))
        self.assertNotIn('cve_listada_pelo_fornecedor', f)

    def test_no_vendor_or_no_version(self):
        self.assertEqual(dd.correcao_no_fornecedor({'estado': dd.INDETERMINADO, 'motivo': 'x'}, (1,), 'X')['estado'],
                         dd.INDETERMINADO)
        self.assertEqual(dd.correcao_no_fornecedor(linha('go', '1.25'), (), 'X')['estado'], dd.INDETERMINADO)


class FreshnessTest(unittest.TestCase):
    def test_installed_runtime_against_the_vendor_line(self):
        casos = ((('node', '22'), '22.23.5-r0', 'CURRENT'), (('node', '22'), '22.23.2-r1', 'NEWER_SECURITY_RELEASE'),
                 (('dotnet', '10.0'), '10.0.114-r1', 'NEWER_SECURITY_RELEASE'),
                 (('go', '1.25'), '1.25.13-r0', 'NEWER_RELEASE'), (('java', '21'), '21.0.13.1-r0', 'CURRENT'))
        for (nome, versao), instalada, resultado in casos:
            with self.subTest(instalada):
                self.assertEqual(dd.frescor(linha(nome, versao), instalada)['resultado'], resultado)
        self.assertEqual(dd.frescor(linha('node', '22'), None)['resultado'], 'INDETERMINATE')


class FeedTest(unittest.TestCase):
    def test_real_reports(self):
        go = dd.achados(FEED['trivy']['go1-25-dev-x86_64'], '0.76.2')
        self.assertEqual(sum(1 for a in go if a['severidade'] == 'HIGH'), 12)
        self.assertEqual({a['classe_trivy'] for a in go}, {'lang-pkgs'})
        (dotnet,) = [a for a in dd.achados(FEED['trivy']['dotnet10-x86_64'], '0.76.2') if a['severidade'] == 'HIGH']
        self.assertEqual((dotnet['id'], dotnet['corrigida'], dotnet['classe_trivy']),
                         ('CVE-2026-114149', '10.0.115-r0', 'os-pkgs'))

    def test_refused_reports(self):
        base = FEED['trivy']['dotnet10-x86_64']
        for troca in ({'SchemaVersion': 1}, {'Trivy': {'Version': '0.70.0'}}, {'Trivy': None},
                      {'ArtifactType': 'container_image'}):
            with self.subTest(troca):
                with self.assertRaises(dd.EntradaInvalida):
                    dd.achados({**base, **troca}, '0.76.2')
        sem_campo = copy.deepcopy(base)
        del sem_campo['Results'][0]['Vulnerabilities'][0]['Severity']
        with self.assertRaises(dd.EntradaInvalida):
            dd.achados(sem_campo, '0.76.2')
        with self.assertRaises(dd.EntradaInvalida):
            dd.achados([], '0.76.2')

    def test_a_report_without_the_wolfi_scan_is_not_a_clean_report(self):
        # P3-2 of 7018227046: every real report of 19/11, clean or not, has Metadata.OS wolfi and an os-pkgs result
        base = FEED['trivy']['go1-25-x86_64']
        self.assertEqual((dd.achados(base, '0.76.2'), dd.sistema(base)), ([], ('wolfi', '20230201')))
        sem_os = {k: v for k, v in base.items() if k != 'Metadata'}
        so_linguagem = {**base, 'Results': [r for r in FEED['trivy']['go1-25-dev-x86_64']['Results']
                                            if r['Class'] != 'os-pkgs']}
        for nome, relatorio in {'sem Results': {k: v for k, v in base.items() if k != 'Results'},
                                'Results vazio': {**base, 'Results': []},
                                'Results não é lista': {**base, 'Results': {}}, 'sem Metadata.OS': sem_os,
                                'outro sistema': {**base, 'Metadata': {'OS': {'Family': 'alpine'}}},
                                'sem resultado os-pkgs': so_linguagem}.items():
            with self.subTest(nome):
                with self.assertRaises(dd.EntradaInvalida) as erro:
                    dd.achados(relatorio, '0.76.2')
                self.assertIn('um relatório vazio não vale como limpo', str(erro.exception))


class RealCasesTest(unittest.TestCase):
    """dotnet10 and go1-25 in stable on 2026-11-19, the cases #209 evaluated: both members, both architectures."""

    def test_every_catalog_unit_is_reported(self):
        resultado = reais()
        self.assertEqual([u['unidade'] for u in resultado['unidades']], list(CATALOGO))
        self.assertEqual(resultado['resumo'], {'dotnet10': dd.ROTA_ALTERNATIVA, 'go1-25': dd.SAIDA,
                                               **{u: dd.SEM_RELEASE_STABLE for u in list(CATALOGO)[2:]}})

    def test_dotnet10_fix_only_at_the_vendor_and_recipe_removed(self):
        u = unidade(reais({'dotnet-10': '2026-11-12T17:49:30Z'}), 'dotnet10')
        self.assertEqual(len(u['achados']), 6)               # dotnet-10 in the four platforms, the nuget in the dev
        for achado in u['achados']:
            self.assertEqual((achado['id'], achado['wolfi'], achado['fornecedor']['estado'],
                              achado['fornecedor']['publicada'], achado['acao']),
                             ('CVE-2026-114149', dd.NAO_INSTALAVEL, dd.CORRIGIDO, '2026-11-10', dd.ROTA_ALTERNATIVA))
        nuget = [a for a in u['achados'] if a['classe_trivy'] == 'lang-pkgs']
        self.assertEqual({(a['membro'], a['arquitetura']) for a in nuget}, {('dotnet10-dev', 'x86_64'),
                                                                           ('dotnet10-dev', 'aarch64')})
        for a in nuget:                                       # D23 item 6 on the real nuget finding of the dev image
            self.assertEqual((a['pacote'], a['dono'], a['origens_dono']),
                             ('Microsoft.AspNetCore.WebUtilities', sbom_dono.PELO_SBOM, ['dotnet-10']))
            self.assertEqual([(c['pacote'], c['corrigida'], c['base']) for c in a['correcoes_do_dono']],
                             [('aspnet-10-targeting-pack', '10.0.115-r0', sbom_dono.SECDB)])
        gatilhos = [(g['tipo'], g['prazo_72h']) for g in u['gatilhos_seletor']]
        self.assertEqual(sorted(gatilhos),
                         [('CORRECAO_SO_NO_FORNECEDOR', 'VENCIDO')] * 6 + [('RECEITA_REMOVIDA', 'VENCIDO')])
        remocao = next(g for g in u['gatilhos_seletor'] if g['tipo'] == 'RECEITA_REMOVIDA')
        self.assertEqual(remocao['horas_min'], 166.175)
        self.assertEqual(u['receitas']['removidas'], [{'origem': 'dotnet-10', 'estados_receita': ['not_found'],
                                                       'remocao_estimada': ['2027-05-12']}])
        self.assertEqual((u['acao'], u['acoes'], u['frescor']['resultado'], u['contagem_por_severidade']),
                         (dd.ROTA_ALTERNATIVA, {dd.ROTA_ALTERNATIVA: 7}, 'NEWER_SECURITY_RELEASE',
                          {'HIGH': 6, 'LOW': 4, 'MEDIUM': 6}))

    def test_without_the_removal_commit_the_monitor_only_bounds_the_start(self):
        gatilho = next(g for g in unidade(reais(), 'dotnet10')['gatilhos_seletor'] if g['tipo'] == 'RECEITA_REMOVIDA')
        self.assertEqual((gatilho['prazo_72h'], gatilho['horas_max'], gatilho['base']),
                         ('INDETERMINADO', None, 'first_seen do monitor (limite superior)'))

    def test_go1_25_exits_by_date_and_the_stdlib_counts_through_its_owner(self):
        classificador = Tabela(REAIS)
        u = unidade(reais(classificador=classificador), 'go1-25')
        self.assertEqual((u['acao'], u['fornecedor']['suportada'], u['fornecedor']['fim_suporte']),
                         (dd.SAIDA, False, '2026-08-19'))
        self.assertEqual(u['acoes'], {dd.SAIDA: 1, dd.ROTA_ALTERNATIVA: 15, dd.REGISTRAR: 10})
        self.assertEqual({(a['membro'], a['arquitetura']) for a in u['achados']},
                         {('go1-25-dev', 'x86_64'), ('go1-25-dev', 'aarch64')})   # the runtime image has no Go
        for a in u['achados']:
            if a['id'] in EM_LINHA:
                self.assertEqual((a['classe_cl14'], a['lacuna_cl14'], a['dono'], a['origens_dono']),
                                 ('ANUNCIADA_SEM_PROVA', 'FORA_DA_FONTE', sbom_dono.PELO_SBOM, ['go-1.25']))
                self.assertEqual(a['correcoes_do_dono'][0]['corrigida'], '1.25.13-r0')
                self.assertEqual((a['wolfi'], a['fornecedor']['versao'], a['acao']),
                                 (dd.NAO_INSTALAVEL, '1.25.13', dd.ROTA_ALTERNATIVA))
            else:
                self.assertIn(a['id'], NAO_AFETADOS)
                self.assertEqual((a['wolfi'], a['fornecedor']['estado'], a['acao']),
                                 (dd.NAO_AFETADO, dd.SO_EM_OUTRA_LINHA, dd.REGISTRAR))
        self.assertEqual(sum(1 for g in u['gatilhos_seletor'] if g['tipo'] == 'CORRECAO_SO_NO_FORNECEDOR'), 14)
        derivadas = [c for c in classificador.chamadas if c[2] and c[2][0][0] == 'go-1.25']
        self.assertEqual(len(derivadas), 14)                    # one derived finding per in-line CVE and platform
        self.assertEqual({c[3] for c in classificador.chamadas}, {('wolfi', '20230201')})   # the OS of the reports

    def test_incomplete_or_foreign_coverage_is_refused_never_read_as_no_finding(self):
        # P2-1 of 7018227046: a unit without its members came out NENHUMA
        plena = completa('go1-25')
        self.assertEqual([(p.membro['membro'], p.arquitetura) for p in plena],
                         [('go1-25', 'x86_64'), ('go1-25', 'aarch64'), ('go1-25-dev', 'x86_64'),
                          ('go1-25-dev', 'aarch64')])
        casos = {'sem membros': ((), 'ausentes: go1-25 aarch64, go1-25 x86_64, go1-25-dev aarch64, go1-25-dev x86_64'),
                 'só o runtime': (plena[:2], 'ausentes: go1-25-dev aarch64, go1-25-dev x86_64'),
                 'só x86_64': (plena[0::2], 'ausentes: go1-25 aarch64, go1-25-dev aarch64'),
                 'membro repetido': (plena + plena[:1], 'repetidos: go1-25 x86_64'),
                 'membro de outra unidade': (plena[:3] + completa('dotnet10')[:1],
                                             'ausentes: go1-25-dev aarch64; '
                                             'fora dos membros do catálogo: dotnet10 x86_64')}
        for nome, (plataformas, mensagem) in casos.items():
            with self.subTest(nome):
                with self.assertRaises(dd.EntradaInvalida) as erro:
                    dd.detectar(CATALOGO, {'go1-25': ('r', plataformas)}, Tabela(REAIS), FEED['secdb'],
                                FEED['fornecedores'], FEED['monitor'], None, AGORA)
                self.assertIn(f'go1-25: cobertura incompleta, {mensagem}', str(erro.exception))
        self.assertEqual(dd.cobertura(CATALOGO['go1-25'], [(p.membro['membro'], p.arquitetura) for p in plena]), [])

    def test_unit_outside_the_catalog_and_uninformed_instant_are_refused(self):
        with self.assertRaises(dd.EntradaInvalida):
            dd.detectar(CATALOGO, {'ruby3-3': ('r', ())}, Tabela({}), {}, {}, None, None, AGORA)
        with self.assertRaises(dd.EntradaInvalida):
            dd.detectar(CATALOGO, {}, Tabela({}), {}, {}, None, None, datetime.datetime(2026, 11, 19, 16))
        for catalogo in ((), {}, ('go1-25',)):
            with self.subTest(catalogo):
                with self.assertRaises(dd.EntradaInvalida):
                    dd.detectar(catalogo, {}, Tabela({}), {}, {}, None, None, AGORA)

    def test_classifier_must_answer_one_class_per_finding(self):
        class Curto(dd.Classificador):
            def classificar(self, membro, arquitetura, itens, sistema=None):
                return ()
        with self.assertRaises(dd.EntradaInvalida):
            reais(classificador=Curto())


class SyntheticActionTest(unittest.TestCase):
    """Each D21 action, its edges and the precedence, on a java21-shaped unit."""

    def test_no_finding_and_a_supported_line_is_no_action(self):
        u = java()
        self.assertEqual((u['acao'], u['acoes'], u['frescor']['resultado']), (dd.NENHUMA, {}, 'CURRENT'))

    def test_installable_fix_is_a_new_release(self):
        v = vuln('CVE-1', 'openjdk-21-jre', '21.0.13.1-r0', '21.0.13.1-r1',
                 'pkg:apk/wolfi/openjdk-21-jre@21.0.13.1-r0?arch=x86_64')
        u = java(v, classificador=Tabela({('openjdk-21-jre', '21.0.13.1-r1'): ('ANUNCIADA_INSTALAVEL', None)}))
        self.assertEqual((u['acao'], u['achados'][0]['acao']), (dd.RELEASE_NOVA, dd.RELEASE_NOVA))

    def test_no_fix_anywhere_is_recorded(self):
        v = vuln('CVE-1', 'openjdk-21-jre', '21.0.13.1-r0', '', 'pkg:apk/wolfi/openjdk-21-jre@21.0.13.1-r0')
        u = java(v)
        self.assertEqual((u['acao'], u['achados'][0]['fornecedor']['estado']), (dd.REGISTRAR, dd.SEM_CORRECAO))

    def test_fix_announced_beyond_the_vendor_line_is_recorded(self):
        v = vuln('CVE-1', 'openjdk-21-jre', '21.0.13.1-r0', '21.0.14.1-r0', 'pkg:apk/wolfi/openjdk-21-jre@21.0.13.1-r0')
        u = java(v, classificador=Tabela({}, ('ANUNCIADA_NAO_INSTALAVEL', None)))
        self.assertEqual((u['acao'], u['achados'][0]['fornecedor']['estado']), (dd.REGISTRAR, dd.SEM_CORRECAO))

    def test_base_package_not_installable_is_recorded_only_wolfi_fixes_it(self):
        v = vuln('CVE-1', 'glibc', '2.44-r16', '2.44-r17', 'pkg:apk/wolfi/glibc@2.44-r16')
        u = java(v, classificador=Tabela({}, ('ANUNCIADA_NAO_INSTALAVEL', None)))
        self.assertEqual((u['acao'], u['achados'][0]['fornecedor']['estado']), (dd.REGISTRAR, 'NAO_SE_APLICA'))

    def test_finding_without_owner_is_undetermined_and_stays_in_the_output(self):
        v = vuln('CVE-1', 'y', '1', '2', 'pkg:maven/x/y@1')
        relatorio = trivy(v, classe='lang-pkgs', tipo='jar')
        p = plataforma(None, 'java21', sbom=JAVA_SBOM, trivy=relatorio)
        u = dd.avaliar_unidade('java21', 'r', (p,), Tabela({}, ('ANUNCIADA_SEM_PROVA', 'FORA_DA_FONTE')), {},
                               linha('java', '21'), JAVA_MONITOR, None, AGORA)
        self.assertEqual((u['acao'], u['achados_sem_dono'], u['achados'][0]['dono']),
                         (dd.INDETERMINADO, 1, sbom_dono.SEM_DONO))

    def test_precedence_and_every_action_kept(self):
        instalavel = vuln('CVE-1', 'glibc', '2.44-r16', '2.44-r17', 'pkg:apk/wolfi/glibc@2.44-r16')
        sem = vuln('CVE-2', 'openjdk-21-jre', '21.0.13.1-r0', '', 'pkg:apk/wolfi/openjdk-21-jre@21.0.13.1-r0')
        tabela = Tabela({('glibc', '2.44-r17'): ('ANUNCIADA_INSTALAVEL', None),
                         ('openjdk-21-jre', ''): ('SEM_CORRECAO', None)})
        u = java(instalavel, sem, classificador=tabela)
        self.assertEqual((u['acao'], u['acoes']), (dd.RELEASE_NOVA, {dd.RELEASE_NOVA: 1, dd.REGISTRAR: 1}))
        self.assertEqual(dd.PRECEDENCIA, (dd.SAIDA, dd.ROTA_ALTERNATIVA, dd.RELEASE_NOVA, dd.INDETERMINADO,
                                          dd.REGISTRAR, dd.NENHUMA))

    def test_successor_unproven_is_a_removed_recipe_too(self):
        # P3-1 of 7018227046: the monitor escalates successor_unproven like not_found
        for estado, acao in (('successor_unproven', dd.ROTA_ALTERNATIVA), ('not_found', dd.ROTA_ALTERNATIVA),
                             ('successor_by_provides', dd.NENHUMA), ('subpackage', dd.NENHUMA), ('direct', dd.NENHUMA)):
            with self.subTest(estado):
                linha_monitor = {**JAVA_MONITOR['mapping']['rows'][0], 'recipe_state': estado,
                                 'first_seen': '2026-11-15T00:00:00Z'}
                u = java(monitor={'generated_at': '2026-11-19T10:39:10Z', 'mapping': {'rows': [linha_monitor]}})
                self.assertEqual(u['acao'], acao)
                if acao == dd.ROTA_ALTERNATIVA:
                    self.assertEqual(u['receitas']['removidas'][0]['estados_receita'], [estado])
                    (gatilho,) = u['gatilhos_seletor']
                    self.assertEqual((gatilho['tipo'], gatilho['prazo_72h'], gatilho['horas_min']),
                                     ('RECEITA_REMOVIDA', 'VENCIDO', 112.0))
                else:
                    self.assertEqual((u['receitas']['removidas'], u['gatilhos_seletor']), ([], []))

    def test_monitor_absent_or_without_the_runtime_origin_is_undetermined(self):
        self.assertEqual(java(monitor=None)['acao'], dd.INDETERMINADO)
        vazio = {'generated_at': '2026-11-19T10:39:10Z', 'mapping': {'rows': []}}
        u = java(monitor=vazio)
        self.assertEqual((u['acao'], u['receitas']['motivo']),
                         (dd.INDETERMINADO, 'origem sem linha no monitor: openjdk-21'))

    def test_vendor_source_missing_is_undetermined(self):
        forn = copy.deepcopy(FEED['fornecedores'])
        del forn['java']['disponiveis']
        self.assertEqual(java(forn=forn)['acao'], dd.INDETERMINADO)

    def test_unit_already_on_the_alternative_route(self):
        rota_a = sbom(apk('N', 'image-base-nodejs-22', '22.23.5-r0', 'image-base-nodejs-22'))
        for corrigida, acao, estado in (('22.23.5-r0', dd.ROTA_ALTERNATIVA, dd.CORRIGIDO),
                                        ('22.23.6-r0', dd.REGISTRAR, dd.SEM_CORRECAO)):
            with self.subTest(corrigida):
                v = vuln('CVE-1', 'image-base-nodejs-22', '22.23.4-r0', corrigida,
                         'pkg:apk/wolfi/image-base-nodejs-22@22.23.5-r0')
                p = plataforma(None, 'nodejs22', sbom=rota_a, trivy=trivy(v))
                u = dd.avaliar_unidade('nodejs22', 'r', (p,), Tabela({}, ('ANUNCIADA_SEM_PROVA', 'FORA_DA_FONTE')),
                                       {}, linha('node', '22'), {'generated_at': 'x', 'mapping': {'rows': []}}, None,
                                       AGORA)
                self.assertEqual((u['acao'], u['achados'][0]['rota_atual'], u['achados'][0]['fornecedor']['estado']),
                                 (acao, 'alternativa', estado))
                self.assertEqual(u['gatilhos_seletor'], [])      # already on the vendor: no 72-hour count
                self.assertEqual(u['receitas']['estado'], 'LIDO')  # a Factory package has no Wolfi recipe

    def test_a_factory_runtime_of_any_name_is_the_alternative_route_but_not_the_ca_anchors(self):
        # #205 (D14) moves dotnet10 to a Factory package whose name this tool does not fix in advance
        rota = sbom(apk('D', 'image-base-dotnet-10', '10.0.115-r0', 'image-base-dotnet-10'),
                    apk('C', 'image-base-ca-certificates', '1.0.0-r0', 'image-base-ca-certificates'))
        runtime = vuln('CVE-1', 'image-base-dotnet-10', '10.0.114', '10.0.115-r0',
                       'pkg:apk/wolfi/image-base-dotnet-10@10.0.115-r0')
        ancora = vuln('CVE-2', 'image-base-ca-certificates', '1.0.0-r0', '1.0.1-r0',
                      'pkg:apk/wolfi/image-base-ca-certificates@1.0.0-r0')
        p = plataforma(None, 'dotnet10', sbom=rota, trivy=trivy(runtime, ancora))
        u = dd.avaliar_unidade('dotnet10', 'r', (p,), Tabela({}, ('ANUNCIADA_SEM_PROVA', 'FORA_DA_FONTE')), {},
                               linha('dotnet', '10.0'), {'generated_at': 'x', 'mapping': {'rows': []}}, None, AGORA)
        por_id = {a['id']: a for a in u['achados']}
        self.assertEqual((por_id['CVE-1']['rota_atual'], por_id['CVE-1']['fornecedor']['estado'],
                          por_id['CVE-1']['acao']), ('alternativa', dd.CORRIGIDO, dd.ROTA_ALTERNATIVA))
        self.assertEqual((por_id['CVE-2']['rota_atual'], por_id['CVE-2']['fornecedor']['estado']),
                         ('wolfi', 'NAO_SE_APLICA'))
        self.assertEqual(u['runtime'], {'image-base-dotnet-10': ['10.0.115-r0']})
        self.assertEqual(u['receitas']['estado'], 'LIDO')

    def test_unknown_family(self):
        self.assertEqual(dd.avaliar_unidade('ruby3-3', 'r', (), Tabela({}), {}, {}, None, None, AGORA)['acao'],
                         dd.INDETERMINADO)


class NoWriteTest(unittest.TestCase):
    """Criterion 2: the detection writes nothing; the CLI writes only its two output files."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.manifesto = self._manifesto()

    def _grava(self, nome, dados):
        caminho = os.path.join(self.tmp.name, nome)
        with open(caminho, 'wb') as handle:
            handle.write(dados)
        return {'arquivo': nome, 'sha256': hashlib.sha256(dados).hexdigest()}

    def _manifesto(self, **trocas):
        def js(valor):
            return json.dumps(valor).encode()
        membros = []
        for unidade_ in ('dotnet10', 'go1-25'):               # both members on both architectures, real data
            lista = []
            for membro in CATALOGO[unidade_]:
                plataformas = {}
                for arq in PLATAFORMAS:
                    chave = f'{membro}-{arq}'
                    plataformas[arq] = {'sbom': self._grava(f'{chave}-sbom.json', js(SBOMS[chave])),
                                        'trivy': self._grava(f'{chave}-trivy.json', js(FEED['trivy'][chave]))}
                lista.append({'membro': membro, 'digest': DIGEST[membro], 'tag': '191126-1600-r1-a1',
                              'plataformas': plataformas})
            membros.append({'unidade': unidade_, 'release': 'r1-a1', 'membros': lista})
        indice = {arq: {**self._grava(f'apkindex-{arq}', read_fixture(f'APKINDEX-subpacotes-{arq}.tar.gz')),
                        'obtido_em': '2026-11-19T15:00:00Z'} for arq in dd.ARQUITETURAS}
        forn = {}
        for nome, docs in FEED['fornecedores'].items():
            forn[nome] = {}
            for chave, doc in docs.items():
                texto = isinstance(doc['documento'], str)
                dados = doc['documento'].encode() if texto else js(doc['documento'])
                forn[nome][chave] = {**self._grava(f'{nome}-{chave}', dados), 'obtido_em': doc['obtido_em'],
                                     'url': doc['url'], **({'formato': 'texto'} if texto else {})}
        m = {'esquema': 1, 'trivy_versao': '0.76.2', 'unidades': membros,
             'secdb': self._grava('secdb.json', js({'packages': [{'pkg': {'name': k, 'secfixes': v}}
                                                                 for k, v in FEED['secdb'].items()]})),
             'chave': self._grava('chave.pub', read_fixture('chave-teste-sub.rsa.pub')), 'indice': indice,
             'fornecedores': forn, 'monitor': self._grava('monitor.json', js(FEED['monitor'])),
             'historico_receitas': {'dotnet-10': '2026-11-12T17:49:30Z'}}
        m.update(trocas)
        # a new file per manifest: a case never starts from the manifest another case changed
        self._manifestos = getattr(self, '_manifestos', 0) + 1
        caminho = os.path.join(self.tmp.name, f'manifesto-{self._manifestos}.json')
        with open(caminho, 'w', encoding='utf-8') as handle:
            json.dump(m, handle)
        return caminho

    def test_detection_and_loading_write_nothing(self):
        with escritas() as feitas:
            entradas = dd.carregar(self.manifesto, AGORA, CATALOGO)
            resultado = dd.detectar(CATALOGO, entradas['unidades'], Tabela(REAIS), entradas['secdb'],
                                    entradas['fornecedores'], entradas['monitor'], entradas['historico'], AGORA)
            dd.resumo(resultado)
        self.assertEqual(feitas, [])
        self.assertEqual(resultado['resumo']['dotnet10'], dd.ROTA_ALTERNATIVA)

    def test_cli_writes_only_its_two_files(self):
        saida = os.path.join(self.tmp.name, 'saida')
        with escritas() as feitas, contextlib.redirect_stdout(io.StringIO()):
            codigo = dd.main(['--entrada', self.manifesto, '--agora', '2026-11-19T16:00:00Z', '--saida', saida],
                             classificador=Tabela(REAIS), catalogo=CATALOGO)
        # the subpackages of dotnet-10 that the secdb of the origin adds have no severity yet: undetermined inside
        self.assertEqual(codigo, 11)
        self.assertTrue(feitas)
        self.assertEqual({os.path.dirname(os.path.realpath(c)) for _, c in feitas if _ != 'os.mkdir'},
                         {os.path.realpath(saida)})
        self.assertEqual(sorted(os.listdir(saida)), ['deteccao.json', 'deteccao.md'])
        with open(os.path.join(saida, 'deteccao.json'), encoding='utf-8') as handle:
            self.assertEqual(json.load(handle)['resumo']['go1-25'], dd.SAIDA)

    def test_cli_refuses_existing_output_and_bad_inputs_without_writing(self):
        # each case starts from the pristine manifest and must fail for its own reason (the message is pinned)
        def membros(*nomes):
            def troca(m):
                pristino = {x['membro']: x for x in m['unidades'][0]['membros']}
                m['unidades'][0]['membros'] = [{**pristino.get(n, pristino['dotnet10']), 'membro': n} for n in nomes]
            return troca

        def sem_aarch64(m):
            del m['unidades'][0]['membros'][0]['plataformas']['aarch64']

        def arquitetura_a_mais(m):
            plataformas = m['unidades'][0]['membros'][0]['plataformas']
            plataformas['arm'] = plataformas['aarch64']

        def unidade_repetida(m):
            m['unidades'].append(copy.deepcopy(m['unidades'][0]))

        def unidade_fora(m):
            m['unidades'][0]['unidade'] = 'ruby3-3'

        casos = {'saída existente': (['--saida', self.tmp.name], {}, 'já existe'),
                 'instante sem UTC': (['--agora', '2026-11-19T16:00:00'], {}, 'instante sem UTC'),
                 'SHA-256 divergente': ([], {'secdb': {'arquivo': 'secdb.json', 'sha256': '0' * 64}},
                                        'secdb: SHA-256 diverge'),
                 'chave errada': ([], {'chave': self._grava('outra.pub', read_fixture('chave-teste.rsa.pub'))},
                                  'assinatura não confere'),
                 'feed fora da janela': (['--agora', '2026-11-21T16:00:00Z'], {}, 'fora da janela'),
                 'sem SBOM do aarch64': ([], sem_aarch64, 'aarch64: SBOM e relatório ausentes'),
                 'manifesto sem campo': ([], {'unidades': [{'unidade': 'go1-25'}]}, 'sem campo obrigatório'),
                 # P2-1 of 7018227046 (membros: [] is the reviewer's reproduction)
                 'membros vazios': ([], membros(),
                                    "dotnet10: membros [] diferem dos do catálogo ['dotnet10', 'dotnet10-dev']"),
                 'só o runtime': ([], membros('dotnet10'), "dotnet10: membros ['dotnet10'] diferem"),
                 'membro de outra unidade': ([], membros('dotnet10', 'go1-25-dev'),
                                             "dotnet10: membros ['dotnet10', 'go1-25-dev'] diferem"),
                 'membro repetido': ([], membros('dotnet10', 'dotnet10'),
                                     "dotnet10: membros ['dotnet10', 'dotnet10'] diferem"),
                 'arquitetura a mais': ([], arquitetura_a_mais, 'dotnet10: arquitetura fora das do catálogo: arm'),
                 'unidade repetida': ([], unidade_repetida, 'unidade repetida no manifesto: dotnet10'),
                 'unidade fora do catálogo': ([], unidade_fora, 'unidade fora do catálogo: ruby3-3')}
        for nome, (args, trocas, mensagem) in casos.items():
            with self.subTest(nome):
                if callable(trocas):
                    with open(self.manifesto, encoding='utf-8') as handle:
                        m = json.load(handle)
                    trocas(m)
                    trocas = m
                manifesto = self._manifesto(**trocas) if trocas else self.manifesto
                argv = ['--entrada', manifesto, '--agora', '2026-11-19T16:00:00Z',
                        '--saida', os.path.join(self.tmp.name, 'nova')]
                for i in range(0, len(args), 2):
                    argv[argv.index(args[i]) + 1] = args[i + 1]
                erro = io.StringIO()
                with escritas() as feitas, contextlib.redirect_stderr(erro):
                    self.assertEqual(dd.main(argv, classificador=Tabela(REAIS), catalogo=CATALOGO), 3)
                self.assertEqual(feitas, [])
                self.assertIn(mensagem, erro.getvalue())

    def test_undetermined_unit_gives_exit_11(self):
        with contextlib.redirect_stdout(io.StringIO()):
            codigo = dd.main(['--entrada', self.manifesto, '--agora', '2026-11-19T16:00:00Z',
                              '--saida', os.path.join(self.tmp.name, 's')],
                             classificador=Tabela(REAIS), catalogo={**CATALOGO, 'ruby3-3': ('ruby3-3', 'ruby3-3-dev')})
        self.assertEqual(codigo, 11)          # the same undetermined subpackage findings; an absent unit is not a cause
        with open(self.manifesto, encoding='utf-8') as handle:
            m = json.load(handle)
        m['fornecedores']['dotnet'].pop('indice')
        with open(self.manifesto, 'w', encoding='utf-8') as handle:
            json.dump(m, handle)
        with contextlib.redirect_stdout(io.StringIO()):
            codigo = dd.main(['--entrada', self.manifesto, '--agora', '2026-11-19T16:00:00Z',
                              '--saida', os.path.join(self.tmp.name, 't')], classificador=Tabela(REAIS),
                             catalogo=CATALOGO)
        self.assertEqual(codigo, 11)

    def test_default_catalog_is_the_canonical_one(self):
        from distroless_factory.catalog.units import canonical_units
        with contextlib.redirect_stdout(io.StringIO()):
            dd.main(['--entrada', self.manifesto, '--agora', '2026-11-19T16:00:00Z',
                     '--saida', os.path.join(self.tmp.name, 'c')], classificador=Tabela(REAIS))
        with open(os.path.join(self.tmp.name, 'c', 'deteccao.json'), encoding='utf-8') as handle:
            unidades = [u['unidade'] for u in json.load(handle)['unidades']]
        self.assertEqual(unidades, [u.unit_id for u in canonical_units()])


class Cl14AdapterTest(unittest.TestCase):
    """The integration point with #111, against a double of its published contract (CL-14 §9)."""

    def nomes(self, registro):
        class Juiz:
            def __init__(self, *, installability, clock):
                registro['juiz'] = (installability, clock)

            def classify(self, environment, image, scans):
                registro['classify'] = (environment, image, scans)
                return tuple(types.SimpleNamespace(finding_class='ANUNCIADA_NAO_INSTALAVEL', installability_gap=None)
                             if f[4] else types.SimpleNamespace(finding_class='SEM_CORRECAO', installability_gap=None)
                             for f in scans[0][3])

        def observation(texto, **kwargs):
            registro.setdefault('obs', []).append((texto, kwargs))
            return ('obs', kwargs['architecture'])

        return types.SimpleNamespace(
            observation_from_apkindex=observation, DecScanJudge=Juiz,
            ScanFinding=lambda *a: a, PlatformScan=lambda *a: a,
            Environment=types.SimpleNamespace(DEV='DEV', HOM='HOM'),
            ImageCandidate=lambda *a: ('imagem',) + a, BuildTag=types.SimpleNamespace(parse=lambda t: ('tag', t)))

    def test_translation_to_and_from_the_contract(self):
        registro = {}
        indices = {'x86_64': ('P:a\nV:1\nA:x86_64\n', 'a' * 64, AGORA),
                   'aarch64': ('P:a\nV:1\nA:aarch64\n', 'b' * 64, AGORA)}
        adaptador = dd.ClassificadorCl14(indices, AGORA, 'https://packages.wolfi.dev/os', modulo=self.nomes(registro))
        self.assertEqual([k['architecture'] for _, k in registro['obs']], ['aarch64', 'x86_64'])
        self.assertEqual({(k['distribution'], k['source']) for _, k in registro['obs']},
                         {('wolfi', 'https://packages.wolfi.dev/os')})
        self.assertEqual(registro['juiz'][1](), AGORA)            # the judge's clock is the informed instant
        itens = tuple(a for a in dd.achados(FEED['trivy']['dotnet10-x86_64'], '0.76.2') if a['severidade'] == 'HIGH')
        membro = {'membro': 'dotnet10', 'digest': DIGEST['dotnet10'], 'tag': '191126-1600-r1-a1'}
        classes = adaptador.classificar(membro, 'aarch64', itens, sistema=('wolfi', '20991231'))
        ambiente, imagem, (varredura,) = registro['classify']
        self.assertEqual((ambiente, imagem),
                         ('DEV', ('imagem', 'dotnet10', DIGEST['dotnet10'], ('tag', '191126-1600-r1-a1'))))
        self.assertEqual(varredura[:3], ('linux/arm64', 'wolfi', '20991231'))   # the OS of the report (P3-3)
        self.assertEqual(varredura[3][0][1:], ('CVE-2026-114149', 'dotnet-10', '10.0.114-r1', '10.0.115-r0', 'fixed',
                                               'HIGH', 'os-pkgs', 'wolfi'))
        self.assertEqual(classes[0], ('ANUNCIADA_NAO_INSTALAVEL', None))

    def test_the_names_of_111_or_unavailable(self):
        completo = {'distroless_factory.adapters.apk_index': types.SimpleNamespace(observation_from_apkindex=1),
                    'distroless_factory.adapters.scan_policy': types.SimpleNamespace(FindingClass=1, DecScanJudge=2),
                    'distroless_factory.adapters.verifier': types.SimpleNamespace(ScanFinding=3, PlatformScan=4),
                    'distroless_factory.lifecycle.identity': types.SimpleNamespace(BuildTag=5),
                    'distroless_factory.lifecycle.model': types.SimpleNamespace(Environment=6, ImageCandidate=7)}
        nomes = dd._modulo_cl14(lambda nome: completo[nome])
        self.assertEqual((nomes.DecScanJudge, nomes.ScanFinding, nomes.BuildTag), (2, 3, 5))
        sem_classes = {**completo, 'distroless_factory.adapters.scan_policy': types.SimpleNamespace(DecScanJudge=2)}
        with self.assertRaises(dd.ClassificadorIndisponivel):
            dd._modulo_cl14(lambda nome: sem_classes[nome])

        def ausente(nome):
            raise ImportError(nome)
        with self.assertRaises(dd.ClassificadorIndisponivel):
            dd._modulo_cl14(ausente)


if __name__ == '__main__':
    unittest.main()
