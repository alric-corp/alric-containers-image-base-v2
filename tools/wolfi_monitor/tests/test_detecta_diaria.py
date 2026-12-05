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
from tools.wolfi_monitor import severidade as sv
from tools.wolfi_monitor.tests import fixture, read_fixture

SBOMS = json.loads(read_fixture('sbom-dono-amostra.json'))
FEED = json.loads(read_fixture('feed-vigente-amostra.json'))
CVE5 = json.loads(read_fixture('cve5-amostra.json'))
# the official severity of every real finding the fixtures mention (CVE Records read on 2026-11-24, see PROVENIENCIA.md)
OFICIAIS = {i: sv.ler(i, e['documento'], e['fonte']) for i, e in CVE5.items()}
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
         ('dotnet-10-targeting-pack', '10.0.115-r0'): ('ANUNCIADA_NAO_INSTALAVEL', None),
         # a LOW advisory of the same SDK whose fix is older than the installed build: the real adapter of #111, run
         # over the signed index of the fixtures, says installable
         ('dotnet-10-sdk', '10.0.106-r0'): ('ANUNCIADA_INSTALAVEL', None)}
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
            if i['classe_trivy'] != 'os-pkgs' and chave not in self.tabela and not self.padrao:
                saida.append(('ANUNCIADA_SEM_PROVA', 'FORA_DA_FONTE'))     # what #111 gives every language package
                continue
            saida.append(self.tabela.get(chave, self.padrao) if self.padrao else self.tabela[chave])
        return tuple(saida)


CHAVE_FIXADA_TESTE = fixture('chave-teste-sub.rsa.pub')


def principal(argv, **kw):
    """``detecta_diaria.main`` with the throwaway key of the fixtures as the pinned one."""
    return dd.main(list(argv) + ['--chave-fixada', CHAVE_FIXADA_TESTE], **kw)


def carregar_teste(caminho, agora, catalogo):
    return dd.carregar(caminho, agora, catalogo, CHAVE_FIXADA_TESTE)


def oficial(valor, nivel='CNA'):
    """An official severity as ``severidade.ler`` answers it, for the synthetic cases."""
    return {'estado': sv.LIDA, 'valor': valor, 'nivel': nivel, 'provedor': 'teste', 'metrica': 'cvssV3_1',
            'pontuacao': {'CRITICAL': 9.8, 'HIGH': 7.5, 'MEDIUM': 5.0, 'LOW': 2.0}[valor], 'vetor': None,
            'motivo': None, 'fonte': {'url': 'https://cveawg.mitre.org/api/cve/x', 'sha256': '0' * 64,
                                      'obtido_em': '2026-11-19T15:00:00Z'}, 'outras': []}


class TodasAltas(dict):
    """The synthetic cases invent their ids: any id not given is HIGH by an official source (as the feed says)."""

    def get(self, chave, padrao=None):
        return super().get(chave) or oficial('HIGH')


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
                       FEED['monitor'], historico, AGORA, OFICIAIS)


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


def java(*vulns, classificador=None, monitor=JAVA_MONITOR, forn=None, severidades=None):
    p = plataforma(None, 'java21', sbom=JAVA_SBOM, trivy=trivy(*vulns) if vulns else trivy())
    linha_lida = dd.linha_do_fornecedor('java', '21', (forn or FEED['fornecedores'])['java'], AGORA)
    return dd.avaliar_unidade('java21', 'r1-a1', (p,), classificador or Tabela({}, ('SEM_CORRECAO', None)),
                              FEED['secdb'], linha_lida, monitor, None, AGORA,
                              TodasAltas() if severidades is None else severidades)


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
        # 16 findings with an announced fix: the 6 of CVE-2026-114149 (dotnet-10 in the four platforms, the nuget in the
        # dev), the 6 of CVE-2026-118747 (the feed says MEDIUM, its CNA says HIGH) and the 4 of the GHSA advisory
        self.assertEqual(len(u['achados']), 16)
        principais = [a for a in u['achados'] if a['id'] == 'CVE-2026-114149']
        self.assertEqual(len(principais), 6)
        for achado in principais:
            self.assertEqual((achado['id'], achado['wolfi'], achado['fornecedor']['estado'],
                              achado['fornecedor']['publicada'], achado['acao']),
                             ('CVE-2026-114149', dd.NAO_INSTALAVEL, dd.CORRIGIDO, '2026-11-10', dd.ROTA_ALTERNATIVA))
        nuget = [a for a in principais if a['classe_trivy'] == 'lang-pkgs']
        self.assertEqual({(a['membro'], a['arquitetura']) for a in nuget}, {('dotnet10-dev', 'x86_64'),
                                                                           ('dotnet10-dev', 'aarch64')})
        for a in nuget:                                       # D23 item 6 on the real nuget finding of the dev image
            self.assertEqual((a['pacote'], a['dono'], a['origens_dono']),
                             ('Microsoft.AspNetCore.WebUtilities', sbom_dono.PELO_SBOM, ['dotnet-10']))
            self.assertEqual([(c['pacote'], c['corrigida'], c['base']) for c in a['correcoes_do_dono']],
                             [('aspnet-10-targeting-pack', '10.0.115-r0', sbom_dono.SECDB)])
        gatilhos = [(g['tipo'], g['prazo_72h']) for g in u['gatilhos_seletor']]
        self.assertEqual(sorted(gatilhos),
                         [('CORRECAO_SO_NO_FORNECEDOR', 'VENCIDO')] * 12 + [('RECEITA_REMOVIDA', 'VENCIDO')])
        remocao = next(g for g in u['gatilhos_seletor'] if g['tipo'] == 'RECEITA_REMOVIDA')
        self.assertEqual(remocao['horas_min'], 166.175)
        self.assertEqual(u['receitas']['removidas'], [{'origem': 'dotnet-10', 'estados_receita': ['not_found'],
                                                       'remocao_estimada': ['2027-05-12']}])
        # the feed's severities (informative) and the official ones, which the policy reads: CVE-2026-118747 is HIGH
        # for its CNA, Microsoft, though the feed says MEDIUM; the GHSA id has no CVE Record
        self.assertEqual((u['acao'], u['acoes'], u['frescor']['resultado'], u['contagem_por_severidade'],
                          u['contagem_por_severidade_oficial']),
                         (dd.ROTA_ALTERNATIVA, {dd.ROTA_ALTERNATIVA: 13, dd.INDETERMINADO: 4}, 'NEWER_SECURITY_RELEASE',
                          {'HIGH': 6, 'LOW': 4, 'MEDIUM': 6}, {'HIGH': 12, 'INDETERMINADA': 4}))

    def test_without_the_removal_commit_the_monitor_only_bounds_the_start(self):
        gatilho = next(g for g in unidade(reais(), 'dotnet10')['gatilhos_seletor'] if g['tipo'] == 'RECEITA_REMOVIDA')
        self.assertEqual((gatilho['prazo_72h'], gatilho['horas_max'], gatilho['base']),
                         ('INDETERMINADO', None, 'first_seen do monitor (limite superior)'))

    def test_go1_25_exits_by_date_and_the_stdlib_counts_through_its_owner(self):
        classificador = Tabela(REAIS)
        u = unidade(reais(classificador=classificador), 'go1-25')
        self.assertEqual((u['acao'], u['fornecedor']['suportada'], u['fornecedor']['fim_suporte']),
                         (dd.SAIDA, False, '2026-08-19'))
        # with the official severities: the 14 in-line findings and the removed recipe stay ROTA_ALTERNATIVA; the 30
        # others (fix only in another line) are all REGISTRAR, the official CRITICAL/HIGH ones and the MEDIUM/LOW ones
        # alike (D21-R1: with no fix anywhere, keep watching and record the pending item)
        self.assertEqual(u['acoes'], {dd.SAIDA: 1, dd.ROTA_ALTERNATIVA: 15, dd.REGISTRAR: 30})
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
                self.assertEqual((a['wolfi'], a['fornecedor']['estado']), (dd.NAO_AFETADO, dd.SO_EM_OUTRA_LINHA))
                self.assertEqual(a['acao'], dd.REGISTRAR)
                if a['id'] in NAO_AFETADOS:
                    self.assertIn(a['id'], NAO_AFETADOS)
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
                               linha('java', '21'), JAVA_MONITOR, None, AGORA, TodasAltas())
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
                                       AGORA, TodasAltas())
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
                               linha('dotnet', '10.0'), {'generated_at': 'x', 'mapping': {'rows': []}}, None, AGORA,
                               TodasAltas())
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


def rota(severidades, forn=None, corrigida='21.0.13.1-r0', classe='ANUNCIADA_NAO_INSTALAVEL'):
    """One runtime finding of java21 whose fix the vendor shipped and Wolfi cannot install (or can, by ``classe``)."""
    v = vuln('CVE-1', 'openjdk-21-jre', '21.0.12-r0', corrigida, 'pkg:apk/wolfi/openjdk-21-jre@21.0.13.1-r0')
    return java(v, classificador=Tabela({}, (classe, None)), severidades=severidades, forn=forn)


def rota_dotnet(severidades, forn=None, corrigida='10.0.115-r0', classe='ANUNCIADA_NAO_INSTALAVEL'):
    """One runtime finding of dotnet10 whose fix the vendor shipped (release 10.0.15, dated 2026-11-10) and Wolfi cannot
    install (or can, by ``classe``): the family whose release data carries a date the window can start from."""
    runtime = sbom(apk('D', 'dotnet-10', '10.0.114-r1', 'dotnet-10'))
    v = vuln('CVE-1', 'dotnet-10', '10.0.114-r1', corrigida, 'pkg:apk/wolfi/dotnet-10@10.0.114-r1')
    p = plataforma(None, 'dotnet10', sbom=runtime, trivy=trivy(v))
    linha_lida = dd.linha_do_fornecedor('dotnet', '10.0', (forn or FEED['fornecedores'])['dotnet'], AGORA)
    monitor = {'generated_at': '2026-11-19T10:39:10Z', 'mapping': {'rows': [
        {'name': 'dotnet-10', 'version': '10.0.114-r1', 'architecture': 'x86_64', 'origin': 'dotnet-10',
         'recipe_state': 'present'}]}}
    return dd.avaliar_unidade('dotnet10', 'r1-a1', (p,), Tabela({}, (classe, None)), FEED['secdb'], linha_lida, monitor,
                              None, AGORA, severidades)


class OfficialSeverityTest(unittest.TestCase):
    """D21-R1: the policy class of a finding comes from the official severity, never from the feed's."""

    def test_critical_or_high_is_immediate_and_needs_no_window(self):
        for valor in ('CRITICAL', 'HIGH'):
            with self.subTest(valor):
                u = rota_dotnet({'CVE-1': oficial(valor)})
                a = u['achados'][0]
                self.assertEqual((a['acao'], a['categoria_severidade'], a['severidade_politica']),
                                 (dd.ROTA_ALTERNATIVA, dd.GRAVE, valor))
                g = u['gatilhos_seletor'][0]
                self.assertEqual((g['regra'], g['janela'], g['severidade_oficial'], g['instante_estado']),
                                 ('imediata', 'NAO_SE_APLICA', valor, 'PROVADO'))

    def test_medium_or_low_keeps_the_window_counted_from_the_proven_instant(self):
        for valor in ('MEDIUM', 'LOW'):
            with self.subTest(valor):
                u = rota_dotnet({'CVE-1': oficial(valor)})
                a = u['achados'][0]
                self.assertEqual((a['acao'], a['categoria_severidade']), (dd.ROTA_ALTERNATIVA, dd.LEVE))
                g = u['gatilhos_seletor'][0]
                # release 10.0.15 of .NET, published on 2026-11-10 (a date without a time is the whole UTC day)
                self.assertEqual((g['regra'], g['janela'], g['inicio_mais_cedo'], g['inicio_mais_tarde'],
                                  g['severidade_oficial'], g['prazo_72h']),
                                 ('72h', 'INICIADA', '2026-11-10T00:00:00Z', '2026-11-11T00:00:00Z', valor, 'VENCIDO'))

    def test_the_instant_names_its_source_and_hash(self):
        g = rota_dotnet({'CVE-1': oficial('LOW')})['gatilhos_seletor'][0]
        doc = FEED['fornecedores']['dotnet']['releases']
        self.assertEqual(g['fonte_do_instante'], {'documento': 'releases', 'url': doc['url'],
                                                   'sha256': doc['sha256'], 'obtido_em': doc['obtido_em']})
        f = rota_dotnet({'CVE-1': oficial('LOW')})['achados'][0]['fornecedor']['instante']
        self.assertEqual((f['estado'], f['publicada'], f['fonte']['documento']), ('PROVADO', '2026-11-10', 'releases'))
        self.assertIn('data de publicação da release 10.0.15', f['base'])

    def test_the_temurin_update_time_is_not_proof_of_when_the_fix_was_available(self):
        # review 2, P2-2 of PR #284: updated_at is the newest GA binary's time, not the date of the release with the fix
        for valor, regra, janela in (('MEDIUM', '72h', 'NAO_INICIADA'), ('HIGH', 'imediata', 'NAO_SE_APLICA')):
            with self.subTest(valor):
                u = rota({'CVE-1': oficial(valor)})
                a = u['achados'][0]
                self.assertEqual((a['acao'], a['fornecedor']['estado'], a['fornecedor']['publicada']),
                                 (dd.ROTA_ALTERNATIVA, dd.CORRIGIDO, None))
                instante = a['fornecedor']['instante']
                self.assertEqual((instante['estado'], instante['fonte']['documento']), ('SEM_PROVA', 'latest'))
                self.assertEqual(instante['referencia_nao_provada'],
                                 FEED['fornecedores']['java']['latest']['documento'][0]['binary']['updated_at'])
                self.assertIn('não prova', instante['motivo'])
                g = u['gatilhos_seletor'][0]
                self.assertEqual((g['regra'], g['janela'], g['inicio_mais_cedo'], g['inicio_mais_tarde'],
                                  g['prazo_72h'], g['instante_estado']),
                                 (regra, janela, None, None, 'INDETERMINADO', 'SEM_PROVA'))

    def test_without_proof_of_when_the_fix_was_available_the_window_is_not_started(self):
        forn = copy.deepcopy(FEED['fornecedores'])
        for release in forn['dotnet']['releases']['documento']['releases']:
            if release['release-version'] == '10.0.15':
                release['release-date'] = None
        for valor, regra, janela in (('MEDIUM', '72h', 'NAO_INICIADA'), ('HIGH', 'imediata', 'NAO_SE_APLICA')):
            with self.subTest(valor):
                u = rota_dotnet({'CVE-1': oficial(valor)}, forn=forn)
                a = u['achados'][0]
                self.assertEqual((a['acao'], a['fornecedor']['estado'], a['fornecedor']['publicada'],
                                  a['fornecedor']['instante']['estado']),
                                 (dd.ROTA_ALTERNATIVA, dd.CORRIGIDO, None, 'SEM_PROVA'))
                g = u['gatilhos_seletor'][0]
                self.assertEqual((g['regra'], g['janela'], g['inicio_mais_cedo'], g['inicio_mais_tarde'],
                                  g['horas_min'], g['horas_max'], g['prazo_72h'], g['instante_estado']),
                                 (regra, janela, None, None, None, None, 'INDETERMINADO', 'SEM_PROVA'))
                self.assertIn('sem data na fonte', g['base'])

    def test_the_level_and_the_provider_of_the_severity_travel_with_the_trigger(self):
        casos = {'CNA': oficial('HIGH', 'CNA'), 'ADP': oficial('HIGH', 'ADP'),
                 'CNA_TERCEIRA': oficial('HIGH', 'CNA_TERCEIRA')}
        for nivel, o in casos.items():
            with self.subTest(nivel):
                g = rota_dotnet({'CVE-1': dict(o, provedor='quem-leu')})['gatilhos_seletor'][0]
                self.assertEqual((g['severidade_nivel'], g['severidade_provedor'], g['severidade_oficial']),
                                 (nivel, 'quem-leu', 'HIGH'))

    def test_an_unknown_severity_is_never_a_swap_and_never_below_high(self):
        for severidades in ({}, {'CVE-1': dict(oficial('HIGH'), estado=sv.SEM_METRICA, valor=None)},
                            {'CVE-1': sv.nao_capturada('CVE-1')}):
            with self.subTest(str(severidades)[:40]):
                u = rota(severidades)
                a = u['achados'][0]
                self.assertEqual((a['severidade_politica'], a['categoria_severidade'], a['acao']),
                                 (sv.INDETERMINADA, sv.INDETERMINADA, dd.INDETERMINADO))
                self.assertEqual(u['gatilhos_seletor'], [])
                self.assertEqual(u['acao'], dd.INDETERMINADO)

    def test_the_feed_severity_alone_never_sets_the_class(self):
        # the feed says HIGH (``vuln`` default); the official severity says MEDIUM: the class is LEVE
        u = rota({'CVE-1': oficial('MEDIUM')})
        self.assertEqual((u['achados'][0]['severidade'], u['achados'][0]['severidade_politica']), ('HIGH', 'MEDIUM'))
        # and the feed says LOW while the official severity says CRITICAL: the class is GRAVE
        v = vuln('CVE-1', 'openjdk-21-jre', '21.0.12-r0', '21.0.13.1-r0', 'pkg:apk/wolfi/openjdk-21-jre@21.0.13.1-r0',
                 severidade='LOW')
        u = java(v, classificador=Tabela({}, ('ANUNCIADA_NAO_INSTALAVEL', None)),
                 severidades={'CVE-1': oficial('CRITICAL')})
        self.assertEqual((u['achados'][0]['severidade'], u['achados'][0]['severidade_politica'],
                          u['achados'][0]['acao']), ('LOW', 'CRITICAL', dd.ROTA_ALTERNATIVA))

    def test_a_medium_or_low_finding_is_acted_on_only_when_it_could_end_in_a_swap(self):
        # an installable fix asks for nothing (the normal cadence carries it); no fix anywhere is recorded (D21-R1)
        for classe, esperado in (('ANUNCIADA_INSTALAVEL', dd.NENHUMA), ('SEM_CORRECAO', dd.REGISTRAR),
                                 ('ANUNCIADA_SEM_PROVA', dd.INDETERMINADO), ('ANUNCIADA_NAO_INSTALAVEL', dd.ROTA_ALTERNATIVA)):
            with self.subTest(classe):
                u = rota({'CVE-1': oficial('LOW')}, classe=classe)
                self.assertEqual(u['achados'][0]['acao'], esperado)
        # a CRITICAL/HIGH one keeps the actions it had
        self.assertEqual(rota({'CVE-1': oficial('HIGH')}, classe='ANUNCIADA_INSTALAVEL')['achados'][0]['acao'],
                         dd.RELEASE_NOVA)

    def test_an_unknown_severity_keeps_a_release_or_a_record_only_when_the_feed_says_critical_or_high(self):
        grave = vuln('CVE-1', 'openjdk-21-jre', '21.0.12-r0', '21.0.13.1-r1', 'pkg:apk/wolfi/openjdk-21-jre@21.0.13.1-r0')
        leve = vuln('CVE-2', 'openjdk-21-jre', '21.0.12-r0', '21.0.13.1-r1', 'pkg:apk/wolfi/openjdk-21-jre@21.0.13.1-r0',
                    severidade='MEDIUM')
        u = java(grave, leve, classificador=Tabela({}, ('ANUNCIADA_INSTALAVEL', None)), severidades={})
        # the feed rating MEDIUM does not clear it: an unknown severity is never "below HIGH"
        self.assertEqual({a['id']: a['acao'] for a in u['achados']}, {'CVE-1': dd.RELEASE_NOVA, 'CVE-2': dd.INDETERMINADO})

    def test_the_feed_cannot_hide_a_finding_with_no_fix_anywhere(self):
        # the feed rates it LOW and no fix exists: the official record says CRITICAL, so the pending item is recorded
        purl = 'pkg:apk/wolfi/openjdk-21-jre@21.0.13.1-r0'
        v = vuln('CVE-1', 'openjdk-21-jre', '21.0.13.1-r0', '', purl, severidade='LOW')
        for oficial_, esperado in ((oficial('CRITICAL'), dd.REGISTRAR), (oficial('MEDIUM'), dd.REGISTRAR),
                                   (sv.nao_capturada('CVE-1'), dd.INDETERMINADO)):
            with self.subTest(oficial_['valor']):
                u = java(v, severidades={'CVE-1': oficial_})
                self.assertEqual([a['acao'] for a in u['achados']], [esperado])
                self.assertEqual(u['acao'], esperado)

    def test_every_trigger_stays_inside_the_vocabulary_the_summary_validates(self):
        # pipeline/scripts/resumo_diario.py (#220) accepts these and refuses anything else
        for u in (rota({'CVE-1': oficial('HIGH')}), rota({'CVE-1': oficial('LOW')})):
            for g in u['gatilhos_seletor']:
                self.assertIn(g['regra'], ('72h', 'imediata'))
                self.assertIn(g['prazo_72h'], ('VENCIDO', 'NAO_VENCIDO', 'INDETERMINADO'))
        import re
        formato = re.compile(r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z')
        resultado = reais({'dotnet-10': '2026-11-12T17:49:30Z'})
        for u in resultado['unidades']:             # go1-25 brings the monitor's first_seen, with microseconds
            for g in u.get('gatilhos_seletor', []):
                self.assertIn(g['regra'], ('72h', 'imediata'))
                self.assertIn(g['prazo_72h'], ('VENCIDO', 'NAO_VENCIDO', 'INDETERMINADO'))
                for chave in ('inicio_mais_cedo', 'inicio_mais_tarde'):
                    self.assertTrue(g[chave] is None or formato.fullmatch(g[chave]), g[chave])
        remocao = [g for g in unidade(reais(), 'go1-25')['gatilhos_seletor'] if g['tipo'] == 'RECEITA_REMOVIDA']
        self.assertEqual([g['inicio_mais_tarde'] for g in remocao], ['2026-11-19T10:39:11Z'])

    def test_the_go_stdlib_cases_with_the_real_records(self):
        u = unidade(reais(), 'go1-25')
        por_id = {}
        for a in u['achados']:
            por_id.setdefault(a['id'], a)
        # CVE-2026-33818: HIGH (CISA-ADP, the Go CNA gives no metric); CVE-2026-56858: the feed says HIGH, ADP says MEDIUM
        self.assertEqual((por_id['CVE-2026-33818']['severidade_politica'],
                          por_id['CVE-2026-33818']['severidade_oficial']['nivel']), ('HIGH', 'ADP'))
        self.assertEqual((por_id['CVE-2026-56858']['severidade'], por_id['CVE-2026-56858']['severidade_politica'],
                          por_id['CVE-2026-56858']['categoria_severidade']), ('HIGH', 'MEDIUM', dd.LEVE))
        self.assertEqual((por_id['CVE-2026-56857']['severidade'], por_id['CVE-2026-56857']['severidade_politica']),
                         ('LOW', 'CRITICAL'))
        gatilho = {g['achado']: g for g in u['gatilhos_seletor'] if g['tipo'] == 'CORRECAO_SO_NO_FORNECEDOR'}
        self.assertEqual((gatilho['CVE-2026-33818']['regra'], gatilho['CVE-2026-33818']['janela']),
                         ('imediata', 'NAO_SE_APLICA'))
        self.assertEqual((gatilho['CVE-2026-56858']['regra'], gatilho['CVE-2026-56858']['janela'],
                          gatilho['CVE-2026-56858']['prazo_72h'], gatilho['CVE-2026-56858']['inicio_mais_cedo'],
                          gatilho['CVE-2026-56858']['inicio_mais_tarde']),
                         ('72h', 'INICIADA', 'VENCIDO', '2026-08-13T00:00:00Z', '2026-08-14T00:00:00Z'))
        self.assertEqual(gatilho['CVE-2026-56858']['fonte_do_instante']['documento'], 'historico')

    def test_a_ghsa_advisory_has_no_cve_record_and_is_undetermined(self):
        u = unidade(reais({'dotnet-10': '2026-11-12T17:49:30Z'}), 'dotnet10')
        ghsa = [a for a in u['achados'] if a['id'].startswith('GHSA-')]
        self.assertEqual(len(ghsa), 4)
        for a in ghsa:
            self.assertEqual((a['severidade_oficial']['estado'], a['severidade_politica'], a['acao']),
                             (sv.NAO_CVE, sv.INDETERMINADA, dd.INDETERMINADO))   # installable, yet never "nothing pending"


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
        # the CVE Records were read on 2026-11-24; their instants are put inside this fixture's window (19/11)
        registros = {}
        for identificador, entrada in CVE5.items():
            registros[identificador] = {**self._grava(f'cve-{identificador}.json', js(entrada['documento'])),
                                        'url': entrada['fonte']['url'], 'obtido_em': '2026-11-19T15:30:00Z'}
        m = {'esquema': 1, 'trivy_versao': '0.76.2', 'unidades': membros, 'registros_cve': registros,
             'secdb': {**self._grava('secdb.json', js({'packages': [{'pkg': {'name': k, 'secfixes': v}}
                                                                    for k, v in FEED['secdb'].items()]})),
                       'url': 'https://packages.wolfi.dev/os/security.json', 'obtido_em': '2026-11-19T15:00:00Z'},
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
            entradas = carregar_teste(self.manifesto, AGORA, CATALOGO)
            resultado = dd.detectar(CATALOGO, entradas['unidades'], Tabela(REAIS), entradas['secdb'],
                                    entradas['fornecedores'], entradas['monitor'], entradas['historico'], AGORA,
                                    entradas['severidades'], entradas['wolfi'], entradas['fontes'])
            dd.resumo(resultado)
        self.assertEqual(feitas, [])
        self.assertEqual(resultado['resumo']['dotnet10'], dd.ROTA_ALTERNATIVA)

    def test_cli_writes_only_its_two_files(self):
        saida = os.path.join(self.tmp.name, 'saida')
        with escritas() as feitas, contextlib.redirect_stdout(io.StringIO()):
            codigo = principal(['--entrada', self.manifesto, '--agora', '2026-11-19T16:00:00Z', '--saida', saida],
                             classificador=Tabela(REAIS), catalogo=CATALOGO)
        # the GHSA ids of the secdb of dotnet-10 reach its subpackages and have no CVE Record: undetermined inside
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
                                  'a chave do manifesto difere da chave fixada do repositório'),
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
                    self.assertEqual(principal(argv, classificador=Tabela(REAIS), catalogo=CATALOGO), 3)
                self.assertEqual(feitas, [])
                self.assertIn(mensagem, erro.getvalue())

    def test_undetermined_unit_gives_exit_11(self):
        # go1-25 alone has nothing undetermined (dotnet10 has: its GHSA advisories have no CVE Record)
        with open(self.manifesto, encoding='utf-8') as handle:
            m = json.load(handle)
        m['unidades'] = [u for u in m['unidades'] if u['unidade'] == 'go1-25']
        with open(self.manifesto, 'w', encoding='utf-8') as handle:
            json.dump(m, handle)
        with contextlib.redirect_stdout(io.StringIO()):
            codigo = principal(['--entrada', self.manifesto, '--agora', '2026-11-19T16:00:00Z',
                              '--saida', os.path.join(self.tmp.name, 's')],
                             classificador=Tabela(REAIS), catalogo={**CATALOGO, 'ruby3-3': ('ruby3-3', 'ruby3-3-dev')})
        self.assertEqual(codigo, 0)                               # an absent unit is SEM_RELEASE_STABLE, not 11
        m['fornecedores']['go'].pop('historico')
        with open(self.manifesto, 'w', encoding='utf-8') as handle:
            json.dump(m, handle)
        with contextlib.redirect_stdout(io.StringIO()):
            codigo = principal(['--entrada', self.manifesto, '--agora', '2026-11-19T16:00:00Z',
                              '--saida', os.path.join(self.tmp.name, 't')], classificador=Tabela(REAIS),
                             catalogo=CATALOGO)
        self.assertEqual(codigo, 11)

    def test_default_catalog_is_the_canonical_one(self):
        from distroless_factory.catalog.units import canonical_units
        with contextlib.redirect_stdout(io.StringIO()):
            principal(['--entrada', self.manifesto, '--agora', '2026-11-19T16:00:00Z',
                     '--saida', os.path.join(self.tmp.name, 'c')], classificador=Tabela(REAIS))
        with open(os.path.join(self.tmp.name, 'c', 'deteccao.json'), encoding='utf-8') as handle:
            unidades = [u['unidade'] for u in json.load(handle)['unidades']]
        self.assertEqual(unidades, [u.unit_id for u in canonical_units()])


class CapturedInputsTest(unittest.TestCase):
    """What the loader asks of the captured sources of D21-R1: official severities, fresh and hashed."""

    def setUp(self):
        self.base = NoWriteTest('test_detection_and_loading_write_nothing')
        self.base.setUp()
        self.addCleanup(self.base.tmp.cleanup)
        with open(self.base.manifesto, encoding='utf-8') as handle:
            self.m = json.load(handle)

    def carregar(self):
        caminho = os.path.join(self.base.tmp.name, 'alterado.json')
        with open(caminho, 'w', encoding='utf-8') as handle:
            json.dump(self.m, handle)
        return carregar_teste(caminho, AGORA, CATALOGO)

    def test_the_records_become_official_severities_with_their_source(self):
        entradas = self.carregar()
        self.assertEqual(set(entradas['severidades']), set(CVE5))
        r = entradas['severidades']['CVE-2026-114149']
        self.assertEqual((r['estado'], r['valor'], r['nivel']), (sv.LIDA, 'HIGH', sv.CNA))
        entrada = self.m['registros_cve']['CVE-2026-114149']
        self.assertEqual(r['fonte'], {'url': entrada['url'], 'sha256': entrada['sha256'],
                                      'obtido_em': '2026-11-19T15:30:00Z'})
        self.assertEqual(entradas['fontes']['registros_cve'], {'declarados': len(CVE5), 'falhas_de_captura': 0})

    def test_the_output_records_what_was_read(self):
        entradas = self.carregar()
        resultado = dd.detectar(CATALOGO, entradas['unidades'], Tabela(REAIS), entradas['secdb'],
                                entradas['fornecedores'], entradas['monitor'], entradas['historico'], AGORA,
                                entradas['severidades'], entradas['wolfi'], entradas['fontes'])
        self.assertEqual((resultado['esquema'], resultado['formato_dados']), (1, 4))
        fontes = resultado['fontes']
        self.assertEqual(fontes['secdb']['url'], 'https://packages.wolfi.dev/os/security.json')
        self.assertEqual(fontes['secdb']['sha256'], self.m['secdb']['sha256'])
        for arq in dd.ARQUITETURAS:
            self.assertEqual((fontes['apkindex'][arq]['sha256'], fontes['apkindex'][arq]['assinatura']),
                             (self.m['indice'][arq]['sha256'], 'verificada com a chave fixada'))
        self.assertEqual(fontes['fornecedores']['go']['dl']['sha256'], self.m['fornecedores']['go']['dl']['sha256'])
        self.assertEqual(fontes['monitor']['sha256'], self.m['monitor']['sha256'])

    def test_a_failed_capture_is_a_missing_record_not_a_severity(self):
        self.m['registros_cve']['CVE-2026-114149'] = {'falha': 'http_404', 'url': 'https://cveawg.mitre.org/api/cve/x',
                                                      'obtido_em': '2026-11-19T15:30:00Z'}
        entradas = self.carregar()
        r = entradas['severidades']['CVE-2026-114149']
        self.assertEqual((r['estado'], r['valor']), (sv.SEM_REGISTRO, None))
        self.assertIn('http_404', r['motivo'])
        self.assertEqual(entradas['fontes']['registros_cve']['falhas_de_captura'], 1)

    def test_without_the_records_every_severity_is_undetermined(self):
        del self.m['registros_cve']
        entradas = self.carregar()
        self.assertEqual(entradas['severidades'], {})
        resultado = dd.detectar(CATALOGO, entradas['unidades'], Tabela(REAIS), entradas['secdb'],
                                entradas['fornecedores'], entradas['monitor'], entradas['historico'], AGORA,
                                entradas['severidades'], entradas['wolfi'], entradas['fontes'])
        go = unidade(resultado, 'go1-25')
        self.assertEqual({a['severidade_politica'] for a in go['achados']}, {sv.INDETERMINADA})
        self.assertEqual([g for g in go['gatilhos_seletor'] if g['tipo'] == 'CORRECAO_SO_NO_FORNECEDOR'], [])
        self.assertNotIn(dd.ROTA_ALTERNATIVA, {a['acao'] for a in go['achados']})      # never a swap without severity

    def test_refusals_of_the_captured_sources(self):
        casos = {
            'registro com SHA-256 que diverge': (lambda m: m['registros_cve']['CVE-2026-114149'].update(
                sha256='0' * 64), 'registro CVE-2026-114149: SHA-256 diverge do manifesto'),
            'registro velho': (lambda m: m['registros_cve']['CVE-2026-114149'].update(
                obtido_em='2026-11-18T10:00:00Z'), 'registro CVE-2026-114149: captura de 2026-11-18T10:00:00Z fora da'),
            'registro do futuro': (lambda m: m['registros_cve']['CVE-2026-114149'].update(
                obtido_em='2026-11-19T17:00:00Z'), 'registro CVE-2026-114149: captura de 2026-11-19T17:00:00Z fora da'),
            'registro sem instante': (lambda m: m['registros_cve']['CVE-2026-114149'].pop('obtido_em'),
                                      'registro CVE-2026-114149: obtido_em ausente ou ilegível'),
            'registro que não é JSON': (lambda m: m['registros_cve'].__setitem__(
                'CVE-2026-114149', {**self.base._grava('lixo.json', b'{'), 'obtido_em': '2026-11-19T15:30:00Z'}),
                                        'registro CVE-2026-114149'),
            'secdb sem instante': (lambda m: m['secdb'].pop('obtido_em'), 'secdb: obtido_em ausente ou ilegível'),
            'secdb velho': (lambda m: m['secdb'].update(obtido_em='2026-11-17T10:00:00Z'),
                            'secdb: captura de 2026-11-17T10:00:00Z fora da'),
            'registro que não é objeto': (lambda m: m['registros_cve'].__setitem__('CVE-2026-114149', 'x'),
                                          'obtido_em ausente ou ilegível'),
        }
        for nome, (altera, trecho) in casos.items():
            with self.subTest(nome):
                with open(self.base.manifesto, encoding='utf-8') as handle:
                    self.m = json.load(handle)
                altera(self.m)
                with self.assertRaises(dd.EntradaInvalida) as erro:
                    self.carregar()
                self.assertIn(trecho, str(erro.exception))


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
