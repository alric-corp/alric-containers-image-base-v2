"""#215, item 3: the capture of the official sources and the manifest the detector reads.

No test reaches the network: ``obter`` is replaced by a fake that serves the real documents of the fixtures (the
signed APKINDEX, the secdb, the CVE Records read on 2026-11-24 and the vendor documents of 2026-11-19), and the
audit hook of this package would stop any real socket. The whole path is run: capture, manifest, detector.
"""
import contextlib
import datetime
import hashlib
import io
import json
import os
import tempfile
import unittest
import urllib.error
import urllib.request

from tools.wolfi_monitor import alias_ghsa, captura, detecta_diaria as dd, fetch
from tools.wolfi_monitor.tests import fixture, read_fixture
from tools.wolfi_monitor.tests.test_detecta_diaria import (CATALOGO, CVE5, DIGEST, FEED, REAIS, SBOMS, Tabela,
                                                           carregar_teste, principal)

AGORA = datetime.datetime(2026, 11, 19, 15, 0, tzinfo=datetime.timezone.utc)
CHAVE = fixture('chave-teste-sub.rsa.pub')
# The advisory database of GitHub as the capture reads it (#215, alias_ghsa): the head of ``main`` the Atom feed named on
# 2026-12-04 (the counter-proof of the join) and, at that commit, the files of the two GHSA ids of the dotnet-10 secdb
# entry 10.0.115-r0 of the fixtures. The records are reduced to the fields the join reads, with the real values
# (github-reviewed/2026/11: GHSA-vmv3-wvjp-wqpj names CVE-2026-118747, GHSA-x33c-w48q-qrgc names CVE-2026-114149).
ADB_COMMIT = '551888396f7c76249573f4635a0db2dec1ce17c6'
ATOM = ('<?xml version="1.0" encoding="UTF-8"?>\n<feed xmlns="http://www.w3.org/2005/Atom">\n  <entry>\n'
        f'    <id>tag:github.com,2008:Grit::Commit/{ADB_COMMIT}</id>\n  </entry>\n</feed>\n').encode()
GHSA_DOTNET = {'GHSA-vmv3-wvjp-wqpj': ('CVE-2026-118747', '2026-11-10T23:20:27Z'),
               'GHSA-x33c-w48q-qrgc': ('CVE-2026-114149', '2026-11-10T23:06:32Z')}


def registro_ghsa(ghsa, aliases, publicado='2026-11-10T23:00:00Z', **extra):
    return json.dumps({'schema_version': '1.4.0', 'id': ghsa, 'modified': publicado, 'published': publicado,
                       'aliases': aliases, **extra}).encode()


def adb(ghsa, pasta='github-reviewed', mes='2026-11', commit=ADB_COMMIT):
    return alias_ghsa.url_do_arquivo(commit, pasta, mes, ghsa)


class Relogio:
    """A clock that advances one second per read, from 15:00:00Z."""

    def __init__(self):
        self.n = 0

    def __call__(self):
        self.n += 1
        return AGORA + datetime.timedelta(seconds=self.n)


def corpos():
    """URL -> body: every source of the two real units (dotnet10 and go1-25) as the sources serve them."""
    secdb = json.dumps({'packages': [{'pkg': {'name': k, 'secfixes': v}} for k, v in FEED['secdb'].items()]})
    saida = {captura.URL_SECDB: secdb.encode(), captura.URL_CHAVE: read_fixture('chave-teste-sub.rsa.pub')}
    for arq in dd.ARQUITETURAS:
        saida[captura.URL_INDICE.format(arq=arq)] = read_fixture(f'APKINDEX-subpacotes-{arq}.tar.gz')
    for identificador, entrada in CVE5.items():
        saida[captura.URL_CVE.format(id=identificador)] = json.dumps(entrada['documento']).encode()
    saida[alias_ghsa.URL_CABECA] = ATOM
    for ghsa, (cve, publicado) in GHSA_DOTNET.items():
        saida[adb(ghsa)] = registro_ghsa(ghsa, [cve], publicado)
    for familia, linhas in (('dotnet', ['10.0']), ('go', ['1.25'])):
        for linha in linhas:
            for chave, _, url, texto in captura.fornecedor_fontes(familia, linha):
                doc = FEED['fornecedores'][familia][chave.split(':')[0]]['documento']
                saida[url] = doc.encode() if texto else json.dumps(doc).encode()
    return saida


class Rede:
    """The fake ``obter``: serves ``corpos`` and records every URL asked; ``falhas`` map a URL to an exception."""

    def __init__(self, extra=None, falhas=None, status=None):
        self.corpos = {**corpos(), **(extra or {})}
        self.falhas, self.status, self.pedidos, self.tempos = falhas or {}, status or {}, [], []

    def __call__(self, url, tempo=None):
        self.pedidos.append(url)
        self.tempos.append(tempo)
        if url in self.falhas:
            raise self.falhas[url]
        if url not in self.corpos:
            raise urllib.error.HTTPError(url, 404, 'nao encontrado', {}, None)
        return self.status.get(url, 200), {'content-type': 'application/json'}, self.corpos[url]


def http(url, codigo):
    return urllib.error.HTTPError(url, codigo, 'x', {}, None)


class CapturaBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.raiz = self.tmp.name
        self.saida = os.path.join(self.tmp.name, 'captura')

    def grava(self, nome, dados):
        caminho = os.path.join(self.raiz, nome)
        with open(caminho, 'wb') as handle:
            handle.write(dados)
        return {'arquivo': nome, 'sha256': hashlib.sha256(dados).hexdigest()}

    def estavel(self, extra=None):
        """The stable inputs; ``extra`` maps ``<member>-<arch>`` to vulnerabilities appended to its Trivy report."""
        unidades = []
        for unidade in ('dotnet10', 'go1-25'):
            membros = []
            for membro in CATALOGO[unidade]:
                plataformas = {}
                for arq in dd.ARQUITETURAS:
                    chave = f'{membro}-{arq}'
                    relatorio = json.loads(json.dumps(FEED['trivy'][chave]))
                    if extra and chave in extra:
                        relatorio['Results'][-1].setdefault('Vulnerabilities', []).extend(extra[chave])
                    plataformas[arq] = {'sbom': self.grava(f'{chave}-sbom.json', json.dumps(SBOMS[chave]).encode()),
                                        'trivy': self.grava(f'{chave}-trivy.json', json.dumps(relatorio).encode())}
                membros.append({'membro': membro, 'digest': DIGEST[membro], 'tag': '191126-1600-r1-a1',
                                'plataformas': plataformas})
            unidades.append({'unidade': unidade, 'release': 'r1-a1', 'membros': membros})
        return {'esquema': 1, 'trivy_versao': '0.76.2', 'unidades': unidades}

    def capturar(self, rede=None, extra=None, **kw):
        rede = rede or Rede()
        codigo = captura.capturar(self.estavel(extra), self.saida, self.raiz, Relogio(), rede, chave=CHAVE, **kw)
        return codigo, rede

    def manifesto(self):
        with open(os.path.join(self.saida, 'manifesto.json'), encoding='utf-8') as handle:
            return json.load(handle)

    def registros(self):
        with open(os.path.join(self.saida, 'captura.json'), encoding='utf-8') as handle:
            return json.load(handle)


class HappyPathTest(CapturaBase):
    def test_every_source_is_read_stored_with_its_hash_and_the_detector_runs_on_it(self):
        codigo, rede = self.capturar()
        self.assertEqual(codigo, 0)
        captura_json, manifesto = self.registros(), self.manifesto()
        self.assertEqual(captura_json['resumo']['falhas_de_fornecedor'], [])
        self.assertEqual(captura_json['resumo']['falhas_de_cve'], [])
        # the two GHSA files are in github-reviewed: the one probe of each in unreviewed answers 404 (the only ones)
        sondas = [r['url'] for r in captura_json['registros'] if r['outcome'] == 'http_404']
        self.assertEqual(sondas, [adb(g, 'unreviewed') for g in sorted(GHSA_DOTNET)])
        for registro in captura_json['registros']:                  # url, instants, outcome, size and hash of each body
            if registro['url'] in sondas:
                continue
            self.assertEqual((registro['method'], registro['outcome'], registro['status']), ('GET', 'ok', 200))
            self.assertLess(registro['started_at'], registro['finished_at'])
            with open(os.path.join(self.saida, registro['file']), 'rb') as handle:
                dados = handle.read()
            self.assertEqual((registro['sha256'], registro['bytes']), (hashlib.sha256(dados).hexdigest(), len(dados)))
            self.assertEqual(dados, rede.corpos[registro['url']])
        self.assertEqual(sorted(captura_json['hosts_permitidos']), sorted(captura.HOSTS))
        self.assertEqual(manifesto['secdb']['url'], captura.URL_SECDB)
        self.assertEqual(manifesto['fonte_indice'], captura.BASE_WOLFI)
        # the detector reads the manifest as it is, inside the daily window
        saida_det = os.path.join(self.tmp.name, 'deteccao')
        agora = AGORA + datetime.timedelta(minutes=30)
        with contextlib.redirect_stdout(io.StringIO()):
            codigo_det = principal(['--entrada', os.path.join(self.saida, 'manifesto.json'),
                                  '--agora', agora.strftime('%Y-%m-%dT%H:%M:%SZ'), '--saida', saida_det],
                                 classificador=Tabela(REAIS), catalogo=CATALOGO)
        # dotnet10 keeps the GHSA of its NuGet packages, which no CVE of the same key locates: undetermined inside
        self.assertEqual(codigo_det, 11)
        with open(os.path.join(saida_det, 'deteccao.json'), encoding='utf-8') as handle:
            resultado = json.load(handle)
        self.assertEqual((resultado['resumo']['dotnet10'], resultado['resumo']['go1-25']),
                         (dd.ROTA_ALTERNATIVA, dd.SAIDA))
        self.assertEqual(resultado['fontes']['secdb']['sha256'], manifesto['secdb']['sha256'])
        self.assertEqual(resultado['fontes']['registros_cve']['falhas_de_captura'], 0)
        self.assertEqual(resultado['fontes']['registros_ghsa'], {'declarados': 3, 'falhas_de_captura': 0,
                                                                 'commit': ADB_COMMIT, 'resolvidos': 2})

    def test_the_pinned_key_is_the_trust_anchor_and_the_served_one_is_only_compared(self):
        self.capturar()
        manifesto = self.manifesto()
        with open(CHAVE, 'rb') as handle:
            esperado = hashlib.sha256(handle.read()).hexdigest()
        self.assertEqual(manifesto['chave']['sha256'], esperado)
        self.assertEqual(self.registros()['chave_fixada']['chave_servida'], {'estado': 'IGUAL', 'sha256': esperado})
        self.assertTrue(all(a['verified'] for a in self.registros()['assinaturas'].values()))

    def test_a_different_served_key_is_recorded_not_trusted(self):
        rede = Rede(extra={captura.URL_CHAVE: read_fixture('chave-teste-1b.rsa.pub')})
        codigo, _ = self.capturar(rede)
        self.assertEqual(codigo, 0)
        self.assertEqual(self.registros()['chave_fixada']['chave_servida']['estado'], 'DIFERENTE')

    def test_only_the_cve_ids_the_detection_reads_are_asked_and_never_a_ghsa_id(self):
        _, rede = self.capturar()
        pedidos = {u for u in rede.pedidos if u.startswith('https://cveawg.mitre.org/')}
        manifesto = self.manifesto()
        self.assertEqual({captura.URL_CVE.format(id=i) for i in manifesto['registros_cve']}, pedidos)
        self.assertTrue(all(i.startswith('CVE-') for i in manifesto['registros_cve']))
        # the subpackages of dotnet-10 reach the secdb ids of the origin: those ids are asked too
        self.assertIn('CVE-2026-118747', manifesto['registros_cve'])
        self.assertEqual(len(pedidos), len(manifesto['registros_cve']))

    def test_every_cve_id_is_asked_whatever_the_feed_rates_it(self):
        leve = {'VulnerabilityID': 'CVE-2026-999001', 'PkgName': 'stdlib', 'InstalledVersion': '1.25.12',
                'FixedVersion': '', 'Status': 'affected', 'Severity': 'MEDIUM', 'PkgIdentifier': {'PURL': ''}}
        grave = dict(leve, VulnerabilityID='CVE-2026-999002', Severity='HIGH')
        com_fix = dict(leve, VulnerabilityID='CVE-2026-999003', FixedVersion='1.25.99')
        _, rede = self.capturar(extra={'go1-25-dev-x86_64': [leve, grave, com_fix]})
        pedidos = {u.rsplit('/', 1)[1] for u in rede.pedidos if u.startswith('https://cveawg.mitre.org/')}
        # the feed's severity does not choose: only the official record can say that a feed MEDIUM with no fix is CRITICAL
        for identificador in ('CVE-2026-999001', 'CVE-2026-999002', 'CVE-2026-999003'):
            self.assertIn(identificador, pedidos)

    def test_only_the_families_of_the_units_are_read(self):
        _, rede = self.capturar()
        hosts = {u.split('/')[2] for u in rede.pedidos}
        # github.com and raw.githubusercontent.com only for the GHSA ids of dotnet10 (the Atom feed and their files)
        self.assertEqual(hosts, {'packages.wolfi.dev', 'cveawg.mitre.org', 'builds.dotnet.microsoft.com', 'go.dev',
                                 'github.com', 'raw.githubusercontent.com'})
        self.assertEqual({u for u in rede.pedidos if u.split('/')[2] in ('github.com', 'raw.githubusercontent.com')},
                         {alias_ghsa.URL_CABECA} | {adb(g, p) for g in GHSA_DOTNET for p in alias_ghsa.PASTAS})
        self.assertEqual(sorted(self.manifesto()['fornecedores']), ['dotnet', 'go'])
        self.assertEqual(sorted(self.manifesto()['fornecedores']['dotnet']), ['indice', 'releases:10.0'])
        self.assertEqual(self.manifesto()['fornecedores']['go']['historico']['formato'], 'texto')

    def test_the_monitor_report_and_the_removal_history_are_declared_not_captured(self):
        relatorio = self.grava('relatorio.json', json.dumps(FEED['monitor']).encode())
        historico = os.path.join(self.raiz, 'historico.json')
        with open(historico, 'w', encoding='utf-8') as handle:
            json.dump({'dotnet-10': '2026-11-12T17:49:30Z'}, handle)
        self.capturar(monitor=os.path.join(self.raiz, relatorio['arquivo']), historico=historico)
        manifesto = self.manifesto()
        self.assertEqual(manifesto['monitor']['sha256'], relatorio['sha256'])
        self.assertEqual(manifesto['historico_receitas'], {'dotnet-10': '2026-11-12T17:49:30Z'})
        sem = os.path.join(self.tmp.name, 'sem')
        captura.capturar(self.estavel(), sem, self.raiz, Relogio(), Rede(), chave=CHAVE)
        with open(os.path.join(sem, 'manifesto.json'), encoding='utf-8') as handle:
            self.assertNotIn('monitor', json.load(handle))

    def test_the_inputs_are_not_changed_and_their_paths_become_absolute(self):
        estavel = self.estavel()
        copia = json.dumps(estavel, sort_keys=True)
        captura.capturar(estavel, self.saida, self.raiz, Relogio(), Rede(), chave=CHAVE)
        self.assertEqual(json.dumps(estavel, sort_keys=True), copia)
        arquivo = self.manifesto()['unidades'][0]['membros'][0]['plataformas']['x86_64']['sbom']['arquivo']
        self.assertTrue(os.path.isabs(arquivo))


class FailureTest(CapturaBase):
    def test_a_missing_cve_record_is_kept_as_a_failed_capture_and_the_status_is_11(self):
        alvo = captura.URL_CVE.format(id='CVE-2026-114149')
        codigo, _ = self.capturar(Rede(falhas={alvo: http(alvo, 404)}))
        self.assertEqual(codigo, 11)
        manifesto = self.manifesto()
        entrada = manifesto['registros_cve']['CVE-2026-114149']
        self.assertEqual((entrada['falha'], entrada['url']), ('http_404', alvo))
        self.assertNotIn('arquivo', entrada)
        self.assertEqual(self.registros()['resumo']['falhas_de_cve'], ['CVE-2026-114149'])
        self.assertFalse(os.path.exists(os.path.join(self.saida, 'files', 'cve-cve-2026-114149.json')))
        # the detector loads it and the severity is undetermined
        entradas = carregar_teste(os.path.join(self.saida, 'manifesto.json'), AGORA + datetime.timedelta(minutes=30),
                               CATALOGO)
        self.assertEqual(entradas['severidades']['CVE-2026-114149']['estado'], 'SEM_REGISTRO')

    def test_each_failure_keeps_its_own_outcome(self):
        casos = {'timeout': (TimeoutError('t'), 'timeout'), 'http_429': (http('u', 429), 'http_429'),
                 'http_5xx': (http('u', 503), 'http_5xx'), 'dns': (urllib.error.URLError(__import__('socket').gaierror()), 'dns')}
        for nome, (excecao, esperado) in casos.items():
            with self.subTest(nome):
                alvo = captura.URL_CVE.format(id='CVE-2026-114149')
                saida = os.path.join(self.tmp.name, f'c-{nome}')
                captura.capturar(self.estavel(), saida, self.raiz, Relogio(), Rede(falhas={alvo: excecao}), chave=CHAVE)
                with open(os.path.join(saida, 'manifesto.json'), encoding='utf-8') as handle:
                    self.assertEqual(json.load(handle)['registros_cve']['CVE-2026-114149']['falha'], esperado)

    def test_a_non_200_answer_is_a_failure_with_no_body(self):
        alvo = captura.URL_CVE.format(id='CVE-2026-114149')
        codigo, _ = self.capturar(Rede(status={alvo: 204}))
        self.assertEqual(codigo, 11)
        self.assertEqual(self.manifesto()['registros_cve']['CVE-2026-114149']['falha'], 'http_204')

    def test_a_failed_vendor_document_is_left_out_so_the_detector_says_undetermined(self):
        alvo = 'https://go.dev/doc/devel/release'
        codigo, _ = self.capturar(Rede(falhas={alvo: http(alvo, 503)}))
        self.assertEqual(codigo, 11)
        self.assertNotIn('historico', self.manifesto()['fornecedores']['go'])
        self.assertEqual(self.registros()['resumo']['falhas_de_fornecedor'], ['go-release-history.html'])

    def test_a_document_that_two_lines_share_fails_once_and_the_capture_goes_on(self):
        # review 2, P2-1 of PR #284: the history of Go is shared by go1-25 and go1-26; its failure was asked again by the
        # second line and the duplicate label escaped as a ValueError (status 3, no manifest)
        estavel = self.estavel()
        go = json.loads(json.dumps(next(u for u in estavel['unidades'] if u['unidade'] == 'go1-25')))
        go['unidade'] = 'go1-26'
        for membro in go['membros']:
            membro['membro'] = membro['membro'].replace('go1-25', 'go1-26')
        estavel['unidades'].append(go)
        alvo = 'https://go.dev/doc/devel/release'
        rede = Rede(falhas={alvo: http(alvo, 503)})
        codigo = captura.capturar(estavel, self.saida, self.raiz, Relogio(), rede, chave=CHAVE)
        self.assertEqual(codigo, 11)
        self.assertEqual(rede.pedidos.count(alvo), 1)
        self.assertEqual(self.registros()['resumo']['falhas_de_fornecedor'], ['go-release-history.html'])
        self.assertNotIn('historico', self.manifesto()['fornecedores']['go'])
        self.assertIn('dl', self.manifesto()['fornecedores']['go'])
        # ... and when it succeeds, each shared document is also asked once
        saida = os.path.join(self.tmp.name, 'ok')
        rede = Rede()
        self.assertEqual(captura.capturar(estavel, saida, self.raiz, Relogio(), rede, chave=CHAVE), 0)
        for url in ('https://go.dev/doc/devel/release', 'https://go.dev/dl/?mode=json&include=all'):
            self.assertEqual(rede.pedidos.count(url), 1)

    def test_an_essential_source_that_fails_stops_everything_and_leaves_the_evidence(self):
        for rotulo, alvo in (('secdb', captura.URL_SECDB), ('indice', captura.URL_INDICE.format(arq='aarch64'))):
            with self.subTest(rotulo):
                saida = os.path.join(self.tmp.name, f'e-{rotulo}')
                with self.assertRaises(captura.CapturaInvalida):
                    captura.capturar(self.estavel(), saida, self.raiz, Relogio(),
                                     Rede(falhas={alvo: http(alvo, 503)}), chave=CHAVE)
                self.assertFalse(os.path.exists(os.path.join(saida, 'manifesto.json')))
                with open(os.path.join(saida, 'captura.json'), encoding='utf-8') as handle:
                    evidencia = json.load(handle)
                self.assertIn('fonte essencial não lida', evidencia['erro'])
                self.assertEqual(evidencia['registros'][-1]['outcome'], 'http_5xx')

    def test_an_index_signed_by_another_key_is_refused_and_no_manifest_is_written(self):
        errado = {captura.URL_INDICE.format(arq='x86_64'): read_fixture('APKINDEX-receita-ausente-x86_64.tar.gz')}
        with self.assertRaisesRegex(captura.CapturaInvalida, 'a assinatura não confere com a chave fixada do repositório'):
            captura.capturar(self.estavel(), self.saida, self.raiz, Relogio(), Rede(extra=errado), chave=CHAVE)
        self.assertFalse(os.path.exists(os.path.join(self.saida, 'manifesto.json')))

    def test_an_unreadable_index_is_refused(self):
        lixo = {captura.URL_INDICE.format(arq='x86_64'): b'not an index'}
        with self.assertRaisesRegex(captura.CapturaInvalida, 'APKINDEX x86_64'):
            captura.capturar(self.estavel(), self.saida, self.raiz, Relogio(), Rede(extra=lixo), chave=CHAVE)

    def test_stable_inputs_that_the_detector_would_refuse_stop_the_capture(self):
        estavel = self.estavel()
        del estavel['unidades'][0]['membros'][0]['plataformas']['aarch64']
        with self.assertRaisesRegex(captura.CapturaInvalida, 'não carregam no detector'):
            captura.capturar(estavel, self.saida, self.raiz, Relogio(), Rede(), chave=CHAVE)


class InputTest(CapturaBase):
    def test_refused_inputs_write_nothing(self):
        bom = self.estavel()
        casos = {
            'saída existente': (lambda e: None, 'já existe', True),
            'sem unidades': (lambda e: e.update(unidades=[]), 'fora do esquema 1', False),
            'esquema 2': (lambda e: e.update(esquema=2), 'fora do esquema 1', False),
            'sem trivy_versao': (lambda e: e.pop('trivy_versao'), 'sem trivy_versao', False),
            'unidade sem sbom': (lambda e: e['unidades'][0]['membros'][0]['plataformas']['x86_64'].pop('sbom'),
                                 'sem sbom', False),
        }
        for nome, (altera, trecho, existente) in casos.items():
            with self.subTest(nome):
                estavel = json.loads(json.dumps(bom))
                altera(estavel)
                saida = os.path.join(self.tmp.name, f'i-{nome}')
                if existente:
                    os.makedirs(saida)
                rede = Rede()
                with self.assertRaisesRegex(captura.CapturaInvalida, trecho):
                    captura.capturar(estavel, saida, self.raiz, Relogio(), rede, chave=CHAVE)
                self.assertEqual(rede.pedidos, [])                  # no GET before the inputs are accepted
                self.assertEqual(os.path.exists(os.path.join(saida, 'captura.json')), False)

    def test_an_unknown_family_or_a_missing_pinned_key_is_refused(self):
        with self.assertRaisesRegex(captura.CapturaInvalida, 'família sem regra'):
            captura.fornecedor_fontes('ruby', '3.3')
        with self.assertRaisesRegex(captura.CapturaInvalida, 'chave pública fixada ilegível'):
            captura.capturar(self.estavel(), self.saida, self.raiz, Relogio(), Rede(),
                             chave=os.path.join(self.raiz, 'nao-existe.pub'))
        estavel = self.estavel()
        estavel['unidades'][0]['unidade'] = 'ruby3-3'
        with self.assertRaisesRegex(captura.CapturaInvalida, 'sem família conhecida'):
            captura.capturar(estavel, self.saida, self.raiz, Relogio(), Rede(), chave=CHAVE)

    def test_the_vendor_sources_of_each_family_and_line(self):
        chaves = {(f, l): [c for c, *_ in captura.fornecedor_fontes(f, l)]
                  for f, l in (('node', '24'), ('go', '1.25'), ('dotnet', '10.0'), ('python', '3.13'), ('java', '21'))}
        self.assertEqual(chaves, {('node', '24'): ['index', 'schedule'], ('go', '1.25'): ['dl', 'historico'],
                                  ('dotnet', '10.0'): ['indice', 'releases:10.0'],
                                  ('python', '3.13'): ['releases', 'ciclo'], ('java', '21'): ['disponiveis', 'latest:21']})
        for familia, linha in (('node', '24'), ('go', '1.25'), ('dotnet', '10.0'), ('python', '3.13'), ('java', '25')):
            for _, rotulo, url, _ in captura.fornecedor_fontes(familia, linha):
                captura.conferir_url(url)                           # every source is on the allowed list
                fetch.check_label(rotulo, [])
        self.assertIn('latest/25/hotspot', captura.fornecedor_fontes('java', '25')[1][2])
        self.assertIn('/10.0/releases.json', captura.fornecedor_fontes('dotnet', '10.0')[1][2])


class NetworkRulesTest(CapturaBase):
    def test_hosts_are_exactly_the_official_ones(self):
        self.assertEqual(captura.HOSTS, frozenset({
            'packages.wolfi.dev', 'cveawg.mitre.org', 'nodejs.org', 'raw.githubusercontent.com', 'go.dev',
            'builds.dotnet.microsoft.com', 'www.python.org', 'peps.python.org', 'api.adoptium.net', 'github.com'}))
        # github.com serves one document here, the Atom feed of the advisory database; never the REST API
        self.assertEqual(captura.SO_ESTES_CAMINHOS, {'github.com': frozenset({'/github/advisory-database/commits/main.atom'})})
        self.assertNotIn('api.github.com', captura.HOSTS)

    def test_only_https_on_a_listed_host_without_credentials_or_odd_port(self):
        for url in ('http://packages.wolfi.dev/os/security.json', 'https://example.com/x',
                    'https://user:pw@packages.wolfi.dev/x', 'https://packages.wolfi.dev:8443/x',
                    'https://packages.wolfi.dev.evil.com/x', 'https://evil.com/packages.wolfi.dev', 'file:///etc/passwd',
                    'ftp://go.dev/x', 'https://github.com/x', 'https://github.com/advisories/GHSA-vmv3-wvjp-wqpj',
                    'https://github.com/github/advisory-database/commits/main.atom?page=2',
                    'https://github.com/github/advisory-database/commits/main.atom/../x',
                    'https://api.github.com/advisories/GHSA-vmv3-wvjp-wqpj'):
            with self.subTest(url):
                with self.assertRaises(fetch.HostNotAllowed):
                    captura.conferir_url(url)
                with self.assertRaises(fetch.HostNotAllowed):
                    captura.obter_pela_rede(url)                    # refused before any socket
        captura.conferir_url('https://packages.wolfi.dev/os/security.json')
        captura.conferir_url('https://cveawg.mitre.org:443/api/cve/CVE-2026-1000')
        captura.conferir_url(alias_ghsa.URL_CABECA)
        captura.conferir_url(adb('GHSA-vmv3-wvjp-wqpj'))

    def test_a_url_off_the_list_is_a_recorded_refusal_and_never_requested(self):
        rede = Rede()
        cap = captura.Capturador(self.saida, rede, Relogio())
        registro, corpo = cap.get('x', 'teste', 'https://evil.example/x')
        self.assertEqual((registro['outcome'], corpo), ('host_not_allowed', None))
        self.assertEqual(rede.pedidos, [])

    def test_a_redirect_off_the_list_is_refused_and_the_method_stays_get(self):
        manipulador = captura._Redirecionamentos()
        pedido = urllib.request.Request('https://go.dev/dl/', method='GET')
        with self.assertRaises(fetch.HostNotAllowed):
            manipulador.redirect_request(pedido, None, 302, 'Found', {}, 'https://evil.example/x')
        with self.assertRaises(fetch.HostNotAllowed):
            manipulador.redirect_request(pedido, None, 302, 'Found', {}, 'http://go.dev/x')
        novo = manipulador.redirect_request(pedido, None, 302, 'Found', {}, 'https://go.dev/dl/other')
        self.assertEqual((novo.get_method(), novo.full_url), ('GET', 'https://go.dev/dl/other'))

    def test_the_url_of_a_record_keeps_the_query_it_asked_and_drops_credentials(self):
        self.assertEqual(captura._url_publica('https://go.dev/dl/?mode=json&include=all#f'),
                         'https://go.dev/dl/?mode=json&include=all')
        self.assertEqual(captura._url_publica('https://u:p@go.dev/x'), 'https://go.dev/x')

    def test_a_body_is_never_overwritten_and_files_must_be_a_real_directory(self):
        cap = captura.Capturador(self.saida, Rede(), Relogio())
        cap.get('secdb', 'wolfi_secdb', captura.URL_SECDB)
        with self.assertRaises(ValueError):                         # the label is already used
            cap.get('secdb', 'wolfi_secdb', captura.URL_SECDB)
        outro = captura.Capturador(os.path.join(self.tmp.name, 'outra'), Rede(), Relogio())
        with open(os.path.join(outro.saida, 'files', 'secdb'), 'wb') as handle:
            handle.write(b'x')
        with self.assertRaisesRegex(captura.CapturaInvalida, 'destino já existe'):
            outro.get('secdb', 'wolfi_secdb', captura.URL_SECDB)
        ligado = os.path.join(self.tmp.name, 'ligado')
        os.makedirs(os.path.join(ligado, 'real'))
        os.symlink(os.path.join(ligado, 'real'), os.path.join(ligado, 'files'))
        sob_ligacao = captura.Capturador.__new__(captura.Capturador)
        sob_ligacao.saida, sob_ligacao.obter, sob_ligacao.relogio = ligado, Rede(), Relogio()
        sob_ligacao.registros, sob_ligacao.pausa, sob_ligacao.dormir = [], 0.0, None
        sob_ligacao.prazo_total, sob_ligacao.inicio = captura.PRAZO_TOTAL, AGORA
        sob_ligacao.tempo_por_get = captura.TIMEOUT
        with self.assertRaisesRegex(captura.CapturaInvalida, 'destino inválido'):
            sob_ligacao.get('secdb', 'wolfi_secdb', captura.URL_SECDB)

    def test_the_pause_between_requests_is_honoured(self):
        pausas = []
        cap = captura.Capturador(self.saida, Rede(), Relogio(), pausa=0.5, dormir=pausas.append)
        cap.get('a', 't', captura.URL_SECDB)
        cap.get('b', 't', captura.URL_CHAVE)
        cap.get('c', 't', captura.URL_SECDB.replace('security.json', 'x'))
        self.assertEqual(pausas, [0.5, 0.5])

    def test_the_whole_capture_has_a_deadline_and_a_request_after_it_is_refused_and_recorded(self):
        rede = Rede()
        tempo = {'agora': AGORA}

        def relogio():
            return tempo['agora']

        cap = captura.Capturador(self.saida, rede, relogio, prazo_total=60)
        registro, corpo = cap.get('a', 't', captura.URL_SECDB)
        self.assertEqual((registro['outcome'], corpo is not None), ('ok', True))
        tempo['agora'] = AGORA + datetime.timedelta(seconds=61)
        registro, corpo = cap.get('b', 't', captura.URL_CHAVE)
        self.assertEqual((registro['outcome'], corpo), ('prazo_total', None))
        self.assertIn('prazo total de 60 s', registro['error'])
        self.assertEqual(rede.pedidos, [captura.URL_SECDB])          # nothing was asked after the deadline
        tempo['agora'] = AGORA + datetime.timedelta(seconds=60)      # exactly on the limit is still inside it
        self.assertEqual(captura.Capturador(os.path.join(self.tmp.name, 'o'), rede, relogio,
                                            prazo_total=60).get('c', 't', captura.URL_SECDB)[0]['outcome'], 'ok')

    def test_the_request_in_flight_is_bounded_by_what_is_left_of_the_deadline(self):
        rede = Rede()
        tempo = {'agora': AGORA}

        def relogio():
            return tempo['agora']

        cap = captura.Capturador(self.saida, rede, relogio, prazo_total=100, tempo_por_get=60)
        cap.get('a', 't', captura.URL_SECDB)                          # 100 s left: the limit of one operation, 60
        tempo['agora'] = AGORA + datetime.timedelta(seconds=70)
        cap.get('b', 't', captura.URL_CHAVE)                          # 30 s left: 30
        tempo['agora'] = AGORA + datetime.timedelta(seconds=100)
        cap.get('c', 't', captura.URL_SECDB.replace('security.json', 'x'))   # exactly at the limit: 0 s left, still asked
        self.assertEqual(rede.tempos, [60, 30, 0])
        # by default one request is bounded by the module's limit
        default = Rede()
        captura.Capturador(os.path.join(self.tmp.name, 'd'), default, relogio).get('a', 't', captura.URL_SECDB)
        self.assertEqual(default.tempos, [captura.TIMEOUT])

    def test_a_capture_that_runs_out_of_time_after_the_essentials_records_the_rest_as_failures(self):
        rede = Rede()
        tempo = {'passos': 0}

        def relogio():
            tempo['passos'] += 1
            # one second per read until the secdb, the key and both indexes are in; then the deadline has passed
            return AGORA + datetime.timedelta(seconds=len(rede.pedidos) * (1 if len(rede.pedidos) < 4 else 10000))

        codigo = captura.capturar(self.estavel(), self.saida, self.raiz, relogio, rede, chave=CHAVE, prazo_total=100)
        self.assertEqual(codigo, 11)
        resumo = self.registros()['resumo']
        self.assertEqual(len(rede.pedidos), 4)                         # secdb, key, two indexes
        self.assertEqual(sorted(resumo['falhas_de_fornecedor']), ['dotnet-10.0-releases.json', 'dotnet-releases-index.json',
                                                                  'go-dl.json', 'go-release-history.html'])
        self.assertGreater(len(resumo['falhas_de_cve']), 20)
        self.assertEqual({e.get('falha') for e in self.manifesto()['registros_cve'].values()}, {'prazo_total'})

    def test_a_deadline_that_passes_before_an_essential_source_stops_the_capture(self):
        with self.assertRaisesRegex(captura.CapturaInvalida, 'fonte essencial não lida: secdb \\(prazo_total\\)'):
            captura.capturar(self.estavel(), self.saida, self.raiz, Relogio(), Rede(), chave=CHAVE, prazo_total=-1)

    def test_a_body_over_the_limit_is_refused(self):
        class Resposta:
            status, headers = 200, {}

            def read(self, limite=-1):
                return b'x' * limite

            def __enter__(self):
                return self

            def __exit__(self, *e):
                return False

        class Abridor:
            def add_handler(self, h):
                pass

            def open(self, pedido, timeout=None):
                return Resposta()

        original = urllib.request.OpenerDirector
        urllib.request.OpenerDirector = Abridor
        try:
            with self.assertRaises(fetch.TooLarge):
                captura.obter_pela_rede(captura.URL_SECDB, limite=10)
        finally:
            urllib.request.OpenerDirector = original


class CommandLineTest(CapturaBase):
    def test_main_runs_and_reports_the_status(self):
        estavel = os.path.join(self.raiz, 'estavel.json')
        with open(estavel, 'w', encoding='utf-8') as handle:
            json.dump(self.estavel(), handle)
        argumentos = ['--estavel', estavel, '--saida', self.saida, '--raiz', self.raiz, '--chave', CHAVE]
        self.assertEqual(captura.main(argumentos, obter=Rede(), agora_fn=Relogio()), 0)
        erro = io.StringIO()
        with contextlib.redirect_stderr(erro):                      # the output exists now
            self.assertEqual(captura.main(argumentos, obter=Rede(), agora_fn=Relogio()), 3)
        self.assertIn('já existe', erro.getvalue())

    def test_main_reports_an_unreadable_input_with_status_3(self):
        erro = io.StringIO()
        with contextlib.redirect_stderr(erro):
            codigo = captura.main(['--estavel', os.path.join(self.raiz, 'nao.json'), '--saida', self.saida],
                                  obter=Rede(), agora_fn=Relogio())
        self.assertEqual(codigo, 3)
        self.assertIn('erro de captura', erro.getvalue())


if __name__ == '__main__':
    unittest.main()
