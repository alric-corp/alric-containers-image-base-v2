"""#215 (reservation 7401784986): a GHSA finding is joined to the finding of the CVE its own advisory names.

No test reaches the network (the fake ``obter`` of ``test_captura`` and the audit hook of this package). Covered: the
reading of an advisory record, the join and every case where it must not happen (the classification is preserved),
the capture of the advisory files (one commit, located by the CVEs of the same key, never the REST API) and the
detector's loader of them.
"""
import datetime
import hashlib
import json
import os
import tempfile
import unittest
import urllib.error
import urllib.request

from tools.wolfi_monitor import alias_ghsa as ag, captura, detecta_diaria as dd, fetch, severidade as sv
from tools.wolfi_monitor.tests.test_captura import (ADB_COMMIT, ATOM, CHAVE, GHSA_DOTNET, CapturaBase, Rede, adb,
                                                    registro_ghsa)
from tools.wolfi_monitor.tests.test_detecta_diaria import (AGORA, FEED, JAVA_SBOM, Tabela, oficial, plataforma, trivy,
                                                           vuln)

GHSA, CVE = 'GHSA-357v-hpjh-7cmw', 'CVE-2026-124024'          # a real pair of the run 47261307224/a1 (glibc)
FONTE = {'url': adb(GHSA, 'unreviewed'), 'sha256': '0' * 64, 'obtido_em': '2026-11-19T15:00:00Z', 'commit': ADB_COMMIT}


def item(identificador, **troca):
    base = {'membro': 'go1-26-dev', 'arquitetura': 'x86_64', 'id': identificador, 'severidade': None,
            'pacote': 'glibc-2.44-locale-posix', 'instalada': '2.44-r24', 'corrigida': '2.44-r30',
            'classe_trivy': 'os-pkgs', 'severidade_politica': 'MEDIUM' if identificador.startswith('CVE') else
            sv.INDETERMINADA, 'acao': dd.NENHUMA if identificador.startswith('CVE') else dd.INDETERMINADO}
    return {**base, **troca}


def resolvido(cve=CVE, ghsa=GHSA):
    return ag.ler(ghsa, json.loads(registro_ghsa(ghsa, [cve])), FONTE)


class ReadTest(unittest.TestCase):
    def test_exactly_one_cve_in_aliases_resolves(self):
        r = resolvido()
        self.assertEqual((r['estado'], r['cve'], r['cves'], r['motivo'], r['fonte']), (ag.RESOLVIDO, CVE, [CVE], None, FONTE))
        # the same CVE twice, and ids that are not CVEs, do not make it two
        doc = json.loads(registro_ghsa(GHSA, [CVE, CVE, 'PYSEC-2026-1', 'GO-2026-1']))
        self.assertEqual(ag.ler(GHSA, doc, FONTE)['cve'], CVE)

    def test_no_cve_is_absent_and_two_are_conflicting(self):
        # GHSA-g4vj-cjjj-v7hg (NuGet, github-reviewed/2026/04 at ADB_COMMIT) names no CVE: aliases []
        self.assertEqual(ag.ler('GHSA-g4vj-cjjj-v7hg', json.loads(registro_ghsa('GHSA-g4vj-cjjj-v7hg', [])), FONTE)['estado'],
                         ag.SEM_CVE)
        doc = {k: v for k, v in json.loads(registro_ghsa(GHSA, [])).items() if k != 'aliases'}
        self.assertEqual(ag.ler(GHSA, doc, FONTE)['estado'], ag.SEM_CVE)
        r = ag.ler(GHSA, json.loads(registro_ghsa(GHSA, ['CVE-2026-1001', 'CVE-2026-1000'])), FONTE)
        self.assertEqual((r['estado'], r['cve'], r['cves']), (ag.CONFLITANTE, None, ['CVE-2026-1000', 'CVE-2026-1001']))

    def test_withdrawn_wrong_id_or_malformed_is_not_read(self):
        retirado = json.loads(registro_ghsa(GHSA, [CVE], withdrawn='2026-11-20T00:00:00Z'))
        self.assertEqual(ag.ler(GHSA, retirado, FONTE)['estado'], ag.RETIRADO)
        for doc in (json.loads(registro_ghsa('GHSA-xxxx-xxxx-xxxx', [CVE])), [], None, 'x',
                    json.loads(registro_ghsa(GHSA, CVE))):
            with self.subTest(doc=doc):
                r = ag.ler(GHSA, doc, FONTE)
                self.assertEqual((r['estado'], r['cve']), (ag.INVALIDO, None))

    def test_the_atom_head_and_the_months_that_locate_a_file(self):
        self.assertEqual(ag.commit_do_atom(ATOM), ADB_COMMIT)
        for corpo in (None, b'', b'<id>tag:github.com,2008:Grit::Commit/abc</id>', ATOM.replace(b'Grit', b'Grot')):
            self.assertIsNone(ag.commit_do_atom(corpo))
        self.assertEqual(ag.meses_de_publicacao({'cveMetadata': {'datePublished': '2026-11-17T23:17:46Z'}}),
                         ['2026-11', '2026-12'])
        self.assertEqual(ag.meses_de_publicacao({'cveMetadata': {'datePublished': '2026-12-31T23:59:00Z'}}),
                         ['2026-12', '2027-01'])
        for registro in (None, {}, {'cveMetadata': {}}, {'cveMetadata': {'datePublished': '2026-13-01'}}, []):
            self.assertEqual(ag.meses_de_publicacao(registro), [])

    def test_an_unreadable_cve_record_locates_nothing_and_never_raises(self):
        # review 7416539337, P2-2: the severity judge reads these as SEM_REGISTRO; the locator must not stop the capture
        for registro in ({'cveMetadata': []}, {'cveMetadata': 'x'}, {'cveMetadata': 1}, {'cveMetadata': None},
                         {'cveMetadata': {'datePublished': 202611}}, {'cveMetadata': {'datePublished': ['2026-11-01']}},
                         {'cveMetadata': {'datePublished': None}}, 'x', 1):
            with self.subTest(registro=registro):
                self.assertEqual(ag.meses_de_publicacao(registro), [])

    def test_the_advisory_database_is_read_only_from_the_url_asked(self):
        # review 7416539337, P2-1: a redirect of the feed or of a file, even to an admitted host, is refused
        manipulador = captura._Redirecionamentos()
        for pedido, destino in ((ag.URL_CABECA, ag.URL_CABECA), (ag.URL_CABECA, 'https://raw.githubusercontent.com/x'),
                                (adb(GHSA, 'unreviewed'), adb(GHSA, 'github-reviewed')),
                                (adb(GHSA), 'https://raw.githubusercontent.com/nodejs/Release/main/schedule.json')):
            with self.subTest(pedido=pedido, destino=destino):
                with self.assertRaises(fetch.HostNotAllowed):
                    manipulador.redirect_request(urllib.request.Request(pedido), None, 302, 'Found', {}, destino)
        self.assertTrue(ag.origem_fixa('https://raw.githubusercontent.com/github/advisory-database/x'))
        for url in ('https://raw.githubusercontent.com/nodejs/Release/main/schedule.json', 'https://go.dev/dl/', None,
                    ag.URL_CABECA + '?x=1'):
            self.assertFalse(ag.origem_fixa(url))
        novo = manipulador.redirect_request(urllib.request.Request('https://go.dev/dl/?mode=json'), None, 302, 'Found',
                                            {}, 'https://go.dev/dl/other')
        self.assertEqual(novo.full_url, 'https://go.dev/dl/other')       # the vendor sources keep their rule

    def test_only_the_exact_file_url_of_the_id_names_a_commit(self):
        self.assertEqual(ag.commit_da_url(adb(GHSA, 'unreviewed'), GHSA), ADB_COMMIT)
        self.assertEqual(ag.commit_da_url(adb(GHSA, 'github-reviewed', '2026-01'), GHSA), ADB_COMMIT)
        for url in (adb('GHSA-vmv3-wvjp-wqpj'), adb(GHSA).replace('https://', 'http://'), adb(GHSA) + '?x=1',
                    adb(GHSA).replace('raw.githubusercontent.com', 'example.com'), adb(GHSA, 'outra'),
                    adb(GHSA).replace('github/advisory-database', 'github/outro-repositorio'), adb(GHSA, mes='2026-13'), adb(GHSA, commit='main'),
                    adb(GHSA).replace(f'{GHSA}.json', f'{GHSA}.json/../x.json'), None):
            with self.subTest(url):
                self.assertIsNone(ag.commit_da_url(url, GHSA))


class JoinTest(unittest.TestCase):
    def test_a_resolved_ghsa_with_its_cve_at_the_same_key_leaves_the_findings(self):
        outro, cve, ghsa = item('CVE-2026-100290', corrigida='2.44-r25'), item(CVE), item(GHSA)
        mantidos, unidos = ag.unir([outro, ghsa, cve], {GHSA: resolvido()})
        self.assertEqual(mantidos, [outro, cve])
        self.assertIs(mantidos[1], cve)                                  # the CVE's finding is untouched
        self.assertEqual(unidos, [{'id': GHSA, 'cve': CVE, 'membro': 'go1-26-dev', 'arquitetura': 'x86_64',
                                   'pacote': 'glibc-2.44-locale-posix', 'instalada': '2.44-r24',
                                   'corrigida': '2.44-r30', 'classe_trivy': 'os-pkgs', 'acao_do_ghsa': dd.INDETERMINADO,
                                   'acao_da_cve': dd.NENHUMA, 'severidade_politica_da_cve': 'MEDIUM', 'fonte': FONTE}])

    def test_any_other_key_keeps_the_ghsa_as_it_was(self):
        for campo, valor in (('membro', 'go1-26'), ('arquitetura', 'aarch64'), ('pacote', 'glibc'),
                             ('instalada', '2.44-r23'), ('corrigida', '2.44-r31'), ('classe_trivy', 'lang-pkgs')):
            with self.subTest(campo):
                ghsa = item(GHSA)
                mantidos, unidos = ag.unir([item(CVE, **{campo: valor}), ghsa], {GHSA: resolvido()})
                self.assertEqual(unidos, [])
                guardado = mantidos[1]
                self.assertEqual({k: v for k, v in guardado.items() if k != 'alias_cve'}, ghsa)
                self.assertEqual((guardado['alias_cve']['estado'], guardado['alias_cve']['cve']), (ag.SEM_GEMEO, CVE))

    def test_absent_conflicting_or_unread_aliases_preserve_the_classification(self):
        respostas = {
            ag.SEM_CVE: ag.ler(GHSA, json.loads(registro_ghsa(GHSA, [])), FONTE),
            ag.CONFLITANTE: ag.ler(GHSA, json.loads(registro_ghsa(GHSA, [CVE, 'CVE-2026-1001'])), FONTE),
            ag.RETIRADO: ag.ler(GHSA, json.loads(registro_ghsa(GHSA, [CVE], withdrawn='2026-11-20')), FONTE),
            ag.INVALIDO: ag.ler(GHSA, {'id': 'x'}, FONTE),
            ag.NAO_LOCALIZADO: ag.sem_registro(GHSA, ag.NAO_LOCALIZADO, 'x'),
            ag.FALHA_DE_CAPTURA: ag.sem_registro(GHSA, ag.FALHA_DE_CAPTURA, 'x')}
        for estado, resposta in respostas.items():
            with self.subTest(estado):
                ghsa = item(GHSA)
                # the conflicting record names the CVE that is a finding of the same key, and still nothing is joined
                mantidos, unidos = ag.unir([item(CVE), item('CVE-2026-1001'), ghsa], {GHSA: resposta})
                self.assertEqual((unidos, len(mantidos)), ([], 3))
                self.assertEqual({k: v for k, v in mantidos[2].items() if k != 'alias_cve'}, ghsa)
                self.assertEqual(mantidos[2]['alias_cve']['estado'], estado)
        for aliases in (None, {}, {'GHSA-outro-xxxx-xxxx': resolvido(ghsa='GHSA-outro-xxxx-xxxx')}):
            mantidos, unidos = ag.unir([item(CVE), item(GHSA)], aliases)
            self.assertEqual((unidos, mantidos[1]['alias_cve']['estado']), ([], ag.NAO_CAPTURADO))

    def test_two_findings_of_the_named_cve_at_the_key_are_not_guessed_between(self):
        mantidos, unidos = ag.unir([item(CVE), item(CVE), item(GHSA)], {GHSA: resolvido()})
        self.assertEqual((unidos, mantidos[2]['alias_cve']['estado']), ([], ag.GEMEOS_REPETIDOS))

    def test_a_ghsa_is_never_the_twin_and_other_ids_are_untouched(self):
        outro_ghsa = 'GHSA-aaaa-bbbb-cccc'
        go = item('GO-2026-6888')
        mantidos, unidos = ag.unir([item(outro_ghsa), item(GHSA), go],
                                   {GHSA: ag.ler(GHSA, json.loads(registro_ghsa(GHSA, [outro_ghsa])), FONTE)})
        self.assertEqual(unidos, [])
        self.assertIs(mantidos[2], go)
        self.assertNotIn('alias_cve', go)


def com_ghsa(*vulns, aliases=None, severidades=None):
    """A java21 unit with glibc findings, evaluated with ``aliases`` (the monitor reads its runtime recipe)."""
    p = plataforma(None, 'java21', sbom=JAVA_SBOM, trivy=trivy(*vulns))
    linha_lida = dd.linha_do_fornecedor('java', '21', FEED['fornecedores']['java'], AGORA)
    monitor = {'generated_at': '2026-11-19T10:39:10Z', 'mapping': {'rows': [
        {'name': 'openjdk-21-jre', 'version': '21.0.13.1-r0', 'architecture': 'x86_64', 'origin': 'openjdk-21',
         'recipe_state': 'subpackage'}]}}
    return dd.avaliar_unidade('java21', 'r1-a1', (p,), Tabela({}, ('ANUNCIADA_INSTALAVEL', None)), FEED['secdb'],
                              linha_lida, monitor, None, AGORA, severidades or {CVE: oficial('MEDIUM')}, None, aliases)


GLIBC = 'pkg:apk/wolfi/glibc@2.44-r16?arch=x86_64'


class DetectorTest(unittest.TestCase):
    def test_the_unit_is_clean_once_the_duplicate_leaves(self):
        par = (vuln(CVE, 'glibc', '2.44-r16', '2.44-r30', GLIBC, 'MEDIUM'),
               vuln(GHSA, 'glibc', '2.44-r16', '2.44-r30', GLIBC, 'MEDIUM'))
        antes = com_ghsa(*par)
        self.assertEqual((antes['acao'], antes['acoes']), (dd.INDETERMINADO, {dd.INDETERMINADO: 1, dd.NENHUMA: 1}))
        self.assertEqual(antes['unidos_por_alias'], [])
        self.assertEqual(next(a for a in antes['achados'] if a['id'] == GHSA)['alias_cve']['estado'], ag.NAO_CAPTURADO)
        depois = com_ghsa(*par, aliases={GHSA: resolvido()})
        self.assertEqual((depois['acao'], depois['acoes']), (dd.NENHUMA, {dd.NENHUMA: 1}))
        self.assertEqual([a['id'] for a in depois['achados']], [CVE])
        self.assertEqual(depois['achados'][0], antes['achados'][0])        # the CVE's finding is the same
        self.assertEqual([(u['id'], u['cve'], u['acao_do_ghsa'], u['acao_da_cve']) for u in depois['unidos_por_alias']],
                         [(GHSA, CVE, dd.INDETERMINADO, dd.NENHUMA)])
        self.assertEqual(depois['contagem_por_severidade_oficial'], {'MEDIUM': 1})
        self.assertEqual(depois['contagem_por_severidade'], antes['contagem_por_severidade'])   # the feed's, as read

    def test_the_official_severity_of_the_cve_decides_once_it_is_known(self):
        # the feed rates the GHSA HIGH: undetermined, it asked for a new release; the CVE Record says MEDIUM (D21-R1)
        par = (vuln(CVE, 'glibc', '2.44-r16', '2.44-r30', GLIBC, 'MEDIUM'),
               vuln(GHSA, 'glibc', '2.44-r16', '2.44-r30', GLIBC, 'HIGH'))
        self.assertEqual(com_ghsa(*par)['acao'], dd.RELEASE_NOVA)
        self.assertEqual(com_ghsa(*par, aliases={GHSA: resolvido()})['acao'], dd.NENHUMA)
        # and an official HIGH keeps the new release, now from the CVE
        depois = com_ghsa(*par, aliases={GHSA: resolvido()}, severidades={CVE: oficial('HIGH')})
        self.assertEqual((depois['acao'], [a['id'] for a in depois['achados']]), (dd.RELEASE_NOVA, [CVE]))

    def test_a_ghsa_kept_still_decides_the_unit(self):
        par = (vuln(CVE, 'glibc', '2.44-r16', '2.44-r25', GLIBC, 'MEDIUM'),
               vuln(GHSA, 'glibc', '2.44-r16', '2.44-r30', GLIBC, 'MEDIUM'))    # another fixed version: not the same fix
        u = com_ghsa(*par, aliases={GHSA: resolvido()})
        self.assertEqual((u['acao'], u['unidos_por_alias']), (dd.INDETERMINADO, []))
        self.assertEqual(next(a for a in u['achados'] if a['id'] == GHSA)['alias_cve']['estado'], ag.SEM_GEMEO)

    def test_triggers_come_only_from_the_findings_left(self):
        u = com_ghsa(vuln(CVE, 'glibc', '2.44-r16', '2.44-r30', GLIBC, 'MEDIUM'), aliases={GHSA: resolvido()})
        self.assertEqual(u['gatilhos_seletor'], [])
        self.assertEqual(dd.FORMATO_DADOS, 4)


class LoaderTest(unittest.TestCase):
    """``detecta_diaria._aliases``: the advisory files of the manifest, checked like the CVE Records."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.agora = datetime.datetime(2026, 11, 19, 16, 0, tzinfo=datetime.timezone.utc)

    def arquivo(self, nome, dados):
        with open(os.path.join(self.tmp.name, nome), 'wb') as handle:
            handle.write(dados)
        return {'arquivo': nome, 'sha256': hashlib.sha256(dados).hexdigest(), 'obtido_em': '2026-11-19T15:00:00Z'}

    def manifesto(self):
        corpo = registro_ghsa(GHSA, [CVE])
        return {'advisory_database': {**self.arquivo('atom', ATOM), 'url': ag.URL_CABECA, 'commit': ADB_COMMIT},
                'registros_ghsa': {GHSA: {**self.arquivo('g.json', corpo), 'url': adb(GHSA, 'unreviewed'),
                                          'commit': ADB_COMMIT},
                                   'GHSA-aaaa-bbbb-cccc': {'falha': 'nao_localizado', 'url': ag.URL_CABECA,
                                                           'obtido_em': '2026-11-19T15:00:00Z'},
                                   'GHSA-dddd-eeee-ffff': {'falha': 'timeout', 'url': ag.URL_CABECA,
                                                           'obtido_em': '2026-11-19T15:00:00Z'}}}

    def carregar(self, m):
        fontes = {}
        return dd._aliases(self.tmp.name, m, self.agora, fontes), fontes

    def test_the_records_are_read_with_their_capture(self):
        aliases, fontes = self.carregar(self.manifesto())
        self.assertEqual({g: a['estado'] for g, a in aliases.items()},
                         {GHSA: ag.RESOLVIDO, 'GHSA-aaaa-bbbb-cccc': ag.NAO_LOCALIZADO,
                          'GHSA-dddd-eeee-ffff': ag.FALHA_DE_CAPTURA})
        self.assertEqual(aliases[GHSA]['fonte'], {'url': adb(GHSA, 'unreviewed'), 'commit': ADB_COMMIT,
                                                  'sha256': hashlib.sha256(registro_ghsa(GHSA, [CVE])).hexdigest(),
                                                  'obtido_em': '2026-11-19T15:00:00Z'})
        self.assertEqual(fontes['registros_ghsa'], {'declarados': 3, 'falhas_de_captura': 1, 'commit': ADB_COMMIT,
                                                    'resolvidos': 1})

    def test_the_commit_pins_only_when_read_from_the_contracted_feed(self):
        # review 7416539337, P2-1: same bytes, hash and instant, another URL the capture admits: nothing is joined
        for url in ('https://raw.githubusercontent.com/nodejs/Release/main/schedule.json', ag.URL_CABECA + '?page=2',
                    'https://github.com/github/advisory-database/commits/other.atom', None):
            with self.subTest(url=url):
                m = self.manifesto()
                m['advisory_database']['url'] = url
                aliases, fontes = self.carregar(m)
                self.assertEqual((aliases[GHSA]['estado'], aliases[GHSA]['cve'], fontes['registros_ghsa']['commit']),
                                 (ag.INVALIDO, None, None))
                self.assertIn('não é o feed Atom contratado', aliases[GHSA]['motivo'])

    def test_a_manifest_before_the_join_joins_nothing(self):
        self.assertEqual(self.carregar({}), ({}, {}))

    def test_bytes_head_window_and_ids_are_checked(self):
        casos = {}
        m = self.manifesto()
        m['registros_ghsa'][GHSA]['sha256'] = '1' * 64
        casos['SHA-256 diverge'] = m
        m = self.manifesto()
        m['advisory_database']['commit'] = 'b' * 40
        casos['não nomeia o commit declarado'] = m
        m = self.manifesto()
        m['registros_ghsa'][GHSA]['obtido_em'] = '2026-11-18T15:00:00Z'
        casos['fora da janela'] = m
        m = self.manifesto()
        m['registros_ghsa']['CVE-2026-1001'] = m['registros_ghsa'].pop(GHSA)
        casos['não é um id GHSA'] = m
        m = self.manifesto()
        m['registros_ghsa'] = []
        casos['esperado {GHSA: entrada}'] = m
        for mensagem, m in casos.items():
            with self.subTest(mensagem):
                with self.assertRaisesRegex(dd.EntradaInvalida, mensagem):
                    self.carregar(m)

    def test_a_record_at_another_commit_or_url_is_invalid_and_kept(self):
        trocas = {'url de outro commit': ('url', adb(GHSA, 'unreviewed', commit='c' * 40)),
                  'url de outro aviso': ('url', adb('GHSA-aaaa-bbbb-cccc', 'unreviewed')),
                  'commit declarado diferente': ('commit', 'c' * 40)}
        for rotulo, (campo, valor) in trocas.items():
            with self.subTest(rotulo):
                m = self.manifesto()
                m['registros_ghsa'][GHSA][campo] = valor
                self.assertEqual(self.carregar(m)[0][GHSA]['estado'], ag.INVALIDO)
        m = self.manifesto()                          # the head was not read: no file is read at a commit
        m['advisory_database'] = {'falha': 'timeout', 'url': ag.URL_CABECA, 'obtido_em': '2026-11-19T15:00:00Z'}
        aliases, fontes = self.carregar(m)
        self.assertEqual((aliases[GHSA]['estado'], fontes['registros_ghsa']['commit']), (ag.INVALIDO, None))


class CaptureTest(CapturaBase):
    """``captura._registros_ghsa``: one commit, located by the CVEs of the same key, GET only, never the REST API."""

    def test_each_file_is_read_at_the_head_commit_and_the_detector_joins(self):
        codigo, rede = self.capturar()
        self.assertEqual(codigo, 0)
        m, resumo = self.manifesto(), self.registros()['resumo']
        self.assertEqual(m['advisory_database']['commit'], ADB_COMMIT)
        self.assertEqual(sorted(m['registros_ghsa']), sorted([*GHSA_DOTNET, 'GHSA-g4vj-cjjj-v7hg']))
        for ghsa in GHSA_DOTNET:
            entrada = m['registros_ghsa'][ghsa]
            self.assertEqual((entrada['url'], entrada['commit']), (adb(ghsa), ADB_COMMIT))
            with open(os.path.join(self.saida, entrada['arquivo']), 'rb') as handle:
                self.assertEqual(hashlib.sha256(handle.read()).hexdigest(), entrada['sha256'])
        # the NuGet GHSA of dotnet10-dev has no CVE of the same key: nothing locates it, nothing is asked for it
        self.assertEqual((m['registros_ghsa']['GHSA-g4vj-cjjj-v7hg']['falha'],
                          m['registros_ghsa']['GHSA-g4vj-cjjj-v7hg']['tentativas']), ('nao_localizado', []))
        self.assertEqual((resumo['ghsa_pedidos'], resumo['falhas_de_ghsa'], resumo['ghsa_nao_localizados']),
                         (3, [], ['GHSA-g4vj-cjjj-v7hg']))
        self.assertFalse([u for u in rede.pedidos if 'api.github.com' in u or 'g4vj' in u])
        self.assertEqual(rede.pedidos.count(ag.URL_CABECA), 1)
        catalogo = {'dotnet10': ('dotnet10', 'dotnet10-dev'), 'go1-25': ('go1-25', 'go1-25-dev')}
        entradas = dd.carregar(os.path.join(self.saida, 'manifesto.json'),
                               datetime.datetime(2026, 11, 19, 15, 30, tzinfo=datetime.timezone.utc), catalogo,
                               CHAVE)
        self.assertEqual({g: (a['estado'], a['cve']) for g, a in entradas['aliases'].items()},
                         {'GHSA-vmv3-wvjp-wqpj': (ag.RESOLVIDO, 'CVE-2026-118747'),
                          'GHSA-x33c-w48q-qrgc': (ag.RESOLVIDO, 'CVE-2026-114149'),
                          'GHSA-g4vj-cjjj-v7hg': (ag.NAO_LOCALIZADO, None)})

    def test_the_locators_are_only_the_cves_of_the_same_key(self):
        self.capturar()
        m = self.manifesto()
        for ghsa in GHSA_DOTNET:
            registro = next(r for r in self.registros()['registros'] if r['url'] == adb(ghsa))
            self.assertEqual(registro['meta']['localizadores'], ['CVE-2026-114149', 'CVE-2026-118747'])
        self.assertEqual(m['registros_ghsa']['GHSA-g4vj-cjjj-v7hg']['localizadores'], [])

    def test_every_404_is_not_located_and_not_a_failure(self):
        rede = Rede()
        for ghsa in GHSA_DOTNET:
            del rede.corpos[adb(ghsa)]
        codigo, _ = self.capturar(rede)
        self.assertEqual(codigo, 0)
        entrada = self.manifesto()['registros_ghsa']['GHSA-vmv3-wvjp-wqpj']
        # 2026-11-10: the month of publication and the one after, unreviewed first
        self.assertEqual((entrada['falha'], entrada['tentativas']),
                         ('nao_localizado', [adb('GHSA-vmv3-wvjp-wqpj', p, mes) for mes in ('2026-11', '2026-12')
                                             for p in ag.PASTAS]))

    def test_a_failed_request_is_a_failed_capture_and_the_others_are_still_read(self):
        alvo = adb('GHSA-vmv3-wvjp-wqpj')
        codigo, _ = self.capturar(Rede(falhas={alvo: urllib.error.URLError(TimeoutError('t'))}))
        self.assertEqual(codigo, captura.COM_FALHAS)
        m = self.manifesto()
        self.assertEqual(m['registros_ghsa']['GHSA-vmv3-wvjp-wqpj']['falha'], 'timeout')
        self.assertEqual(self.registros()['resumo']['falhas_de_ghsa'], ['GHSA-vmv3-wvjp-wqpj'])
        self.assertNotIn('falha', m['registros_ghsa']['GHSA-x33c-w48q-qrgc'])

    def test_an_unreadable_locator_record_keeps_the_capture_going(self):
        # review 7416539337, P2-2: before, AttributeError left capturar without a manifest
        invalido = json.dumps({'dataType': 'CVE_RECORD', 'cveMetadata': 'x'}).encode()     # truthy, not an object
        rede = Rede(extra={captura.URL_CVE.format(id=c): invalido for c in ('CVE-2026-114149', 'CVE-2026-118747')})
        codigo, rede = self.capturar(rede)
        self.assertEqual(codigo, 0)
        m = self.manifesto()
        for ghsa in GHSA_DOTNET:
            self.assertEqual((m['registros_ghsa'][ghsa]['falha'], m['registros_ghsa'][ghsa]['tentativas']),
                             ('nao_localizado', []))
        self.assertFalse([u for u in rede.pedidos if u.startswith('https://raw.githubusercontent.com/github/')])

    def test_a_refused_redirect_is_a_failed_capture_of_that_advisory_only(self):
        alvo = adb('GHSA-vmv3-wvjp-wqpj')
        codigo, _ = self.capturar(Rede(falhas={alvo: fetch.HostNotAllowed('redirecionamento recusado')}))
        self.assertEqual(codigo, captura.COM_FALHAS)
        m = self.manifesto()
        self.assertEqual(m['registros_ghsa']['GHSA-vmv3-wvjp-wqpj']['falha'], 'host_not_allowed')
        self.assertNotIn('falha', m['registros_ghsa']['GHSA-x33c-w48q-qrgc'])

    def test_without_the_head_commit_no_file_is_read(self):
        for rotulo, rede in (('feed falhou', Rede(falhas={ag.URL_CABECA: urllib.error.HTTPError(ag.URL_CABECA, 503, 'x', {}, None)})),
                             ('feed sem commit', Rede(extra={ag.URL_CABECA: b'<feed></feed>'}))):
            with self.subTest(rotulo):
                self.setUp()
                codigo, rede = self.capturar(rede)
                self.assertEqual(codigo, captura.COM_FALHAS)
                m = self.manifesto()
                self.assertIn(m['advisory_database']['falha'], ('http_5xx', 'sem_commit'))
                self.assertEqual({e['falha'] for e in m['registros_ghsa'].values()}, {'advisory_database_head'})
                self.assertFalse([u for u in rede.pedidos if u.startswith('https://raw.githubusercontent.com/github/')])


if __name__ == '__main__':
    unittest.main()
