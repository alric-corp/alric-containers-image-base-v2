"""#215, defect 7032861798: a CVE of the origin reaches the subpackages that the SBOM lists.

The real data is the one of the defect: the stable SBOMs of java21, java21-dev, java25 and java25-dev, Trivy 0.76.2 over
them (database of 2026-11-20T01:04Z), the signed APKINDEX of both architectures and the Wolfi secdb read on 2026-11-20
(``fixtures/subpacotes-java-amostra.json`` and ``APKINDEX-subpacotes-*.tar.gz``, whose provenance is in PROVENIENCIA.md).
With them, the runtime members showed no finding while the secdb of the origin held nine (java21) and ten (java25) CVEs
above the installed version. The synthetic cases pin each edge and each refusal; nothing reaches the network.
"""
import copy
import datetime
import hashlib
import json
import unittest

from tools.wolfi_monitor import apkindex, sbom_dono, severidade as sv, subpacotes
from tools.wolfi_monitor import detecta_diaria as dd
from tools.wolfi_monitor.tests import fixture, read_fixture
from tools.wolfi_monitor.tests.test_detecta_diaria import (CHAVE_FIXADA_TESTE, FEED, JAVA_MONITOR, OFICIAIS,
                                                           TodasAltas, carregar_teste)

REAL = json.loads(read_fixture('subpacotes-java-amostra.json'))
CHAVE = read_fixture('chave-teste-sub.rsa.pub').decode('ascii')
ARQUITETURAS = dd.ARQUITETURAS
AGORA = dd.dado_seletor.instante('2026-11-20T08:00:00Z')
OBTIDO = dd.dado_seletor.instante('2026-11-20T06:21:21Z')
CVES = {'java21': tuple(f'CVE-2026-{n}' for n in range(114938, 114947)),
        'java25': tuple(f'CVE-2026-{n}' for n in range(114938, 114948))}
CORRIGIDA = {'java21': '21.0.13.1-r0', 'java25': '25.0.5.1-r0'}
COMPARADOR = dd.comparador_apk()


def indices():
    saida = {}
    for arq in ARQUITETURAS:
        bruto = read_fixture(f'APKINDEX-subpacotes-{arq}.tar.gz')
        lido = apkindex.read(bruto)
        assert apkindex.verify(bruto, lido, CHAVE)['verified']        # the loader's own check, on the same bytes
        saida[arq] = lido['apkindex']
    return saida


TEXTOS = indices()
INDICE = {arq: subpacotes.indice_do_texto(TEXTOS[arq], arq) for arq in ARQUITETURAS}


def avaliar_real(chave, arq, **trocas):
    sbom = sbom_dono.IndiceSbom(REAL['sbom'][f'{chave}-{arq}'])
    feed = dd.achados(REAL['trivy'][f'{chave}-{arq}'], '0.76.2')
    args = dict(apks=sbom.apks(), indice=INDICE[arq], secdb=REAL['secdb'], comparar=COMPARADOR[0],
                valida=COMPARADOR[1], arquitetura=arq, ja_reportados={(a['id'], a['pacote']) for a in feed})
    args.update(trocas)
    return subpacotes.avaliar(**args)


def cves(avaliacao):
    return sorted({a['id'] for a in avaliacao.achados if a['id'].startswith('CVE-')})


class RealDefectTest(unittest.TestCase):
    """The nine and ten CVEs the detector did not read, in both architectures."""

    def test_the_runtime_members_show_the_cves_of_their_origin(self):
        for unidade in ('java21', 'java25'):
            for arq in ARQUITETURAS:
                with self.subTest(unidade=unidade, arquitetura=arq):
                    avaliacao = avaliar_real(unidade, arq)
                    self.assertEqual(avaliacao.estado, subpacotes.AVALIADO)
                    self.assertEqual(cves(avaliacao), list(CVES[unidade]))
                    self.assertEqual({(a['pacote'], a['corrigida'], a['via'], a['origem'], a['ambigua'])
                                      for a in avaliacao.achados},
                                     {(f'openjdk-{unidade[4:]}-jre', CORRIGIDA[unidade], subpacotes.VIA,
                                       f'openjdk-{unidade[4:]}', False)})
                    self.assertEqual({a['instalada'] for a in avaliacao.achados},
                                     {'21.0.13.0.3-r0' if unidade == 'java21' else '25.0.5.0.3-r0'})

    def test_the_feed_of_those_members_was_empty_and_the_dev_members_already_had_the_cves(self):
        for unidade in ('java21', 'java25'):
            for arq in ARQUITETURAS:
                self.assertEqual(dd.achados(REAL['trivy'][f'{unidade}-{arq}'], '0.76.2'), [])
                dev = avaliar_real(f'{unidade}-dev', arq)
                feed = dd.achados(REAL['trivy'][f'{unidade}-dev-{arq}'], '0.76.2')
                self.assertEqual({a['id'] for a in feed if a['id'].startswith('CVE-')}, set(CVES[unidade]))
                self.assertEqual([a for a in dev.achados if a['pacote'].startswith('openjdk')], [])

    def test_other_origins_of_the_images_are_clean_on_that_day(self):
        for unidade in ('java21', 'java25'):
            avaliacao = avaliar_real(unidade, 'x86_64')
            self.assertEqual({a['origem'] for a in avaliacao.achados}, {f'openjdk-{unidade[4:]}'})

    def test_the_origin_comes_from_the_apkindex_even_when_the_sbom_does_not_say_it(self):
        # the SBOMs of the builds of 2026-11-19 omit origin= from the purl of most subpackages; this one declares it,
        # so the qualifier is removed from the real document to show that the index alone gives the origin
        documento = json.loads(json.dumps(REAL['sbom']['java21-x86_64']).replace('&origin=openjdk-21', ''))
        sbom = sbom_dono.IndiceSbom(documento)
        jre = next(a for a in sbom.apks() if a.nome == 'openjdk-21-jre')
        self.assertTrue(all(a.origem is None for a in sbom.apks() if a.nome == 'openjdk-21-jre'))
        self.assertEqual(subpacotes.origem_do_apk(jre, INDICE['x86_64']),
                         subpacotes.Origem('openjdk-21', subpacotes.ORIGEM_APKINDEX_EXATO))
        avaliacao = avaliar_real('java21', 'x86_64', apks=sbom.apks())
        self.assertEqual(cves(avaliacao), list(CVES['java21']))
        self.assertIn({'pacote': 'openjdk-21-jre', 'versao': '21.0.13.0.3-r0', 'origem': 'openjdk-21',
                       'fonte': 'apkindex'}, avaliacao.mapa)
        self.assertEqual(avaliacao.origens[('openjdk-21-jre', '21.0.13.0.3-r0')], 'openjdk-21')
        # the SBOM index now carries it, so the runtime origin of the unit is found; the original is not changed
        com = sbom.com_origens(avaliacao.origens)
        self.assertEqual({a.origem for a in com.apks() if a.nome == 'openjdk-21-jre'}, {'openjdk-21'})
        self.assertEqual({a.origem for a in sbom.apks() if a.nome == 'openjdk-21-jre'}, {None})

    def test_the_sbom_lists_each_apk_twice_one_with_the_origin_and_one_without(self):
        sbom = sbom_dono.IndiceSbom(REAL['sbom']['java21-x86_64'])
        declaradas = {a.origem for a in sbom.apks() if a.nome == 'openjdk-21-jre'}
        self.assertEqual(declaradas, {None, 'openjdk-21'})
        self.assertEqual(len([a for a in sbom.apks() if a.nome == 'openjdk-21-jre']), 2)
        self.assertEqual(len(avaliar_real('java21', 'x86_64').mapa), len({(m['pacote'], m['versao'])
                                                                            for m in avaliar_real('java21', 'x86_64').mapa}))
        # the real answer is the index's, and it agrees with the declared one
        self.assertEqual(avaliar_real('java21', 'x86_64').origens[('openjdk-21-jre', '21.0.13.0.3-r0')], 'openjdk-21')

    def test_two_declared_origins_for_one_apk_are_a_conflict(self):
        sbom = copy.deepcopy(REAL['sbom']['java21-x86_64'])
        for pacote in sbom['packages']:
            for ref in pacote['externalRefs']:
                ref['referenceLocator'] = ref['referenceLocator'].replace(
                    'openjdk-21-jre@21.0.13.0.3-r0?arch=x86_64&origin=openjdk-21',
                    'openjdk-21-jre@21.0.13.0.3-r0?arch=x86_64&origin=openjdk-25')
        avaliacao = avaliar_real('java21', 'x86_64', apks=sbom_dono.IndiceSbom(sbom).apks())
        self.assertEqual(avaliacao.estado, subpacotes.INDETERMINADO)
        self.assertIn('o SBOM declara a origem openjdk-25 e o APKINDEX openjdk-21', ' '.join(avaliacao.problemas))

    def test_two_different_declared_origins_of_the_same_apk_are_refused(self):
        sbom = json.loads(json.dumps(REAL['sbom']['java21-x86_64']).replace(
            'openjdk-21-jre@21.0.13.0.3-r0?arch=x86_64&distro=wolfi',
            'openjdk-21-jre@21.0.13.0.3-r0?arch=x86_64&origin=openjdk-17'))
        avaliacao = avaliar_real('java21', 'x86_64', apks=sbom_dono.IndiceSbom(sbom).apks())
        self.assertEqual(avaliacao.estado, subpacotes.INDETERMINADO)
        self.assertIn('o SBOM declara origens diferentes: openjdk-17, openjdk-21', ' '.join(avaliacao.problemas))
        self.assertEqual([a for a in avaliacao.achados if a['pacote'] == 'openjdk-21-jre'], [])

    def test_a_percent_encoded_name_is_looked_up_in_the_index_by_its_decoded_name(self):
        # the SBOM of python3-13 lists libstdc%2B%2B; the APKINDEX writes libstdc++ (review P3 of PR #284)
        sbom = sbom_dono.IndiceSbom(REAL['sbom']['python3-13-x86_64'])
        self.assertTrue(any(a.purl.endswith('libstdc%2B%2B@' + a.versao) for a in sbom.apks()))
        avaliacao = avaliar_real('python3-13', 'x86_64')
        self.assertEqual(avaliacao.problemas, [])
        self.assertIn(('libstdc++', 'gcc', 'apkindex'),
                      {(m['pacote'], m['origem'], m['fonte']) for m in avaliacao.mapa})

    def test_a_factory_package_has_no_wolfi_origin_and_is_not_a_problem(self):
        sbom = sbom_dono.IndiceSbom(REAL['sbom']['java21-x86_64'])
        ca = next(a for a in sbom.apks() if a.nome == 'image-base-ca-certificates')
        self.assertEqual(subpacotes.origem_do_apk(ca, INDICE['x86_64']).fonte, subpacotes.ORIGEM_FABRICA)
        self.assertEqual(avaliar_real('java21', 'x86_64').problemas, [])

    def test_expat_is_not_derived_with_the_secdb_of_that_day(self):
        # libexpat1 2.10.0-r1 is a subpackage of expat; that day the secdb has nothing above it (it has, later)
        mapa = {(m['pacote'], m['origem']) for m in avaliar_real('java21', 'x86_64').mapa}
        self.assertIn(('libexpat1', 'expat'), mapa)
        self.assertEqual({a['pacote'] for a in avaliar_real('java21', 'x86_64').achados}, {'openjdk-21-jre'})


def apk(nome, versao, origem=None, arq='x86_64'):
    return sbom_dono.ApkDoSbom(nome, versao, origem, arq, f'pkg:apk/wolfi/{nome}@{versao}')


def indice_de(*registros, arq='x86_64'):
    """A register with ``o`` None has no ``o:`` line; with ``''`` it has an empty one."""
    texto = '\n\n'.join('\n'.join(f'{k}:{v}' for k, v in {'P': p, 'V': v, 'A': arq, 'o': o}.items() if v is not None)
                        for p, v, o in registros) + '\n'
    return subpacotes.indice_do_texto(texto, arq)


def avaliar(apks, indice, secdb, **kw):
    return subpacotes.avaliar(apks, indice, secdb, COMPARADOR[0], COMPARADOR[1], 'x86_64', **kw)


class OriginResolutionTest(unittest.TestCase):
    def test_exact_record_then_all_versions_of_the_name_then_the_declared_origin(self):
        indice = indice_de(('lib', '1.0-r0', 'src'), ('lib', '1.1-r0', 'src'), ('solo', '1-r0', 'solo'))
        self.assertEqual(subpacotes.origem_do_apk(apk('lib', '1.0-r0'), indice),
                         subpacotes.Origem('src', 'apkindex'))
        self.assertEqual(subpacotes.origem_do_apk(apk('lib', '0.9-r0'), indice),
                         subpacotes.Origem('src', 'apkindex-nome'))
        self.assertEqual(subpacotes.origem_do_apk(apk('gone', '1-r0', 'decl'), indice),
                         subpacotes.Origem('decl', 'sbom'))

    FORMAS_SEM_ORIGEM = {'vazio': 'o:', 'espaço': 'o: ', 'tabulação': 'o:\t', 'CR': 'o:\r', 'chave em maiúscula': 'O:lib',
                         'ausente': None, 'espaço antes': 'o: lib', 'espaço dentro': 'o:src lib', 'começa por traço': 'o:-lib',
                         'começa por ponto': 'o:.lib', 'barra': 'o:src/lib', 'acento': 'o:orígem'}

    @staticmethod
    def indice_com_linha_o(linha, *versoes):
        """An index whose records have the given raw ``o`` line (None: no such line)."""
        return subpacotes.indice_do_texto('\n\n'.join('\n'.join(
            ['P:lib', f'V:{v}', 'A:x86_64'] + ([] if linha is None else [linha])) for v in versoes) + '\n', 'x86_64')

    def test_an_empty_blank_absent_or_malformed_origin_is_not_the_package_name(self):
        # review 1 of the delta 300765d9 (P2) and review 2 (P3-6): an o field of only a space or a tab came out as the
        # origin " " (the unit NENHUMA); the field must look like a source package name
        for nome, linha in self.FORMAS_SEM_ORIGEM.items():
            with self.subTest(nome):
                indice = self.indice_com_linha_o(linha, '1.0-r0', '1.1-r0')
                exato = subpacotes.origem_do_apk(apk('lib', '1.0-r0'), indice)           # the exact record
                self.assertEqual((exato.origem, exato.fonte), (None, None))
                self.assertIn('o campo o do registro do APKINDEX é vazio, ausente ou fora do padrão', exato.motivo)
                por_nome = subpacotes.origem_do_apk(apk('lib', '0.9-r0'), indice)        # the version left the index
                self.assertEqual((por_nome.origem, por_nome.fonte), (None, None))
                self.assertIn('o campo o de um registro do nome no APKINDEX é vazio, ausente ou fora do padrão',
                              por_nome.motivo)
                # not even an agreeing declaration settles it: the index is the source
                self.assertIsNone(subpacotes.origem_do_apk(apk('lib', '1.0-r0', 'lib'), indice).origem)
                avaliacao = avaliar([apk('lib', '1.0-r0')], indice, {'lib': {'2.0-r0': ['CVE-2026-2']}})
                self.assertEqual((avaliacao.estado, avaliacao.achados, avaliacao.origens),
                                 (subpacotes.INDETERMINADO, [], {}))

    def test_one_bad_record_of_the_name_is_enough(self):
        texto = ('P:lib\nV:1.0-r0\nA:x86_64\no:src\n\nP:lib\nV:1.1-r0\nA:x86_64\no:\t\n')
        indice = subpacotes.indice_do_texto(texto, 'x86_64')
        self.assertEqual(subpacotes.origem_do_apk(apk('lib', '1.0-r0'), indice).origem, 'src')   # its own record is fine
        resolvida = subpacotes.origem_do_apk(apk('lib', '0.9-r0'), indice)
        self.assertIsNone(resolvida.origem)
        self.assertIn("'\\t'", resolvida.motivo)

    def test_the_forms_inside_the_pattern_are_origins(self):
        for valor in ('src', 'openssl-4.0', 'libstdc++', 'a_b.c-d', 'gcc', 'py3-pip', 'openjdk-21', '7zip'):
            with self.subTest(valor):
                indice = self.indice_com_linha_o(f'o:{valor}', '1.0-r0')
                self.assertEqual(subpacotes.origem_do_apk(apk('lib', '1.0-r0'), indice),
                                 subpacotes.Origem(valor, 'apkindex'))
                self.assertEqual(subpacotes.origem_do_apk(apk('lib', '0.9-r0'), indice),
                                 subpacotes.Origem(valor, 'apkindex-nome'))

    def test_a_declared_origin_equal_to_the_name_proves_nothing_when_the_index_does_not_know_the_apk(self):
        resolvida = subpacotes.origem_do_apk(apk('gone', '1-r0', 'gone'), indice_de(('lib', '1-r0', 'src')))
        self.assertIsNone(resolvida.origem)
        self.assertIn('origem igual ao próprio nome: sem prova', resolvida.motivo)
        self.assertEqual(avaliar([apk('gone', '1-r0', 'gone')], indice_de(('lib', '1-r0', 'src')), {}).estado,
                         subpacotes.INDETERMINADO)
        # a declared origin that differs from the name is still the label ``sbom``
        self.assertEqual(subpacotes.origem_do_apk(apk('gone', '1-r0', 'decl'), indice_de()).fonte, 'sbom')

    def test_a_name_nobody_can_place_is_a_problem_never_its_own_origin(self):
        resolvida = subpacotes.origem_do_apk(apk('gone', '1-r0'), indice_de(('lib', '1-r0', 'src')))
        self.assertIsNone(resolvida.origem)
        self.assertIn('nem o APKINDEX nem o SBOM', resolvida.motivo)

    def test_origins_that_the_index_gives_for_one_name_disagree(self):
        resolvida = subpacotes.origem_do_apk(apk('lib', '0.9-r0'), indice_de(('lib', '1-r0', 'a'), ('lib', '2-r0', 'b')))
        self.assertIsNone(resolvida.origem)
        self.assertIn('origens diferentes', resolvida.motivo)

    def test_the_sbom_and_the_index_disagree_is_a_conflict_not_a_choice(self):
        resolvida = subpacotes.origem_do_apk(apk('lib', '1-r0', 'sbom-says'), indice_de(('lib', '1-r0', 'index-says')))
        self.assertIsNone(resolvida.origem)
        self.assertIn('sbom-says', resolvida.motivo)
        self.assertIn('index-says', resolvida.motivo)
        # and an agreeing declaration is fine
        self.assertEqual(subpacotes.origem_do_apk(apk('lib', '1-r0', 'src'), indice_de(('lib', '1-r0', 'src'))).origem,
                         'src')

    def test_factory_package_is_skipped(self):
        self.assertEqual(subpacotes.origem_do_apk(apk('image-base-nodejs-22', '1-r0'), indice_de()).fonte, 'fabrica')


SECDB = {'src': {'0': ['CVE-2026-1'], '2.0-r0': ['CVE-2026-2', 'CVE-2026-3'], '3.0-r0': ['CVE-2026-3']}}
INDICE_SRC = indice_de(('lib', '1.0-r0', 'src'), ('lib', '2.5-r0', 'src'), ('lib', '3.0-r0', 'src'),
                       ('src', '1.0-r0', 'src'))


class DerivationTest(unittest.TestCase):
    def test_a_fixed_version_above_the_installed_one_is_a_finding_of_the_subpackage(self):
        avaliacao = avaliar([apk('lib', '1.0-r0')], INDICE_SRC, {'src': {'2.0-r0': ['CVE-2026-2']}})
        self.assertEqual([(a['id'], a['pacote'], a['instalada'], a['corrigida'], a['status'], a['ambigua'])
                          for a in avaliacao.achados],
                         [('CVE-2026-2', 'lib', '1.0-r0', '2.0-r0', 'fixed', False)])
        self.assertEqual(avaliacao.estado, subpacotes.AVALIADO)

    def test_the_installed_version_at_or_above_the_fix_is_not_a_finding(self):
        for instalada in ('2.0-r0', '2.5-r0'):
            self.assertEqual(avaliar([apk('lib', instalada)], INDICE_SRC,
                                     {'src': {'2.0-r0': ['CVE-2026-2']}}).achados, [])

    def test_the_comparison_is_the_apk_one_not_text_nor_dotted_numbers(self):
        # 1.10-r0 > 1.9-r0 by the APK comparator; by text it would be below
        indice = indice_de(('lib', '1.10-r0', 'src'), ('lib', '1.9-r0', 'src'))
        self.assertEqual(avaliar([apk('lib', '1.10-r0')], indice, {'src': {'1.9-r0': ['CVE-2026-2']}}).achados, [])
        self.assertEqual(len(avaliar([apk('lib', '1.9-r0')], indice, {'src': {'1.10-r0': ['CVE-2026-2']}}).achados), 1)
        # a release suffix: -r1 is above -r0
        self.assertEqual(avaliar([apk('lib', '1.0-r1')], indice_de(('lib', '1.0-r1', 'src')),
                                 {'src': {'1.0-r0': ['CVE-2026-2']}}).achados, [])

    def test_version_zero_is_not_affected_and_gives_nothing(self):
        self.assertEqual(avaliar([apk('lib', '1.0-r0')], INDICE_SRC, {'src': {'0': ['CVE-2026-1']}}).achados, [])

    def test_an_id_listed_as_not_affected_and_as_fixed_elsewhere_is_not_ambiguous(self):
        # secdb version 0 means "this origin is not affected" for that stream; it is not a fix an installed version
        # could already have, so an id under 0 and under a real version is a plain fix (mutant S4 of the first review)
        avaliacao = avaliar([apk('lib', '1.0-r0')], INDICE_SRC, {'src': {'0': ['CVE-2026-2'], '2.0-r0': ['CVE-2026-2']}})
        self.assertEqual([(a['id'], a['corrigida'], a['ambigua'], a['versoes_do_secdb']) for a in avaliacao.achados],
                         [('CVE-2026-2', '2.0-r0', False, ['2.0-r0'])])

    def test_a_cve_fixed_in_more_than_one_line_with_one_already_installed_is_marked_ambiguous(self):
        avaliacao = avaliar([apk('lib', '2.5-r0')], INDICE_SRC, SECDB)
        self.assertEqual([(a['id'], a['corrigida'], a['ambigua'], a['versoes_do_secdb']) for a in avaliacao.achados],
                         [('CVE-2026-3', '3.0-r0', True, ['2.0-r0', '3.0-r0'])])
        # installed below both fixes: not ambiguous, the nearest fix is the target
        solo = avaliar([apk('lib', '1.0-r0')], INDICE_SRC, SECDB)
        self.assertEqual({(a['id'], a['corrigida'], a['ambigua']) for a in solo.achados},
                         {('CVE-2026-2', '2.0-r0', False), ('CVE-2026-3', '2.0-r0', False)})

    def test_an_apk_whose_origin_is_its_own_name_is_left_to_the_feed(self):
        avaliacao = avaliar([apk('src', '1.0-r0')], INDICE_SRC, {'src': {'2.0-r0': ['CVE-2026-2']}})
        self.assertEqual((avaliacao.achados, avaliacao.mapa), ([], []))
        self.assertEqual(avaliacao.origens[('src', '1.0-r0')], 'src')

    def test_what_the_feed_already_reports_is_not_derived_twice(self):
        secdb = {'src': {'2.0-r0': ['CVE-2026-2', 'CVE-2026-9']}}
        avaliacao = avaliar([apk('lib', '1.0-r0')], INDICE_SRC, secdb, ja_reportados={('CVE-2026-2', 'lib')})
        self.assertEqual([a['id'] for a in avaliacao.achados], ['CVE-2026-9'])
        # a report for another package does not hide it
        avaliacao = avaliar([apk('lib', '1.0-r0')], INDICE_SRC, secdb, ja_reportados={('CVE-2026-2', 'other')})
        self.assertEqual(len(avaliacao.achados), 2)

    def test_the_same_apk_in_the_sbom_twice_is_read_once(self):
        avaliacao = avaliar([apk('lib', '1.0-r0'), apk('lib', '1.0-r0', arq=None)], INDICE_SRC,
                            {'src': {'2.0-r0': ['CVE-2026-2']}})
        self.assertEqual(len(avaliacao.achados), 1)
        self.assertEqual(len(avaliacao.mapa), 1)

    def test_problems_make_the_platform_undetermined_and_name_the_apk(self):
        for dados, trecho in (
                ([apk('lib', '1.0-r0', arq='aarch64')], 'APK de aarch64 no SBOM de x86_64'),
                ([apk('gone', '1-r0')], 'nem o APKINDEX nem o SBOM'),
                ([apk('lib', '1.0-r0', 'other')], 'o SBOM declara a origem other'),
                ([apk('lib', 'not a version!')], 'versão instalada ilegível')):
            with self.subTest(trecho=trecho):
                indice = INDICE_SRC if trecho != 'versão instalada ilegível' else indice_de(('lib', 'not a version!', 'src'))
                avaliacao = avaliar(dados, indice, {'src': {'2.0-r0': ['CVE-2026-2']}})
                self.assertEqual(avaliacao.estado, subpacotes.INDETERMINADO)
                self.assertIn(trecho, ' '.join(avaliacao.problemas))
                self.assertEqual(avaliacao.resumo()['estado'], 'INDETERMINADO')

    def test_an_unreadable_fixed_version_of_the_secdb_is_a_problem(self):
        avaliacao = avaliar([apk('lib', '1.0-r0')], INDICE_SRC, {'src': {'garbage version': ['CVE-2026-2']}})
        self.assertEqual(avaliacao.estado, subpacotes.INDETERMINADO)
        self.assertIn('versão corrigida do secdb ilegível', avaliacao.problemas[0])
        self.assertEqual(avaliacao.achados, [])

    def test_no_entry_in_the_secdb_for_the_origin_is_no_finding_and_no_problem(self):
        avaliacao = avaliar([apk('lib', '1.0-r0')], INDICE_SRC, {})
        self.assertEqual((avaliacao.achados, avaliacao.problemas, avaliacao.estado), ([], [], 'AVALIADO'))


def plataforma(unidade, membro, arq, sub=None):
    """The platform the loader builds, from the real fixtures, with a classifier-free path."""
    sbom = sbom_dono.IndiceSbom(REAL['sbom'][f'{membro}-{arq}'])
    feed = tuple(dd.achados(REAL['trivy'][f'{membro}-{arq}'], '0.76.2'))
    relatorio = REAL['trivy'][f'{membro}-{arq}']
    return dd.com_subpacotes({'membro': membro, 'digest': 'sha256:' + '0' * 64, 'tag': '201126-0800-r1-a1'}, arq, sbom,
                             feed, dd.sistema(relatorio), INDICE[arq], REAL['secdb'], COMPARADOR)


def real_classifier():
    """The adapter of the real classifier of #111 over the signed index of the fixtures."""
    return dd.ClassificadorCl14({arq: (TEXTOS[arq], 'a' * 64, OBTIDO) for arq in ARQUITETURAS}, AGORA,
                                'https://packages.wolfi.dev/os')


def com_tag_real(plataformas):
    """The same platforms with a build tag and an index digest the contract of #111 accepts."""
    return tuple(dd.Plataforma({**p.membro, 'tag': '201126-0800-r44981190456-a1',
                                'digest': 'sha256:' + hashlib.sha256(p.membro['membro'].encode()).hexdigest()},
                               p.arquitetura, p.sbom, p.achados, p.sistema, p.subpacotes) for p in plataformas)


def vendor_de_hoje():
    docs = copy.deepcopy(FEED['fornecedores'])
    for documento in docs['java'].values():                       # the captures of the 19th, inside the window of the 20th
        documento['obtido_em'] = '2026-11-20T07:00:00Z'
    return docs


MONITOR = {'generated_at': '2026-11-19T10:39:10Z', 'mapping': {'rows': [
    {'name': f'openjdk-{n}-jre', 'version': 'x', 'architecture': 'x86_64', 'origin': f'openjdk-{n}',
     'recipe_state': 'subpackage'} for n in ('21', '25')]}}
# the captured Temurin 25 document is not in the fixtures: for java25 the vendor line is declared unread (INDETERMINADO),
# which never hides the action of a finding the index installs
LINHA_NAO_LIDA = {'estado': dd.INDETERMINADO, 'motivo': 'Temurin 25 document not part of this fixture'}


def linha_do_java(unidade):
    if unidade == 'java21':
        return dd.linha_do_fornecedor('java', '21', vendor_de_hoje()['java'], AGORA)
    return LINHA_NAO_LIDA


class UnitTest(unittest.TestCase):
    def avaliar_runtime(self, unidade, *, sem_subpacotes=False):
        plataformas = com_tag_real(tuple(plataforma(unidade, unidade, arq) for arq in ARQUITETURAS))
        if sem_subpacotes:      # what the detector of e942f520 saw: the feed only
            plataformas = tuple(dd.Plataforma(p.membro, p.arquitetura, p.sbom, tuple(a for a in p.achados
                                                                                       if not a.get('via')),
                                              p.sistema, dict(p.subpacotes, derivados=0)) for p in plataformas)
        return dd.avaliar_unidade(unidade, 'r1-a1', plataformas, real_classifier(), REAL['secdb'],
                                  linha_do_java(unidade), MONITOR, None, AGORA, OFICIAIS)

    def test_without_the_subpackages_the_runtime_looked_clean(self):
        # the defect, reproduced: nothing found; for java21 (vendor line read) the action is NENHUMA
        for unidade in ('java21', 'java25'):
            resultado = self.avaliar_runtime(unidade, sem_subpacotes=True)
            self.assertEqual(resultado['achados'], [])
        self.assertEqual(self.avaliar_runtime('java21', sem_subpacotes=True)['acao'], dd.NENHUMA)

    def test_with_the_subpackages_the_runtime_has_the_findings_and_the_unit_a_new_release(self):
        for unidade in ('java21', 'java25'):
            with self.subTest(unidade=unidade):
                resultado = self.avaliar_runtime(unidade)
                achados = resultado['achados']
                self.assertEqual({a['id'] for a in achados if a['id'].startswith('CVE-')}, set(CVES[unidade]))
                self.assertEqual(len(achados), 2 * 2 * len(CVES[unidade]))        # CVE and GHSA ids, two architectures
                for a in achados:
                    self.assertEqual((a['via'], a['origem_oficial'], a['origens_dono'], a['dono'], a['wolfi'],
                                      a['classe_cl14'], a['membro']),
                                     (subpacotes.VIA, f'openjdk-{unidade[4:]}', [f'openjdk-{unidade[4:]}'],
                                      sbom_dono.PROPRIO, dd.INSTALAVEL, 'ANUNCIADA_INSTALAVEL', unidade))
                self.assertEqual(resultado['acao'], dd.RELEASE_NOVA)
                self.assertEqual(resultado['runtime'], {f'openjdk-{unidade[4:]}': [
                    '21.0.13.0.3-r0' if unidade == 'java21' else '25.0.5.0.3-r0']})
                self.assertEqual(resultado['subpacotes']['estado'], subpacotes.AVALIADO)
                self.assertEqual([p['arquitetura'] for p in resultado['subpacotes']['plataformas']], list(ARQUITETURAS))

    def test_the_wolfi_build_instant_of_an_installable_fix_comes_from_the_apkindex(self):
        fonte = {'url': 'https://packages.wolfi.dev/os/x86_64/APKINDEX.tar.gz', 'sha256': 'a' * 64,
                 'obtido_em': '2026-11-20T06:21:21Z', 'assinatura': 'verificada com a chave fixada'}
        wolfi = {arq: {'indice': INDICE[arq], 'comparador': COMPARADOR, 'fonte': fonte} for arq in ARQUITETURAS}
        plataformas = com_tag_real(tuple(plataforma('java21', 'java21', arq) for arq in ARQUITETURAS))
        resultado = dd.avaliar_unidade('java21', 'r1-a1', plataformas, real_classifier(), REAL['secdb'],
                                       linha_do_java('java21'), MONITOR, None, AGORA, OFICIAIS, wolfi)
        for arq in ARQUITETURAS:
            registro = next(r for r in apkindex.parse_records(TEXTOS[arq])
                            if (r['P'], r['V']) == ('openjdk-21-jre', '21.0.13.1-r0'))
            esperado = datetime.datetime.fromtimestamp(int(registro['t']), datetime.timezone.utc)
            for a in resultado['achados']:
                if a['arquitetura'] == arq:
                    self.assertEqual(a['correcao_wolfi'], {
                        'pacote': 'openjdk-21-jre', 'versao': '21.0.13.1-r0', 'fonte': fonte,
                        'construido_em': esperado.isoformat().replace('+00:00', 'Z')})
        # without the indexes the datum is absent, not invented
        sem = dd.avaliar_unidade('java21', 'r1-a1', plataformas, real_classifier(), REAL['secdb'],
                                 linha_do_java('java21'), MONITOR, None, AGORA, OFICIAIS)
        self.assertEqual({repr(a['correcao_wolfi']) for a in sem['achados']}, {'None'})

    def test_a_platform_whose_subpackages_were_not_evaluated_is_undetermined_never_clean(self):
        plataformas = tuple(dd.Plataforma(p.membro, p.arquitetura, p.sbom, (), p.sistema)
                            for p in com_tag_real(tuple(plataforma('java21', 'java21', a) for a in ARQUITETURAS)))
        linha = dd.linha_do_fornecedor('java', '21', vendor_de_hoje()['java'], AGORA)
        monitor = {'generated_at': '2026-11-19T10:39:10Z', 'mapping': {'rows': [
            {'name': 'openjdk-21-jre', 'version': 'x', 'architecture': 'x86_64', 'origin': 'openjdk-21',
             'recipe_state': 'subpackage'}]}}
        resultado = dd.avaliar_unidade('java21', 'r1-a1', plataformas, real_classifier(), REAL['secdb'], linha, monitor,
                                       None, AGORA)
        self.assertEqual(resultado['acao'], dd.INDETERMINADO)
        self.assertEqual(resultado['subpacotes']['estado'], dd.INDETERMINADO)
        self.assertIn('subpacotes não avaliados', ' '.join(resultado['subpacotes']['problemas']))
        self.assertEqual(resultado['subpacotes']['plataformas'][0]['estado'], 'NAO_AVALIADO')

    def test_an_apk_without_origin_in_one_platform_makes_the_unit_undetermined(self):
        sbom = copy.deepcopy(REAL['sbom']['java21-x86_64'])
        sbom['packages'].append({'SPDXID': 'SPDXRef-x', 'name': 'ghost', 'versionInfo': '1-r0', 'externalRefs': [
            {'referenceType': 'purl', 'referenceLocator': 'pkg:apk/wolfi/ghost@1-r0?arch=x86_64&distro=wolfi'}]})
        relatorio = REAL['trivy']['java21-x86_64']
        p = dd.com_subpacotes({'membro': 'java21', 'digest': 'sha256:' + '0' * 64, 'tag': '201126-0800-r1-a1'}, 'x86_64',
                              sbom_dono.IndiceSbom(sbom), (), dd.sistema(relatorio), INDICE['x86_64'], REAL['secdb'],
                              COMPARADOR)
        self.assertEqual(p.subpacotes['estado'], subpacotes.INDETERMINADO)
        self.assertIn('ghost 1-r0', p.subpacotes['problemas'][0])
        resultado = dd.avaliar_unidade('java21', 'r1-a1', (p,), real_classifier(), REAL['secdb'],
                                       dd.linha_do_fornecedor('java', '21', vendor_de_hoje()['java'], AGORA),
                                       {'generated_at': '2026-11-19T10:39:10Z', 'mapping': {'rows': [
                                           {'name': 'openjdk-21-jre', 'version': 'x', 'architecture': 'x86_64',
                                            'origin': 'openjdk-21', 'recipe_state': 'subpackage'}]}}, None, AGORA)
        self.assertIn(dd.INDETERMINADO, resultado['acoes'])

    def test_an_ambiguous_finding_is_never_acted_on(self):
        secdb = {'openjdk-21': {'21.0.1-r0': ['CVE-2026-1'], '21.9-r0': ['CVE-2026-1']}}
        sbom = {'spdxVersion': 'SPDX-2.3', 'name': 's', 'relationships': [], 'packages': [
            {'SPDXID': 'a', 'name': 'openjdk-21-jre', 'versionInfo': '21.5-r0', 'externalRefs': [
                {'referenceType': 'purl',
                 'referenceLocator': 'pkg:apk/wolfi/openjdk-21-jre@21.5-r0?arch=x86_64&distro=wolfi'}]}]}
        indice = indice_de(('openjdk-21-jre', '21.5-r0', 'openjdk-21'))
        relatorio = REAL['trivy']['java21-x86_64']
        p = dd.com_subpacotes({'membro': 'java21', 'digest': 'sha256:' + '0' * 64, 'tag': '201126-0800-r1-a1'}, 'x86_64',
                              sbom_dono.IndiceSbom(sbom), (), dd.sistema(relatorio), indice, secdb, COMPARADOR)
        self.assertTrue(p.achados[0]['ambigua'])
        tabela = type('T', (dd.Classificador,), {'classificar': lambda self, m, a, itens, sistema=None: tuple(
            ('ANUNCIADA_INSTALAVEL', None) for _ in itens)})()
        resultado = dd.avaliar_unidade('java21', 'r1-a1', (p,), tabela, secdb,
                                       dd.linha_do_fornecedor('java', '21', vendor_de_hoje()['java'], AGORA),
                                       {'generated_at': '2026-11-19T10:39:10Z', 'mapping': {'rows': [
                                           {'name': 'openjdk-21-jre', 'version': 'x', 'architecture': 'x86_64',
                                            'origin': 'openjdk-21', 'recipe_state': 'subpackage'}]}}, None, AGORA,
                                       TodasAltas())
        # the class says installable and the severity is HIGH: only the ambiguity keeps it from RELEASE_NOVA
        self.assertEqual([(a['ambigua'], a['classe_cl14'], a['severidade_politica'], a['acao'])
                          for a in resultado['achados']], [(True, 'ANUNCIADA_INSTALAVEL', 'HIGH', dd.INDETERMINADO)])
        self.assertEqual(resultado['acao'], dd.INDETERMINADO)


class WolfiBuildInstantTest(unittest.TestCase):
    """``correcao_wolfi``: the build timestamp (``t``) of the first package at or above the fixed version."""

    @staticmethod
    def registros(*versoes, t=None):
        return subpacotes.indice_do_texto('\n\n'.join(
            f'P:lib\nV:{v}\nA:x86_64\no:src' + ('' if t is None else f'\nt:{t[i]}') for i, v in enumerate(versoes)) + '\n',
            'x86_64')

    def test_the_lowest_version_that_fixes_it_and_its_instant(self):
        indice = self.registros('1.0-r0', '2.0-r0', '2.1-r0', '3.0-r0', t=['100', '200', '300', '400'])
        self.assertEqual(subpacotes.correcao_wolfi(indice, 'lib', '2.0-r0', *COMPARADOR),
                         {'pacote': 'lib', 'versao': '2.0-r0', 'construido_em': '1970-01-01T00:03:20Z'})
        self.assertEqual(subpacotes.correcao_wolfi(indice, 'lib', '2.0-r1', *COMPARADOR)['versao'], '2.1-r0')

    def test_no_such_version_or_package_or_an_unreadable_fix(self):
        indice = self.registros('1.0-r0', t=['100'])
        self.assertIsNone(subpacotes.correcao_wolfi(indice, 'lib', '2.0-r0', *COMPARADOR))
        self.assertIsNone(subpacotes.correcao_wolfi(indice, 'other', '1.0-r0', *COMPARADOR))
        self.assertIsNone(subpacotes.correcao_wolfi(indice, 'lib', 'not a version!', *COMPARADOR))
        self.assertIsNone(subpacotes.correcao_wolfi(indice, 'lib', None, *COMPARADOR))

    def test_a_record_without_a_readable_timestamp_gives_the_version_and_no_instant(self):
        for t in (None, 'x', '-5', '9' * 30):
            with self.subTest(t):
                indice = self.registros('2.0-r0', t=None if t is None else [t])
                self.assertEqual(subpacotes.correcao_wolfi(indice, 'lib', '1.0-r0', *COMPARADOR),
                                 {'pacote': 'lib', 'versao': '2.0-r0', 'construido_em': None})


PYTHON_LINHA = {'estado': 'LIDA', 'familia': 'python', 'linha': '3.13', 'suportada': True, 'fim_suporte': '2029-10',
                'base_suporte': 'test', 'releases': [{'versao': '3.13.9', 'data': '2026-10-01', 'seguranca': None}]}
PYTHON_MONITOR = {'generated_at': '2026-11-19T10:39:10Z', 'mapping': {'rows': [
    {'name': 'python-3.13-base', 'version': 'x', 'architecture': 'x86_64', 'origin': 'python-3.13',
     'recipe_state': 'present'}]}}


def severidade_falha(texto):
    return {i: sv.sem_registro(i, f'a captura do registro falhou: {texto}') for i in OFICIAIS}


def severidade_invalida():
    return {i: dict(sv.nao_capturada(i), estado=sv.INVALIDA, motivo='registro ilegível') for i in OFICIAIS}


class Instalavel(dd.Classificador):
    """Every announced fix is installable from Wolfi (the case of the reviewers: it used to read ``NENHUMA``)."""

    def classificar(self, membro, arquitetura, itens, sistema=None):
        return tuple(('ANUNCIADA_INSTALAVEL', None) for _ in itens)


def plataforma_do_dia(unidade, membro, arq, secdb):
    """The platform of the real fixtures read against ``secdb`` (the day of the defect or the day of the reviews)."""
    sbom = sbom_dono.IndiceSbom(REAL['sbom'][f'{membro}-{arq}'])
    relatorio = REAL['trivy'][f'{membro}-{arq}']
    return dd.com_subpacotes({'membro': membro, 'digest': 'sha256:' + '0' * 64, 'tag': '201126-0800-r1-a1'}, arq, sbom,
                             tuple(dd.achados(relatorio, '0.76.2')), dd.sistema(relatorio), INDICE[arq], secdb,
                             COMPARADOR)


class UnknownSeverityNeverClearsTest(unittest.TestCase):
    """P1 of the reviews of PR #284: a CVE Record that cannot be read must not turn a unit into "nothing pending".

    Real data: the stable runtime members of java21 (the defect of #215, secdb of 2026-11-20) and of python3-13 (SBOM and
    Trivy of the #209 run, read against the secdb of 2026-11-25, the day of the reviews, where its libexpat1 has fixes
    above the installed version), with the real subpackage findings and an installable fix. Each case drops what the
    capture reads (nothing captured, a failed capture, an unreadable record) and the unit must stay undetermined, never
    ``NENHUMA`` and never a clean exit.
    """

    def avaliar(self, unidade, severidades):
        if unidade == 'java21':
            plataformas = com_tag_real(tuple(plataforma_do_dia(unidade, unidade, arq, REAL['secdb'])
                                             for arq in ARQUITETURAS))
            return dd.avaliar_unidade(unidade, 'r1-a1', plataformas, real_classifier(), REAL['secdb'],
                                      linha_do_java(unidade), MONITOR, None, AGORA, severidades)
        plataformas = tuple(plataforma_do_dia(unidade, unidade, arq, REAL['secdb_vivo']) for arq in ARQUITETURAS)
        return dd.avaliar_unidade(unidade, 'r1-a1', plataformas, Instalavel(), REAL['secdb_vivo'], PYTHON_LINHA,
                                  PYTHON_MONITOR, None, AGORA, severidades)

    def test_control_with_the_real_records(self):
        java = self.avaliar('java21', OFICIAIS)
        self.assertEqual(java['acao'], dd.RELEASE_NOVA)
        lidas = {a['severidade_politica'] for a in java['achados'] if a['id'].startswith('CVE-')}
        self.assertNotIn(sv.INDETERMINADA, lidas)
        self.assertIn('HIGH', lidas)
        # the GHSA twins have no CVE Record: undetermined, and still inside a stronger action
        self.assertEqual({a['acao'] for a in java['achados'] if a['id'].startswith('GHSA-')}, {dd.INDETERMINADO})
        python = self.avaliar('python3-13', OFICIAIS)
        self.assertEqual({a['id'].split('-')[0] for a in python['achados']}, {'CVE', 'GHSA'})
        self.assertEqual({a['pacote'] for a in python['achados']}, {'libexpat1'})
        self.assertNotEqual(python['acao'], dd.NENHUMA)           # the GHSA ids keep it undetermined
        self.assertIn(dd.INDETERMINADO, python['acoes'])

    def test_no_record_failed_capture_or_unreadable_record_leaves_the_unit_undetermined(self):
        casos = {'nada capturado': {}, 'captura falhou': severidade_falha('http_503'),
                 'registro ilegível': severidade_invalida(), 'sem a tabela': None}
        for unidade in ('java21', 'python3-13'):
            for nome, severidades in casos.items():
                with self.subTest(unidade=unidade, caso=nome):
                    u = self.avaliar(unidade, severidades)
                    self.assertGreater(len(u['achados']), 0)
                    self.assertEqual({a['severidade_politica'] for a in u['achados']}, {sv.INDETERMINADA})
                    self.assertEqual({a['wolfi'] for a in u['achados']}, {dd.INSTALAVEL})
                    self.assertNotIn(dd.NENHUMA, {a['acao'] for a in u['achados']})
                    self.assertEqual({a['acao'] for a in u['achados']}, {dd.INDETERMINADO})
                    self.assertEqual(u['acao'], dd.INDETERMINADO)
                    self.assertIn(dd.INDETERMINADO, u['acoes'])      # the process exits 11, never 0

    def test_the_feed_keeps_a_release_only_when_it_rates_the_finding_critical_or_high(self):
        # a finding the feed rates HIGH keeps its release; one the feed does not rate stays undetermined
        v = {'VulnerabilityID': 'CVE-2026-999010', 'PkgName': 'libexpat1', 'InstalledVersion': '2.10.0-r1',
             'FixedVersion': '2.11.0-r0', 'Status': 'fixed', 'Severity': 'HIGH', 'PkgIdentifier': {'PURL': ''}}
        p = plataforma_do_dia('python3-13', 'python3-13', 'x86_64', REAL['secdb'])
        com_feed = dd.Plataforma(p.membro, p.arquitetura, p.sbom, tuple(p.achados) + (dd.achados(
            {**REAL['trivy']['python3-13-x86_64'], 'Results': [{'Class': 'os-pkgs', 'Type': 'wolfi',
                                                                 'Vulnerabilities': [v]}]}, '0.76.2')[0],),
                                 p.sistema, p.subpacotes)
        u = dd.avaliar_unidade('python3-13', 'r1-a1', (com_feed,), Instalavel(), {}, PYTHON_LINHA, PYTHON_MONITOR,
                               None, AGORA, {})
        self.assertEqual({a['id']: a['acao'] for a in u['achados']}, {'CVE-2026-999010': dd.RELEASE_NOVA})


class LoaderTest(unittest.TestCase):
    """The loader verifies the signed index and applies the subpackages, so ``carregar`` gives them too."""

    def test_the_fixture_index_verifies_and_a_wrong_key_is_refused(self):
        bruto = read_fixture('APKINDEX-subpacotes-x86_64.tar.gz')
        lido = apkindex.read(bruto)
        self.assertTrue(apkindex.verify(bruto, lido, CHAVE)['verified'])
        outra = read_fixture('chave-teste-1b.rsa.pub').decode('ascii')
        self.assertFalse(apkindex.verify(bruto, lido, outra)['verified'])

    def test_carregar_derives_the_subpackages_of_dotnet10_from_the_verified_index(self):
        from tools.wolfi_monitor.tests.test_detecta_diaria import AGORA as AGORA_19, CATALOGO, NoWriteTest
        base = NoWriteTest('test_detection_and_loading_write_nothing')
        base.setUp()
        self.addCleanup(base.tmp.cleanup)
        entradas = carregar_teste(base.manifesto, AGORA_19, CATALOGO)
        plataformas = entradas['unidades']['dotnet10'][1]
        runtime = next(p for p in plataformas if (p.membro['membro'], p.arquitetura) == ('dotnet10', 'x86_64'))
        self.assertEqual(runtime.subpacotes['estado'], subpacotes.AVALIADO)
        self.assertEqual({a['pacote'] for a in runtime.achados if a.get('via')},
                         {'aspnet-10-runtime', 'dotnet-10-runtime'})
        self.assertEqual({a['origem'] for a in runtime.achados if a.get('via')}, {'dotnet-10'})
        self.assertEqual({a.origem for a in runtime.sbom.apks() if a.nome == 'dotnet-10-runtime'}, {'dotnet-10'})
        go = entradas['unidades']['go1-25'][1]
        self.assertTrue(all(p.subpacotes['estado'] == subpacotes.AVALIADO and p.subpacotes['derivados'] == 0
                            for p in go))

    def test_a_manifest_with_an_index_signed_by_another_key_is_refused(self):
        from tools.wolfi_monitor.tests.test_detecta_diaria import AGORA as AGORA_19, CATALOGO, NoWriteTest
        base = NoWriteTest('test_detection_and_loading_write_nothing')
        base.setUp()
        self.addCleanup(base.tmp.cleanup)
        with open(base.manifesto, encoding='utf-8') as handle:
            manifesto = json.load(handle)
        manifesto['chave'] = base._grava('outra.pub', read_fixture('chave-teste-1b.rsa.pub'))
        with open(base.manifesto, 'w', encoding='utf-8') as handle:
            json.dump(manifesto, handle)
        with self.assertRaisesRegex(dd.EntradaInvalida, 'a chave do manifesto difere da chave fixada do repositório'):
            carregar_teste(base.manifesto, AGORA_19, CATALOGO)

    def test_the_index_is_verified_with_the_pinned_key_never_with_the_one_the_manifest_brings(self):
        # P3 of the reviews of #284: a manifest whose index is signed by key B and which brings key B as its own would
        # have verified; the pinned key is the anchor, so it is refused even with every hash of the manifest redone
        from tools.wolfi_monitor.tests.test_detecta_diaria import AGORA as AGORA_19, CATALOGO, NoWriteTest
        base = NoWriteTest('test_detection_and_loading_write_nothing')
        base.setUp()
        self.addCleanup(base.tmp.cleanup)
        with open(base.manifesto, encoding='utf-8') as handle:
            manifesto = json.load(handle)
        for arq in ARQUITETURAS:
            manifesto['indice'][arq] = {**base._grava(f'outro-{arq}', read_fixture(f'APKINDEX-receita-ausente-{arq}.tar.gz')),
                                        'obtido_em': '2026-11-19T15:00:00Z'}
        manifesto['chave'] = base._grava('outra.pub', read_fixture('chave-teste-1b.rsa.pub'))
        with open(base.manifesto, 'w', encoding='utf-8') as handle:
            json.dump(manifesto, handle)
        with self.assertRaisesRegex(dd.EntradaInvalida, 'difere da chave fixada'):
            carregar_teste(base.manifesto, AGORA_19, CATALOGO)

    def test_an_index_signed_by_another_key_is_refused_even_with_the_pinned_key_in_the_manifest(self):
        from tools.wolfi_monitor.tests.test_detecta_diaria import AGORA as AGORA_19, CATALOGO, NoWriteTest
        base = NoWriteTest('test_detection_and_loading_write_nothing')
        base.setUp()
        self.addCleanup(base.tmp.cleanup)
        with open(base.manifesto, encoding='utf-8') as handle:
            manifesto = json.load(handle)
        manifesto['indice']['x86_64'] = {**base._grava('outro-x86', read_fixture('APKINDEX-receita-ausente-x86_64.tar.gz')),
                                         'obtido_em': '2026-11-19T15:00:00Z'}
        with open(base.manifesto, 'w', encoding='utf-8') as handle:
            json.dump(manifesto, handle)
        with self.assertRaisesRegex(dd.EntradaInvalida, 'APKINDEX x86_64: assinatura não confere com a chave fixada'):
            carregar_teste(base.manifesto, AGORA_19, CATALOGO)

    def test_the_default_pinned_key_is_the_one_of_the_repository(self):
        import hashlib
        with open(dd.CHAVE_FIXADA, 'rb') as handle:
            dados = handle.read()
        # pipeline/PROCEDENCIA.md records this digest for melange/keys/wolfi-signing.rsa.pub
        self.assertEqual(hashlib.sha256(dados).hexdigest(),
                         'f0031424cf46f7db780ce63a45f0fd6aa6f85f601e6bb3b7a91fe3d4d5b7d2cc')
        self.assertEqual(dd._chave_fixada(None)[1], hashlib.sha256(dados).hexdigest())
        with self.assertRaisesRegex(dd.EntradaInvalida, 'chave pública fixada do repositório ilegível'):
            dd._chave_fixada('/nao/existe.pub')


if __name__ == '__main__':
    unittest.main()
