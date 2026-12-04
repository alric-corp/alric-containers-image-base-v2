"""#215 cut (a), reservation 7416987346: the fix of an npm component inside an owner APK, read from the APKs.

No test reaches the network (the fake ``obter`` of ``test_captura`` and the audit hook of this package). The APKs are
built here the way the Wolfi channel serves them (signature, control and data, one gzip member each), so the ``C`` of
the index record is the real SHA-1 of the control member and the ``datahash`` the real SHA-256 of the data member.
Covered: the binding of an APK to the signed index and every way it fails, the location of a component by name and
installed version, the decision and every undetermined case, the wiring in the detector (and that a caller without
owner APKs keeps the earlier result), the loader of the captured APKs and the capture of them.
"""
import base64
import contextlib
import datetime
import gzip
import hashlib
import io
import json
import os
import tarfile
import tempfile
import unittest
from unittest import mock

from tools.wolfi_monitor import apkindex, captura, detecta_diaria as dd, embutidos as em, sbom_dono
from tools.wolfi_monitor.tests.test_captura import AGORA as AGORA_CAPTURA, CapturaBase, Rede
from tools.wolfi_monitor.tests.test_detecta_diaria import (AGORA, CATALOGO, CVE5, FEED, REAIS, SBOMS, Tabela, apk,
                                                           oficial, plataforma, principal, sbom, trivy, vuln)

CVE = 'CVE-2026-140242'
PJ = 'usr/lib/node_modules/npm/node_modules/{}/package.json'


def tar(arquivos):
    saida = io.BytesIO()
    with tarfile.open(fileobj=saida, mode='w') as arquivo:
        for nome, dados in arquivos.items():
            info = tarfile.TarInfo(nome)
            info.size = len(dados)
            arquivo.addfile(info, io.BytesIO(dados))
    return saida.getvalue()


def pacote_json(nome, versao):
    return json.dumps({'name': nome, 'version': versao}).encode()


def construir(nome, versao, arquivos, assinado=True, datahash=None, pkgname=None, pkgver=None, extra=b''):
    """``(APK bytes, index record)`` of an APK holding ``arquivos`` ({path: bytes})."""
    dados = gzip.compress(tar(arquivos), mtime=0)
    pkginfo = (f'pkgname = {pkgname or nome}\npkgver = {pkgver or versao}\n'
               f'datahash = {datahash or hashlib.sha256(dados).hexdigest()}\n').encode()
    controle = gzip.compress(tar({'.PKGINFO': pkginfo}), mtime=0)
    assinatura = gzip.compress(tar({'.SIGN.RSA.wolfi-signing.rsa.pub': b'x'}), mtime=0) if assinado else b''
    registro = {'P': nome, 'V': versao, 'o': nome, 't': '1764547200', 'p': [],
                'C': 'Q1' + base64.b64encode(hashlib.sha1(controle).digest()).decode()}
    return assinatura + controle + dados + extra, registro


def npm12(versao, tar_versao, minimatch='11.0.7', **opcoes):
    return construir('npm-12', versao, {PJ.format('tar'): pacote_json('tar', tar_versao),
                                        PJ.format('minimatch'): pacote_json('minimatch', minimatch)}, **opcoes)


def lido(versao, componentes):
    return em.ApkLido('npm-12', versao, tuple(componentes))


class BindingTest(unittest.TestCase):
    def test_an_apk_that_binds_lists_its_node_modules_packages(self):
        for assinado in (True, False):
            with self.subTest(assinado=assinado):
                bruto, registro = construir('npm-12', '12.2.3-r2', {
                    PJ.format('tar'): pacote_json('tar', '7.5.21'),
                    'usr/lib/node_modules/npm/node_modules/@npmcli/arborist/package.json':
                        pacote_json('@npmcli/arborist', '9.1.4'),
                    'usr/lib/node_modules/npm/node_modules/glob/node_modules/minimatch/package.json':
                        pacote_json('minimatch', '9.0.5'),
                    'usr/lib/node_modules/npm/package.json': pacote_json('npm', '12.2.3'),   # npm itself is a package
                    'usr/lib/npm/package.json': pacote_json('npm', '12.2.3'),                # not under node_modules
                    'usr/lib/node_modules/npm/node_modules/@scope/package.json': pacote_json('@scope', '1.0.0'),
                    'usr/lib/node_modules/npm/node_modules/semver/README.md': b'x'}, assinado=assinado)
                self.assertEqual(em.ler_apk(bruto, 'npm-12', '12.2.3-r2', registro), em.ApkLido('npm-12', '12.2.3-r2', (
                    (PJ.format('tar'), 'tar', '7.5.21'),
                    ('usr/lib/node_modules/npm/node_modules/@npmcli/arborist/package.json', '@npmcli/arborist', '9.1.4'),
                    ('usr/lib/node_modules/npm/node_modules/glob/node_modules/minimatch/package.json', 'minimatch',
                     '9.0.5'),
                    ('usr/lib/node_modules/npm/package.json', 'npm', '12.2.3'))))

    def test_a_package_json_is_kept_only_when_its_name_is_its_directory(self):
        bruto, registro = construir('npm-12', '1-r0', {
            PJ.format('tar'): pacote_json('not-tar', '7.5.24'),          # the name says another package
            PJ.format('minimatch'): b'{not json',                       # unreadable: nothing is read from it
            PJ.format('glob'): json.dumps(['glob', '1.0.0']).encode(),   # not an object
            PJ.format('semver'): json.dumps({'name': 'semver', 'version': 7}).encode()})   # the version is no text
        self.assertEqual(em.ler_apk(bruto, 'npm-12', '1-r0', registro).componentes, ())

    def test_any_broken_link_refuses_the_whole_apk(self):
        bruto, registro = npm12('12.2.3-r2', '7.5.24')
        outro_controle, _ = npm12('12.2.3-r2', '7.5.25')
        casos = {
            'outro nome no índice': (bruto, 'npm-12', '12.2.3-r2', {**registro, 'P': 'npm-11'}, 'ausente do índice'),
            'outra versão no índice': (bruto, 'npm-12', '12.2.3-r2', {**registro, 'V': '12.2.3-r1'}, 'ausente do índice'),
            'sem registro': (bruto, 'npm-12', '12.2.3-r2', None, 'ausente do índice'),
            'C diferente': (bruto, 'npm-12', '12.2.3-r2', {**registro, 'C': 'Q1' + 'A' * 27 + '='}, 'C do índice'),
            'controle de outro APK': (outro_controle, 'npm-12', '12.2.3-r2', registro, 'C do índice'),
            'datahash diferente': (*npm12('12.2.3-r2', '7.5.24', datahash='0' * 64)[:1], 'npm-12', '12.2.3-r2',
                                   npm12('12.2.3-r2', '7.5.24', datahash='0' * 64)[1], 'datahash'),
            'pkgname diferente': (*npm12('12.2.3-r2', '7.5.24', pkgname='npm-11')[:1], 'npm-12', '12.2.3-r2',
                                  npm12('12.2.3-r2', '7.5.24', pkgname='npm-11')[1], 'outro nome ou versão'),
            'pkgver diferente': (*npm12('12.2.3-r2', '7.5.24', pkgver='12.2.3-r1')[:1], 'npm-12', '12.2.3-r2',
                                 npm12('12.2.3-r2', '7.5.24', pkgver='12.2.3-r1')[1], 'outro nome ou versão'),
            'quatro membros': (*npm12('12.2.3-r2', '7.5.24', extra=gzip.compress(b'x', mtime=0))[:1], 'npm-12',
                               '12.2.3-r2', npm12('12.2.3-r2', '7.5.24', extra=gzip.compress(b'x', mtime=0))[1],
                               'mais de 3 membros'),
            'não gzip': (b'not an apk', 'npm-12', '12.2.3-r2', registro, 'ilegível'),
        }
        for nome, (dados, pacote, versao, reg, motivo) in casos.items():
            with self.subTest(nome):
                with self.assertRaises(em.ApkInvalido) as erro:
                    em.ler_apk(dados, pacote, versao, reg)
                self.assertIn(motivo, str(erro.exception))

    def test_a_data_member_swapped_for_another_fails_the_datahash(self):
        bruto, registro = npm12('12.2.3-r2', '7.5.21')
        outro, _ = npm12('12.2.3-r2', '7.5.24')
        membros = em._membros(bruto)
        trocado = membros[0][0] + membros[1][0] + em._membros(outro)[2][0]   # same control, data of a fixed APK
        with self.assertRaises(em.ApkInvalido) as erro:
            em.ler_apk(trocado, 'npm-12', '12.2.3-r2', registro)
        self.assertIn('datahash', str(erro.exception))

    def test_a_member_after_the_third_is_never_decompressed(self):
        # review 7424282083, P2: the refusal comes before a fourth member is read, whatever it holds
        bruto, registro = npm12('12.2.3-r2', '7.5.24')
        extra = b''.join(gzip.compress(b'x' * 1024, mtime=0) for _ in range(2))
        made = []
        real = em.zlib.decompressobj

        def counted(*args):
            made.append(args)
            return real(*args)
        with mock.patch.object(em.zlib, 'decompressobj', counted):
            with self.assertRaises(em.ApkInvalido) as erro:
                em.ler_apk(bruto + extra, 'npm-12', '12.2.3-r2', registro)
        self.assertIn('mais de 3 membros', str(erro.exception))
        self.assertEqual(len(made), 3)

    def test_the_whole_decompressed_apk_is_bounded(self):
        bomba = gzip.compress(b'\0' * (4 * 1024 * 1024), mtime=0)              # 4 MiB that compress to a few KiB
        pedidos = []
        real = em.zlib.decompressobj

        class Medido:
            def __init__(self, *args):
                self.inner = real(*args)

            def decompress(self, data, max_length=0):
                pedidos.append(max_length)
                return self.inner.decompress(data, max_length)

            def __getattr__(self, name):
                return getattr(self.inner, name)
        with mock.patch.object(em.zlib, 'decompressobj', Medido), mock.patch.object(em, 'MAX_DECOMPRESSED', 1024 * 1024):
            with self.assertRaises(em.ApkInvalido) as erro:
                em._membros(bomba)
            self.assertIn('acima de 1048576 bytes', str(erro.exception))
            self.assertEqual(pedidos, [1024 * 1024 + 1])                    # it never asked for the 4 MiB
            # the bound is of the whole APK: members that pass it together are refused too
            pedidos.clear()
            metade = gzip.compress(b'\0' * (600 * 1024), mtime=0)
            with self.assertRaises(em.ApkInvalido):
                em._membros(metade + metade)
            self.assertEqual(pedidos, [1024 * 1024 + 1, 1024 * 1024 - 600 * 1024 + 1])
            # three members that each fit, and pass the bound only together: the third has only what is left
            pedidos.clear()
            terco = gzip.compress(b'\0' * (400 * 1024), mtime=0)
            with self.assertRaises(em.ApkInvalido):
                em._membros(terco + terco + terco)
            self.assertEqual(pedidos, [1024 * 1024 + 1, 1024 * 1024 - 400 * 1024 + 1, 1024 * 1024 - 800 * 1024 + 1])
        # a valid APK under the default bound still binds and is read
        bruto, registro = npm12('12.2.3-r2', '7.5.24')
        self.assertEqual(len(em.ler_apk(bruto, 'npm-12', '12.2.3-r2', registro).componentes), 2)

    def test_a_package_json_over_the_limit_refuses_the_apk(self):
        bruto, registro = construir('npm-12', '1-r0', {PJ.format('tar'): b' ' * (em.MAX_PACKAGE_JSON + 1)})
        with self.assertRaises(em.ApkInvalido):
            em.ler_apk(bruto, 'npm-12', '1-r0', registro)


class ComponentTest(unittest.TestCase):
    def test_npm_purls(self):
        self.assertEqual(em.componente_npm('pkg:npm/tar@7.5.21'), ('tar', '7.5.21'))
        self.assertEqual(em.componente_npm('pkg:npm/%40npmcli/arborist@9.1.4?x=y'), ('@npmcli/arborist', '9.1.4'))
        for outro in ('pkg:pypi/pip@25.0', 'pkg:npm/tar', 'pkg:golang/stdlib@1.25.0', '', None, 'pkg:npm/a/b/c@1'):
            with self.subTest(outro):
                self.assertIsNone(em.componente_npm(outro))

    def test_names_that_can_form_a_url(self):
        self.assertTrue(em.url_valida('npm-12', '12.2.3-r2'))
        self.assertTrue(em.url_valida('libstdc++', '15.2.0_git20250101-r0'))
        for nome, versao in (('npm/12', '1-r0'), ('npm-12', '../1'), ('NPM', '1-r0'), ('npm-12', 'r1'), (None, '1')):
            with self.subTest(nome=nome, versao=versao):
                self.assertFalse(em.url_valida(nome, versao))

    def test_the_newest_version_by_the_apk_order(self):
        compare, valid = dd.comparador_apk()
        registros = [{'P': 'npm-12', 'V': v, 'p': []} for v in ('12.2.3-r2', '12.2.10-r0', '12.2.3-r10', 'junk!')]
        indice = apkindex.Index(registros, 'x86_64')
        self.assertEqual(em.mais_novo(indice, 'npm-12', compare, valid), '12.2.10-r0')
        self.assertIsNone(em.mais_novo(indice, 'node-gyp', compare, valid))


class DecisionTest(unittest.TestCase):
    INSTALADO = lido('12.2.3-r1', ((PJ.format('tar'), 'tar', '7.5.21'), (PJ.format('minimatch'), 'minimatch', '11.0.7'),
                                   ('outro/node_modules/tar/package.json', 'tar', '6.2.1')))

    def decidir(self, novo, corrigida='7.5.24', instalada='7.5.21', componente='tar'):
        return em.decidir(componente, instalada, corrigida, self.INSTALADO, lido('12.2.3-r2', novo))

    def test_installable_when_every_path_is_fixed(self):
        for versao in ('7.5.24', '7.5.30', '7.6.0'):
            with self.subTest(versao):
                d = self.decidir(((PJ.format('tar'), 'tar', versao),))
                self.assertEqual((d.estado, d.alvo, d.caminhos), (em.INSTALAVEL, ('npm-12', '12.2.3-r2'),
                                                                  ((PJ.format('tar'), versao),)))
        # the copy of another version at another path is another component: it is never read for this one
        self.assertEqual(self.decidir(((PJ.format('tar'), 'tar', '7.5.24'),
                                       ('outro/node_modules/tar/package.json', 'tar', '6.2.1'))).estado, em.INSTALAVEL)
        # a fixed version on another line of the list counts for its own line
        self.assertEqual(self.decidir(((PJ.format('tar'), 'tar', '8.0.1'),), corrigida='7.5.24, 8.0.1').estado,
                         em.INSTALAVEL)

    def test_not_installable_when_the_newest_still_holds_an_affected_version(self):
        for versao in ('7.5.21', '7.5.23'):
            with self.subTest(versao):
                d = self.decidir(((PJ.format('tar'), 'tar', versao),))
                self.assertEqual((d.estado, d.alvo), (em.NAO_INSTALAVEL, None))
                self.assertIn('ainda traz tar afetado', d.motivo)
        # the newest APK is the installed one
        d = em.decidir('tar', '7.5.21', '7.5.24', self.INSTALADO, self.INSTALADO)
        self.assertEqual(d.estado, em.NAO_INSTALAVEL)

    def test_one_affected_path_is_enough_and_both_are_reported(self):
        instalado = lido('12.2.3-r1', ((PJ.format('tar'), 'tar', '7.5.21'), ('b/node_modules/tar/package.json', 'tar',
                                                                             '7.5.21')))
        novo = lido('12.2.3-r2', ((PJ.format('tar'), 'tar', '7.5.24'), ('b/node_modules/tar/package.json', 'tar',
                                                                       '7.5.21')))
        d = em.decidir('tar', '7.5.21', '7.5.24', instalado, novo)
        self.assertEqual((d.estado, d.caminhos), (em.NAO_INSTALAVEL, ((PJ.format('tar'), '7.5.24'),
                                                                      ('b/node_modules/tar/package.json', '7.5.21'))))

    def test_without_proof_nothing_is_decided(self):
        casos = {
            'não localizado': (self.decidir(((PJ.format('tar'), 'tar', '7.5.24'),), instalada='7.5.20'),
                               'não localizado'),
            'outro componente': (self.decidir(((PJ.format('tar'), 'tar', '7.5.24'),), componente='glob'),
                                 'não localizado'),
            'caminho ausente no mais novo': (self.decidir((('x/node_modules/tar/package.json', 'tar', '7.5.24'),)),
                                             'ausente de npm-12 12.2.3-r2'),
            'versão fora de X.Y.Z': (self.decidir(((PJ.format('tar'), 'tar', '7.5.24-beta.1'),)), 'fora do formato'),
            'linha sem correção': (self.decidir(((PJ.format('tar'), 'tar', '8.0.0'),)), 'linha sem correção'),
            'abaixo da instalada': (self.decidir(((PJ.format('tar'), 'tar', '7.5.20'),)), 'linha sem correção'),
            'sem corrigida': (self.decidir(((PJ.format('tar'), 'tar', '7.5.24'),), corrigida=''), 'nenhuma'),
            'corrigida fora de X.Y.Z': (self.decidir(((PJ.format('tar'), 'tar', '7.5.24'),), corrigida='7.5.24-rc.1'),
                                        'fora do formato'),
            'um caminho indeterminado e outro afetado': (
                em.decidir('tar', '7.5.21', '7.5.24',
                           lido('1', ((PJ.format('tar'), 'tar', '7.5.21'), ('b/node_modules/tar/package.json', 'tar',
                                                                           '7.5.21'))),
                           lido('2', ((PJ.format('tar'), 'tar', '7.5.21'),))), 'ausente'),
        }
        for nome, (d, motivo) in casos.items():
            with self.subTest(nome):
                self.assertEqual((d.estado, d.alvo), (em.SEM_PROVA, None))
                self.assertIn(motivo, d.motivo)


# --- the detector ----------------------------------------------------------------------------------------------------
NODE_SBOM = sbom(apk('R', 'nodejs-24', '24.11.0-r0', 'nodejs-24'), apk('N', 'npm-12', '12.2.3-r1', 'npm-12'),
                 {'SPDXID': 'T', 'name': 'tar', 'externalRefs': [
                     {'referenceType': 'purl', 'referenceLocator': 'pkg:npm/tar@7.5.21'}]},
                 relacoes=({'spdxElementId': 'N', 'relationshipType': 'CONTAINS', 'relatedSpdxElement': 'T'},))
ACHADO = vuln(CVE, 'tar', '7.5.21', '7.5.24', 'pkg:npm/tar@7.5.21', 'HIGH')


def wolfi(*apks, lidos=True):
    """The ``wolfi`` of x86_64 with the index of the given ``(bytes, record)`` APKs and, when ``lidos``, their reading."""
    indice = apkindex.Index([r for _, r in apks], 'x86_64')
    arq = {'indice': indice, 'comparador': dd.comparador_apk(),
           'fonte': {'url': 'https://packages.wolfi.dev/os/x86_64/APKINDEX.tar.gz', 'sha256': '0' * 64}}
    if lidos is not None:
        arq['apks'] = {(r['P'], r['V']): em.ler_apk(b, r['P'], r['V'], r) for b, r in apks} if lidos is True else lidos
    return {'x86_64': arq}


def node(wolfi_, *vulns, sbom_=NODE_SBOM):
    p = plataforma(None, 'nodejs24', sbom=sbom_, trivy=trivy(*(vulns or (ACHADO,)), classe='lang-pkgs',
                                                             tipo='node-pkg'))
    linha_lida = dd.linha_do_fornecedor('node', '24', FEED['fornecedores']['node'], AGORA)
    return dd.avaliar_unidade('nodejs24', 'r1-a1', (p,), Tabela({}, ('ANUNCIADA_SEM_PROVA', 'FORA_DA_FONTE')),
                              FEED['secdb'], linha_lida, None, None, AGORA, {CVE: oficial('HIGH')}, wolfi_)


def item_de(unidade):
    return next(a for a in unidade['achados'] if a['id'] == CVE)


class DetectorTest(unittest.TestCase):
    def test_a_fixed_newest_apk_makes_the_finding_installable(self):
        u = node(wolfi(npm12('12.2.3-r1', '7.5.21'), npm12('12.2.3-r2', '7.5.24')))
        a = item_de(u)
        self.assertEqual((a['wolfi'], a['acao'], u['acao']), (dd.INSTALAVEL, dd.RELEASE_NOVA, dd.RELEASE_NOVA))
        self.assertEqual(a['embutido'], {'componente': 'tar', 'dono': 'npm-12', 'instalado': '12.2.3-r1',
                                         'mais_novo': '12.2.3-r2', 'estado': em.INSTALAVEL,
                                         'motivo': 'npm-12 12.2.3-r2 traz tar corrigido em todos os caminhos',
                                         'caminhos': [[PJ.format('tar'), '7.5.24']], 'alvo': ['npm-12', '12.2.3-r2']})
        self.assertEqual(a['correcao_wolfi'], {'pacote': 'npm-12', 'versao': '12.2.3-r2',
                                               'construido_em': '2025-12-01T00:00:00Z',
                                               'fonte': wolfi()['x86_64']['fonte']})

    def test_an_affected_newest_apk_registers_the_finding(self):
        u = node(wolfi(npm12('12.2.3-r1', '7.5.21'), npm12('12.2.3-r2', '7.5.21')))
        a = item_de(u)
        self.assertEqual((a['wolfi'], a['acao'], u['acoes'].get(dd.REGISTRAR)), (dd.NAO_INSTALAVEL, dd.REGISTRAR, 1))
        self.assertEqual(a['embutido']['estado'], em.NAO_INSTALAVEL)
        self.assertNotIn('correcao_wolfi', a)
        # npm-12 is no runtime of the unit: only Wolfi fixes it, there is no vendor to ask
        self.assertEqual(a['fornecedor']['estado'], 'NAO_SE_APLICA')

    def test_the_installed_apk_being_the_newest_registers_it_too(self):
        a = item_de(node(wolfi(npm12('12.2.3-r1', '7.5.21'))))
        self.assertEqual((a['wolfi'], a['acao'], a['embutido']['mais_novo']), (dd.NAO_INSTALAVEL, dd.REGISTRAR,
                                                                               '12.2.3-r1'))

    def test_without_a_proven_apk_the_finding_stays_undetermined(self):
        r1, r2 = npm12('12.2.3-r1', '7.5.21'), npm12('12.2.3-r2', '7.5.24')
        casos = {
            'APK mais novo não capturado': (wolfi(r1, r2, lidos={('npm-12', '12.2.3-r1'): em.ler_apk(
                r1[0], 'npm-12', '12.2.3-r1', r1[1])}), 'APK não capturado'),
            'captura falhou': (wolfi(r1, r2, lidos={('npm-12', '12.2.3-r1'): 'a captura falhou: http_404'}),
                               'a captura falhou: http_404'),
            'dono ausente do índice': (wolfi(construir('outro', '1-r0', {})), 'ausente do índice assinado'),
        }
        for nome, (w, motivo) in casos.items():
            with self.subTest(nome):
                a = item_de(node(w))
                self.assertEqual((a['wolfi'], a['acao'], a['embutido']['estado']), (dd.SEM_PROVA, dd.INDETERMINADO,
                                                                                    em.SEM_PROVA))
                self.assertIn(motivo, a['embutido']['motivo'])

    def test_two_owner_apks_are_never_resolved(self):
        dois = sbom(*NODE_SBOM['packages'], apk('M', 'npm-12-extra', '12.2.3-r1', 'npm-12'),
                    relacoes=(*NODE_SBOM['relationships'],
                              {'spdxElementId': 'M', 'relationshipType': 'CONTAINS', 'relatedSpdxElement': 'T'}))
        a = item_de(node(wolfi(npm12('12.2.3-r1', '7.5.21'), npm12('12.2.3-r2', '7.5.24')), sbom_=dois))
        self.assertEqual((a['wolfi'], a['embutido']['estado']), (dd.SEM_PROVA, em.SEM_PROVA))
        self.assertIn('2 APKs donos', a['embutido']['motivo'])

    def test_a_caller_without_owner_apks_keeps_the_earlier_result(self):
        for w in (None, wolfi(npm12('12.2.3-r1', '7.5.21'), npm12('12.2.3-r2', '7.5.24'), lidos=None)):
            with self.subTest(apks=w is not None):
                a = item_de(node(w))
                self.assertEqual((a['wolfi'], a['acao']), (dd.SEM_PROVA, dd.INDETERMINADO))
                self.assertNotIn('embutido', a)

    def test_only_npm_findings_without_an_owner_version_are_read(self):
        w = wolfi(npm12('12.2.3-r1', '7.5.21'), npm12('12.2.3-r2', '7.5.24'))
        # an os-pkgs finding, a Go finding and an npm finding whose secdb gives a version: no embedded reading
        go = vuln('CVE-2026-1', 'stdlib', '1.25.0', '1.25.1', 'pkg:golang/stdlib@1.25.0')
        p = plataforma(None, 'nodejs24', sbom=NODE_SBOM, trivy=trivy(go, ACHADO, classe='lang-pkgs', tipo='node-pkg'))
        secdb = {**FEED['secdb'], 'npm-12': {'12.2.3-r2': [CVE]}}
        entradas = {'unidades': {'nodejs24': ('r1-a1', (p,))}, 'secdb': FEED['secdb'], 'wolfi': w}
        self.assertEqual(dd.pedidos_de_apk(entradas), {'x86_64': [('npm-12', '12.2.3-r1'), ('npm-12', '12.2.3-r2')],
                                                       'aarch64': []})
        self.assertEqual(dd.pedidos_de_apk({**entradas, 'secdb': secdb}), {'x86_64': [], 'aarch64': []})
        dono = p.sbom.dono('lang-pkgs', 'pkg:npm/tar@7.5.21')
        self.assertEqual(dd.apks_do_embutido(dono, {**p.achados[1], 'classe_trivy': 'os-pkgs'}, FEED['secdb'],
                                             w['x86_64']), ())
        a = item_de(dd.avaliar_unidade('nodejs24', 'r1-a1', (p,), Tabela({}, ('ANUNCIADA_SEM_PROVA', 'FORA_DA_FONTE')),
                                       secdb, dd.linha_do_fornecedor('node', '24', FEED['fornecedores']['node'], AGORA),
                                       None, None, AGORA, {CVE: oficial('HIGH')}, w))
        self.assertNotIn('embutido', a)

    def test_a_secdb_answer_is_never_overridden_by_the_apks(self):
        # the secdb of the owner's origin declares it not affected (version 0): the APKs are not read, even when the
        # newest one would say "installable"
        w = wolfi(npm12('12.2.3-r1', '7.5.21'), npm12('12.2.3-r2', '7.5.24'))
        p = plataforma(None, 'nodejs24', sbom=NODE_SBOM, trivy=trivy(ACHADO, classe='lang-pkgs', tipo='node-pkg'))
        secdb = {**FEED['secdb'], 'npm-12': {'0': [CVE]}}
        a = item_de(dd.avaliar_unidade('nodejs24', 'r1-a1', (p,), Tabela({}, ('ANUNCIADA_SEM_PROVA', 'FORA_DA_FONTE')),
                                       secdb, dd.linha_do_fornecedor('node', '24', FEED['fornecedores']['node'], AGORA),
                                       None, None, AGORA, {CVE: oficial('HIGH')}, w))
        self.assertEqual((a['wolfi'], a['acao']), (dd.NAO_AFETADO, dd.REGISTRAR))
        self.assertNotIn('embutido', a)
        self.assertEqual(dd.pedidos_de_apk({'unidades': {'nodejs24': ('r1-a1', (p,))}, 'secdb': secdb, 'wolfi': w}),
                         {'x86_64': [], 'aarch64': []})

    def test_a_purl_of_another_version_is_never_the_component(self):
        dono = sbom_dono.Dono(sbom_dono.PELO_SBOM, (sbom_dono.ApkDoSbom('npm-12', '12.2.3-r1', 'npm-12', 'x86_64'),), 'x')
        achado = {'classe_trivy': 'lang-pkgs', 'purl': 'pkg:npm/tar@7.5.20', 'instalada': '7.5.21'}
        self.assertEqual(dd.dono_do_embutido(dono, achado), (None, 'tar', 'a versão do PURL difere da instalada do achado'))
        self.assertEqual(dd.dono_do_embutido(dono, {**achado, 'purl': 'pkg:npm/tar@7.5.21'}), (dono.apks[0], 'tar', None))
        self.assertIsNone(dd.dono_do_embutido(dono, {**achado, 'purl': 'pkg:golang/tar@7.5.21'}))
        self.assertIsNone(dd.dono_do_embutido(dono, {**achado, 'classe_trivy': 'os-pkgs'}))
        self.assertIsNone(dd.dono_do_embutido(sbom_dono.Dono(sbom_dono.SEM_DONO, (), 'x'), achado))


# --- the loader and the capture --------------------------------------------------------------------------------------
class LoaderTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.agora = datetime.datetime(2026, 11, 19, 16, 0, tzinfo=datetime.timezone.utc)
        self.r1, self.r2 = npm12('12.2.3-r1', '7.5.21'), npm12('12.2.3-r2', '7.5.24')
        self.indice = apkindex.Index([self.r1[1], self.r2[1]], 'x86_64')

    def arquivo(self, nome, dados, obtido='2026-11-19T15:00:00Z'):
        with open(os.path.join(self.tmp.name, nome), 'wb') as handle:
            handle.write(dados)
        return {'arquivo': nome, 'sha256': hashlib.sha256(dados).hexdigest(), 'obtido_em': obtido,
                'url': f'https://packages.wolfi.dev/os/x86_64/{nome}'}

    def carregar(self, versoes):
        fontes = {}
        lidos = dd._apks_dono(self.tmp.name, {'apks_dono': {'x86_64': {'npm-12': versoes}}}, 'x86_64', self.indice,
                              self.agora, fontes)
        return lidos, fontes

    def test_each_apk_is_bound_or_left_as_its_reason(self):
        _, outro = npm12('12.2.3-r1', '7.5.99')
        lidos, fontes = self.carregar({
            '12.2.3-r1': self.arquivo('a', npm12('12.2.3-r1', '7.5.99')[0]),     # another control: does not bind
            '12.2.3-r2': self.arquivo('b', self.r2[0]),
            '12.2.3-r3': {'falha': 'http_404', 'url': 'u', 'obtido_em': '2026-11-19T15:00:00Z'}})
        self.assertIsInstance(lidos[('npm-12', '12.2.3-r2')], em.ApkLido)
        self.assertIn('não se vincula ao índice assinado', lidos[('npm-12', '12.2.3-r1')])
        self.assertEqual(lidos[('npm-12', '12.2.3-r3')], 'a captura falhou: http_404')
        self.assertEqual(fontes['apks_dono']['x86_64']['npm-12 12.2.3-r2']['estado'], 'LIDO')
        self.assertEqual(fontes['apks_dono']['x86_64']['npm-12 12.2.3-r3']['falha'], 'http_404')
        self.assertNotEqual(outro['C'], self.r1[1]['C'])

    def test_a_tampered_stale_or_malformed_entry_refuses_the_manifest(self):
        adulterado = {**self.arquivo('c', self.r2[0]), 'sha256': '0' * 64}
        velho = self.arquivo('d', self.r2[0], obtido='2026-11-17T15:00:00Z')
        for nome, versoes in (('SHA-256', {'12.2.3-r2': adulterado}), ('janela', {'12.2.3-r2': velho}),
                              ('versão', {'../x': self.arquivo('e', self.r2[0])}), ('entrada', {'12.2.3-r2': 'x'})):
            with self.subTest(nome):
                with self.assertRaises(dd.EntradaInvalida):
                    self.carregar(versoes)


class CaptureTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def test_each_owner_apk_is_read_by_get_and_a_failure_is_kept(self):
        bruto, _ = npm12('12.2.3-r2', '7.5.24')
        base = 'https://packages.wolfi.dev/os/x86_64/'
        rede = Rede(extra={base + 'npm-12-12.2.3-r2.apk': bruto}, falhas={})
        cap = captura.Capturador(self.tmp.name, obter=rede)
        manifesto = {}
        falhas, total = captura._apks_dono(cap, manifesto, {'x86_64': [('npm-12', '12.2.3-r1'), ('npm-12', '12.2.3-r2')],
                                                            'aarch64': []})
        self.assertEqual((falhas, total), (['x86_64 npm-12 12.2.3-r1'], 2))
        entrada = manifesto['apks_dono']['x86_64']['npm-12']['12.2.3-r2']
        self.assertEqual((entrada['url'], entrada['sha256']), (base + 'npm-12-12.2.3-r2.apk',
                                                               hashlib.sha256(bruto).hexdigest()))
        with open(os.path.join(self.tmp.name, entrada['arquivo']), 'rb') as handle:
            self.assertEqual(handle.read(), bruto)
        self.assertEqual(manifesto['apks_dono']['x86_64']['npm-12']['12.2.3-r1']['falha'], 'http_404')
        self.assertEqual({r['method'] for r in cap.registros}, {'GET'})
        self.assertTrue(all(r['label'].startswith('apk-x86_64-') for r in cap.registros))

    def test_a_name_that_cannot_form_a_url_is_never_asked(self):
        rede = Rede(extra={}, falhas={})
        cap = captura.Capturador(self.tmp.name, obter=rede)
        with self.assertRaises(captura.CapturaInvalida):
            captura._apks_dono(cap, {}, {'x86_64': [('npm-12', '../../x')]})
        self.assertEqual(cap.registros, [])


class EndToEndTest(CapturaBase):
    """The capture of the real fixtures with one npm finding the ``go-1.25`` APK contains: the capture asks exactly the
    owner APK (installed and newest are the same version in the signed fixture index), the manifest carries it, and the
    detector never decides from an APK that does not bind to the signed index."""

    # a real CVE the secdb of the go-1.25 origin does not list (one it lists is declared not affected: no APK asked)
    CVE_REAL = next(c for c in sorted(CVE5) if c.startswith('CVE-') and not any(
        c in ids for ids in FEED['secdb'].get('go-1.25', {}).values()))
    URL = 'https://packages.wolfi.dev/os/x86_64/go-1.25-1.25.12-r1.apk'

    def estavel(self, extra=None):
        achado = vuln(self.CVE_REAL, 'tar', '7.5.21', '7.5.24', 'pkg:npm/tar@7.5.21', 'HIGH')
        entrada = super().estavel({'go1-25-dev-x86_64': [achado]})
        documento = json.loads(json.dumps(SBOMS['go1-25-dev-x86_64']))
        dono = next(p['SPDXID'] for p in documento['packages'] if p.get('name') == 'go-1.25')
        documento['packages'].append({'SPDXID': 'SPDXRef-npm-tar', 'name': 'tar', 'externalRefs': [
            {'referenceType': 'purl', 'referenceLocator': 'pkg:npm/tar@7.5.21'}]})
        documento['relationships'].append({'spdxElementId': dono, 'relationshipType': 'CONTAINS',
                                           'relatedSpdxElement': 'SPDXRef-npm-tar'})
        for unidade in entrada['unidades']:
            for membro in unidade['membros']:
                if membro['membro'] == 'go1-25-dev':
                    membro['plataformas']['x86_64']['sbom'] = self.grava('go1-25-dev-x86_64-sbom-npm.json',
                                                                         json.dumps(documento).encode())
        return entrada

    def detectar(self):
        saida = os.path.join(self.tmp.name, 'deteccao')
        agora = AGORA_CAPTURA + datetime.timedelta(minutes=30)
        with contextlib.redirect_stdout(io.StringIO()):
            principal(['--entrada', os.path.join(self.saida, 'manifesto.json'),
                       '--agora', agora.strftime('%Y-%m-%dT%H:%M:%SZ'), '--saida', saida],
                      classificador=Tabela({**REAIS, ('tar', '*'): ('ANUNCIADA_SEM_PROVA', 'FORA_DA_FONTE')}),
                      catalogo=CATALOGO)
        with open(os.path.join(saida, 'deteccao.json'), encoding='utf-8') as handle:
            resultado = json.load(handle)
        unidade = next(u for u in resultado['unidades'] if u['unidade'] == 'go1-25')
        return resultado, next(a for a in unidade['achados'] if a['pacote'] == 'tar')

    def test_the_owner_apk_is_asked_carried_and_never_trusted_unbound(self):
        bruto, _ = construir('go-1.25', '1.25.12-r1', {PJ.format('tar'): pacote_json('tar', '7.5.24')})
        codigo, rede = self.capturar(Rede(extra={self.URL: bruto}))
        self.assertEqual(codigo, 0)
        self.assertEqual([u for u in rede.pedidos if u.endswith('.apk')], [self.URL])
        resumo = self.registros()['resumo']
        self.assertEqual((resumo['apks_pedidos'], resumo['falhas_de_apk']), (1, []))
        self.assertEqual(list(self.manifesto()['apks_dono']['x86_64']['go-1.25']), ['1.25.12-r1'])
        resultado, achado = self.detectar()
        self.assertEqual(resultado['formato_dados'], 4)
        self.assertEqual(resultado['fontes']['apks_dono']['x86_64']['go-1.25 1.25.12-r1']['estado'],
                         'não se vincula ao índice assinado: o SHA-1 do controle difere do C do índice assinado')
        self.assertEqual((achado['wolfi'], achado['acao'], achado['embutido']['estado']),
                         (dd.SEM_PROVA, dd.INDETERMINADO, em.SEM_PROVA))
        self.assertIn('não se vincula ao índice assinado', achado['embutido']['motivo'])

    def test_a_failed_owner_apk_is_a_non_essential_failure(self):
        codigo, _ = self.capturar(Rede())
        self.assertEqual(codigo, captura.COM_FALHAS)
        self.assertEqual(self.registros()['resumo']['falhas_de_apk'], ['x86_64 go-1.25 1.25.12-r1'])
        _, achado = self.detectar()
        self.assertEqual((achado['wolfi'], achado['embutido']['motivo']),
                         (dd.SEM_PROVA, 'go-1.25 1.25.12-r1: a captura falhou: http_404'))


if __name__ == '__main__':
    unittest.main()
