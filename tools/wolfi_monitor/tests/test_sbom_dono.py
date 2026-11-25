"""#215, D23 item 6: the owner APK of a finding by the SBOM, and the owner version that carries the fix."""
import json
import unittest

from tools.wolfi_monitor import sbom_dono
from tools.wolfi_monitor.tests import read_fixture

SBOMS = json.loads(read_fixture('sbom-dono-amostra.json'))
FEED = json.loads(read_fixture('feed-vigente-amostra.json'))
STDLIB = 'pkg:golang/stdlib@1.25.12'
DOTNET = 'pkg:apk/wolfi/dotnet-10@10.0.114-r1?arch=x86_64&distro=wolfi'


def sbom(packages, relationships=()):
    return {'spdxVersion': 'SPDX-2.3', 'name': 'teste', 'packages': list(packages),
            'relationships': list(relationships)}


def apk(spdx_id, name, version, origin):
    return {'SPDXID': spdx_id, 'name': name, 'versionInfo': version, 'externalRefs': [
        {'referenceType': 'purl', 'referenceLocator': f'pkg:apk/wolfi/{name}@{version}?arch=x86_64&origin={origin}'}]}


def lang(spdx_id, purl):
    return {'SPDXID': spdx_id, 'name': 'lib', 'externalRefs': [{'referenceType': 'purl', 'referenceLocator': purl}]}


def contains(owner, child):
    return {'spdxElementId': owner, 'relationshipType': 'CONTAINS', 'relatedSpdxElement': child}


class RealOwnerTest(unittest.TestCase):
    """The stable SBOMs of 2026-11-19 (#209): go1-25-dev and dotnet10."""

    def test_go_stdlib_is_owned_by_go_1_25_through_contains(self):
        dono = sbom_dono.IndiceSbom(SBOMS['go1-25-dev-x86_64']).dono('lang-pkgs', STDLIB)
        self.assertEqual((dono.classe, dono.origens), (sbom_dono.PELO_SBOM, ('go-1.25',)))
        self.assertEqual({(a.nome, a.versao, a.arquitetura) for a in dono.apks}, {('go-1.25', '1.25.12-r1', 'x86_64')})

    def test_every_stdlib_finding_of_the_real_report_has_the_same_owner(self):
        indice = sbom_dono.IndiceSbom(SBOMS['go1-25-dev-x86_64'])
        vulns = [v for r in FEED['trivy']['go1-25-dev-x86_64']['Results'] for v in r.get('Vulnerabilities', [])]
        self.assertEqual(len([v for v in vulns if v['Severity'] == 'HIGH']), 12)
        for v in vulns:
            with self.subTest(v['VulnerabilityID']):
                self.assertEqual(indice.dono('lang-pkgs', v['PkgIdentifier']['PURL']).origens, ('go-1.25',))

    def test_os_finding_is_its_own_apk_with_the_origin_of_the_sbom(self):
        dono = sbom_dono.IndiceSbom(SBOMS['dotnet10-x86_64']).dono('os-pkgs', DOTNET)
        self.assertEqual((dono.classe, dono.origens), (sbom_dono.PROPRIO, ('dotnet-10',)))

    def test_the_directory_root_is_not_an_owner(self):
        # the real SBOM also has DocumentRoot-Directory-go-1.25 CONTAINS stdlib; it has no apk purl
        indice = sbom_dono.IndiceSbom(SBOMS['go1-25-dev-x86_64'])
        self.assertEqual([a.nome for a in indice.dono('lang-pkgs', STDLIB).apks], ['go-1.25'])


class AbsenceTest(unittest.TestCase):
    """Every form of absence becomes SEM_DONO or AMBIGUO, with the reason; a finding never disappears."""

    def test_no_purl(self):
        dono = sbom_dono.IndiceSbom(SBOMS['go1-25-dev-x86_64']).dono('lang-pkgs', '')
        self.assertEqual((dono.classe, dono.motivo), (sbom_dono.SEM_DONO, 'achado sem PURL'))

    def test_purl_absent_from_the_sbom(self):
        dono = sbom_dono.IndiceSbom(SBOMS['go1-25-dev-x86_64']).dono('lang-pkgs', 'pkg:golang/stdlib@1.26.1')
        self.assertEqual(dono.classe, sbom_dono.SEM_DONO)
        self.assertIn('ausente do SBOM', dono.motivo)

    def test_language_package_contained_by_no_apk(self):
        doc = sbom([lang('L', 'pkg:npm/x@1'), {'SPDXID': 'DIR', 'name': 'dir'}], [contains('DIR', 'L')])
        dono = sbom_dono.IndiceSbom(doc).dono('lang-pkgs', 'pkg:npm/x@1')
        self.assertEqual(dono.classe, sbom_dono.SEM_DONO)
        self.assertIn('nenhum APK', dono.motivo)

    def test_language_package_of_two_origins_is_ambiguous(self):
        doc = sbom([lang('L', 'pkg:npm/x@1'), apk('A', 'a', '1-r0', 'oa'), apk('B', 'b', '1-r0', 'ob')],
                   [contains('A', 'L'), contains('B', 'L')])
        dono = sbom_dono.IndiceSbom(doc).dono('lang-pkgs', 'pkg:npm/x@1')
        self.assertEqual((dono.classe, dono.origens), (sbom_dono.AMBIGUO, ('oa', 'ob')))

    def test_two_apks_of_one_origin_are_one_owner(self):
        doc = sbom([lang('L', 'pkg:npm/x@1'), apk('A', 'a', '1-r0', 'o'), apk('B', 'a-doc', '1-r0', 'o')],
                   [contains('A', 'L'), contains('B', 'L')])
        self.assertEqual(sbom_dono.IndiceSbom(doc).dono('lang-pkgs', 'pkg:npm/x@1').classe, sbom_dono.PELO_SBOM)

    def test_os_finding_whose_purl_is_not_an_apk(self):
        doc = sbom([lang('L', 'pkg:apk/wolfi/x@1-r0')])           # same purl, no apk-shaped reference with @
        doc['packages'][0]['externalRefs'][0]['referenceLocator'] = 'pkg:generic/x@1'
        dono = sbom_dono.IndiceSbom(doc).dono('os-pkgs', 'pkg:generic/x@1')
        self.assertEqual(dono.classe, sbom_dono.SEM_DONO)

    def test_apk_without_origin_qualifier_uses_its_name(self):
        doc = sbom([{'SPDXID': 'A', 'name': 'a', 'externalRefs': [
            {'referenceType': 'purl', 'referenceLocator': 'pkg:apk/wolfi/a@1-r0?arch=x86_64'}]}])
        self.assertEqual(sbom_dono.IndiceSbom(doc).dono('os-pkgs', 'pkg:apk/wolfi/a@1-r0').origens, ('a',))

    def test_not_an_spdx_document(self):
        for doc in ({}, {'spdxVersion': 'CycloneDX', 'packages': []}, {'spdxVersion': 'SPDX-2.3'},
                    {'spdxVersion': 'SPDX-2.3', 'packages': [{'name': 'sem id'}]}, []):
            with self.subTest(doc):
                with self.assertRaises(sbom_dono.SbomInvalido):
                    sbom_dono.IndiceSbom(doc)


class OwnerFixTest(unittest.TestCase):
    """The owner version that carries the fix: secdb first, then the version identity shown by the SBOM."""

    def dono_go(self):
        return sbom_dono.IndiceSbom(SBOMS['go1-25-dev-x86_64']).dono('lang-pkgs', STDLIB)

    def test_real_in_line_fix_by_identity(self):
        # CVE-2026-33818: no go-1.25 entry in secdb; the vendor fixed it in 1.25.13
        (fix,) = sbom_dono.correcoes_do_dono(self.dono_go(), 'CVE-2026-33818', '1.25.12',
                                             '1.25.13, 1.26.6, 1.27.0-rc.3', FEED['secdb'])
        self.assertEqual((fix.pacote, fix.instalada, fix.corrigida, fix.base),
                         ('go-1.25', '1.25.12-r1', '1.25.13-r0', sbom_dono.IDENTIDADE))

    def test_real_secdb_declares_the_origin_not_affected(self):
        (fix,) = sbom_dono.correcoes_do_dono(self.dono_go(), 'CVE-2026-111943', '1.25.12', '1.26.10, 1.27.3',
                                             FEED['secdb'])
        self.assertEqual((fix.corrigida, fix.base), (None, sbom_dono.SECDB))
        self.assertTrue(fix.motivo.startswith(sbom_dono.NAO_AFETADO))

    def test_fix_only_on_other_lines(self):
        (fix,) = sbom_dono.correcoes_do_dono(self.dono_go(), 'CVE-X', '1.25.12', '1.26.10, 1.27.3', {})
        self.assertIsNone(fix.corrigida)
        self.assertTrue(fix.motivo.startswith(sbom_dono.SO_EM_OUTRA_LINHA))

    def test_a_release_candidate_of_the_line_is_not_a_fix(self):
        (fix,) = sbom_dono.correcoes_do_dono(self.dono_go(), 'CVE-X', '1.25.12', '1.25.13-rc.1', {})
        self.assertTrue(fix.motivo.startswith(sbom_dono.SO_EM_OUTRA_LINHA))

    def test_secdb_with_two_versions_gives_both(self):
        fixes = sbom_dono.correcoes_do_dono(self.dono_go(), 'CVE-X', '1.25.12', '1.25.13',
                                            {'go-1.25': {'1.25.14-r0': ['CVE-X'], '1.25.13-r1': ['CVE-X']}})
        self.assertEqual([f.corrigida for f in fixes], ['1.25.13-r1', '1.25.14-r0'])
        self.assertEqual({f.base for f in fixes}, {sbom_dono.SECDB})

    def test_secdb_wins_over_identity(self):
        (fix,) = sbom_dono.correcoes_do_dono(self.dono_go(), 'CVE-X', '1.25.12', '1.25.13',
                                             {'go-1.25': {'1.25.13-r2': ['CVE-X']}})
        self.assertEqual((fix.corrigida, fix.base), ('1.25.13-r2', sbom_dono.SECDB))

    def test_owner_version_that_is_not_the_package_version_proves_nothing(self):
        doc = sbom([lang('L', 'pkg:golang/x@2.0.0'), apk('A', 'tool', '1.4.0-r0', 'tool')], [contains('A', 'L')])
        dono = sbom_dono.IndiceSbom(doc).dono('lang-pkgs', 'pkg:golang/x@2.0.0')
        (fix,) = sbom_dono.correcoes_do_dono(dono, 'CVE-X', '2.0.0', '2.0.1', {})
        self.assertIsNone(fix.corrigida)
        self.assertTrue(fix.motivo.startswith(sbom_dono.SEM_PROVA))

    def test_only_an_sbom_owner_derives_a_fix(self):
        for classe in (sbom_dono.PROPRIO, sbom_dono.AMBIGUO, sbom_dono.SEM_DONO):
            with self.subTest(classe):
                dono = sbom_dono.Dono(classe, (), '')
                self.assertEqual(sbom_dono.correcoes_do_dono(dono, 'CVE-X', '1', '2', {}), ())

    def test_upstream_numbers(self):
        cases = {'1.25.12-r1': (1, 25, 12), 'go1.25.12': (1, 25, 12), '3.13.18_git20261115-r1': (3, 13, 18),
                 '21.0.13.1-r0': (21, 0, 13, 1), 'v22.23.5': (22, 23, 5), 'x': (), None: ()}
        for text, numbers in cases.items():
            with self.subTest(text):
                self.assertEqual(sbom_dono.upstream(text), numbers)


class PurlEncodingTest(unittest.TestCase):
    """P3 of the reviews of #284: ``libstdc%2B%2B`` in a purl is the package ``libstdc++`` of the APKINDEX."""

    def test_the_name_version_and_origin_of_an_apk_are_decoded_and_the_purl_is_kept(self):
        purl = 'pkg:apk/wolfi/libstdc%2B%2B@14.2.0-r0?arch=x86_64&origin=gcc'
        documento = sbom([{'SPDXID': 'S', 'name': 'libstdc++', 'versionInfo': '14.2.0-r0', 'externalRefs': [
            {'referenceType': 'purl', 'referenceLocator': purl}]}])
        indice = sbom_dono.IndiceSbom(documento)
        (apk_,) = indice.apks()
        self.assertEqual((apk_.nome, apk_.versao, apk_.origem, apk_.purl),
                         ('libstdc++', '14.2.0-r0', 'gcc', 'pkg:apk/wolfi/libstdc%2B%2B@14.2.0-r0'))
        # the finding of the scanner carries the same encoded purl: the owner is still found by it
        self.assertEqual(indice.dono(sbom_dono.OS_PKGS, purl).apks, (apk_,))
        encoded_origin = sbom_dono.IndiceSbom(sbom([{'SPDXID': 'T', 'name': 'x', 'versionInfo': '1', 'externalRefs': [
            {'referenceType': 'purl', 'referenceLocator': 'pkg:apk/wolfi/x@1?origin=a%2Bb'}]}]))
        self.assertEqual(encoded_origin.apks()[0].origem, 'a+b')

    def test_a_name_without_encoding_is_unchanged(self):
        (apk_,) = sbom_dono.IndiceSbom(sbom([apk('A', 'openjdk-21-jre', '21.0.13.0.3-r0', 'openjdk-21')])).apks()
        self.assertEqual((apk_.nome, apk_.versao, apk_.origem), ('openjdk-21-jre', '21.0.13.0.3-r0', 'openjdk-21'))


if __name__ == '__main__':
    unittest.main()
