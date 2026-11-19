"""The closed classes of CL-14 §9 and their effect on the DEV SCAN verdict (#111).

Each test asserts the class and the gap that decided it, not only the verdict, so a test that
would pass on the J2 judge proves nothing new (each class and each absence has its own test).
Real data: the dotnet10 and go1-25-dev findings and the Wolfi index of 2026-11-19 (provenance in
tests/fixtures/scan_policy/PROCEDENCIA.md). Everything else is synthetic and labelled so.
"""
from datetime import datetime, timedelta, timezone
import itertools
import json
import pathlib
import unittest

from distroless_factory.adapters import scan_policy
from distroless_factory.adapters.apk_index import InstallabilityObservation
from distroless_factory.adapters.scan_policy import (DecScanJudge, ExceptionGap, FindingClass, InstallabilityGap,
                                                     NotInstallableEffect, ScanException)
from distroless_factory.adapters.verifier import PlatformScan, ScanFinding, SecretFinding
from distroless_factory.lifecycle.identity import BuildTag
from distroless_factory.lifecycle.model import Environment, ImageCandidate
from tests.unit.adapters.test_apk_index import real_observation

FIXTURES = pathlib.Path(__file__).resolve().parents[2] / 'fixtures' / 'scan_policy'
NOW = datetime(2026, 11, 19, 4, 0, tzinfo=timezone.utc)
A, B, C = NotInstallableEffect.REPROVA, NotInstallableEffect.REGISTRA, NotInstallableEffect.REPROVA_SALVO_EXCECAO
AMD64, ARM64 = 'linux/amd64', 'linux/arm64'


def image(artifact='dotnet10'):
    return ImageCandidate(artifact, 'sha256:' + '1' * 64, BuildTag.parse('191126-0400-r1-a1'))


def vuln(severity='HIGH', fixed='1.1-r0', pkg='libx', vid='CVE-2026-0001', result_class='os-pkgs',
         result_type='wolfi'):
    # Synthetic finding.
    return ScanFinding('t (wolfi 20230201)', vid, pkg, '1.0-r0', fixed, 'fixed' if fixed else 'affected', severity,
                       result_class, result_type)


def scan(*findings, platform=AMD64, secrets=()):
    return PlatformScan(platform, 'wolfi', '20230201', tuple(findings), tuple(secrets))


def observation(architecture='x86_64', packages=None, observed_at=NOW - timedelta(minutes=18)):
    # Synthetic index.
    return InstallabilityObservation('https://packages.wolfi.dev/os', 'wolfi', architecture, observed_at, 'a' * 64,
                                     packages or {'libx': ('1.0-r0',)})


def exception(**changes):
    # Synthetic owner exception.
    values = dict(environment=Environment.DEV, artifact='dotnet10', platform=AMD64,
                  vulnerability_id='CVE-2026-0001', package='libx', valid_from=NOW - timedelta(days=1),
                  valid_until=NOW + timedelta(days=1), decision='7000000001')
    values.update(changes)
    return ScanException(**values)


def judge(effect=A, installability=None, exceptions=None, clock=lambda: NOW, **extra):
    return DecScanJudge(installability=installability, exceptions=exceptions, not_installable=effect,
                        clock=clock if (installability is not None or exceptions is not None) else None, **extra)


def only(judge_, *scans_, artifact='dotnet10'):
    classified = judge_.classify(Environment.DEV, image(artifact), scans_)
    return classified[0] if len(classified) == 1 else classified


def verdict(judge_, *scans_, artifact='dotnet10'):
    return judge_.judge(Environment.DEV, image(artifact), scans_)


def legacy_satisfied(scans_):
    """The J2 judge of 79872ae2, restated: FAILED iff a CRITICAL/HIGH has a FixedVersion, or a secret."""
    return not any((item.severity in ('CRITICAL', 'HIGH') and bool(item.fixed_version))
                   for item_scan in scans_ for item in item_scan.findings) \
        and not any(item_scan.secrets for item_scan in scans_)


class ClassesTests(unittest.TestCase):
    """K-1 to K-4: one test per class, the class and the effect asserted."""

    def test_k1_no_fixed_version_is_sem_correcao_and_recorded(self):
        item = only(judge(), scan(vuln('CRITICAL', fixed='')))
        self.assertIs(item.finding_class, FindingClass.SEM_CORRECAO)
        self.assertIsNone(item.installability_gap)
        self.assertFalse(item.fails)
        conclusion = verdict(judge(), scan(vuln('CRITICAL', fixed='')))
        self.assertTrue(conclusion.satisfied)
        self.assertIn('without an available fix: 1', conclusion.detail)
        self.assertIn('SEM_CORRECAO=1', conclusion.detail)

    def test_k2_a_fix_offered_by_a_fresh_index_is_anunciada_instalavel_and_fails(self):
        source = (observation(packages={'libx': ('1.0-r0', '1.1-r0')}),)
        for effect in NotInstallableEffect:
            with self.subTest(effect=effect):
                item = only(judge(effect, source, () if effect is C else None), scan(vuln()))
                self.assertIs(item.finding_class, FindingClass.ANUNCIADA_INSTALAVEL)
                self.assertTrue(item.fails)
        conclusion = verdict(judge(A, source), scan(vuln()))
        self.assertFalse(conclusion.satisfied)
        self.assertIn('fixable CRITICAL/HIGH', conclusion.detail)
        self.assertIn('[ANUNCIADA_INSTALAVEL]', conclusion.detail)

    def test_k2_the_order_is_the_apk_order_not_the_text_order(self):
        # Synthetic: as text '1.10-r0' < '1.9-r0'; as APK versions 1.10 > 1.9.
        item = only(judge(B, (observation(packages={'libx': ('1.10-r0',)}),)), scan(vuln(fixed='1.9-r0')))
        self.assertIs(item.finding_class, FindingClass.ANUNCIADA_INSTALAVEL)
        item = only(judge(B, (observation(packages={'libx': ('1.9-r0',)}),)), scan(vuln(fixed='1.10-r0')))
        self.assertIs(item.finding_class, FindingClass.ANUNCIADA_NAO_INSTALAVEL)

    def test_k3_a_fix_not_offered_is_anunciada_nao_instalavel_with_the_effect_of_each_alternative(self):
        source = (observation(packages={'libx': ('1.0-r0',)}),)
        expected = {A: (True, False), B: (False, True), C: (True, False)}
        for effect, (fails, satisfied) in expected.items():
            with self.subTest(effect=effect):
                judge_ = judge(effect, source, () if effect is C else None)
                item = only(judge_, scan(vuln()))
                self.assertIs(item.finding_class, FindingClass.ANUNCIADA_NAO_INSTALAVEL)
                self.assertIsNone(item.installability_gap)
                self.assertIs(item.fails, fails)
                conclusion = verdict(judge_, scan(vuln()))
                self.assertIs(conclusion.satisfied, satisfied)
                self.assertIn(f'announced but not installable: {effect}', conclusion.detail)
                if fails:
                    self.assertIn('announced but not installable CRITICAL/HIGH', conclusion.detail)
                    self.assertNotIn('fixable CRITICAL/HIGH', conclusion.detail)

    def test_k4_an_exception_in_force_under_c_is_excecao_vigente_and_recorded(self):
        source = (observation(),)
        item = only(judge(C, source, (exception(),)), scan(vuln()))
        self.assertIs(item.finding_class, FindingClass.EXCECAO_VIGENTE)
        self.assertEqual(item.exception_decision, '7000000001')
        self.assertFalse(item.fails)
        conclusion = verdict(judge(C, source, (exception(),)), scan(vuln()))
        self.assertTrue(conclusion.satisfied)
        self.assertIn('EXCECAO_VIGENTE=1', conclusion.detail)

    def test_medium_and_low_never_fail_whatever_the_class(self):
        source = (observation(packages={'libx': ('1.0-r0', '1.1-r0')}),)
        for severity, effect in itertools.product(('MEDIUM', 'LOW', 'UNKNOWN', 'NEGLIGIBLE'), NotInstallableEffect):
            with self.subTest(severity=severity, effect=effect):
                self.assertFalse(only(judge(effect, source, () if effect is C else None), scan(vuln(severity))).fails)

    def test_every_finding_gets_exactly_one_class_and_the_detail_lists_all_five(self):
        conclusion = verdict(judge(), scan(vuln('LOW', fixed=''), vuln('HIGH')))
        for name in FindingClass:
            self.assertIn(f'{name}=', conclusion.detail)
        self.assertEqual(len(judge().classify(Environment.DEV, image(), (scan(vuln(), vuln(fixed='')),))), 2)


class InstallabilityAbsenceTests(unittest.TestCase):
    """K-5 to K-9: each absence of proof is ANUNCIADA_SEM_PROVA with its gap, and fails even under (b)."""

    def assert_gap(self, gap, item):
        self.assertIs(item.finding_class, FindingClass.ANUNCIADA_SEM_PROVA)
        self.assertIs(item.installability_gap, gap)
        self.assertTrue(item.fails)

    def test_k5_no_source_is_fonte_indisponivel(self):
        self.assert_gap(InstallabilityGap.FONTE_INDISPONIVEL, only(judge(B), scan(vuln())))
        conclusion = verdict(judge(B), scan(vuln()))
        self.assertFalse(conclusion.satisfied)
        self.assertIn('[ANUNCIADA_SEM_PROVA: FONTE_INDISPONIVEL]', conclusion.detail)

    def test_k6_an_index_of_another_architecture_is_arquitetura_divergente(self):
        only_x86 = (observation('x86_64', {'libx': ('1.0-r0',)}),)
        self.assert_gap(InstallabilityGap.ARQUITETURA_DIVERGENTE, only(judge(B, only_x86), scan(vuln(), platform=ARM64)))
        self.assert_gap(InstallabilityGap.ARQUITETURA_DIVERGENTE,
                        only(judge(B, only_x86), scan(vuln(), platform='linux/arm/v7')))
        self.assertFalse(verdict(judge(B, only_x86), scan(vuln(), platform=ARM64)).satisfied)

    def test_k6_each_platform_reads_the_index_of_its_own_architecture(self):
        both = (observation('x86_64', {'libx': ('1.0-r0',)}), observation('aarch64', {'libx': ('1.1-r0',)}))
        amd64, arm64 = judge(B, both).classify(Environment.DEV, image(),
                                               (scan(vuln()), scan(vuln(), platform=ARM64)))
        self.assertIs(amd64.finding_class, FindingClass.ANUNCIADA_NAO_INSTALAVEL)
        self.assertIs(arm64.finding_class, FindingClass.ANUNCIADA_INSTALAVEL)

    def test_k7_an_observation_outside_the_window_is_data_vencida(self):
        cases = {'older than 6 h': NOW - timedelta(hours=6, microseconds=1), 'in the future': NOW + timedelta(seconds=1)}
        for name, moment in cases.items():
            with self.subTest(case=name):
                self.assert_gap(InstallabilityGap.DATA_VENCIDA,
                                only(judge(B, (observation(observed_at=moment),)), scan(vuln())))
        edge = only(judge(B, (observation(observed_at=NOW - timedelta(hours=6)),)), scan(vuln()))
        self.assertIs(edge.finding_class, FindingClass.ANUNCIADA_NAO_INSTALAVEL)
        self.assertEqual(scan_policy.MAX_OBSERVATION_AGE, timedelta(hours=6))

    def test_k7_a_clock_without_a_utc_instant_is_data_vencida(self):
        def broken():
            raise OSError('no clock')
        for name, clock in {'naive': lambda: datetime(2026, 11, 19, 4), 'offset': lambda: NOW.astimezone(
                timezone(timedelta(hours=-3))), 'not a datetime': lambda: '2026-11-19T04:00Z', 'raises': broken}.items():
            with self.subTest(clock=name):
                self.assert_gap(InstallabilityGap.DATA_VENCIDA,
                                only(judge(B, (observation(),), clock=clock), scan(vuln())))

    def test_k8_a_finding_the_index_does_not_serve_is_fora_da_fonte(self):
        source = (observation(packages={'libx': ('1.0-r0',)}),)
        cases = {'language package': vuln(result_class='lang-pkgs', result_type='gobinary'),
                 'no class in the report': vuln(result_class='', result_type=''),
                 'another distribution': vuln(result_type='alpine'),
                 'language class with the distribution type': vuln(result_class='lang-pkgs'),
                 'OS class with a language type': vuln(result_type='gobinary'),
                 'a package the index does not name': vuln(pkg='liby')}
        for name, finding in cases.items():
            with self.subTest(case=name):
                self.assert_gap(InstallabilityGap.FORA_DA_FONTE, only(judge(B, source), scan(finding)))

    def test_k9_a_version_not_read_is_versao_ilegivel(self):
        cases = {'a list of fixed versions': ((observation(),), vuln(fixed='1.1-r0, 1.2-r0')),
                 'a fixed version the library refuses': ((observation(),), vuln(fixed='1.1bc')),
                 'an offered version the library refuses': ((observation(packages={'libx': ('1.0-r0', '2.0!')}),),
                                                            vuln())}
        for name, (source, finding) in cases.items():
            with self.subTest(case=name):
                self.assert_gap(InstallabilityGap.VERSAO_ILEGIVEL, only(judge(B, source), scan(finding)))

    def test_the_gaps_are_checked_in_the_order_of_the_contract(self):
        # Synthetic: a lang-pkgs finding with a list, on arm64, with a stale x86_64 index only.
        stale = (observation('x86_64', observed_at=NOW - timedelta(days=1)),)
        finding = vuln(fixed='1.1, 1.2', result_class='lang-pkgs', result_type='gobinary')
        self.assertIs(only(judge(B, stale), scan(finding, platform=ARM64)).installability_gap,
                      InstallabilityGap.ARQUITETURA_DIVERGENTE)
        self.assertIs(only(judge(B, stale), scan(finding)).installability_gap, InstallabilityGap.DATA_VENCIDA)
        self.assertIs(only(judge(B, (observation(),)), scan(finding)).installability_gap,
                      InstallabilityGap.FORA_DA_FONTE)
        self.assertEqual(list(InstallabilityGap), [InstallabilityGap.FONTE_INDISPONIVEL,
                                                   InstallabilityGap.ARQUITETURA_DIVERGENTE,
                                                   InstallabilityGap.DATA_VENCIDA, InstallabilityGap.FORA_DA_FONTE,
                                                   InstallabilityGap.VERSAO_ILEGIVEL])


class ExceptionAbsenceTests(unittest.TestCase):
    """K-10 to K-13: under (c), an exception that is missing, of another platform or out of date covers nothing."""

    def assert_not_covered(self, gap, exceptions, platform=AMD64):
        item = only(judge(C, (observation(), observation('aarch64')), exceptions), scan(vuln(), platform=platform))
        self.assertIs(item.finding_class, FindingClass.ANUNCIADA_NAO_INSTALAVEL)
        self.assertIs(item.exception_gap, gap)
        self.assertIsNone(item.exception_decision)
        self.assertTrue(item.fails)

    def test_k10_no_exception_source_is_fonte_indisponivel(self):
        self.assert_not_covered(ExceptionGap.FONTE_INDISPONIVEL, None)

    def test_k11_an_exception_of_another_platform_is_arquitetura_divergente(self):
        self.assert_not_covered(ExceptionGap.ARQUITETURA_DIVERGENTE, (exception(),), platform=ARM64)

    def test_k12_an_exception_out_of_its_validity_is_data_vencida(self):
        cases = {'expired at the instant': exception(valid_from=NOW - timedelta(days=2), valid_until=NOW),
                 'not yet valid': exception(valid_from=NOW + timedelta(seconds=1), valid_until=NOW + timedelta(days=1))}
        for name, item in cases.items():
            with self.subTest(case=name):
                self.assert_not_covered(ExceptionGap.DATA_VENCIDA, (item,))
        with self.subTest(case='clock without a UTC instant'):
            judge_ = judge(C, (observation(),), (exception(),), clock=lambda: datetime(2026, 11, 19, 4))
            item = only(judge_, scan(vuln()))
            self.assertIs(item.installability_gap, InstallabilityGap.DATA_VENCIDA)   # no proof, so no exception read
            self.assertTrue(item.fails)

    def test_k13_an_exception_for_something_else_is_sem_excecao(self):
        cases = {'another environment': exception(environment=Environment.HOM),
                 'another artifact': exception(artifact='dotnet10-dev'),
                 'another vulnerability': exception(vulnerability_id='CVE-2026-0002'),
                 'another package': exception(package='liby')}
        for name, item in cases.items():
            with self.subTest(case=name):
                self.assert_not_covered(ExceptionGap.SEM_EXCECAO, (item,))

    def test_an_exception_never_covers_a_fix_that_is_installable_or_not_proven(self):
        offered = (observation(packages={'libx': ('1.1-r0',)}),)
        self.assertIs(only(judge(C, offered, (exception(),)), scan(vuln())).finding_class,
                      FindingClass.ANUNCIADA_INSTALAVEL)
        self.assertIsNone(only(judge(C, offered, (exception(),)), scan(vuln())).exception_gap)
        stale = (observation(observed_at=NOW - timedelta(days=1)),)
        item = only(judge(C, stale, (exception(),)), scan(vuln()))
        self.assertIs(item.finding_class, FindingClass.ANUNCIADA_SEM_PROVA)
        self.assertTrue(item.fails)

    def test_two_exceptions_in_force_name_the_oldest_decision_by_id(self):
        item = only(judge(C, (observation(),), (exception(decision='10'), exception(decision='9'))), scan(vuln()))
        self.assertEqual(item.exception_decision, '9')


class ConstructionTests(unittest.TestCase):
    def test_the_dev_effect_in_force_is_reprova_salvo_excecao_by_d23(self):
        self.assertIs(scan_policy.NOT_INSTALLABLE_EFFECT_IN_FORCE, NotInstallableEffect.REPROVA_SALVO_EXCECAO)
        self.assertIs(DecScanJudge()._not_installable, NotInstallableEffect.REPROVA_SALVO_EXCECAO)

    def test_in_force_with_no_exception_source_a_not_installable_fix_still_fails(self):
        # D23 (c) as the DEV composition builds it: no exception is read, so nothing relaxes.
        judge_ = DecScanJudge(installability=(observation(),), clock=lambda: NOW)
        item = only(judge_, scan(vuln()))
        self.assertIs(item.finding_class, FindingClass.ANUNCIADA_NAO_INSTALAVEL)
        self.assertIs(item.exception_gap, ExceptionGap.FONTE_INDISPONIVEL)
        self.assertFalse(verdict(judge_, scan(vuln())).satisfied)

    def test_exceptions_are_read_only_under_c(self):
        for effect in (A, B):
            with self.subTest(effect=effect), self.assertRaisesRegex(ValueError, 'only under REPROVA_SALVO_EXCECAO'):
                DecScanJudge(exceptions=(), not_installable=effect, clock=lambda: NOW)

    def test_a_source_needs_a_clock(self):
        with self.assertRaisesRegex(ValueError, 'needs a clock'):
            DecScanJudge(installability=(observation(),))
        with self.assertRaisesRegex(ValueError, 'needs a clock'):
            DecScanJudge(exceptions=(), not_installable=C)

    def test_wrong_shapes_are_refused(self):
        bad = ({'installability': ()}, {'installability': [observation()]}, {'installability': (observation(), observation())},
               {'exceptions': [exception()], 'not_installable': C}, {'not_installable': 'REPROVA'},
               {'max_observation_age': timedelta(0)}, {'max_observation_age': 3600})
        for arguments in bad:
            with self.subTest(arguments=arguments), self.assertRaises((TypeError, ValueError)):
                DecScanJudge(clock=lambda: NOW, **arguments)

    def test_an_exception_is_bounded_and_names_its_decision(self):
        bad = ({'valid_until': NOW - timedelta(days=1)}, {'valid_from': NOW - timedelta(days=31), 'valid_until': NOW},
               {'valid_from': datetime(2026, 11, 18)}, {'decision': 'OWNER'}, {'decision': '0123'},
               {'platform': ''}, {'environment': 'DEV'})
        for changes in bad:
            with self.subTest(changes=changes), self.assertRaises((TypeError, ValueError)):
                exception(**changes)
        self.assertEqual(scan_policy.MAX_EXCEPTION_VALIDITY, timedelta(days=30))
        exception(valid_from=NOW - timedelta(days=30), valid_until=NOW)   # exactly 30 days is accepted


def document(*items, environment='DEV', schema=1):
    # Synthetic exceptions file of D23, item 3.
    return {'schema': schema, 'environment': environment, 'exceptions': list(items)}


def entry(**changes):
    values = {'artifact': 'dotnet10', 'platform': AMD64, 'vulnerability_id': 'CVE-2026-114149',
              'package': 'dotnet-10', 'valid_from': '2026-11-19T00:00:00Z', 'valid_until': '2026-12-19T00:00:00Z',
              'decision': '7011386740'}
    values.update(changes)
    return values


class ExceptionsDocumentTests(unittest.TestCase):
    """K-16: the exceptions file of one environment (D23, item 3), read strictly."""

    def test_k16_a_valid_document_gives_the_exceptions_of_its_environment(self):
        (item,) = scan_policy.scan_exceptions_from_document(document(entry()), Environment.DEV)
        self.assertEqual(item, ScanException(Environment.DEV, 'dotnet10', AMD64, 'CVE-2026-114149', 'dotnet-10',
                                             datetime(2026, 11, 19, tzinfo=timezone.utc),
                                             datetime(2026, 12, 19, tzinfo=timezone.utc), '7011386740'))
        self.assertEqual(scan_policy.scan_exceptions_from_document(document(), Environment.DEV), ())

    def test_k16_a_document_of_another_environment_is_refused(self):
        with self.assertRaisesRegex(ValueError, "of 'HOM' read for DEV"):
            scan_policy.scan_exceptions_from_document(document(entry(), environment='HOM'), Environment.DEV)

    def test_k16_any_other_shape_is_refused(self):
        extra = entry(); extra['note'] = 'x'
        missing = entry(); del missing['decision']
        bad = {'another schema': document(entry(), schema=2), 'schema as text': document(entry(), schema='1'),
               'an extra key': document(extra), 'a missing key': document(missing),
               'an offset instead of Z': document(entry(valid_from='2026-11-19T00:00:00+00:00')),
               'a fraction of second': document(entry(valid_from='2026-11-19T00:00:00.5Z')),
               'no zone': document(entry(valid_from='2026-11-19T00:00:00')),
               'more than 30 days': document(entry(valid_until='2026-12-19T00:00:01Z')),
               'a decision that is not a comment id': document(entry(decision='D23')),
               'exceptions not a list': {'schema': 1, 'environment': 'DEV', 'exceptions': {}},
               'a top-level key more': {**document(entry()), 'extra': 1}, 'not an object': [entry()]}
        for name, value in bad.items():
            with self.subTest(case=name), self.assertRaises((ValueError, TypeError)):
                scan_policy.scan_exceptions_from_document(value, Environment.DEV)
        with self.assertRaises(TypeError):
            scan_policy.scan_exceptions_from_document(document(), 'DEV')

    def test_k16_the_exceptions_read_cover_the_real_dotnet10_case(self):
        items = scan_policy.scan_exceptions_from_document(
            document(entry(), entry(platform=ARM64)), Environment.DEV)
        judge_ = DecScanJudge(installability=(real_observation('x86_64'), real_observation('aarch64')),
                              exceptions=items, clock=lambda: NOW)
        findings = json.loads((FIXTURES / 'achados-reais-20261119.json').read_text())['achados']
        scans_ = tuple(scan(ScanFinding(item['Target'], item['VulnerabilityID'], item['PkgName'], item['InstalledVersion'],
                                        item['FixedVersion'], item['Status'], item['Severity'], item['Class'],
                                        item['Type']), platform=item['platform'])
                       for item in findings if item['PkgName'] == 'dotnet-10')
        self.assertTrue(verdict(judge_, *scans_, artifact='dotnet10').satisfied)
        self.assertEqual({item.finding_class for item in judge_.classify(Environment.DEV, image('dotnet10'), scans_)},
                         {FindingClass.EXCECAO_VIGENTE})


class SameVerdictAsTheJ2Tests(unittest.TestCase):
    """K-14: the DEV composition builds DecScanJudge() with no source; its verdict equals the J2 judge on every combination."""

    def test_the_default_judge_gives_the_j2_verdict_on_every_combination(self):
        severities = ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN', 'WEIRD')
        fixed = ('', '1.1-r0', '1.1, 1.2', ' ')
        kinds = (('os-pkgs', 'wolfi'), ('lang-pkgs', 'gobinary'), ('', ''))
        cases = 0
        for severity, fix, (result_class, result_type), secret in itertools.product(severities, fixed, kinds, (False, True)):
            secrets = (SecretFinding('t', 'aws-access-key-id', 'AWS', 'CRITICAL', 'AWS'),) if secret else ()
            scans_ = (scan(vuln(severity, fix, result_class=result_class, result_type=result_type), secrets=secrets),
                      scan(platform=ARM64))
            with self.subTest(severity=severity, fixed=fix, kind=result_class, secret=secret):
                self.assertIs(verdict(DecScanJudge(), *scans_).satisfied, legacy_satisfied(scans_))
            cases += 1
        self.assertEqual(cases, 144)

    def test_the_default_judge_never_reads_a_clock(self):
        self.assertIsNone(DecScanJudge()._clock)


class RealCasesOf20261119Tests(unittest.TestCase):
    """The dotnet10 and go1-25-dev findings of 2026-11-19 against the Wolfi index of 03:42Z."""

    def setUp(self):
        document = json.loads((FIXTURES / 'achados-reais-20261119.json').read_text())
        self.findings = {}
        for item in document['achados']:
            finding = ScanFinding(item['Target'], item['VulnerabilityID'], item['PkgName'], item['InstalledVersion'],
                                  item['FixedVersion'], item['Status'], item['Severity'], item['Class'], item['Type'])
            self.findings.setdefault((item['PkgName'], item['platform']), []).append(finding)
        self.index = (real_observation('x86_64'), real_observation('aarch64'))

    def dotnet10(self):
        return (scan(*self.findings[('dotnet-10', AMD64)]), scan(*self.findings[('dotnet-10', ARM64)], platform=ARM64))

    def test_dotnet10_is_anunciada_nao_instalavel_on_both_architectures(self):
        for item in judge(A, self.index).classify(Environment.DEV, image(), self.dotnet10()):
            with self.subTest(platform=item.platform):
                self.assertEqual((item.finding.vulnerability_id, item.finding.fixed_version),
                                 ('CVE-2026-114149', '10.0.115-r0'))
                self.assertIs(item.finding_class, FindingClass.ANUNCIADA_NAO_INSTALAVEL)

    def test_dotnet10_verdict_under_each_alternative(self):
        both = (exception(vulnerability_id='CVE-2026-114149', package='dotnet-10'),
                exception(vulnerability_id='CVE-2026-114149', package='dotnet-10', platform=ARM64))
        expected = {'a': (judge(A, self.index), False), 'b': (judge(B, self.index), True),
                    'c without exception': (judge(C, self.index, ()), False),
                    'c with amd64 only': (judge(C, self.index, both[:1]), False),
                    'c with both platforms': (judge(C, self.index, both), True)}
        for name, (judge_, satisfied) in expected.items():
            with self.subTest(alternative=name):
                self.assertIs(verdict(judge_, *self.dotnet10()).satisfied, satisfied)

    def test_go1_25_dev_stays_failed_under_every_alternative(self):
        go = scan(*self.findings[('stdlib', AMD64)])
        self.assertEqual(len(go.findings), 12)
        for effect in NotInstallableEffect:
            judge_ = judge(effect, self.index, () if effect is C else None)
            with self.subTest(effect=effect):
                for item in judge_.classify(Environment.DEV, image('go1-25-dev'), (go,)):
                    self.assertIs(item.finding_class, FindingClass.ANUNCIADA_SEM_PROVA)
                    self.assertIs(item.installability_gap, InstallabilityGap.FORA_DA_FONTE)
                self.assertFalse(verdict(judge_, go, artifact='go1-25-dev').satisfied)

    def test_nodejs22_against_the_real_index(self):
        # Synthetic findings over the real index: 22.23.5 is announced, 22.23.2-r1 is the newest offered.
        late = vuln(fixed='22.23.5-r0', pkg='nodejs-22')
        offered = vuln(fixed='22.23.2-r0', pkg='nodejs-22')
        self.assertIs(only(judge(A, self.index), scan(late)).finding_class, FindingClass.ANUNCIADA_NAO_INSTALAVEL)
        self.assertIs(only(judge(A, self.index), scan(offered)).finding_class, FindingClass.ANUNCIADA_INSTALAVEL)


if __name__ == '__main__':
    unittest.main()
