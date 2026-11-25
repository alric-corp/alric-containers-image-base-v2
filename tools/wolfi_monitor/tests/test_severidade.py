"""#215, D21-R1: the official severity of a finding, read from the CVE Record of cve.org.

The records are real (CVE Services API, read on 2026-11-24, ``fixtures/cve5-amostra.json``): an Oracle record
whose CNA says HIGH where the scanner's feed said CRITICAL, Microsoft records, Go records whose CNA gives no metric
and whose severity only CISA-ADP gives. The refusals are built by changing a real record, so each one is pinned to
the field it breaks.
"""
import copy
import json
import unittest

from tools.wolfi_monitor import severidade as sv
from tools.wolfi_monitor.tests import read_fixture

C5 = json.loads(read_fixture('cve5-amostra.json'))


def real(identificador):
    entrada = C5[identificador]
    return copy.deepcopy(entrada['documento']), dict(entrada['fonte'])


def ler(identificador, documento, fonte=None):
    return sv.ler(identificador, documento, fonte or {'url': 'u', 'sha256': '0' * 64, 'obtido_em': 't'})


class RealRecordsTest(unittest.TestCase):
    def test_oracle_cna_says_high_where_the_feed_said_critical(self):
        documento, fonte = real('CVE-2026-114938')
        r = ler('CVE-2026-114938', documento, fonte)
        self.assertEqual((r['estado'], r['valor'], r['nivel'], r['provedor'], r['metrica'], r['pontuacao']),
                         (sv.LIDA, 'HIGH', 'CNA', 'oracle', 'cvssV3_1', 8.1))
        self.assertEqual(r['vetor'], 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H')
        self.assertEqual(r['fonte'], fonte)                  # what was read can be found again: url, instant, SHA-256
        self.assertEqual(sv.politica(r), 'HIGH')

    def test_the_cna_container_is_read_before_the_adp_one(self):
        documento, _ = real('CVE-2026-114149')
        self.assertEqual(ler('CVE-2026-114149', documento)['nivel'], sv.CNA)
        # the ADP container is not mixed into a CNA answer: a worse ADP score changes nothing
        for adp in documento['containers']['adp']:
            adp['metrics'] = [{'cvssV3_1': {'baseScore': 9.9, 'baseSeverity': 'CRITICAL'}}]
            adp['providerMetadata'] = {'shortName': 'CISA-ADP'}
        r = ler('CVE-2026-114149', documento)
        self.assertEqual((r['valor'], r['nivel']), ('HIGH', sv.CNA))
        self.assertEqual([(o['nivel'], o['severidade']) for o in r['outras']], [(sv.ADP, 'CRITICAL')] * 1)

    def test_a_cna_without_metrics_leaves_it_to_cisa_adp_labelled_adp(self):
        documento, _ = real('CVE-2026-33818')                # the Go CNA gives no metric
        self.assertEqual(documento['containers']['cna']['metrics'], [])
        r = ler('CVE-2026-33818', documento)
        self.assertEqual((r['estado'], r['valor'], r['nivel'], r['provedor']), (sv.LIDA, 'HIGH', sv.ADP, 'CISA-ADP'))

    def test_a_third_party_cna_is_read_but_labelled_never_as_the_vendors(self):
        # VulnCheck, a vulnerability-intelligence company, is the CNA of the two libexpat records of the real fixtures
        terceiras = {i for i, e in C5.items() if e['documento']['containers']['cna']['providerMetadata']['shortName']
                     == 'VulnCheck'}
        self.assertEqual(len(terceiras), 2)
        for identificador in terceiras:
            documento, fonte = real(identificador)
            r = ler(identificador, documento, fonte)
            self.assertEqual((r['estado'], r['nivel'], r['provedor']), (sv.LIDA, sv.CNA_TERCEIRA, 'VulnCheck'))
            self.assertIn(r['valor'], sv.NIVEIS)                  # still read: the consumer decides what rests on it
            self.assertNotEqual(r['nivel'], sv.CNA)
        # the vendor's own CNAs stay CNA
        for identificador, provedor in (('CVE-2026-114938', 'oracle'), ('CVE-2026-114149', 'microsoft')):
            documento, _ = real(identificador)
            self.assertEqual((ler(identificador, documento)['nivel'], ler(identificador, documento)['provedor']),
                             (sv.CNA, provedor))
        # and the label is by the provider, not by the id
        documento, _ = real('CVE-2026-114938')
        documento['containers']['cna']['providerMetadata']['shortName'] = 'VulnCheck'
        self.assertEqual(ler('CVE-2026-114938', documento)['nivel'], sv.CNA_TERCEIRA)

    def test_digits_are_ascii_only(self):
        for identificador in ('CVE-٢٠٢٦-١١٤٩٣٨', 'CVE-２０２６-１１４９３８', 'CVE-2026-１１４９３８'):
            with self.subTest(identificador):
                self.assertFalse(sv.eh_cve(identificador))
                self.assertEqual(sv.nao_capturada(identificador)['estado'], sv.NAO_CVE)
        self.assertTrue(sv.eh_cve('CVE-2026-114938'))

    def test_every_real_record_of_the_fixtures_is_read(self):
        estados = {sv.ler(i, e['documento'], e['fonte'])['estado'] for i, e in C5.items()}
        self.assertEqual(estados, {sv.LIDA})
        self.assertGreater(len(C5), 30)

    def test_the_feed_and_the_official_severity_differ_on_real_findings(self):
        # CVE-2026-56857: the feed said LOW (Go stdlib), CISA-ADP says CRITICAL; CVE-2026-56858: HIGH vs MEDIUM
        documento, _ = real('CVE-2026-56857')
        self.assertEqual(ler('CVE-2026-56857', documento)['valor'], 'CRITICAL')
        documento, _ = real('CVE-2026-56858')
        self.assertEqual(ler('CVE-2026-56858', documento)['valor'], 'MEDIUM')


class RefusalTest(unittest.TestCase):
    def test_an_id_that_is_not_a_cve_has_no_record(self):
        for identificador in ('GHSA-4m4x-94xr-j9xp', 'CVE-26-1', 'cve-2026-1', '', None):
            with self.subTest(identificador):
                r = sv.ler(identificador, {}, None)
                self.assertEqual((r['estado'], r['valor']), (sv.NAO_CVE, None))
                self.assertEqual(sv.politica(r), sv.INDETERMINADA)
        self.assertEqual(sv.nao_capturada('GHSA-x')['estado'], sv.NAO_CVE)
        self.assertEqual(sv.nao_capturada('CVE-2026-1000')['estado'], sv.NAO_CAPTURADA)
        self.assertEqual(sv.sem_registro('CVE-2026-1000', 'http_404')['estado'], sv.SEM_REGISTRO)
        self.assertEqual(sv.sem_registro('GHSA-x', 'http_404')['estado'], sv.NAO_CVE)

    def test_the_record_must_be_the_one_asked_for_and_published(self):
        documento, _ = real('CVE-2026-114938')
        self.assertEqual(ler('CVE-2026-114939', documento)['estado'], sv.SEM_REGISTRO)       # another id's record
        errado = copy.deepcopy(documento)
        errado['dataType'] = 'CVE_RECORD_X'
        self.assertEqual(ler('CVE-2026-114938', errado)['estado'], sv.SEM_REGISTRO)
        rejeitado = copy.deepcopy(documento)
        rejeitado['cveMetadata']['state'] = 'REJECTED'
        r = ler('CVE-2026-114938', rejeitado)
        self.assertEqual((r['estado'], r['valor']), (sv.REJEITADA, None))
        self.assertEqual(ler('CVE-2026-114938', [])['estado'], sv.SEM_REGISTRO)
        sem_cna = copy.deepcopy(documento)
        del sem_cna['containers']['cna']
        self.assertEqual(ler('CVE-2026-114938', sem_cna)['estado'], sv.SEM_REGISTRO)

    def test_a_metric_that_the_cvss_band_does_not_confirm_makes_the_record_invalid(self):
        for severidade, pontuacao in (('CRITICAL', 8.1), ('HIGH', 6.9), ('HIGH', 9.0), ('LOW', 4.0), ('NONE', 0.0),
                                      ('MEDIUM', None), ('MEDIUM', '5.0'), ('HIGH', True), (None, 8.1)):
            with self.subTest(severidade=severidade, pontuacao=pontuacao):
                documento, _ = real('CVE-2026-114938')
                documento['containers']['cna']['metrics'][0]['cvssV3_1'].update(baseSeverity=severidade,
                                                                              baseScore=pontuacao)
                r = ler('CVE-2026-114938', documento)
                self.assertEqual((r['estado'], r['valor']), (sv.INVALIDA, None))
                self.assertEqual(sv.politica(r), sv.INDETERMINADA)

    def test_the_band_edges(self):
        for pontuacao, faixa in ((0.0, None), (0.1, 'LOW'), (3.9, 'LOW'), (4.0, 'MEDIUM'), (6.9, 'MEDIUM'),
                                 (7.0, 'HIGH'), (8.9, 'HIGH'), (9.0, 'CRITICAL'), (10.0, 'CRITICAL'),
                                 (10.1, None), (-1, None), (True, None), ('9', None), (None, None)):
            with self.subTest(pontuacao):
                self.assertEqual(sv.faixa(pontuacao), faixa)

    def test_a_record_without_a_usable_metric_gives_no_value(self):
        documento, _ = real('CVE-2026-114938')
        documento['containers']['cna']['metrics'] = []
        documento['containers']['adp'] = []
        r = ler('CVE-2026-114938', documento)
        self.assertEqual((r['estado'], r['valor'], r['provedor']), (sv.SEM_METRICA, None, 'oracle'))
        # an old CVSS 2.0 or other metric is not read
        documento['containers']['cna']['metrics'] = [{'cvssV2_0': {'baseScore': 9.0, 'baseSeverity': 'HIGH'}},
                                                     {'other': {'content': {}}}]
        self.assertEqual(ler('CVE-2026-114938', documento)['estado'], sv.SEM_METRICA)

    def test_only_cisa_adp_is_read_among_the_authorized_data_publishers(self):
        documento, _ = real('CVE-2026-33818')
        for adp in documento['containers']['adp']:
            adp['providerMetadata'] = {'shortName': 'siemens-SADP'}
        self.assertEqual(ler('CVE-2026-33818', documento)['estado'], sv.SEM_METRICA)

    def test_metrics_in_different_policy_classes_are_divergent_never_the_lower(self):
        documento, _ = real('CVE-2026-114938')
        documento['containers']['cna']['metrics'].append({'cvssV4_0': {'baseScore': 5.5, 'baseSeverity': 'MEDIUM'}})
        r = ler('CVE-2026-114938', documento)
        self.assertEqual((r['estado'], r['valor']), (sv.DIVERGENTE, None))
        self.assertEqual(sv.politica(r), sv.INDETERMINADA)
        # the same class settles on the highest, with v3.1 first on a tie
        documento, _ = real('CVE-2026-114938')
        documento['containers']['cna']['metrics'].append({'cvssV4_0': {'baseScore': 9.3, 'baseSeverity': 'CRITICAL'}})
        r = ler('CVE-2026-114938', documento)
        self.assertEqual((r['estado'], r['valor'], r['metrica']), (sv.LIDA, 'CRITICAL', 'cvssV4_0'))
        documento['containers']['cna']['metrics'] = [{'cvssV4_0': {'baseScore': 8.5, 'baseSeverity': 'HIGH'}},
                                                     {'cvssV3_1': {'baseScore': 7.5, 'baseSeverity': 'HIGH'}}]
        self.assertEqual(ler('CVE-2026-114938', documento)['metrica'], 'cvssV3_1')

    def test_a_malformed_container_is_not_read(self):
        documento, _ = real('CVE-2026-114938')
        documento['containers']['cna']['metrics'] = ['text']
        self.assertEqual(ler('CVE-2026-114938', documento)['estado'], sv.INVALIDA)
        documento['containers']['cna']['metrics'] = [{'cvssV3_1': 'text'}]
        self.assertEqual(ler('CVE-2026-114938', documento)['estado'], sv.INVALIDA)

    def test_the_policy_value_needs_a_read_state(self):
        self.assertEqual(sv.politica({'estado': sv.LIDA, 'valor': 'HIGH'}), 'HIGH')
        self.assertEqual(sv.politica({'estado': sv.SEM_METRICA, 'valor': 'HIGH'}), sv.INDETERMINADA)
        self.assertEqual(sv.politica({'estado': sv.LIDA, 'valor': 'NONE'}), sv.INDETERMINADA)
        self.assertEqual(sv.politica({}), sv.INDETERMINADA)


if __name__ == '__main__':
    unittest.main()
