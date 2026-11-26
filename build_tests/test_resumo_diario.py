"""Tests for pipeline/scripts/resumo_diario.py (#220): the daily summary and the owner's notice rule.

Every detection here is a fixture in the form of the output of the #215 detection (esquema 1), held in
memory; none is a fact of a real run. The script is not the installed package, so it is loaded by path,
as the other tests of build_tests/ do. Run, without network:

    <python> -m unittest discover -s build_tests -t build_tests -p 'test_resumo_diario.py' -v
"""
import ast
from datetime import datetime, timedelta, timezone
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / 'pipeline' / 'scripts' / 'resumo_diario.py'
spec = importlib.util.spec_from_file_location('resumo_diario', SCRIPT)
rd = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rd)

SEEN = '2026-11-19T16:00:00Z'
NOW = '2026-11-19T18:00:00Z'
FORMAT = '%Y-%m-%dT%H:%M:%SZ'
DAY = timedelta(days=1)


def at(text):
    return datetime.strptime(text, FORMAT).replace(tzinfo=timezone.utc)


def instant(value):
    return value.strftime(FORMAT)


def finding(cve, action='REGISTRAR', member='m1', arch='x86_64', **extra):
    return {'id': cve, 'acao': action, 'membro': member, 'arquitetura': arch, 'severidade': 'HIGH', **extra}


def trigger(cve, state='VENCIDO', rule='72h', earliest='2026-11-10T00:00:00Z', latest='2026-11-11T00:00:00Z'):
    return {'achado': cve, 'membro': 'm1', 'arquitetura': 'x86_64', 'tipo': 'CORRECAO_SO_NO_FORNECEDOR',
            'regra': rule, 'inicio_mais_cedo': earliest, 'inicio_mais_tarde': latest, 'prazo_72h': state}


def unit(name, action='NENHUMA', findings=(), triggers=(), **extra):
    return {'unidade': name, 'release': 'r1-a1', 'acao': action, 'achados': list(findings),
            'gatilhos_seletor': list(triggers), 'acoes': {}, **extra}


def detection(*units, seen=SEEN):
    return {'esquema': 1, 'ferramenta': 'tools/wolfi_monitor/detecta_diaria', 'agora': seen, 'unidades': list(units)}


def count(name, cve, desde, confirmed, **extra):
    return {'unidade': name, 'achado': cve, 'desde': desde, 'confirmado_em': confirmed, 'estado': 'CONFIRMADA',
            'indeterminado_desde': None, 'motivo': None, **extra}


def previous(name, cve, desde, *, seen='2026-11-18T16:00:00Z', now='2026-11-18T18:00:00Z'):
    """The state of the day before, as this module writes it, with one count running."""
    return {'registro': 'resumo-diario', 'esquema': 2, 'agora': now, 'deteccao_agora': seen,
            'contagens': [count(name, cve, desde, seen)]}


def registered(name='go1-25', cve='CVE-1'):
    return unit(name, 'REGISTRAR', [finding(cve)])


def day_of(number):
    return instant(at(SEEN) + number * DAY)


def run(number, *units, before=None, **options):
    """One daily run at day ``number``; ``before`` is the summary of the run before, carried as the workflow
    carries it: through the marker of its published body, never in memory."""
    state = None if before is None else rd.read_marker(rd.compose(before))
    return rd.summarize(detection(*units, seen=day_of(number)), now=instant(at(day_of(number)) + timedelta(hours=2)),
                        previous=state, **options)


def counts_of(summary):
    return {(item['unidade'], item['achado']): item for item in summary['contagens']}


class NoticeTests(unittest.TestCase):
    def test_no_failure_and_no_30_days_gives_no_notice(self):
        """Every kind of unit, a count of 29 days and no failure: nothing to tell the owner."""
        found = rd.summarize(detection(
            unit('a', 'NENHUMA'), unit('b', 'ROTA_ALTERNATIVA', [finding('C', 'ROTA_ALTERNATIVA')],
                                       [trigger('C', 'NAO_VENCIDO')]),
            registered('c'), unit('d', 'SAIDA'), unit('e', 'INDETERMINADO'), unit('f', 'RELEASE_NOVA'),
            unit('g', 'SEM_RELEASE_STABLE')),
            now=NOW, previous=previous('c', 'CVE-1', instant(at(SEEN) - timedelta(days=29))))
        self.assertEqual((found['avisar'], found['avisos']), (False, []))

    def test_the_limit_of_30_days(self):
        """D21: more than 30 days (P1 of #220, alternative a): 29 and exactly 30 days are silent."""
        for elapsed, expected in ((timedelta(days=29), False), (timedelta(days=30), False),
                                  (timedelta(days=30, seconds=1), True), (timedelta(days=31), True)):
            with self.subTest(elapsed=elapsed):
                desde = instant(at(SEEN) - elapsed)
                found = rd.summarize(detection(registered()), now=NOW, previous=previous('go1-25', 'CVE-1', desde))
                row = found['unidades'][0]
                self.assertIs(found['avisar'], expected)
                self.assertIs(row['sem_correcao'][0]['avisa'], expected)
                self.assertEqual(row['sem_correcao'][0]['desde'], desde)
                self.assertEqual(row['estado'], 'SEM_CORRECAO_ALEM_DE_30_DIAS' if expected else 'SEM_CORRECAO')
                self.assertEqual(found['avisos'], [{'motivo': 'SEM_CORRECAO_ALEM_DE_30_DIAS', 'unidade': 'go1-25',
                                                    'achado': 'CVE-1', 'desde': desde, 'confirmado_em': SEEN,
                                                    'dias': round(elapsed / timedelta(days=1), 3),
                                                    'estado': 'CONFIRMADA'}]
                                 if expected else [])

    def test_a_failure_notifies(self):
        for kind in ('GATE_REPROVADO', 'CADEIA_PARADA'):
            with self.subTest(kind=kind):
                failure = {'unidade': 'a', 'tipo': kind, 'etapa': 'scan', 'detalhe': 'HIGH sem correção'}
                found = rd.summarize(detection(unit('a'), unit('b')), now=NOW, failures=[failure])
                self.assertIs(found['avisar'], True)
                self.assertEqual(found['avisos'], [{'motivo': 'FALHA', 'unidade': 'a', 'tipo': kind,
                                                    'etapa': 'scan', 'detalhe': 'HIGH sem correção'}])
                self.assertEqual([row['estado'] for row in found['unidades']], ['FALHA', 'SEM_PENDENCIA'])

    def test_failure_and_30_days_are_both_notified(self):
        desde = instant(at(SEEN) - timedelta(days=40))
        found = rd.summarize(detection(registered()), now=NOW, previous=previous('go1-25', 'CVE-1', desde),
                             failures=[{'unidade': 'go1-25', 'tipo': 'CADEIA_PARADA', 'etapa': 'promote'}])
        self.assertEqual([item['motivo'] for item in found['avisos']], ['FALHA', 'SEM_CORRECAO_ALEM_DE_30_DIAS'])
        self.assertEqual(found['unidades'][0]['estado'], 'FALHA')

    def test_the_notice_repeats_while_its_condition_holds(self):
        """P2 of #220, alternative a: the day after the 30 days, the notice comes again."""
        first = rd.summarize(detection(registered()), now=NOW,
                             previous=previous('go1-25', 'CVE-1', instant(at(SEEN) - timedelta(days=31))))
        second = rd.summarize(detection(registered(), seen='2026-11-20T16:00:00Z'), now='2026-11-20T18:00:00Z',
                              previous=rd.state(first))
        self.assertIs(first['avisar'], True)
        self.assertIs(second['avisar'], True)
        self.assertEqual(second['avisos'][0]['dias'], 32.0)

    def test_an_indeterminate_or_overdue_unit_alone_does_not_notify(self):
        """Only a failure, a failed reading or the 30 days notify: an overdue 72-hour trigger is the selector's (#216)."""
        found = rd.summarize(detection(unit('a', 'INDETERMINADO'), unit(
            'b', 'ROTA_ALTERNATIVA', [finding('C', 'ROTA_ALTERNATIVA')], [trigger('C', 'VENCIDO')])), now=NOW)
        self.assertIs(found['avisar'], False)

    def test_a_failed_reading_notifies(self):
        found = rd.summarize(detection(unit('a')), now=NOW,
                             read_failures=[{'fonte': 'CADEIA', 'codigo': 'LISTAGEM_INCOMPLETA'}])
        self.assertIs(found['avisar'], True)
        self.assertEqual(found['avisos'], [{'motivo': 'LEITURA', 'fonte': 'CADEIA', 'codigo': 'LISTAGEM_INCOMPLETA'}])

    def test_a_failure_of_a_unit_outside_the_detection_is_still_a_notice(self):
        found = rd.summarize(detection(unit('a')), now=NOW,
                             failures=[{'unidade': 'z', 'tipo': 'CADEIA_PARADA', 'etapa': 'ciclo'}])
        self.assertEqual([(item['motivo'], item['unidade']) for item in found['avisos']], [('FALHA', 'z')])
        self.assertEqual([row['unidade'] for row in found['unidades']], ['a'])


class CountTests(unittest.TestCase):
    def test_the_first_day_starts_at_the_detection(self):
        row = rd.summarize(detection(registered()), now=NOW)['unidades'][0]
        self.assertEqual(row['sem_correcao'], [{
            'unidade': 'go1-25', 'achado': 'CVE-1', 'desde': SEEN, 'confirmado_em': SEEN, 'estado': 'CONFIRMADA',
            'indeterminado_desde': None, 'motivo': None, 'dias': 0.0, 'aviso_apos': '2026-12-19T16:00:00Z',
            'avisa': False}])

    def test_the_count_is_carried_from_the_day_before(self):
        first = rd.summarize(detection(registered()), now=NOW)
        second = rd.summarize(detection(registered(), seen='2026-11-20T16:00:00Z'), now='2026-11-20T18:00:00Z',
                              previous=rd.state(first))
        self.assertEqual(second['unidades'][0]['sem_correcao'][0]['desde'], SEEN)
        self.assertEqual(second['unidades'][0]['sem_correcao'][0]['dias'], 1.0)

    def test_a_finding_that_leaves_registrar_starts_again(self):
        first = rd.summarize(detection(registered()), now=NOW)
        fixed = rd.summarize(detection(unit('go1-25', 'ROTA_ALTERNATIVA', [finding('CVE-1', 'ROTA_ALTERNATIVA')],
                                            [trigger('CVE-1', 'NAO_VENCIDO')]), seen='2026-11-20T16:00:00Z'),
                             now='2026-11-20T18:00:00Z', previous=rd.state(first))
        again = rd.summarize(detection(registered(), seen='2026-11-21T16:00:00Z'), now='2026-11-21T18:00:00Z',
                             previous=rd.state(fixed))
        self.assertEqual(fixed['unidades'][0]['sem_correcao'], [])
        self.assertEqual(again['unidades'][0]['sem_correcao'][0]['desde'], '2026-11-21T16:00:00Z')

    def test_one_finding_in_two_members_counts_once(self):
        findings = [finding('CVE-1', member='go1-25'), finding('CVE-1', member='go1-25-dev', arch='aarch64'),
                    finding('CVE-2')]
        row = rd.summarize(detection(unit('go1-25', 'REGISTRAR', findings)), now=NOW)['unidades'][0]
        self.assertEqual([item['achado'] for item in row['sem_correcao']], ['CVE-1', 'CVE-2'])

    def test_a_count_of_another_unit_is_not_carried(self):
        found = rd.summarize(detection(registered('a')), now=NOW,
                             previous=previous('b', 'CVE-1', instant(at(SEEN) - timedelta(days=40))))
        self.assertEqual(found['unidades'][0]['sem_correcao'][0]['desde'], SEEN)
        # the count of the unit that is not in the document is held, never carried as a count of 'a' and never dropped
        self.assertEqual([(item['unidade'], item['estado'], item['motivo']) for item in found['contagens']],
                         [('a', 'CONFIRMADA', None), ('b', 'INDETERMINADA', 'UNIDADE_AUSENTE')])
        self.assertEqual([item['unidade'] for item in found['avisos']], ['b'])


class IndeterminateCountTests(unittest.TestCase):
    """The defect of the review of #220 (P3-1): an indeterminate day reset the count of the 30 days. The rule:
    an indeterminate state neither resets the count nor advances it as a proven "no fix"."""

    def three_days(self, middle):
        """A finding proven REGISTRAR on day 0, the ``middle`` units on day 1, REGISTRAR again on day 2."""
        first = run(0, registered())
        held = run(1, *middle, before=first)
        again = run(2, registered(), before=held)
        return first, held, again

    def test_an_indeterminate_unit_holds_the_count_and_the_next_proof_continues_it(self):
        _, held, again = self.three_days([unit('go1-25', 'INDETERMINADO')])
        item = counts_of(held)[('go1-25', 'CVE-1')]
        self.assertEqual((item['desde'], item['confirmado_em'], item['estado'], item['motivo']),
                         (SEEN, SEEN, 'INDETERMINADA', 'UNIDADE_INCONCLUSIVA'))
        self.assertEqual(item['dias'], 0.0)               # the hole did not advance the count
        self.assertEqual(item['indeterminado_desde'], '2026-11-20T18:00:00Z')
        item = counts_of(again)[('go1-25', 'CVE-1')]
        self.assertEqual((item['desde'], item['confirmado_em'], item['estado'], item['dias']),
                         (SEEN, day_of(2), 'CONFIRMADA', 2.0))
        self.assertIsNone(item['indeterminado_desde'])
        self.assertIsNone(item['motivo'])

    def test_the_finding_itself_indeterminate_holds_the_count(self):
        _, held, again = self.three_days([unit('go1-25', 'REGISTRAR', [finding('CVE-1', 'INDETERMINADO')])])
        self.assertEqual(counts_of(held)[('go1-25', 'CVE-1')]['motivo'], 'ACHADO_INDETERMINADO')
        self.assertEqual(counts_of(again)[('go1-25', 'CVE-1')]['desde'], SEEN)

    def test_each_value_this_module_does_not_know_is_indeterminate(self):
        cases = {
            'finding action': (unit('go1-25', 'REGISTRAR', [finding('CVE-1', 'CORRIGIR')]),
                               'ACAO_DO_ACHADO_DESCONHECIDA', 'ACHADO_INDETERMINADO'),
            'unit action': (unit('go1-25', 'CORRIGIR', []), 'ACAO_DA_UNIDADE_DESCONHECIDA',
                            'UNIDADE_INCONCLUSIVA'),
            'severity': (unit('go1-25', 'REGISTRAR', [finding('CVE-1', severidade='SEVERE')]),
                         'SEVERIDADE_DESCONHECIDA', 'ACHADO_INDETERMINADO'),
            'trigger rule': (unit('go1-25', 'REGISTRAR', [], [trigger('CVE-1', rule='48h')]),
                             'GATILHO_DESCONHECIDO', 'UNIDADE_INCONCLUSIVA'),
            'trigger state': (unit('go1-25', 'REGISTRAR', [], [trigger('CVE-1', 'TALVEZ')]),
                              'GATILHO_DESCONHECIDO', 'UNIDADE_INCONCLUSIVA'),
            'action counts': (unit('go1-25', 'NENHUMA', [], acoes={'ARQUIVAR': 1}), None, 'UNIDADE_INCONCLUSIVA'),
            'indeterminate part': (unit('go1-25', 'REGISTRAR', [], acoes={'REGISTRAR': 2, 'INDETERMINADO': 1}),
                                   None, 'UNIDADE_INCONCLUSIVA'),
        }
        for name, (case, flag, reason) in cases.items():
            with self.subTest(case=name):
                held = run(1, case, before=run(0, registered()))
                row = held['unidades'][0]
                item = counts_of(held)[('go1-25', 'CVE-1')]
                self.assertEqual((item['estado'], item['desde'], item['confirmado_em']),
                                 ('INDETERMINADA', SEEN, SEEN))
                if name in ('finding action', 'severity'):
                    self.assertEqual(item['motivo'], reason)
                if flag:
                    self.assertIn(flag, row['indeterminacoes'])
                if name == 'unit action':
                    self.assertEqual(row['acao'], 'INDETERMINADO')

    def test_a_unit_without_a_stable_release_holds_and_a_unit_missing_from_the_document_holds(self):
        first = run(0, registered(), unit('other'))
        for name, units, reason in (('no release', [unit('go1-25', 'SEM_RELEASE_STABLE'), unit('other')],
                                     'UNIDADE_INCONCLUSIVA'),
                                    ('missing', [unit('other')], 'UNIDADE_AUSENTE')):
            with self.subTest(case=name):
                held = run(1, *units, before=first)
                again = run(2, *units, before=held)           # a second day of hole keeps the first hold instant
                self.assertEqual(counts_of(held)[('go1-25', 'CVE-1')]['motivo'], reason)
                item = counts_of(again)[('go1-25', 'CVE-1')]
                self.assertEqual((item['estado'], item['desde'], item['confirmado_em']), ('INDETERMINADA', SEEN, SEEN))
                self.assertEqual(item['indeterminado_desde'], counts_of(held)[('go1-25', 'CVE-1')]['indeterminado_desde'])

    def test_a_hole_does_not_advance_the_count_toward_the_30_days(self):
        """35 days with no reading: the count is still 0 days, so no notice; the proof after the hole counts them."""
        summary = run(0, registered())
        for number in range(1, 36):
            summary = run(number, unit('go1-25', 'INDETERMINADO'), before=summary)
            self.assertIs(summary['avisar'], False, number)
            self.assertEqual(counts_of(summary)[('go1-25', 'CVE-1')]['dias'], 0.0)
        summary = run(36, registered(), before=summary)
        self.assertEqual(counts_of(summary)[('go1-25', 'CVE-1')]['dias'], 36.0)
        self.assertIs(summary['avisar'], True)

    def test_a_count_already_past_30_days_still_notifies_in_a_hole(self):
        first = rd.summarize(detection(registered()), now=NOW,
                             previous=previous('go1-25', 'CVE-1', instant(at(SEEN) - timedelta(days=45))))
        held = run(1, unit('go1-25', 'INDETERMINADO'), before=first)
        self.assertIs(held['avisar'], True)
        self.assertEqual([(item['motivo'], item['estado']) for item in held['avisos']],
                         [('SEM_CORRECAO_ALEM_DE_30_DIAS', 'INDETERMINADA')])
        self.assertEqual(held['unidades'][0]['estado'], 'INDETERMINADO')

    def test_a_proven_fix_ends_the_count_and_a_proven_absence_ends_it_too(self):
        first = run(0, registered())
        for name, case in (('release', unit('go1-25', 'RELEASE_NOVA', [finding('CVE-1', 'RELEASE_NOVA')])),
                           ('route', unit('go1-25', 'ROTA_ALTERNATIVA', [finding('CVE-1', 'ROTA_ALTERNATIVA')],
                                          [trigger('CVE-1', 'NAO_VENCIDO')])),
                           ('gone', unit('go1-25', 'NENHUMA')),
                           ('gone with the unit exiting', unit('go1-25', 'SAIDA'))):
            with self.subTest(case=name):
                self.assertEqual(run(1, case, before=first)['contagens'], [])
                self.assertEqual(counts_of(run(2, registered(), before=run(1, case, before=first)))
                                 [('go1-25', 'CVE-1')]['desde'], day_of(2))

    def test_an_action_that_proves_no_fix_is_not_a_fix(self):
        first = run(0, registered())
        for action in ('SAIDA', 'NENHUMA', 'SEM_RELEASE_STABLE'):
            with self.subTest(action=action):
                held = run(1, unit('go1-25', 'REGISTRAR', [finding('CVE-1', action)]), before=first)
                self.assertEqual(counts_of(held)[('go1-25', 'CVE-1')]['estado'], 'INDETERMINADA')

    def test_one_finding_in_several_instances_takes_the_one_that_proves_most(self):
        first = run(0, registered())
        mixed = run(1, unit('go1-25', 'REGISTRAR', [finding('CVE-1', 'INDETERMINADO', member='x'),
                                                    finding('CVE-1', 'REGISTRAR', member='y')]), before=first)
        self.assertEqual(counts_of(mixed)[('go1-25', 'CVE-1')]['estado'], 'CONFIRMADA')
        unsure = run(1, unit('go1-25', 'REGISTRAR', [finding('CVE-1', 'ROTA_ALTERNATIVA', member='x'),
                                                     finding('CVE-1', 'INDETERMINADO', member='y')]), before=first)
        self.assertEqual(counts_of(unsure)[('go1-25', 'CVE-1')]['estado'], 'INDETERMINADA')

    def test_an_indeterminate_finding_with_no_count_starts_none(self):
        found = run(0, unit('go1-25', 'REGISTRAR', [finding('CVE-1', 'INDETERMINADO')]))
        self.assertEqual(found['contagens'], [])

    def test_no_detection_at_all_holds_every_count(self):
        first = run(0, registered(), registered('c', 'CVE-9'))
        state = rd.read_marker(rd.compose(first))
        held = rd.unavailable(now=instant(at(day_of(1)) + timedelta(hours=2)), previous=state,
                              read_failures=[{'fonte': 'DETECCAO', 'codigo': 'SEM_EXECUCAO_DO_PRODUTOR'}])
        self.assertEqual([(item['estado'], item['motivo'], item['desde'], item['confirmado_em'])
                          for item in held['contagens']],
                         [('INDETERMINADA', 'DETECCAO_INDISPONIVEL', SEEN, SEEN)] * 2)
        self.assertEqual((held['deteccao_agora'], held['avisar'], held['unidades']), (SEEN, True, []))
        self.assertEqual(held['avisos'], [{'motivo': 'LEITURA', 'fonte': 'DETECCAO', 'codigo': 'SEM_EXECUCAO_DO_PRODUTOR'}])
        # the next real detection continues the counts, through the marker of the published hole
        again = run(2, registered(), registered('c', 'CVE-9'), before=held)
        self.assertEqual({key: (item['desde'], item['dias']) for key, item in counts_of(again).items()},
                         {('c', 'CVE-9'): (SEEN, 2.0), ('go1-25', 'CVE-1'): (SEEN, 2.0)})

    def test_no_detection_on_the_very_first_day(self):
        first = rd.unavailable(now=NOW, previous=None, read_failures=[{'fonte': 'DETECCAO', 'codigo': 'ILEGIVEL'}])
        self.assertEqual((first['contagens'], first['deteccao_agora']), ([], None))
        second = run(1, registered(), before=first)
        self.assertEqual(counts_of(second)[('go1-25', 'CVE-1')]['desde'], day_of(1))

    def test_no_detection_is_refused_without_its_reason(self):
        with self.assertRaises(rd.InvalidInput):
            rd.unavailable(now=NOW, previous=None, read_failures=[])


def reading(unit_name='go1-25', run=123, level=75, observed='2026-11-19T12:00:00Z', base='COBRANCA_REAL'):
    return {'unidade': unit_name, 'run': run, 'estado': 'LIDO', 'nivel': level, 'observado_em': observed, 'base': base,
            'codigo': None}


def no_data(unit_name='go1-25', run=123, code='CAMPO_AUSENTE'):
    return {'unidade': unit_name, 'run': run, 'estado': 'SEM_DADO', 'nivel': None, 'observado_em': None, 'base': None,
            'codigo': code}


class ConsumptionTests(unittest.TestCase):
    """D60 section 8 (#238): the FinOps alert of the cycle record, level, date and unit, consolidated in the summary."""

    def test_the_level_the_date_and_the_unit_are_in_the_summary_and_in_its_text(self):
        found = rd.summarize(detection(unit('go1-25'), unit('python3-13')), now=NOW,
                             consumption=[reading('python3-13', 124, 90), reading('go1-25', 123, 75),
                                          reading('go1-25', 125, None, '2026-11-19T13:00:00Z', 'ESTIMADO')])
        self.assertEqual([(row['unidade'], row['run'], row['nivel']) for row in found['consumo']],
                         [('go1-25', 123, 75), ('go1-25', 125, None), ('python3-13', 124, 90)])
        written = rd.text(found)
        self.assertIn('### Consumo dos ciclos do dia (FinOps; só relato, não é aviso)', written)
        self.assertIn('| go1-25 | r123 | 75% | 2026-11-19T12:00:00Z | COBRANCA_REAL |', written)
        self.assertIn('| go1-25 | r125 | abaixo do primeiro limiar | 2026-11-19T13:00:00Z | ESTIMADO |', written)
        self.assertIn('| python3-13 | r124 | 90% | 2026-11-19T12:00:00Z | COBRANCA_REAL |', written)
        self.assertNotRegex(written, r'USD|\$|dólar|R\$')              # no amount of money, ever
        json.dumps(found)

    def test_a_missing_figure_is_no_data_never_a_level_and_never_zero(self):
        found = rd.summarize(detection(unit('go1-25')), now=NOW, consumption=[no_data(code='SEM_ARTIFACT')])
        row = found['consumo'][0]
        self.assertEqual((row['estado'], row['nivel'], row['observado_em'], row['base']), ('SEM_DADO', None, None, None))
        written = rd.text(found)
        self.assertIn('| go1-25 | r123 | sem dado de consumo (SEM_ARTIFACT) | — | — |', written)
        self.assertNotIn('0%', written)
        self.assertNotIn('abaixo do primeiro limiar', written)

    def test_the_consumption_never_makes_a_notice_whatever_the_level(self):
        for level in (50, 75, 90, 100, None):
            with self.subTest(level=level):
                found = rd.summarize(detection(unit('go1-25')), now=NOW, consumption=[reading(level=level)])
                self.assertEqual((found['avisar'], found['avisos']), (False, []))
                self.assertIn('Nenhum aviso', rd.text(found))
        found = rd.summarize(detection(unit('go1-25')), now=NOW, consumption=[no_data()])
        self.assertEqual((found['avisar'], found['avisos']), (False, []))

    def test_without_consumption_there_is_no_section(self):
        found = rd.summarize(detection(unit('go1-25')), now=NOW)
        self.assertEqual(found['consumo'], [])
        self.assertNotIn('Consumo', rd.text(found))

    def test_the_consumption_is_not_state(self):
        found = rd.summarize(detection(registered()), now=NOW, consumption=[reading()])
        self.assertNotIn('consumo', rd.state(found))
        self.assertNotIn('consumo', rd.compose(found).split('\n', 1)[0])
        self.assertEqual(rd.state(found), rd.state(rd.summarize(detection(registered()), now=NOW)))

    def test_a_run_with_no_detection_still_reports_its_consumption(self):
        held = rd.unavailable(now=NOW, previous=None, read_failures=[{'fonte': 'DETECCAO', 'codigo': 'X'}],
                              consumption=[reading()])
        self.assertEqual(held['consumo'][0]['nivel'], 75)
        self.assertIn('| go1-25 | r123 | 75% |', rd.text(held))

    def test_rows_that_are_not_what_the_reader_gives_are_refused(self):
        bad = {
            'not a list': None, 'a row not an object': ['x'], 'no unit': dict(reading(), unidade=None),
            'unit not a name': dict(reading(), unidade='A b'), 'no run': dict(reading(), run=None),
            'run a bool': dict(reading(), run=True), 'run zero': dict(reading(), run=0),
            'unknown state': dict(reading(), estado='TALVEZ'),
            'level a string': dict(reading(), nivel='75'), 'level a bool': dict(reading(), nivel=True),
            'level zero': dict(reading(), nivel=0), 'level above 100': dict(reading(), nivel=101),
            'level a float': dict(reading(), nivel=75.0),
            'no base': dict(reading(), base=None), 'unknown base': dict(reading(), base='FATURA'),
            'no instant': dict(reading(), observado_em=None), 'bad instant': dict(reading(), observado_em='ontem'),
            'a code on a reading': dict(reading(), codigo='X'),
            'a figure with no data': dict(no_data(), nivel=75), 'a base with no data': dict(no_data(), base='ESTIMADO'),
            'an instant with no data': dict(no_data(), observado_em=SEEN), 'no code': dict(no_data(), codigo=None),
            'a code with spaces': dict(no_data(), codigo='com espaço'),
            'a row twice': [reading(), reading()],
            'too many': [reading(run=n + 1) for n in range(rd.CONSUMPTION_LIMIT + 1)],
        }
        for name, rows in bad.items():
            with self.subTest(case=name), self.assertRaises(rd.InvalidInput):
                rd.summarize(detection(unit('a')), now=NOW,
                             consumption=rows if isinstance(rows, list) or rows is None else [rows])


FIXTURE = ROOT / 'build_tests' / 'fixtures' / 'resumo_diario_deteccao_real_284.json'
REAL_NOW = '2026-11-25T18:00:00Z'


def real_detection():
    """The detector of #284 as it wrote it on 2026-11-25T17:53:50Z (formato_dados 2), trimmed: the values are the real ones.

    Source: the real run of the detector, 9 units, 673202 bytes, SHA-256
    d24cbb0cd3616c65e526e36e57665c1b8801d53c2e6540eb60206c2ffe9c269b. Kept, per unit: unidade, release, familia, linha, acoes, acao,
    receitas, fornecedor; achados (a spread of the real combinations of action, feed severity and policy severity, without the
    keys the summary never reads: severidade_oficial, correcoes_do_dono, classes_do_dono, versoes_do_secdb, fornecedor);
    gatilhos_seletor (the first of each unit, without fonte_do_instante). Five units of nine.
    """
    return json.loads(FIXTURE.read_text(encoding='utf-8'))


def real_unit(document, name):
    return next(item for item in document['unidades'] if item['unidade'] == name)


class RealDetectorTests(unittest.TestCase):
    """Review of #279, P2-1 and P2-2: the form the detector writes today, not only ``severidade: HIGH``."""

    def test_the_real_shape_has_what_the_review_found_in_it(self):
        document = real_detection()
        feed_null = [a for u in document['unidades'] for a in u['achados'] if a['severidade'] is None]
        self.assertTrue(feed_null)                                   # subpackage findings from the secdb: feed severity null
        self.assertEqual({a['via'] for a in feed_null}, {'subpacote-origem-secdb'})
        self.assertTrue(all(a['severidade_politica'] in ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INDETERMINADA') for a in feed_null))
        rules = {g['regra'] for u in document['unidades'] for g in u['gatilhos_seletor']}
        self.assertEqual(rules, {'imediata', '72h'})

    def test_a_null_feed_severity_is_not_informed_never_unknown(self):
        found = rd.summarize(real_detection(), now=REAL_NOW)
        self.assertEqual({tuple(row['indeterminacoes']) for row in found['unidades']}, {()})
        self.assertNotIn('SEVERIDADE_DESCONHECIDA', json.dumps(found))
        self.assertFalse(found['avisar'])

    def test_a_real_subpackage_finding_with_no_fix_opens_the_count_and_a_fix_ends_it(self):
        """The finding is the real CVE of java21 (feed severity null, policy HIGH, RELEASE_NOVA); its action is set to the
        two the review exercised, because no finding of the real run is REGISTRAR with a null severity."""
        def day(number, action):
            document = real_detection()
            java = real_unit(document, 'java21')
            java['achados'] = [a for a in java['achados'] if a['acao'] == 'RELEASE_NOVA'][:1]
            java['achados'][0]['acao'] = action
            java['acao'], java['acoes'] = action, {action: 1}
            document['unidades'] = [java]
            document['agora'] = day_of(number)
            return document
        first = rd.summarize(day(0, 'REGISTRAR'), now=instant(at(day_of(0)) + timedelta(hours=1)))
        item = first['contagens'][0]
        self.assertEqual((item['unidade'], item['estado'], item['desde']), ('java21', 'CONFIRMADA', day_of(0)))
        self.assertIsNone(first['unidades'][0]['sem_correcao'][0]['indeterminado_desde'])
        later = rd.summarize(day(40, 'REGISTRAR'), now=instant(at(day_of(40)) + timedelta(hours=1)),
                             previous=rd.read_marker(rd.compose(first)))
        self.assertTrue(later['avisar'])                             # the notice of the 30 days reaches a subpackage finding
        fixed = rd.summarize(day(41, 'RELEASE_NOVA'), now=instant(at(day_of(41)) + timedelta(hours=1)),
                             previous=rd.read_marker(rd.compose(later)))
        self.assertEqual((fixed['contagens'], fixed['avisar']), ([], False))       # and a fix with a null severity ends it
        gone = day(42, 'REGISTRAR')
        gone['unidades'][0]['achados'], gone['unidades'][0]['acao'], gone['unidades'][0]['acoes'] = [], 'NENHUMA', {}
        absent = rd.summarize(gone, now=instant(at(day_of(42)) + timedelta(hours=1)), previous=rd.read_marker(rd.compose(later)))
        self.assertEqual(absent['contagens'], [])                    # a conclusive unit: the absence is a finding gone

    def test_what_is_unknown_is_a_non_null_value_outside_the_vocabulary_of_its_field(self):
        base = {'id': 'CVE-1', 'acao': 'REGISTRAR'}
        for field, value, flagged in (
                ('severidade', None, False), ('severidade', 'HIGH', False), ('severidade', 'INDETERMINADA', True),
                ('severidade', 'SEVERE', True), ('severidade', 5, True),
                ('severidade_politica', None, False), ('severidade_politica', 'INDETERMINADA', False),
                ('severidade_politica', 'MEDIUM', False), ('severidade_politica', 'SEVERE', True),
                ('severidade_politica', ['HIGH'], True),
                ('categoria_severidade', None, False), ('categoria_severidade', 'GRAVE', False),
                ('categoria_severidade', 'LEVE', False), ('categoria_severidade', 'INDETERMINADA', False),
                ('categoria_severidade', 'MEDIA', True)):
            with self.subTest(field=field, value=value):
                row = rd.summarize(detection(unit('a', 'REGISTRAR', [dict(base, **{field: value})])), now=NOW)['unidades'][0]
                self.assertEqual(row['indeterminacoes'], ['SEVERIDADE_DESCONHECIDA'] if flagged else [])

    def test_the_real_immediate_rule_is_never_a_72_hour_window(self):
        found = rd.summarize(real_detection(), now=REAL_NOW)
        row = next(row for row in found['unidades'] if row['unidade'] == 'dotnet10')
        self.assertEqual(row['estado'], 'ACAO_IMEDIATA_VENCIDA')
        self.assertEqual({item['situacao'] for item in row['prazo_72h']}, {'IMEDIATO_VENCIDO'})
        written = rd.text(found)
        self.assertIn('| dotnet10 | NAO_INFORMADA | ROTA_ALTERNATIVA | ACAO_IMEDIATA_VENCIDA | imediato desde 2026-11-10T00:00:00Z |',
                      written)
        self.assertNotIn('PRAZO_72H_VENCIDO', written.split('go1-25')[0])
        self.assertNotIn('72 h: 2026-11-10', written)
        # the 72-hour rule of the same real run is untouched: go1-25 shows its own kind of cell
        go = real_unit(real_detection(), 'go1-25')
        self.assertIn('72h', {g['regra'] for g in go['gatilhos_seletor']})

    def test_the_real_72_hour_rule_keeps_its_window(self):
        document = real_detection()
        document['unidades'] = [real_unit(document, 'go1-25')]
        go = document['unidades'][0]
        go['acao'], go['achados'] = 'ROTA_ALTERNATIVA', []
        go['gatilhos_seletor'] = [g for g in go['gatilhos_seletor'] if g['regra'] == '72h']
        row = rd.summarize(document, now=REAL_NOW)['unidades'][0]
        self.assertEqual(row['estado'], 'PRAZO_72H_VENCIDO')
        self.assertTrue(all(item['regra'] == '72h' for item in row['prazo_72h']))
        self.assertIn('72 h: ', rd.text(rd.summarize(document, now=REAL_NOW)))

    def test_the_immediate_rule_by_its_own_states(self):
        def state(*triggers):
            return rd.summarize(detection(unit('a', 'ROTA_ALTERNATIVA', [], list(triggers))), now=NOW)['unidades'][0]['estado']
        later = '2026-11-19T06:00:00Z'               # published 10 h before the detection: a 72-hour window would be open
        open_window = dict(trigger('C', 'NAO_VENCIDO', rule='imediata', earliest=later, latest=later))
        self.assertEqual(state(open_window), 'ACAO_IMEDIATA_VENCIDA')             # the detection's NAO_VENCIDO is a 72-hour word
        self.assertEqual(state(trigger('C', 'VENCIDO', rule='imediata')), 'ACAO_IMEDIATA_VENCIDA')
        self.assertEqual(state(trigger('C', 'INDETERMINADO', rule='imediata', earliest=None, latest=None)),
                         'ACAO_IMEDIATA_INDETERMINADA')
        self.assertEqual(state(trigger('C', 'INDETERMINADO', rule='imediata')), 'ACAO_IMEDIATA_INDETERMINADA')   # the detection says so
        self.assertEqual(state(trigger('C', 'NAO_VENCIDO', rule='imediata', earliest=None, latest=None)),
                         'ACAO_IMEDIATA_INDETERMINADA')                               # no start, no "due since"
        self.assertEqual(state(trigger('D', 'NAO_VENCIDO'), trigger('C', 'INDETERMINADO', rule='imediata', earliest=None, latest=None)),
                         'ACAO_IMEDIATA_INDETERMINADA')               # an open 72-hour window does not hide it
        self.assertEqual(state(trigger('D', 'VENCIDO'), open_window), 'ACAO_IMEDIATA_VENCIDA')
        self.assertEqual(state(trigger('D', 'NAO_VENCIDO'), trigger('E', 'NAO_VENCIDO')), 'DENTRO_DA_TOLERANCIA_72H')
        self.assertEqual(state(trigger('D', 'VENCIDO')), 'PRAZO_72H_VENCIDO')
        self.assertEqual(state(trigger('D', 'INDETERMINADO', earliest=None, latest=None)), 'PRAZO_72H_INDETERMINADO')
        self.assertEqual(state(), 'PRAZO_72H_INDETERMINADO')

    def test_the_cell_of_an_immediate_trigger_says_since_when_and_the_72_hour_cell_is_unchanged(self):
        def cell(*triggers):
            text = rd.text(rd.summarize(detection(unit('a', 'ROTA_ALTERNATIVA', [], list(triggers))), now=NOW))
            return next(line for line in text.splitlines() if line.startswith('| a |')).split(' | ')[-1].rstrip(' |')
        self.assertEqual(cell(trigger('C', 'VENCIDO', rule='imediata', earliest='2026-11-13T00:00:00Z', latest=None)),
                         'imediato desde 2026-11-13T00:00:00Z')
        self.assertEqual(cell(trigger('C', 'VENCIDO')), '72 h: 2026-11-13T00:00:00Z')
        self.assertEqual(cell(trigger('C', 'VENCIDO', rule='imediata', earliest='2026-11-14T00:00:00Z', latest=None),
                              trigger('D', 'VENCIDO', rule='imediata', earliest='2026-11-12T00:00:00Z', latest=None),
                              trigger('E', 'VENCIDO')), 'imediato desde 2026-11-12T00:00:00Z')
        self.assertEqual(cell(trigger('C', 'INDETERMINADO', rule='imediata', earliest=None, latest=None)), '—')
        self.assertEqual(cell(trigger('C', 'INDETERMINADO', rule='imediata')), '—')       # a date the detection did not stand by
        self.assertEqual(cell(trigger('C', 'INDETERMINADO', rule='imediata'), trigger('D', 'VENCIDO')), '72 h: 2026-11-13T00:00:00Z')


class ShapeTests(unittest.TestCase):
    """Review of #279, P3: a value of the wrong type is an input the module refuses, never a TypeError."""

    def test_a_bool_is_not_the_schema(self):
        with self.assertRaises(rd.InvalidInput):
            rd.summarize(dict(detection(unit('a')), esquema=True), now=NOW)
        good = rd.state(rd.summarize(detection(unit('a')), now=NOW))
        with self.assertRaises(rd.InvalidInput):
            rd.summarize(detection(unit('a'), seen='2026-11-20T16:00:00Z'), now='2026-11-20T18:00:00Z',
                         previous=dict(good, esquema=True))
        raw = rd._canonical(dict(good, esquema=True))
        sealed = f'<!-- {rd.MARKER_NAME} sha256={rd.hashlib.sha256(raw.encode()).hexdigest()} state={raw} -->\n'
        with self.assertRaises(rd.InvalidInput):
            rd.read_marker(sealed)

    def test_each_field_of_the_wrong_type_is_invalid_input(self):
        cases = {
            'acoes a list': unit('a', acoes=[1]), 'acoes a text': unit('a', acoes='x'),
            'fornecedor a list': unit('a', fornecedor=[1]), 'fornecedor a text': unit('a', fornecedor='x'),
            'receitas a text': unit('a', receitas='x'), 'receitas a list': unit('a', receitas=[]),
            'removidas not a list': unit('a', receitas={'removidas': 'x'}),
            'removidas an object': unit('a', receitas={'removidas': {}}),
            'a removal not an object': unit('a', receitas={'removidas': ['x']}),
            'remocao_estimada a text': unit('a', receitas={'removidas': [{'remocao_estimada': 'x'}]}),
            'remocao_estimada with numbers': unit('a', receitas={'removidas': [{'remocao_estimada': [1, 'x']}]}),
            'fim_suporte a number': unit('a', fornecedor={'fim_suporte': 5}),
            'release a number': unit('a', release=5),
            'regra a list': unit('a', 'ROTA_ALTERNATIVA', [], [dict(trigger('C'), regra=['72h'])]),
            'regra a number': unit('a', 'ROTA_ALTERNATIVA', [], [dict(trigger('C'), regra=72)]),
            'prazo_72h a list': unit('a', 'ROTA_ALTERNATIVA', [], [dict(trigger('C'), prazo_72h=['VENCIDO'])]),
        }
        for name, case in cases.items():
            with self.subTest(case=name), self.assertRaises(rd.InvalidInput):
                rd.summarize(detection(case), now=NOW)
        for name, case in {'acoes null': unit('a', acoes=None), 'fornecedor null': unit('a', fornecedor=None),
                           'receitas null': unit('a', receitas=None), 'release null': unit('a', release=None),
                           'removidas null': unit('a', receitas={'removidas': None}),
                           'remocao_estimada null': unit('a', receitas={'removidas': [{'remocao_estimada': None}]})}.items():
            with self.subTest(case=name):
                rd.summarize(detection(case), now=NOW)               # null is "not informed", as the real run has it


class StateTests(unittest.TestCase):
    def test_the_72_hour_deadline_and_its_state(self):
        cases = (
            ([trigger('C', 'VENCIDO')], 'PRAZO_72H_VENCIDO'),
            ([trigger('C', 'NAO_VENCIDO')], 'DENTRO_DA_TOLERANCIA_72H'),
            ([trigger('C', 'NAO_VENCIDO'), trigger('D', 'INDETERMINADO', earliest=None, latest=None)],
             'PRAZO_72H_INDETERMINADO'),
            ([], 'PRAZO_72H_INDETERMINADO'),
        )
        for triggers, state in cases:
            with self.subTest(state=state, triggers=len(triggers)):
                row = rd.summarize(detection(unit('a', 'ROTA_ALTERNATIVA', [], triggers)), now=NOW)['unidades'][0]
                self.assertEqual(row['estado'], state)
        row = rd.summarize(detection(unit('a', 'ROTA_ALTERNATIVA', [], [
            trigger('C'), trigger('R', rule='imediata', earliest='2026-11-13T00:00:00Z', latest=None)])),
            now=NOW)['unidades'][0]
        self.assertEqual([(item['prazo_mais_cedo'], item['prazo_mais_tarde']) for item in row['prazo_72h']],
                         [('2026-11-13T00:00:00Z', '2026-11-14T00:00:00Z'), ('2026-11-13T00:00:00Z', None)])

    def test_the_state_of_each_other_action(self):
        for action, state in (('SAIDA', 'SAIDA_POR_DATA'), ('RELEASE_NOVA', 'CORRECAO_NO_WOLFI'),
                              ('INDETERMINADO', 'INDETERMINADO'), ('NENHUMA', 'SEM_PENDENCIA'),
                              ('SEM_RELEASE_STABLE', 'SEM_RELEASE_STABLE'), ('REGISTRAR', 'SEM_CORRECAO')):
            with self.subTest(action=action):
                row = rd.summarize(detection(unit('a', action)), now=NOW)['unidades'][0]
                self.assertEqual((row['acao'], row['estado']), (action, state))

    def test_an_exit_by_date_shows_its_dates(self):
        removed = [{'remocao_estimada': ['2027-02-10']}, {'remocao_estimada': ['2027-02-10', '2027-03-01']}]
        row = rd.summarize(detection(unit('go1-25', 'SAIDA', fornecedor={'fim_suporte': '2026-08-19'},
                                          receitas={'removidas': removed})), now=NOW)['unidades'][0]
        self.assertEqual(row['saida'],
                         {'fim_suporte': '2026-08-19', 'remocao_estimada': ['2027-02-10', '2027-03-01']})

    def test_the_origin_is_shown_or_not_informed(self):
        found = rd.summarize(detection(unit('a'), unit('b')), now=NOW, origins={'a': 'ROTA_ALTERNATIVA'})
        self.assertEqual([row['origem'] for row in found['unidades']], ['ROTA_ALTERNATIVA', 'NAO_INFORMADA'])

    def test_the_shape_of_the_real_215_output(self):
        """The keys and values of the 2026-11-19 run of #215, abbreviated: first day, no notice."""
        go = unit('go1-25', 'SAIDA', [finding('CVE-2026-33818', 'ROTA_ALTERNATIVA', 'go1-25-dev'),
                                       finding('CVE-2026-27141', 'REGISTRAR', 'go1-25-dev')],
                  [trigger('CVE-2026-33818', earliest='2026-08-13T00:00:00Z', latest='2026-08-14T00:00:00Z')],
                  fornecedor={'estado': 'LIDA', 'suportada': False, 'fim_suporte': '2026-08-19'},
                  receitas={'estado': 'LIDO',
                            'removidas': [{'origem': 'go-1.25', 'remocao_estimada': ['2027-02-10']}]})
        dotnet = unit('dotnet10', 'ROTA_ALTERNATIVA', [finding('CVE-2026-114149', 'ROTA_ALTERNATIVA', 'dotnet10')],
                      [trigger('CVE-2026-114149')], acoes={'ROTA_ALTERNATIVA': 7})
        found = rd.summarize(detection(dotnet, go, unit('nodejs22', 'SEM_RELEASE_STABLE', release=None),
                                       unit('python3-13')), now=NOW)
        self.assertEqual([(row['unidade'], row['estado']) for row in found['unidades']],
                         [('dotnet10', 'PRAZO_72H_VENCIDO'), ('go1-25', 'SAIDA_POR_DATA'),
                          ('nodejs22', 'SEM_RELEASE_STABLE'), ('python3-13', 'SEM_PENDENCIA')])
        self.assertEqual(found['unidades'][1]['sem_correcao'][0]['achado'], 'CVE-2026-27141')
        self.assertIs(found['avisar'], False)
        json.dumps(found)                      # the summary is plain JSON


class RefusalTests(unittest.TestCase):
    def test_inputs_that_are_refused(self):
        good = lambda: detection(unit('a'), unit('b'))       # noqa: E731
        cases = {
            'schema': (dict(good(), esquema=2), {}),
            'tool': (dict(good(), ferramenta='x'), {}),
            'instant': (dict(good(), agora='2026-11-19 16:00'), {}),
            'calendar': (dict(good(), agora='2026-02-30T16:00:00Z'), {}),
            'detection after the summary': (detection(unit('a'), seen='2026-11-19T18:00:01Z'), {}),
            'detection older than a day': (detection(unit('a'), seen='2026-11-18T17:59:59Z'), {}),
            'no unit': (detection(), {}),
            'unit twice': (detection(unit('a'), unit('a')), {}),
            'unit name': (detection(unit('A b')), {}),
            'finding without id': (detection(unit('a', 'REGISTRAR', [{'acao': 'REGISTRAR'}])), {}),
            'finding id with markup': (detection(unit('a', 'REGISTRAR', [finding('C --> <b>')])), {}),
            'finding not an object': (detection(unit('a', 'REGISTRAR', ['x'])), {}),
            'trigger not an object': (detection(unit('a', 'ROTA_ALTERNATIVA', [], ['x'])), {}),
            'trigger instant': (detection(unit('a', 'ROTA_ALTERNATIVA', [], [trigger('C', earliest='ontem')])), {}),
            'failure type': (good(), {'failures': [{'unidade': 'a', 'tipo': 'LENTO', 'etapa': 's'}]}),
            'failure unit': (good(), {'failures': [{'unidade': 'A b', 'tipo': 'GATE_REPROVADO', 'etapa': 's'}]}),
            'failure step': (good(), {'failures': [{'unidade': 'a', 'tipo': 'GATE_REPROVADO', 'etapa': ' '}]}),
            'failures not a list': (good(), {'failures': None}),
            'read failure source': (good(), {'read_failures': [{'fonte': 'OUTRA', 'codigo': 'X'}]}),
            'read failure code': (good(), {'read_failures': [{'fonte': 'CADEIA', 'codigo': 'com espaço'}]}),
            'origin value': (good(), {'origins': {'a': 'OUTRA'}}),
            'origin unit': (good(), {'origins': {'z': 'WOLFI'}}),
            'previous record': (good(), {'previous': {'registro': 'x', 'esquema': 2}}),
            'previous of the old schema': (good(), {'previous': dict(previous('a', 'C', SEEN), esquema=1)}),
            'previous not before': (good(), {'previous': previous('a', 'C', '2026-11-01T00:00:00Z',
                                                                  seen='2026-11-19T15:00:00Z', now=NOW)}),
            'previous detection not before': (good(), {'previous': previous('a', 'C', '2026-11-01T00:00:00Z',
                                                                            seen=SEEN)}),
            'previous count after this detection': (good(), {'previous': previous('a', 'C', '2026-11-19T16:00:01Z')}),
        }
        for name, (document, extra) in cases.items():
            with self.subTest(case=name):
                with self.assertRaises(rd.InvalidInput):
                    rd.summarize(document, now=NOW, **extra)
        with self.assertRaises(rd.InvalidInput):
            rd.summarize(good(), now='2026-11-19T18:00')
        self.assertIs(rd.summarize(detection(unit('a'), seen='2026-11-18T18:00:00Z'), now=NOW)['avisar'], False)

    def test_a_malformed_previous_state_is_refused_as_input_never_as_a_crash(self):
        """P3-2 of the review: a field of the previous state of the wrong shape was a TypeError or AttributeError."""
        good = previous('go1-25', 'CVE-1', '2026-11-01T00:00:00Z')

        def with_count(**changes):
            return dict(good, contagens=[dict(good['contagens'][0], **changes)])
        malformed = {
            'counts not a list': dict(good, contagens=None),
            'counts a dict': dict(good, contagens={}),
            'count not an object': dict(good, contagens=[None]),
            'count a string': dict(good, contagens=['x']),
            'unit not text': with_count(unidade=3),
            'unit not a name': with_count(unidade='A b'),
            'finding not text': with_count(achado=['x']),
            'finding with markup': with_count(achado='C-->'),
            'desde not an instant': with_count(desde=5),
            'desde after the confirmation': with_count(desde='2026-11-19T00:00:00Z'),
            'confirmed after its detection': with_count(confirmado_em='2026-11-18T17:00:00Z'),
            'unknown state': with_count(estado='TALVEZ'),
            'confirmed with a hold': with_count(indeterminado_desde='2026-11-18T17:00:00Z'),
            'held without its instant': with_count(estado='INDETERMINADA', motivo='UNIDADE_AUSENTE'),
            'held without a reason': with_count(estado='INDETERMINADA', indeterminado_desde='2026-11-18T17:00:00Z'),
            'held with an unknown reason': with_count(estado='INDETERMINADA', motivo='X',
                                                      indeterminado_desde='2026-11-18T17:00:00Z'),
            'held after the summary': with_count(estado='INDETERMINADA', motivo='UNIDADE_AUSENTE',
                                                 indeterminado_desde='2026-11-18T19:00:00Z'),
            'held before the confirmation': with_count(estado='INDETERMINADA', motivo='UNIDADE_AUSENTE',
                                                       indeterminado_desde='2026-11-18T15:00:00Z'),
            'a count twice': dict(good, contagens=good['contagens'] * 2),
            'counts without a detection': dict(good, deteccao_agora=None),
            'a detection not an instant': dict(good, deteccao_agora=7),
            'no instant': dict(good, agora=None),
            'too many counts': dict(good, contagens=[dict(good['contagens'][0], achado=f'C-{n}')
                                                     for n in range(rd.COUNT_LIMIT + 1)]),
        }
        for name, state in malformed.items():
            with self.subTest(case=name):
                with self.assertRaises(rd.InvalidInput):
                    rd.summarize(detection(unit('go1-25')), now=NOW, previous=state)
        for name in ('previous', 'list', 'text'):
            with self.subTest(case=name):
                with self.assertRaises(rd.InvalidInput):
                    rd.summarize(detection(unit('go1-25')), now=NOW, previous=[] if name == 'list' else 'x')


class MarkerTests(unittest.TestCase):
    def published(self):
        first = run(0, registered(), registered('c', 'CVE-9'))
        return first, rd.compose(first)

    def test_the_state_travels_in_the_body_and_comes_back_exactly(self):
        first, body = self.published()
        self.assertEqual(rd.read_marker(body), rd.state(first))
        self.assertTrue(body.split('\n')[0].startswith('<!-- factory-distroless:resumo-diario:v2 sha256='))
        # the derived fields are not state: they are not in the marker, the next run derives them again
        self.assertNotIn('aviso_apos', body.split('\n')[0])
        self.assertNotIn('"dias"', body.split('\n')[0])

    def test_a_marker_that_is_not_exactly_what_was_written_is_refused(self):
        _, body = self.published()
        head, rest = body.split('\n', 1)
        digest = head.split('sha256=')[1].split(' ')[0]
        raw = head.split('state=')[1][:-len(' -->')]
        forged_digest = rd.hashlib.sha256(raw.replace('2026-11-19', '2026-10-01').encode()).hexdigest()
        cases = {
            'no marker': rest,
            'not on the first line': 'x\n' + body,
            'state edited': body.replace('2026-11-19T16:00:00Z', '2026-10-01T16:00:00Z', 1),
            'digest edited': body.replace(digest, '0' * 64, 1),
            'another version': body.replace('resumo-diario:v2', 'resumo-diario:v1', 1),
            'cut': head[:-10] + '\n' + rest,
        }
        for name, text in cases.items():
            with self.subTest(case=name):
                with self.assertRaises(rd.InvalidInput):
                    rd.read_marker(text)
        for value in (None, 5, b'x'):
            with self.subTest(value=value), self.assertRaises(rd.InvalidInput):
                rd.read_marker(value)

    def test_a_state_that_is_not_the_canonical_one_is_refused_even_with_a_matching_digest(self):
        def seal(raw):
            return f'<!-- {rd.MARKER_NAME} sha256={rd.hashlib.sha256(raw.encode()).hexdigest()} state={raw} -->\n'
        state = rd.state(run(0, registered()))
        base = rd._canonical(state)
        for name, raw in (('duplicate key', base[:-1] + ',"esquema":2}'),
                          ('valid JSON in another spelling', json.dumps(state)),
                          ('keys in another order', json.dumps(dict(reversed(list(state.items()))),
                                                               separators=(',', ':'))),
                          ('other record', base.replace('resumo-diario', 'outro', 1)),
                          ('not an object', '[1]'), ('not JSON', '{x'), ('NaN', '{"a":NaN}')):
            with self.subTest(case=name), self.assertRaises(rd.InvalidInput):
                rd.read_marker(seal(raw))

    def test_nothing_in_the_state_can_close_the_comment(self):
        self.assertNotIn('>', rd._canonical({'a': '-->', 'b': '<!--', 'c': '&'}))
        self.assertEqual(json.loads(rd._canonical({'a': '-->'})), {'a': '-->'})

    def test_the_body_without_a_marker_does_not_carry_state(self):
        first, body = self.published()
        self.assertEqual(rd.text(first), body.split('\n', 1)[1])


class PublishableTextTests(unittest.TestCase):
    def failure_text(self, detail):
        found = rd.summarize(detection(unit('a')), now=NOW,
                             failures=[{'unidade': 'a', 'tipo': 'GATE_REPROVADO', 'etapa': 'scan', 'detalhe': detail}])
        return found, rd.compose(found)

    def test_the_detail_is_one_line_in_a_code_span_and_cut(self):
        found, body = self.failure_text('line one\nline two | `code` ' + 'x' * 500)
        item = found['avisos'][0]
        self.assertEqual(len(item['detalhe']), rd.TEXT_LIMIT)
        self.assertNotIn('\n', item['detalhe'])
        self.assertNotIn('`', item['detalhe'])
        line = next(line for line in body.splitlines() if line.startswith('- a: GATE_REPROVADO'))
        self.assertEqual(line.count('`'), 4)               # the step and the detail, each in its own span

    def test_what_names_an_account_a_role_a_bucket_a_login_or_a_path_is_omitted(self):
        for detail in ('conta 123456789012 negou', 'arn:aws:iam::1:role/x', 's3://bucket/chave',
                       'bucket.s3.amazonaws.com', 'falou com @alguem', '/Users/pessoa/projeto', '/home/runner/work',
                       'C:\\Users\\x', '~/repo', 'AKIAABCDEFGHIJKLMNOP', 'ghp_abcdef', 'Authorization: x',
                       '-----BEGIN RSA PRIVATE KEY-----', 'Bearer abc'):
            with self.subTest(detail=detail):
                found, body = self.failure_text(detail)
                self.assertEqual(found['avisos'][0]['detalhe'], rd.OMITTED)
                self.assertIsNone(rd.FORBIDDEN.search(body.split('\n', 1)[1]))
        self.assertEqual(self.failure_text('exit 2 em run r44981190456 e #123456789012')[0]['avisos'][0]['detalhe'],
                         'exit 2 em run r44981190456 e #123456789012')   # a run reference is not an account

    def test_the_step_is_cleaned_like_the_detail(self):
        found = rd.summarize(detection(unit('a')), now=NOW, failures=[
            {'unidade': 'a', 'tipo': 'CADEIA_PARADA', 'etapa': '@dono /Users/x ' + 'e' * 200}])
        self.assertEqual(found['avisos'][0]['etapa'], rd.OMITTED)

    def test_a_body_that_names_what_it_must_not_is_refused_whole(self):
        found = rd.summarize(detection(unit('a')), now=NOW)
        found['dia'] = '/Users/pessoa'
        with self.assertRaises(rd.InvalidInput):
            rd.compose(found)


PROBE = r'''
import importlib.util, json, sys
spec = importlib.util.spec_from_file_location('resumo_diario', sys.argv[1])
rd = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rd)
seen = []
sys.addaudithook(lambda event, args: seen.append(event) if event.split('.')[0] in (
    'open', 'os', 'socket', 'subprocess', 'urllib', 'http', 'shutil', 'ctypes', 'time') else None)
document = {'esquema': 1, 'ferramenta': 'tools/wolfi_monitor/detecta_diaria', 'agora': '2026-11-19T16:00:00Z',
            'unidades': [{'unidade': 'a', 'acao': 'REGISTRAR', 'achados': [{'id': 'C', 'acao': 'REGISTRAR'}]}]}
summary = rd.summarize(document, now='2026-11-19T18:00:00Z',
                       failures=[{'unidade': 'a', 'tipo': 'GATE_REPROVADO', 'etapa': 's'}])
rd.read_marker(rd.compose(summary))
rd.unavailable(now='2026-11-19T19:00:00Z', previous=rd.state(summary),
               read_failures=[{'fonte': 'DETECCAO', 'codigo': 'X'}])
print(json.dumps(seen))
'''


class PurityTests(unittest.TestCase):
    def test_the_module_imports_and_calls_no_effect(self):
        tree = ast.parse(SCRIPT.read_text())
        imported = {alias.name.split('.')[0] for node in ast.walk(tree) if isinstance(node, ast.Import)
                    for alias in node.names}
        imported |= {node.module.split('.')[0] for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)}
        self.assertEqual(imported, {'datetime', 'hashlib', 'json', 're'})      # hashing and JSON text, no file or clock
        called = {node.func.id for node in ast.walk(tree) if isinstance(node, ast.Call)
                  and isinstance(node.func, ast.Name)}
        self.assertFalse(called & {'open', 'print', 'input', 'exec', 'eval', '__import__'})
        attributes = {node.func.attr for node in ast.walk(tree) if isinstance(node, ast.Call)
                      and isinstance(node.func, ast.Attribute)}
        self.assertFalse(attributes & {'now', 'utcnow', 'today', 'time', 'load', 'dump', 'read', 'write'})

    def test_summarizing_has_no_external_effect(self):
        """An audit hook, in a fresh interpreter, around summarize, compose, read_marker and unavailable: no
        file, process, network, environment or clock event."""
        done = subprocess.run([sys.executable, '-I', '-B', '-c', PROBE, str(SCRIPT)], capture_output=True,
                              text=True, timeout=120, check=True)
        self.assertEqual(json.loads(done.stdout), [])


class TextTests(unittest.TestCase):
    def test_one_row_per_unit_and_no_notice(self):
        found = rd.summarize(detection(registered('go1-25'), unit('a')), now=NOW)
        written = rd.text(found)
        self.assertIn('| go1-25 | NAO_INFORMADA | REGISTRAR | SEM_CORRECAO | 30 dias: 2026-12-19T16:00:00Z |',
                      written)
        self.assertIn('| a | NAO_INFORMADA | NENHUMA | SEM_PENDENCIA | — |', written)
        self.assertIn('Nenhum aviso', written)
        self.assertIn('| go1-25 | CVE-1 | 2026-11-19T16:00:00Z | 2026-11-19T16:00:00Z | 0.0 | CONFIRMADA |', written)

    def test_the_notices_are_listed(self):
        found = rd.summarize(detection(registered()), now=NOW,
                             previous=previous('go1-25', 'CVE-1', '2026-10-01T16:00:00Z'),
                             failures=[{'unidade': 'go1-25', 'tipo': 'GATE_REPROVADO', 'etapa': 'scan',
                                        'detalhe': 'x'}],
                             read_failures=[{'fonte': 'CADEIA', 'codigo': 'LISTAGEM_INCOMPLETA'}])
        written = rd.text(found)
        self.assertIn('### Avisos ao Owner (3)', written)
        self.assertIn('- leitura falhou: CADEIA, LISTAGEM_INCOMPLETA', written)
        self.assertIn('- go1-25: GATE_REPROVADO em `scan`. `x`', written)
        self.assertIn('- go1-25: CVE-1 sem correção desde 2026-10-01T16:00:00Z (49.0 dias, CONFIRMADA)', written)
        self.assertNotIn('Nenhum aviso', written)

    def test_a_hold_is_visible_in_the_text(self):
        held = run(1, unit('go1-25', 'INDETERMINADO'), before=run(0, registered()))
        self.assertIn('| go1-25 | CVE-1 | 2026-11-19T16:00:00Z | 2026-11-19T16:00:00Z | 0.0 | '
                      'INDETERMINADA (UNIDADE_INCONCLUSIVA) |', rd.text(held))


if __name__ == '__main__':
    unittest.main()
