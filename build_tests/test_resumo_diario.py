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


def at(text):
    return datetime.strptime(text, FORMAT).replace(tzinfo=timezone.utc)


def instant(value):
    return value.strftime(FORMAT)


def finding(cve, action='REGISTRAR', member='m1', arch='x86_64'):
    return {'id': cve, 'acao': action, 'membro': member, 'arquitetura': arch, 'severidade': 'HIGH'}


def trigger(cve, state='VENCIDO', rule='72h', earliest='2026-11-10T00:00:00Z', latest='2026-11-11T00:00:00Z'):
    return {'achado': cve, 'membro': 'm1', 'arquitetura': 'x86_64', 'tipo': 'CORRECAO_SO_NO_FORNECEDOR',
            'regra': rule, 'inicio_mais_cedo': earliest, 'inicio_mais_tarde': latest, 'prazo_72h': state}


def unit(name, action='NENHUMA', findings=(), triggers=(), **extra):
    return {'unidade': name, 'release': 'r1-a1', 'acao': action, 'achados': list(findings),
            'gatilhos_seletor': list(triggers), 'acoes': {}, **extra}


def detection(*units, seen=SEEN):
    return {'esquema': 1, 'ferramenta': 'tools/wolfi_monitor/detecta_diaria', 'agora': seen, 'unidades': list(units)}


def previous(name, cve, desde, *, seen='2026-11-18T16:00:00Z', now='2026-11-18T18:00:00Z'):
    """A summary of the day before, as this module writes it, with one count running."""
    return {'registro': 'resumo-diario', 'esquema': 1, 'agora': now, 'deteccao_agora': seen,
            'unidades': [{'unidade': name, 'sem_correcao': [{'achado': cve, 'desde': desde}]}]}


def registered(name='go1-25', cve='CVE-1'):
    return unit(name, 'REGISTRAR', [finding(cve)])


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
                                                    'achado': 'CVE-1', 'desde': desde,
                                                    'dias': round(elapsed / timedelta(days=1), 3)}]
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
                              previous=first)
        self.assertIs(first['avisar'], True)
        self.assertIs(second['avisar'], True)
        self.assertEqual(second['avisos'][0]['dias'], 32.0)

    def test_an_indeterminate_or_overdue_unit_alone_does_not_notify(self):
        """Only a failure or the 30 days notify: an overdue 72-hour trigger is the selector's (#216)."""
        found = rd.summarize(detection(unit('a', 'INDETERMINADO'), unit(
            'b', 'ROTA_ALTERNATIVA', [finding('C', 'ROTA_ALTERNATIVA')], [trigger('C', 'VENCIDO')])), now=NOW)
        self.assertIs(found['avisar'], False)


class CountTests(unittest.TestCase):
    def test_the_first_day_starts_at_the_detection(self):
        row = rd.summarize(detection(registered()), now=NOW)['unidades'][0]
        self.assertEqual(row['sem_correcao'], [{'achado': 'CVE-1', 'desde': SEEN, 'dias': 0.0,
                                                'aviso_apos': '2026-12-19T16:00:00Z', 'avisa': False}])

    def test_the_count_is_carried_from_the_day_before(self):
        first = rd.summarize(detection(registered()), now=NOW)
        second = rd.summarize(detection(registered(), seen='2026-11-20T16:00:00Z'), now='2026-11-20T18:00:00Z',
                              previous=first)
        self.assertEqual(second['unidades'][0]['sem_correcao'][0]['desde'], SEEN)
        self.assertEqual(second['unidades'][0]['sem_correcao'][0]['dias'], 1.0)

    def test_a_finding_that_leaves_registrar_starts_again(self):
        first = rd.summarize(detection(registered()), now=NOW)
        fixed = rd.summarize(detection(unit('go1-25', 'ROTA_ALTERNATIVA', [finding('CVE-1', 'ROTA_ALTERNATIVA')],
                                            [trigger('CVE-1', 'NAO_VENCIDO')]), seen='2026-11-20T16:00:00Z'),
                             now='2026-11-20T18:00:00Z', previous=first)
        again = rd.summarize(detection(registered(), seen='2026-11-21T16:00:00Z'), now='2026-11-21T18:00:00Z',
                             previous=fixed)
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
        self.assertIs(found['avisar'], False)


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
            'unknown action': (detection(unit('a', 'CORRIGIR')), {}),
            'finding without id': (detection(unit('a', 'REGISTRAR', [{'acao': 'REGISTRAR'}])), {}),
            'finding action': (detection(unit('a', 'REGISTRAR', [finding('C', 'X')])), {}),
            'trigger rule': (detection(unit('a', 'ROTA_ALTERNATIVA', [], [trigger('C', rule='48h')])), {}),
            'trigger state': (detection(unit('a', 'ROTA_ALTERNATIVA', [], [trigger('C', 'TALVEZ')])), {}),
            'trigger instant': (detection(unit('a', 'ROTA_ALTERNATIVA', [], [trigger('C', earliest='ontem')])), {}),
            'failure of an unknown unit': (good(), {'failures': [{'unidade': 'z', 'tipo': 'GATE_REPROVADO',
                                                                  'etapa': 's'}]}),
            'failure type': (good(), {'failures': [{'unidade': 'a', 'tipo': 'LENTO', 'etapa': 's'}]}),
            'failure step': (good(), {'failures': [{'unidade': 'a', 'tipo': 'GATE_REPROVADO', 'etapa': ' '}]}),
            'failures not a list': (good(), {'failures': None}),
            'origin value': (good(), {'origins': {'a': 'OUTRA'}}),
            'origin unit': (good(), {'origins': {'z': 'WOLFI'}}),
            'previous record': (good(), {'previous': {'registro': 'x', 'esquema': 1}}),
            'previous not before': (good(), {'previous': previous('a', 'C', SEEN, seen='2026-11-19T15:00:00Z',
                                                                  now=NOW)}),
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
rd.text(summary)
print(json.dumps(seen))
'''


class PurityTests(unittest.TestCase):
    def test_the_module_imports_and_calls_no_effect(self):
        tree = ast.parse(SCRIPT.read_text())
        imported = {alias.name.split('.')[0] for node in ast.walk(tree) if isinstance(node, ast.Import)
                    for alias in node.names}
        imported |= {node.module.split('.')[0] for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)}
        self.assertEqual(imported, {'datetime', 're'})
        called = {node.func.id for node in ast.walk(tree) if isinstance(node, ast.Call)
                  and isinstance(node.func, ast.Name)}
        self.assertFalse(called & {'open', 'print', 'input', 'exec', 'eval', '__import__'})
        attributes = {node.func.attr for node in ast.walk(tree) if isinstance(node, ast.Call)
                      and isinstance(node.func, ast.Attribute)}
        self.assertFalse(attributes & {'now', 'utcnow', 'today', 'time'})

    def test_summarizing_has_no_external_effect(self):
        """An audit hook, in a fresh interpreter, around summarize and text: no file, process, network,
        environment or clock event."""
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

    def test_the_notices_are_listed(self):
        found = rd.summarize(detection(registered()), now=NOW,
                             previous=previous('go1-25', 'CVE-1', '2026-10-01T16:00:00Z'),
                             failures=[{'unidade': 'go1-25', 'tipo': 'GATE_REPROVADO', 'etapa': 'scan',
                                        'detalhe': 'x'}])
        written = rd.text(found)
        self.assertIn('### Avisos ao Owner (2)', written)
        self.assertIn('- go1-25: GATE_REPROVADO em scan. x', written)
        self.assertIn('- go1-25: CVE-1 sem correção desde 2026-10-01T16:00:00Z (49.0 dias)', written)
        self.assertNotIn('Nenhum aviso', written)


if __name__ == '__main__':
    unittest.main()
