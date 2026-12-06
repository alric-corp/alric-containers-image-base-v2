"""The decision of the source selector (#216, D21 and D21-R1): ``pipeline/scripts/route_decision.py``.

The module decides and does not apply: these tests call a pure function with the data that ``dado_seletor.py`` (#215) produces
(the real module makes the counts) and check the answer for each rule, the limits of the 72 hours, the states of the unit, the
idempotence and what the function refuses. No network, no clock, no file written. ROUTE_DECISION_SOURCE swaps the file under
test (used by the script of mutants).
"""
import ast
from datetime import datetime, timedelta, timezone
import importlib.util
import json
import os
from pathlib import Path
import re
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SOURCE = Path(os.environ.get('ROUTE_DECISION_SOURCE', ROOT / 'pipeline/scripts/route_decision.py'))
sys.path.insert(0, str(ROOT))
spec = importlib.util.spec_from_file_location('route_decision', SOURCE)
rd = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rd)
from tools.wolfi_monitor import dado_seletor as ds  # noqa: E402

NOW = datetime(2026, 12, 5, 12, 0, tzinfo=timezone.utc)


def hours_ago(hours):
    return ds.inicio_do_fornecedor((NOW.replace(microsecond=0) - __import__('datetime').timedelta(hours=hours)).strftime('%Y-%m-%dT%H:%M:%SZ'), 'test')


def count(hours, trigger=ds.CORRECAO_SO_NO_FORNECEDOR, rule=None):
    return ds.contagem(trigger, hours_ago(hours), NOW, rule)


READY = {'existe': True, 'pendencias': (), 'evidencia_validacao': True}
NO_ROUTE = {'existe': False, 'pendencias': (), 'evidencia_validacao': False}
NOT_VALIDATED = {'existe': True, 'pendencias': (), 'evidencia_validacao': False}


def finding(trigger=rd.CORRECAO_SO_NO_FORNECEDOR, severity='HIGH', **more):
    base = {'gatilho': trigger}
    if severity is not None:
        base['severidade'] = severity
    base.update(more)
    return base


def decide(finding_=None, origin=rd.WOLFI, route=READY, unit='python3-13'):
    return rd.decide(unit, origin, finding_, route)


class ImmediateRuleTests(unittest.TestCase):
    """CRITICAL or HIGH with a vendor fix and none in Wolfi: at once, if the route is ready and validated (D21-R1)."""

    def test_critical_and_high_move_at_once_to_a_validated_route(self):
        for severity in ('CRITICAL', 'HIGH'):
            with self.subTest(severity=severity):
                answer = decide(finding(severity=severity))
                self.assertEqual((answer['decisao'], answer['regra'], answer['origem_destino'], answer['registrar']),
                                 (rd.TROCAR, 'imediata', rd.ROTA, True))
                self.assertEqual(answer['motivo'], f'CORRECAO_SO_NO_FORNECEDOR_{severity}')

    def test_no_wait_of_72_hours_for_critical_and_high_whatever_the_count_says(self):
        for hours in (0.5, 10, 71, 100):
            with self.subTest(hours=hours):
                answer = decide(finding(severity='CRITICAL', contagem=count(hours, rule='imediata')))
                self.assertEqual(answer['decisao'], rd.TROCAR)

    def test_a_removed_recipe_moves_at_once(self):
        answer = decide(finding(rd.RECEITA_REMOVIDA, severity=None))
        self.assertEqual((answer['decisao'], answer['motivo'], answer['regra']), (rd.TROCAR, 'RECEITA_REMOVIDA', 'imediata'))

    def test_the_start_of_the_window_is_not_needed_for_the_immediate_rule(self):
        unproven = ds.sem_inicio(ds.CORRECAO_SO_NO_FORNECEDOR, 'no date', NOW, 'imediata')
        self.assertEqual(decide(finding(severity='HIGH', contagem=unproven))['decisao'], rd.TROCAR)


class NeverPromoteWithoutAValidatedRouteTests(unittest.TestCase):
    """A route that is not ready and validated never replaces anything: the answer is AVISAR."""

    def test_no_route_warns(self):
        for severity in ('CRITICAL', 'HIGH'):
            answer = decide(finding(severity=severity), route=NO_ROUTE)
            self.assertEqual((answer['decisao'], answer['motivo'], answer['origem_destino']), (rd.AVISAR, 'SEM_ROTA', None))
        self.assertEqual(decide(finding(rd.RECEITA_REMOVIDA, severity=None), route=NO_ROUTE)['motivo'], 'SEM_ROTA')

    def test_a_route_without_the_evidence_of_the_ci_job_is_not_validated(self):
        answer = decide(finding(severity='CRITICAL'), route=NOT_VALIDATED)
        self.assertEqual((answer['decisao'], answer['motivo']), (rd.AVISAR, 'ROTA_NAO_VALIDADA'))
        self.assertIn('EVIDENCIA_DA_D36', answer['detalhe'])

    def test_a_pending_api_diff_is_not_validated_even_with_the_evidence(self):
        for pending in (('API_DIFF',), ('API_DIFF', 'IMAGE_ENV'), ('IMAGE_ENV', 'API_DIFF')):
            with self.subTest(pending=pending):
                answer = decide(finding(severity='HIGH'), route={'existe': True, 'pendencias': pending, 'evidencia_validacao': True})
                self.assertEqual((answer['decisao'], answer['motivo']), (rd.AVISAR, 'ROTA_NAO_VALIDADA'))
                self.assertIn('API_DIFF', answer['detalhe'])
                self.assertNotIn('IMAGE_ENV', answer['detalhe'])

    def test_an_image_env_proved_by_the_d36_is_a_validated_configuration_and_without_the_proof_it_is_pending(self):
        """#216/7453397427: IMAGE_ENV alone no longer blocks when the evidence of the D36 is there; without it, it is still pending."""
        proved = {'existe': True, 'pendencias': ('IMAGE_ENV',), 'evidencia_validacao': True}
        for case in (finding(severity='HIGH'), finding(rd.RECEITA_REMOVIDA, severity=None), finding(severity='MEDIUM', contagem=count(80))):
            with self.subTest(case=case):
                answer = decide(case, route=proved)
                self.assertEqual(answer['decisao'], rd.TROCAR)
                self.assertEqual(answer['origem_destino'], rd.ROTA)
        answer = decide(finding(severity='HIGH'), route=dict(proved, evidencia_validacao=False))
        self.assertEqual((answer['decisao'], answer['motivo']), (rd.AVISAR, 'ROTA_NAO_VALIDADA'))
        self.assertIn('IMAGE_ENV', answer['detalhe'])
        self.assertIn('EVIDENCIA_DA_D36', answer['detalhe'])

    def test_a_validated_route_moves_and_the_same_with_a_removed_recipe_and_a_vencido_window(self):
        for case in (finding(severity='HIGH'), finding(rd.RECEITA_REMOVIDA, severity=None),
                     finding(severity='MEDIUM', contagem=count(80))):
            self.assertEqual(decide(case)['decisao'], rd.TROCAR)
            self.assertEqual(decide(case, route=NOT_VALIDATED)['decisao'], rd.AVISAR)


class WindowOf72HoursTests(unittest.TestCase):
    """MEDIUM or LOW: only when the window of 72 hours is over, and never from a start that nobody proved."""

    def test_less_than_72_hours_keeps_and_records(self):
        for severity in ('MEDIUM', 'LOW'):
            for hours in (0.5, 24, 71.9):
                with self.subTest(severity=severity, hours=hours):
                    answer = decide(finding(severity=severity, contagem=count(hours)))
                    self.assertEqual((answer['decisao'], answer['motivo'], answer['regra'], answer['registrar']),
                                     (rd.MANTER, 'AGUARDANDO_72H', '72h', True))

    def test_72_hours_or_more_moves(self):
        for severity in ('MEDIUM', 'LOW'):
            for hours in (72, 72.5, 200):
                with self.subTest(severity=severity, hours=hours):
                    answer = decide(finding(severity=severity, contagem=count(hours)))
                    self.assertEqual((answer['decisao'], answer['regra'], answer['motivo']),
                                     (rd.TROCAR, '72h', f'CORRECAO_SO_NO_FORNECEDOR_{severity}_72H'))

    def test_the_limit_is_exact_at_72_hours(self):
        self.assertEqual(decide(finding(severity='LOW', contagem=count(71.99)))['decisao'], rd.MANTER)
        self.assertEqual(decide(finding(severity='LOW', contagem=count(72)))['decisao'], rd.TROCAR)

    def test_a_day_without_hour_straddling_the_limit_is_undetermined_and_keeps(self):
        # NOW is 2026-12-05T12:00Z: a vendor date without a time is the whole UTC day, so the start lies in [00:00, 24:00) of that day
        straddling = ds.contagem(ds.CORRECAO_SO_NO_FORNECEDOR, ds.inicio_do_fornecedor('2026-12-02', 'a vendor date without a time'), NOW)
        self.assertEqual((straddling['horas_min'], straddling['horas_max'], straddling['prazo_72h']), (60.0, 84.0, 'INDETERMINADO'))
        answer = decide(finding(severity='MEDIUM', contagem=straddling))
        self.assertEqual((answer['decisao'], answer['motivo']), (rd.MANTER, 'JANELA_INDETERMINADA'))
        over = ds.contagem(ds.CORRECAO_SO_NO_FORNECEDOR, ds.inicio_do_fornecedor('2026-12-01', 'x'), NOW)       # 84 to 108 hours
        self.assertEqual(over['prazo_72h'], 'VENCIDO')
        self.assertEqual(decide(finding(severity='MEDIUM', contagem=over))['decisao'], rd.TROCAR)
        within = ds.contagem(ds.CORRECAO_SO_NO_FORNECEDOR, ds.inicio_do_fornecedor('2026-12-03', 'x'), NOW)    # 36 to 60 hours
        self.assertEqual(decide(finding(severity='MEDIUM', contagem=within))['motivo'], 'AGUARDANDO_72H')

    def test_no_proof_of_the_start_never_starts_the_window(self):
        unproven = ds.sem_inicio(ds.CORRECAO_SO_NO_FORNECEDOR, 'the source gives no date', NOW)
        answer = decide(finding(severity='MEDIUM', contagem=unproven))
        self.assertEqual((answer['decisao'], answer['motivo']), (rd.MANTER, 'JANELA_NAO_INICIADA'))

    def test_a_window_without_a_count_keeps(self):
        answer = decide(finding(severity='LOW'))
        self.assertEqual((answer['decisao'], answer['motivo']), (rd.MANTER, 'JANELA_SEM_DADO'))

    def test_a_vencido_window_on_a_route_not_validated_warns(self):
        answer = decide(finding(severity='MEDIUM', contagem=count(100)), route=NOT_VALIDATED)
        self.assertEqual((answer['decisao'], answer['motivo'], answer['regra']), (rd.AVISAR, 'ROTA_NAO_VALIDADA', '72h'))


class WindowCoherenceTests(unittest.TestCase):
    """Codex B and Codex C (#403): a MEDIUM or LOW CVE moves only on a count that ``dado_seletor.py`` can make again from its own
    instants: a label changed to ``VENCIDO``, or a count with no instants, never authorizes the move."""

    def moves(self, contagem, severity='MEDIUM'):
        return decide(finding(severity=severity, contagem=contagem))['decisao']

    def test_the_real_count_of_48_hours_waits_and_the_same_count_with_the_label_changed_is_refused(self):
        real = count(48)
        self.assertEqual(decide(finding(severity='MEDIUM', contagem=real))['motivo'], 'AGUARDANDO_72H')
        for campo, valor in (('prazo_72h', 'VENCIDO'), ('janela', 'NAO_SE_APLICA'), ('horas_min', 80.0), ('horas_max', 90.0),
                             ('regra', 'imediata'), ('tipo', rd.RECEITA_REMOVIDA), ('agora', '2026-12-09T12:00:00Z'),
                             ('inicio_mais_cedo', '2026-12-01T00:00:00Z')):
            with self.subTest(campo), self.assertRaises(ValueError):
                self.moves(dict(real, **{campo: valor}))

    def test_a_count_with_no_instants_cannot_be_vencido(self):
        for contagem in ({'tipo': rd.CORRECAO_SO_NO_FORNECEDOR, 'regra': '72h', 'inicio_mais_cedo': None, 'inicio_mais_tarde': None,
                          'base': 'x', 'agora': '2026-12-05T12:00:00Z', 'horas_min': 72, 'horas_max': None,
                          'prazo_72h': 'VENCIDO', 'janela': 'NAO_SE_APLICA'},
                         {'tipo': rd.CORRECAO_SO_NO_FORNECEDOR, 'regra': '72h', 'inicio_mais_cedo': None, 'inicio_mais_tarde': None,
                          'base': 'x', 'agora': '2026-12-05T12:00:00Z', 'horas_min': 1, 'horas_max': 1,
                          'prazo_72h': 'VENCIDO', 'janela': 'INICIADA'},
                         {'regra': '72h', 'prazo_72h': 'VENCIDO', 'janela': 'INICIADA'}):
            with self.subTest(contagem=contagem), self.assertRaises(ValueError):
                self.moves(contagem)

    def test_only_a_window_with_a_proven_lower_bound_moves_and_an_upper_bound_alone_keeps(self):
        """Codex B (#403): ``LIMITE_SUPERIOR`` (only ``mais_tarde``) 73 h ago is a coherent count, but not the ``INICIADA`` window of the INICIO."""
        upper = ds.contagem(ds.CORRECAO_SO_NO_FORNECEDOR, ds.Inicio(None, NOW - timedelta(hours=73), 'only an upper bound'), NOW)
        self.assertEqual((upper['janela'], upper['prazo_72h']), ('LIMITE_SUPERIOR', 'VENCIDO'))
        for severity in ('MEDIUM', 'LOW'):      # OP 3 P3 1 (#216/7460951538): the deadline proved past is a warning, never a switch
            answer = decide(finding(severity=severity, contagem=upper))
            self.assertEqual((answer['decisao'], answer['motivo'], answer['registrar']), (rd.AVISAR, 'PRAZO_VENCIDO_SEM_INICIO_COMPROVADO', True))
            self.assertNotEqual(decide(finding(severity=severity, contagem=upper), route=READY)['decisao'], rd.TROCAR)
        recent = ds.contagem(ds.CORRECAO_SO_NO_FORNECEDOR, ds.Inicio(None, NOW - timedelta(hours=60), 'only an upper bound'), NOW)
        self.assertEqual((recent['janela'], recent['prazo_72h']), ('LIMITE_SUPERIOR', 'INDETERMINADO'))
        answer = decide(finding(severity='MEDIUM', contagem=recent))
        self.assertEqual((answer['decisao'], answer['motivo']), (rd.MANTER, 'JANELA_SEM_INICIO_COMPROVADO'))
        self.assertEqual(self.moves(count(73)), rd.TROCAR)                               # INICIADA, as before

    def test_a_real_vencido_count_still_moves_and_the_rounded_hours_do_not_decide(self):
        self.assertEqual(self.moves(count(72)), rd.TROCAR)
        self.assertEqual(self.moves(count(100), severity='LOW'), rd.TROCAR)
        self.assertEqual(self.moves(count(71.99)), rd.MANTER)

class FixSituationsTests(unittest.TestCase):
    def test_wolfi_fixed_keeps_wolfi_in_any_severity(self):
        for severity in ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW'):
            answer = decide(finding(rd.WOLFI_CORRIGIU, severity=severity))
            self.assertEqual((answer['decisao'], answer['motivo'], answer['registrar']), (rd.MANTER, 'WOLFI_CORRIGIU', False))

    def test_no_fix_anywhere_keeps_the_stable_and_records(self):
        answer = decide(finding(rd.SEM_CORRECAO, severity='CRITICAL', segundos_sem_correcao=3 * 86400))
        self.assertEqual((answer['decisao'], answer['motivo'], answer['registrar']), (rd.MANTER, 'SEM_CORRECAO', True))

    def test_no_fix_for_more_than_30_days_warns_the_owner_and_the_30_days_exact_do_not(self):
        day = 86400
        for seconds, expected in ((29 * day, rd.MANTER), (30 * day - 1, rd.MANTER), (30 * day, rd.MANTER),
                                  (30 * day + 1, rd.AVISAR), (31 * day, rd.AVISAR), (400 * day, rd.AVISAR)):   # D49: a second after
            with self.subTest(seconds=seconds):
                answer = decide(finding(rd.SEM_CORRECAO, severity=None, segundos_sem_correcao=seconds))
                self.assertEqual(answer['decisao'], expected)
                self.assertTrue(answer['registrar'])
        self.assertEqual(decide(finding(rd.SEM_CORRECAO, severity=None, segundos_sem_correcao=30 * day + 1))['motivo'],
                         'SEM_CORRECAO_ALEM_DE_30_DIAS')

    def test_a_version_without_vendor_support_follows_the_exit_by_date(self):
        for case in (finding(severity='CRITICAL', versao_sem_suporte=True), finding(rd.RECEITA_REMOVIDA, severity=None, versao_sem_suporte=True)):
            answer = decide(case)
            self.assertEqual((answer['decisao'], answer['motivo']), (rd.MANTER, 'VERSAO_SEM_SUPORTE'))

    def test_no_finding_keeps(self):
        self.assertEqual(decide(None)['motivo'], 'SEM_ACHADO')
        self.assertEqual(decide(None)['decisao'], rd.MANTER)


class StatesAndIdempotenceTests(unittest.TestCase):
    CASES = (None, finding(severity='CRITICAL'), finding(rd.RECEITA_REMOVIDA, severity=None), finding(rd.WOLFI_CORRIGIU, severity='HIGH'),
             finding(rd.SEM_CORRECAO, severity=None, segundos_sem_correcao=45 * 86400), finding(severity='MEDIUM', contagem=count(80)),
             finding(severity='LOW', contagem=count(10)))

    def test_a_unit_on_the_route_stays_there_whatever_comes(self):
        for case in self.CASES:
            for route in (READY, NO_ROUTE, NOT_VALIDATED):
                with self.subTest(case=case, route=route):
                    answer = decide(case, origin=rd.ROTA, route=route)
                    self.assertEqual((answer['decisao'], answer['motivo'], answer['origem_destino']), (rd.MANTER, 'JA_NA_ROTA', None))

    def test_a_move_changes_the_origin_and_the_next_answer_is_keep(self):
        first = decide(finding(severity='CRITICAL'))
        self.assertEqual((first['decisao'], first['origem_destino']), (rd.TROCAR, rd.ROTA))
        again = decide(finding(severity='CRITICAL'), origin=first['origem_destino'])
        self.assertEqual((again['decisao'], again['motivo']), (rd.MANTER, 'JA_NA_ROTA'))

    def test_the_same_input_gives_the_same_answer_and_the_input_is_not_changed(self):
        for case in self.CASES:
            for route in (READY, NOT_VALIDATED):
                with self.subTest(case=case, route=route):
                    before_case, before_route = json.dumps(case, sort_keys=True), json.dumps(route, sort_keys=True)
                    answers = [decide(case, route=route) for _ in range(3)]
                    self.assertEqual(answers[0], answers[1])
                    self.assertEqual(answers[1], answers[2])
                    self.assertEqual((json.dumps(case, sort_keys=True), json.dumps(route, sort_keys=True)), (before_case, before_route))

    def test_the_answer_is_one_of_three_with_a_code_and_is_json(self):
        for case in self.CASES:
            answer = decide(case)
            self.assertIn(answer['decisao'], (rd.TROCAR, rd.MANTER, rd.AVISAR))
            self.assertRegex(answer['motivo'], r'^[A-Z0-9_]+$')
            self.assertEqual(json.loads(json.dumps(answer)), answer)
            self.assertEqual(answer['origem_destino'] == rd.ROTA, answer['decisao'] == rd.TROCAR)

    def test_no_move_without_a_reason_to_move(self):
        for case in self.CASES:
            if case is None or case['gatilho'] in (rd.WOLFI_CORRIGIU, rd.SEM_CORRECAO):
                self.assertNotEqual(decide(case)['decisao'], rd.TROCAR)


class FailClosedTests(unittest.TestCase):
    def refused(self, *args):
        with self.assertRaises(ValueError):
            rd.decide(*args)

    def test_bad_unit_and_origin(self):
        for unit in ('', 'Python3-13', '../x', 'a/b', None, 3, 'x y'):
            self.refused(unit, rd.WOLFI, None, READY)
        for origin in ('Wolfi', 'rota', None, '', 'wolfi '):
            self.refused('python3-13', origin, None, READY)

    def test_bad_route(self):
        for route in (None, {}, {'existe': True}, dict(READY, extra=1), dict(READY, existe='yes'), dict(READY, evidencia_validacao=1),
                      dict(READY, pendencias=('OTHER',)), dict(READY, pendencias=('API_DIFF', 'API_DIFF')), dict(READY, pendencias='API_DIFF')):
            with self.subTest(route=route):
                self.refused('python3-13', rd.WOLFI, None, route)

    def test_bad_finding(self):
        bad = ({}, {'severidade': 'HIGH'}, finding('OTHER'), finding(severity='SEVERE'), finding(severity=None), finding(severity='high'),
               finding(extra=1), finding(versao_sem_suporte='yes'), finding(rd.SEM_CORRECAO, severity=None),
               finding(rd.SEM_CORRECAO, severity=None, segundos_sem_correcao=-1), finding(rd.SEM_CORRECAO, severity=None, dias_sem_correcao=True),
               finding(segundos_sem_correcao=3 * 86400), finding(rd.WOLFI_CORRIGIU, severity='OTHER'), 'HIGH', [], 3)
        for case in bad:
            with self.subTest(case=case):
                self.refused('python3-13', rd.WOLFI, case, READY)

    def test_a_count_of_another_trigger_or_malformed_is_refused(self):
        self.refused('python3-13', rd.WOLFI, finding(severity='MEDIUM', contagem=count(80, ds.RECEITA_REMOVIDA)), READY)
        self.refused('python3-13', rd.WOLFI, finding(severity='MEDIUM', contagem=count(80, ds.RECEITA_REMOVIDA, rule='72h')), READY)
        self.refused('python3-13', rd.WOLFI, finding(severity='MEDIUM', contagem={'tipo': ds.CORRECAO_SO_NO_FORNECEDOR}), READY)
        self.refused('python3-13', rd.WOLFI, finding(severity='MEDIUM', contagem='VENCIDO'), READY)
        self.refused('python3-13', rd.WOLFI, finding(rd.WOLFI_CORRIGIU, severity=None, contagem=count(80)), READY)
        self.refused('python3-13', rd.WOLFI, finding(severity='MEDIUM', contagem=count(80, rule='imediata')), READY)

    def test_a_malformed_finding_is_refused_even_on_the_route(self):
        self.refused('python3-13', rd.ROTA, finding(severity='SEVERE'), READY)


class PureTests(unittest.TestCase):
    def test_decide_reads_no_file_starts_nothing_and_asks_no_clock(self):
        with mock.patch('builtins.open', side_effect=AssertionError('open')), mock.patch('subprocess.run', side_effect=AssertionError('run')), \
                mock.patch('time.time', side_effect=AssertionError('clock')), mock.patch('os.environ', {}):
            for case in StatesAndIdempotenceTests.CASES:
                decide(case)

    def test_the_module_has_no_write_no_process_no_network_and_no_clock(self):
        tree = ast.parse(SOURCE.read_text(encoding='utf-8'))
        imported = {alias.name.split('.')[0] for node in ast.walk(tree) if isinstance(node, ast.Import) for alias in node.names}
        imported |= {node.module.split('.')[0] for node in ast.walk(tree) if isinstance(node, ast.ImportFrom) and node.module}
        self.assertEqual(imported, {'importlib', 'json', 'pathlib', 're', 'sys', 'route_select'})
        names = {node.attr for node in ast.walk(tree) if isinstance(node, ast.Attribute)}
        for forbidden in ('write_text', 'write_bytes', 'unlink', 'mkdir', 'rename', 'replace', 'touch', 'now', 'utcnow', 'time'):
            self.assertNotIn(forbidden, names)
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == 'open':
                self.fail('the module opens a file')


class ReadingHelpersTests(unittest.TestCase):
    def tree(self, recipes=True, **files):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        for name, text in files.items():
            path = Path(folder.name) / 'pipeline' / 'release' / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding='utf-8')
            unit = re.fullmatch(r'([a-z]+)(\d+(?:-\d+)*)', name.split('/')[0])
            if unit and recipes:       # the recipe of the route, which a route needs
                recipe = Path(folder.name) / 'pipeline' / 'melange' / f'image-base-{unit[1]}-{unit[2]}.yaml'
                recipe.parent.mkdir(parents=True, exist_ok=True)
                recipe.write_text('package:\n', encoding='utf-8')
        return folder.name

    def test_a_unit_without_a_release_folder_has_no_route(self):
        self.assertEqual(rd.estado_da_rota(self.tree(), 'python3-13'),
                         {'existe': False, 'pendencias': (), 'evidencia_validacao': False})

    def test_a_folder_with_a_release_has_a_route_and_no_evidence_unless_given(self):
        root = self.tree(**{'python3-15/v3.15.2/PINS': 'version 3.15.2\n'})
        self.assertEqual(rd.estado_da_rota(root, 'python3-15'), {'existe': True, 'pendencias': (), 'evidencia_validacao': False})
        self.assertTrue(rd.estado_da_rota(root, 'python3-15', evidencia_validacao=True)['evidencia_validacao'])
        self.assertEqual(decide(finding(severity='HIGH'), route=rd.estado_da_rota(root, 'python3-15'))['motivo'], 'ROTA_NAO_VALIDADA')
        self.assertEqual(decide(finding(severity='HIGH'), route=rd.estado_da_rota(root, 'python3-15', True))['decisao'], rd.TROCAR)

    def test_api_diff_and_image_env_with_data_are_pending_and_with_comments_only_are_not(self):
        root = self.tree(**{'nodejs26/v26.14.0/PINS': 'version 26.14.0\n', 'nodejs26/IMAGE_ENV': '# only a comment\n\n',
                            'nodejs26/API_DIFF': '# comment\nssl.X False True\n'})
        found = rd.estado_da_rota(root, 'nodejs26', True)
        self.assertEqual(found['pendencias'], ('API_DIFF',))
        self.assertEqual(decide(finding(severity='CRITICAL'), route=found)['motivo'], 'ROTA_NAO_VALIDADA')
        both = self.tree(**{'nodejs24/v24.22.3/PINS': 'x\n', 'nodejs24/IMAGE_ENV': 'NODE_OPTIONS --use-openssl-ca\n', 'nodejs24/API_DIFF': 'a b c\n'})
        self.assertEqual(rd.estado_da_rota(both, 'nodejs24')['pendencias'], ('API_DIFF', 'IMAGE_ENV'))

    def test_the_two_layouts_of_the_pins_and_the_recipe_make_a_route(self):
        for name in ('go1-25/PINS', 'java21/PINS', 'nodejs24/v24.22.3/PINS'):
            with self.subTest(name):
                unit = name.split('/')[0]
                self.assertTrue(rd.estado_da_rota(self.tree(**{name: 'x\n'}), unit)['existe'])
                self.assertFalse(rd.estado_da_rota(self.tree(recipes=False, **{name: 'x\n'}), unit)['existe'], 'no recipe, no route')
                self.assertFalse(rd.estado_da_rota(self.tree(**{name: ''}), unit)['existe'], 'an empty PINS declares nothing')
        for unit in ('go1-25', 'go1-26', 'java21', 'java25', 'nodejs24', 'nodejs26', 'python3-15'):    # the real repository
            self.assertTrue(rd.estado_da_rota(ROOT, unit)['existe'], unit)

    def test_a_folder_without_pins_is_not_a_route(self):
        root = self.tree(**{'go1-27/README.md': 'x\n'})
        self.assertFalse(rd.estado_da_rota(root, 'go1-27')['existe'])
        root = self.tree(**{'go1-27/v1.27.4/README.md': 'x\n', 'go1-27/notes/PINS': 'x\n'})      # a release folder without PINS, a PINS in a folder that is not a release
        self.assertFalse(rd.estado_da_rota(root, 'go1-27')['existe'])

    def test_the_real_repository_has_routes_and_none_is_validated(self):
        for unit in ('nodejs26', 'go1-27', 'go1-25', 'java21', 'python3-15', 'nodejs24', 'python3-13'):
            if not (ROOT / 'pipeline' / 'release' / unit).is_dir():
                continue
            state = rd.estado_da_rota(ROOT, unit)
            self.assertEqual(decide(finding(severity='CRITICAL'), route=state)['decisao'], rd.AVISAR, unit)

    def test_unit_names_cannot_leave_the_release_folder(self):
        for unit in ('../x', 'a/b', '', 'nodejs26/..', 3):
            with self.assertRaises(ValueError):
                rd.estado_da_rota('/tmp', unit)

    def declaration(self, document):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'route-origins.json'
            path.write_text(document if isinstance(document, str) else json.dumps(document), encoding='utf-8')
            return rd.ler_declaracao(path)

    def test_the_origin_of_a_unit_is_the_declaration_and_absent_is_wolfi(self):
        declaration = self.declaration({'schema_version': 1, 'units': {
            'nodejs22': {'origin': 'rota-alternativa', 'packages': ['image-base-nodejs-22']}, 'go1-25': {'origin': 'wolfi'}}})
        self.assertEqual(rd.origem_de(declaration, 'nodejs22'), rd.ROTA)
        self.assertEqual(rd.origem_de(declaration, 'go1-25'), rd.WOLFI)
        self.assertEqual(rd.origem_de(declaration, 'python3-13'), rd.WOLFI)
        for bad in (None, [], 'x'):
            with self.assertRaises(ValueError):
                rd.origem_de(bad, 'x')

    def test_the_reader_is_the_one_of_the_build_and_refuses_what_it_refuses(self):
        """Codex B and Codex C (#403): the second reader accepted ``schema_version: true``, a null entry, an alternative origin without
        ``packages`` and two entries of one unit (the last one won); ``route_select`` refuses all of them."""
        route = '{"origin": "rota-alternativa", "packages": ["image-base-nodejs-24"]}'
        for name, text in (('schema_version true', '{"schema_version": true, "units": {}}'),
                           ('null entry', '{"schema_version": 1, "units": {"nodejs24": null}}'),
                           ('route without packages', '{"schema_version": 1, "units": {"nodejs24": {"origin": "rota-alternativa"}}}'),
                           ('duplicate unit', '{"schema_version": 1, "units": {"nodejs24": ' + route + ', "nodejs24": {"origin": "wolfi"}}}'),
                           ('wolfi with packages', '{"schema_version": 1, "units": {"nodejs24": {"origin": "wolfi", "packages": ["x"]}}}'),
                           ('another origin', '{"schema_version": 1, "units": {"nodejs24": {"origin": "other"}}}'),
                           ('extra top field', '{"schema_version": 1, "units": {}, "x": 1}'),
                           ('not an object', '[]')):
            with self.subTest(name), self.assertRaises(ValueError):
                self.declaration(text)

    def test_the_real_declaration_is_read_and_a_decision_follows_its_origin(self):
        declaration = rd.ler_declaracao(ROOT / 'pipeline' / 'route-origins.json')
        self.assertEqual(rd.origem_de(declaration, 'nodejs22'), rd.ROTA)
        self.assertEqual(decide(finding(severity='CRITICAL'), origin=rd.origem_de(declaration, 'nodejs22'))['motivo'], 'JA_NA_ROTA')

    def test_the_declaration_reader_refuses_what_is_not_a_regular_json_file(self):
        with tempfile.TemporaryDirectory() as folder:
            folder = Path(folder)
            (folder / 'a.json').write_text('{', encoding='utf-8')
            (folder / 'empty.json').write_text('', encoding='utf-8')
            (folder / 'link.json').symlink_to(folder / 'a.json')
            for name in ('a.json', 'empty.json', 'link.json', 'missing.json'):
                with self.assertRaises(ValueError):
                    rd.ler_declaracao(folder / name)


if __name__ == '__main__':
    unittest.main()
