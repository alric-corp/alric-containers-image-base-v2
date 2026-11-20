"""Offline tests for pipeline/scripts/finops_budget_preflight.py (#238), outside the CI discovery.

The module is imported by path (it lives in pipeline/scripts). No network, no real clock: ``now``
is injected. Run, from the repository root:

    <python> -I -B -m unittest discover -s build_tests -t build_tests -v
"""
from datetime import datetime, timedelta, timezone
import importlib.util
import inspect
from pathlib import Path
import sys
import unittest

_SCRIPT = Path(__file__).resolve().parents[1] / 'pipeline' / 'scripts' / 'finops_budget_preflight.py'


def _load():
    spec = importlib.util.spec_from_file_location('finops_budget_preflight_under_test', _SCRIPT)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


P = _load()
NOW = datetime(2026, 11, 20, 12, 0, tzinfo=timezone.utc)
LIMITS = {'max_attempts': 3, 'max_duration_seconds': 1800, 'max_concurrent_jobs': 2}


def call(**over):
    args = dict(
        budget_usd='10',
        consumed={'usd': '1', 'origin': 'COBRANCA_REAL'},
        planned={'attempts': 1, 'concurrency': 2,
                 'jobs': [{'arch': 'x64', 'minutes': 10}, {'arch': 'arm64', 'minutes': 10}]},
        rates={'x64': '0.006', 'arm64': '0.005'}, limits=LIMITS, hold_percent=75,
        observed_at=NOW - timedelta(seconds=60), now=NOW, max_age_seconds=300)
    args.update(over)
    return P.evaluate(**args)


class DecisionTests(unittest.TestCase):
    def test_pass_when_everything_is_known_and_below(self):
        out = call()
        self.assertEqual((out['decision'], out['state'], out['reasons']), ('PASS', 'KNOWN', []))
        self.assertEqual(out['numbers']['projected_usd'], {'value': '0.110', 'origin': 'ESTIMADO'})
        self.assertEqual(out['numbers']['consumed_usd']['origin'], 'COBRANCA_REAL')

    def test_threshold_is_strictly_above(self):
        # projected 0.11 over budget 1.0 with consumed 0.64: (0.64 + 0.11) / 1 = 75%
        at = call(budget_usd='1', consumed={'usd': '0.64', 'origin': 'ESTIMADO'})
        self.assertEqual(at['decision'], 'PASS')
        above = call(budget_usd='1', consumed={'usd': '0.65', 'origin': 'ESTIMADO'})
        self.assertEqual((above['decision'], above['reasons'], above['state']),
                         ('HOLD', ['ACIMA_DO_LIMIAR'], 'KNOWN'))

    def test_projection_multiplies_by_attempts(self):
        out = call(planned={'attempts': 3, 'concurrency': 1,
                            'jobs': [{'arch': 'x64', 'minutes': 10}]})
        self.assertEqual(out['numbers']['projected_usd']['value'], '0.180')

    def test_cap_reached_is_unknown_hold(self):
        for used in ('10', '11'):
            out = call(consumed={'usd': used, 'origin': 'COBRANCA_REAL'})
            self.assertEqual((out['decision'], out['state']), ('HOLD', 'UNKNOWN'))
            self.assertIn('TETO_ATINGIDO', out['reasons'])
        self.assertNotIn('TETO_ATINGIDO',
                         call(consumed={'usd': '9.99', 'origin': 'ESTIMADO'})['reasons'])

    def test_missing_or_unreadable_consumption_is_unknown_hold(self):
        for bad in (None, {}, {'usd': '1'}, {'usd': '1', 'origin': 'ATRIBUIDO'},
                    {'usd': 'x', 'origin': 'ESTIMADO'}, {'usd': True, 'origin': 'ESTIMADO'},
                    {'usd': '-1', 'origin': 'ESTIMADO'}, 'text'):
            out = call(consumed=bad)
            self.assertEqual((out['decision'], out['state']), ('HOLD', 'UNKNOWN'), bad)
            self.assertIn('CONSUMO_AUSENTE_OU_ILEGIVEL', out['reasons'])

    def test_reading_age_edges(self):
        edge = call(observed_at=NOW - timedelta(seconds=300))
        self.assertEqual(edge['decision'], 'PASS')
        old = call(observed_at=NOW - timedelta(seconds=301))
        self.assertEqual((old['decision'], old['state'], old['reasons']),
                         ('HOLD', 'UNKNOWN', ['LEITURA_VELHA']))
        future = call(observed_at=NOW + timedelta(seconds=1))
        self.assertEqual(future['reasons'], ['LEITURA_NO_FUTURO'])
        self.assertEqual(call(observed_at=NOW)['decision'], 'PASS')

    def test_naive_or_missing_time_is_unknown_hold(self):
        for bad in (datetime(2026, 11, 20, 11, 59), None, '2026-11-20T11:59:00Z'):
            out = call(observed_at=bad)
            self.assertEqual((out['decision'], out['state']), ('HOLD', 'UNKNOWN'))
            self.assertIn('LEITURA_SEM_HORARIO', out['reasons'])
        self.assertIn('LEITURA_SEM_HORARIO', call(now=datetime(2026, 11, 20, 12))['reasons'])

    def test_limits_are_applied_at_the_edge_and_above(self):
        ok = call(planned={'attempts': 3, 'concurrency': 2, 'jobs': [{'arch': 'x64', 'minutes': 30}]})
        self.assertEqual(ok['decision'], 'PASS')
        bad = call(planned={'attempts': 4, 'concurrency': 3, 'jobs': [{'arch': 'x64', 'minutes': 31}]})
        self.assertEqual(sorted(bad['reasons']), ['CONCORRENCIA_ACIMA_DO_LIMITE',
                                                  'DURACAO_ACIMA_DO_LIMITE',
                                                  'TENTATIVAS_ACIMA_DO_LIMITE'])
        self.assertEqual(bad['state'], 'KNOWN')

    def test_limits_come_only_by_parameter(self):
        self.assertTrue(all(p.default is inspect.Parameter.empty
                            for p in inspect.signature(P.evaluate).parameters.values()))
        for bad in (None, {}, {'max_attempts': 3}, dict(LIMITS, max_attempts=0),
                    dict(LIMITS, max_concurrent_jobs=True)):
            out = call(limits=bad)
            self.assertEqual((out['decision'], out['reasons']), ('HOLD', ['ENTRADA_INVALIDA']))
        looser = call(limits=dict(LIMITS, max_attempts=1),
                      planned={'attempts': 2, 'concurrency': 1, 'jobs': [{'arch': 'x64', 'minutes': 1}]})
        self.assertIn('TENTATIVAS_ACIMA_DO_LIMITE', looser['reasons'])

    def test_architecture_without_rate_is_unknown_hold(self):
        out = call(rates={'x64': '0.006'})
        self.assertEqual((out['decision'], out['state']), ('HOLD', 'UNKNOWN'))
        self.assertIn('ARQUITETURA_SEM_TARIFA', out['reasons'])
        self.assertNotIn('projected_usd', out['numbers'])

    def test_invalid_inputs_fail_closed_without_raising(self):
        cases = [dict(budget_usd='0'), dict(budget_usd=None), dict(hold_percent=0),
                 dict(hold_percent=101), dict(hold_percent=True), dict(max_age_seconds=0),
                 dict(rates={}), dict(planned=None), dict(planned={'attempts': 1, 'concurrency': 1,
                                                                   'jobs': []}),
                 dict(planned={'attempts': 0, 'concurrency': 1, 'jobs': [{'arch': 'x64', 'minutes': 1}]}),
                 dict(planned={'attempts': 1, 'concurrency': 1, 'jobs': [{'arch': 'mips', 'minutes': 1}]}),
                 dict(planned={'attempts': 1, 'concurrency': 1, 'jobs': [{'arch': 'x64', 'minutes': 0}]})]
        for case in cases:
            out = call(**case)
            self.assertEqual((out['decision'], out['state'], out['reasons']),
                             ('HOLD', 'UNKNOWN', ['ENTRADA_INVALIDA']), case)

    def test_there_is_no_way_to_bypass_a_hold(self):
        names = set(inspect.signature(P.evaluate).parameters)
        for word in ('override', 'force', 'bypass', 'skip', 'ignore', 'allow'):
            self.assertFalse([n for n in names if word in n], word)
        self.assertEqual(call(consumed=None)['decision'], 'HOLD')

    def test_numbers_keep_their_origin(self):
        out = call(consumed={'usd': '2', 'origin': 'ESTIMADO'})
        self.assertEqual(out['numbers']['consumed_usd']['origin'], 'ESTIMADO')
        self.assertEqual(out['numbers']['projected_percent_of_budget']['origin'], 'ESTIMADO')


if __name__ == '__main__':
    unittest.main()
