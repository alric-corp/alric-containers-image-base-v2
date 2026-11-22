"""Offline tests for pipeline/scripts/cycle_limits_contract.py (#235 and #238, D54 section 7).

Everything is synthetic. The contract module is imported by path (it lives in pipeline/scripts), and
so are the two consumers, to prove the names and the units meet at the same module. Run, from the
repository root:

    <python> -I -B -m unittest discover -s build_tests -t build_tests -v
"""
from datetime import datetime, timezone
import importlib.util
from pathlib import Path
import sys
import unittest

_SCRIPTS = Path(__file__).resolve().parents[1] / 'pipeline' / 'scripts'
sys.path.insert(0, str(_SCRIPTS))
import cycle_limits_contract as C  # noqa: E402


def _load(name):
    spec = importlib.util.spec_from_file_location(name + '_under_test', _SCRIPTS / (name + '.py'))
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


RP = _load('cycle_retry_policy')
PRE = _load('finops_budget_preflight')
USE = _load('finops_usage_report')

NOT_INTEGERS = (True, False, 1.0, 1.5, '1', '', None, [1], float('nan'))
GOOD = {'max_attempts': 3, 'max_duration_seconds': 1800, 'max_concurrent_jobs': 2}
NOW = datetime(2026, 11, 20, 12, 0, tzinfo=timezone.utc)


class ConversionTest(unittest.TestCase):
    def test_minutes_to_seconds_at_the_edges(self):
        for minutes, seconds in ((0, 0), (1, 60), (30, 1800), (50, 3000), (51, 3060)):
            self.assertEqual(C.minutes_to_seconds(minutes), seconds)

    def test_seconds_to_minutes_at_the_edges(self):
        for seconds, minutes in ((0, 0), (60, 1), (1800, 30), (3000, 50)):
            self.assertEqual(C.seconds_to_minutes(seconds), minutes)

    def test_seconds_that_are_not_whole_minutes_are_refused_not_rounded(self):
        for seconds in (1, 59, 61, 119, 3001):
            with self.assertRaises(C.LimitsError):
                C.seconds_to_minutes(seconds)

    def test_the_two_conversions_are_inverse(self):
        for minutes in (0, 1, 7, 50):
            self.assertEqual(C.seconds_to_minutes(C.minutes_to_seconds(minutes)), minutes)

    def test_not_integer_or_negative_is_refused_by_both_directions(self):
        for bad in NOT_INTEGERS + (-1, -60):
            with self.assertRaises(C.LimitsError, msg=repr(bad)):
                C.minutes_to_seconds(bad)
            with self.assertRaises(C.LimitsError, msg=repr(bad)):
                C.seconds_to_minutes(bad)


class DurationTest(unittest.TestCase):
    def test_edges(self):
        self.assertEqual(C.duration_seconds(1), 1)
        self.assertEqual(C.duration_seconds(3000), 3000)
        self.assertEqual(C.MAX_DURATION_CEILING, 3000)
        self.assertEqual(RP.MAX_DURATION_CEILING, C.MAX_DURATION_CEILING)

    def test_refusals(self):
        for bad in NOT_INTEGERS + (0, -1, 3001):
            with self.assertRaises(C.LimitsError, msg=repr(bad)):
                C.duration_seconds(bad)


class CanonicalLimitsTest(unittest.TestCase):
    def test_canonical_names_are_accepted_and_returned_unchanged(self):
        self.assertEqual(C.finops_limits(GOOD), GOOD)

    def test_every_key_is_required(self):
        for key in GOOD:
            with self.assertRaises(C.LimitsError, msg=key):
                C.finops_limits({k: v for k, v in GOOD.items() if k != key})
        for bad in (None, [], 'x', {}):
            with self.assertRaises(C.LimitsError):
                C.finops_limits(bad)

    def test_every_value_is_validated(self):
        for key in GOOD:
            for bad in NOT_INTEGERS + (0, -1):
                with self.assertRaises(C.LimitsError, msg=(key, bad)):
                    C.finops_limits(dict(GOOD, **{key: bad}))
        with self.assertRaises(C.LimitsError):
            C.finops_limits(dict(GOOD, max_duration_seconds=3001))

    def test_max_concurrency_is_ambiguous_and_refused_even_with_the_canonical_keys(self):
        with self.assertRaises(C.LimitsError) as caught:
            C.finops_limits(dict(GOOD, max_concurrency=2))
        self.assertIn('ambiguous', str(caught.exception))
        only_old = {'max_attempts': 3, 'max_duration_seconds': 1800, 'max_concurrency': 2}
        with self.assertRaises(C.LimitsError):
            C.finops_limits(only_old)

    def test_minutes_key_is_refused_outside_the_adapter(self):
        with self.assertRaises(C.LimitsError) as caught:
            C.finops_limits(dict(GOOD, max_job_duration_minutes=30))
        self.assertIn('from_finops_minutes', str(caught.exception))

    def test_unknown_key_is_refused(self):
        with self.assertRaises(C.LimitsError):
            C.finops_limits(dict(GOOD, max_active_units=2))


class MinutesAdapterTest(unittest.TestCase):
    OLD = {'max_attempts': 3, 'max_job_duration_minutes': 30, 'max_concurrent_jobs': 2}

    def test_minutes_become_seconds(self):
        self.assertEqual(C.from_finops_minutes(self.OLD), GOOD)
        self.assertEqual(C.from_finops_minutes(dict(self.OLD, max_job_duration_minutes=1))
                         ['max_duration_seconds'], 60)
        self.assertEqual(C.from_finops_minutes(dict(self.OLD, max_job_duration_minutes=50))
                         ['max_duration_seconds'], 3000)

    def test_seconds_are_never_read_as_minutes(self):
        # 1800 under the minutes key would be 108000 s, above the ceiling: refused, not accepted.
        with self.assertRaises(C.LimitsError):
            C.from_finops_minutes(dict(self.OLD, max_job_duration_minutes=1800))
        with self.assertRaises(C.LimitsError):
            C.from_finops_minutes(dict(self.OLD, max_job_duration_minutes=51))

    def test_input_is_not_changed(self):
        before = dict(self.OLD)
        C.from_finops_minutes(self.OLD)
        self.assertEqual(self.OLD, before)

    def test_refusals(self):
        for bad in NOT_INTEGERS + (0, -1):
            with self.assertRaises(C.LimitsError, msg=repr(bad)):
                C.from_finops_minutes(dict(self.OLD, max_job_duration_minutes=bad))
        with self.assertRaises(C.LimitsError) as both:  # both duration forms
            C.from_finops_minutes(dict(self.OLD, max_duration_seconds=1800))
        self.assertIn('together', str(both.exception))
        with self.assertRaises(C.LimitsError) as ambiguous:  # ambiguous name
            C.from_finops_minutes(dict(self.OLD, max_concurrency=2))
        self.assertIn('ambiguous', str(ambiguous.exception))
        with self.assertRaises(C.LimitsError):  # unknown name
            C.from_finops_minutes(dict(self.OLD, max_active_units=2))
        with self.assertRaises(C.LimitsError):  # 0 minutes is a limit of 0 seconds
            C.from_finops_minutes(dict(self.OLD, max_job_duration_minutes=0))
        with self.assertRaises(C.LimitsError):  # minutes missing
            C.from_finops_minutes({'max_attempts': 3, 'max_concurrent_jobs': 2})
        for bad in (None, [], 'x'):
            with self.assertRaises(C.LimitsError):
                C.from_finops_minutes(bad)
        with self.assertRaises(C.LimitsError):  # another key invalid
            C.from_finops_minutes(dict(self.OLD, max_concurrent_jobs=0))


class RetryPolicyNamesTest(unittest.TestCase):
    def test_active_units_is_the_name_and_max_concurrency_is_gone(self):
        self.assertEqual(RP.RetryLimits(max_active_units=3).max_active_units, 3)
        with self.assertRaises(TypeError):
            RP.RetryLimits(max_concurrency=2)
        self.assertFalse(hasattr(RP.DEFAULT_LIMITS, 'max_concurrency'))
        self.assertFalse(hasattr(RP, 'MAX_CONCURRENCY_CEILING'))

    def test_active_units_limits_the_runnable_units_and_nothing_else(self):
        decisions = {u: RP.Decision(RP.REMEDIATE, 'STATE_DRIFT', RP.REMEDIABLE, 'RECONCILE', 0, 0.0)
                     for u in 'abc'}
        plan = RP.plan_units(decisions, RP.RetryLimits(max_active_units=2), 1.0)
        self.assertEqual((plan.runnable, plan.deferred), (('a', 'b'), ('c',)))


class UsageReportUnitsTest(unittest.TestCase):
    def test_validate_limits_uses_canonical_names_only(self):
        self.assertEqual(USE.validate_limits(GOOD), GOOD)
        for bad in ({'max_attempts': 3, 'max_job_duration_minutes': 30, 'max_concurrency': 2},
                    dict(GOOD, max_concurrency=2), dict(GOOD, max_duration_seconds=-1),
                    dict(GOOD, max_duration_seconds=1800.0), dict(GOOD, max_duration_seconds='1800'),
                    dict(GOOD, max_duration_seconds=3001), {}, None):
            with self.assertRaises(USE.FinopsError, msg=repr(bad)):
                USE.validate_limits(bad)

    def test_a_job_is_judged_in_seconds_not_minutes(self):
        run = {'id': 1, 'run_attempt': 1, 'name': 'w', 'event': 'push', 'head_sha': 'a' * 40}
        records = [{'run_id': 1, 'job_id': 7, 'seconds': 90, 'minutes': 2,
                    'start': USE.parse_ts('2026-11-20T10:00:00Z'),
                    'end': USE.parse_ts('2026-11-20T10:01:30Z')}]
        over = USE.anomalies([run], records, factor=3, min_baseline_runs=3,
                             limits=dict(GOOD, max_duration_seconds=89))
        self.assertEqual([a['kind'] for a in over], ['DURACAO_ACIMA_DO_LIMITE'])
        edge = USE.anomalies([run], records, factor=3, min_baseline_runs=3,
                             limits=dict(GOOD, max_duration_seconds=90))
        self.assertEqual(edge, [])


class PreflightUnitsTest(unittest.TestCase):
    def call(self, minutes, limits=GOOD):
        return PRE.evaluate(
            budget_usd='100', consumed={'usd': '1', 'origin': 'COBRANCA_REAL'},
            planned={'attempts': 1, 'concurrency': 1, 'jobs': [{'arch': 'x64', 'minutes': minutes}]},
            rates={'x64': '0.006'}, limits=limits, hold_percent=75, observed_at=NOW, now=NOW,
            max_age_seconds=3600)

    def test_planned_minutes_are_compared_in_seconds(self):
        self.assertEqual(self.call(30)['decision'], 'PASS')
        self.assertEqual(self.call(31)['reasons'], ['DURACAO_ACIMA_DO_LIMITE'])
        # a limit of 60 means 60 seconds: a 2-minute job is above it (read as minutes it would pass)
        out = self.call(2, dict(GOOD, max_duration_seconds=60))
        self.assertEqual(out['reasons'], ['DURACAO_ACIMA_DO_LIMITE'])
        self.assertEqual(self.call(1, dict(GOOD, max_duration_seconds=60))['decision'], 'PASS')

    def test_concurrent_jobs_limit(self):
        out = PRE.evaluate(
            budget_usd='100', consumed={'usd': '1', 'origin': 'COBRANCA_REAL'},
            planned={'attempts': 1, 'concurrency': 3, 'jobs': [{'arch': 'x64', 'minutes': 1}]},
            rates={'x64': '0.006'}, limits=GOOD, hold_percent=75, observed_at=NOW, now=NOW,
            max_age_seconds=3600)
        self.assertEqual(out['reasons'], ['CONCORRENCIA_ACIMA_DO_LIMITE'])

    def test_invalid_limits_are_hold_without_raising(self):
        bad_all = ({'max_attempts': 3, 'max_job_duration_minutes': 30, 'max_concurrency': 2},
                   dict(GOOD, max_concurrency=2), dict(GOOD, max_duration_seconds=-1),
                   dict(GOOD, max_duration_seconds=0), dict(GOOD, max_duration_seconds=1800.0),
                   dict(GOOD, max_duration_seconds='1800'), dict(GOOD, max_duration_seconds=True),
                   dict(GOOD, max_duration_seconds=3001), dict(GOOD, max_concurrent_jobs=-1),
                   {'max_attempts': 3, 'max_concurrent_jobs': 2}, None)
        for bad in bad_all:
            out = self.call(1, bad)
            self.assertEqual((out['decision'], out['reasons']), ('HOLD', ['ENTRADA_INVALIDA']),
                             msg=repr(bad))


if __name__ == '__main__':
    unittest.main()
