"""Offline tests of pipeline/scripts/cycle_finops.py (#238, #179), outside the CI discovery.

What is proven here, and how:

* the measurement: ``REAL_JOBS`` are the jobs of the eight real runs of one complete DEV cycle of this repository
  (the cycle run and its seven stages, python3-13, 2026-11-23) as the API lists them. The totals are computed by hand
  below from the timestamps (seconds) and the per-job round-up (minutes), not by the module; one of the jobs ran on an
  arm64 runner and the others on amd64;
* the check before a dispatch (D60 section 8): the technical reasons that always stop it (a limit of #235, an input that
  is not valid) and the cap read from a real billing, the reasons that are only reported by default (the threshold, a
  reading that is missing or old, a cap read from an estimate), the same reasons stopping it when the parameters say
  ``on_threshold: hold``, and no money at all when the financial block is absent; a HOLD is a decision of this module only,
  there is no value that turns another gate's refusal into a pass;
* the alert: the level of the reading (50, 75 and 90 by default), emitted once per level for the whole cycle (the levels
  of the earlier runs come in), with no amount of money in what is emitted;
* the parameters: every key is required but the optional four, limits only under their canonical names.

What is not proven: the reading of the consumption of the month (it is an input: the read needs a permission of the
organisation), the real invoice, and the recipient of the alert (an Owner decision).

Run from the repository root:
    <python> -m unittest discover -s build_tests -t build_tests -p 'test_cycle_finops.py' -v
"""
import copy
import importlib.util
import json
from pathlib import Path
import re
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'pipeline/scripts'))
spec = importlib.util.spec_from_file_location('cycle_finops', ROOT / 'pipeline/scripts/cycle_finops.py')
finops = importlib.util.module_from_spec(spec)
spec.loader.exec_module(finops)
usage = finops.usage

R = 'owner/repository'
# The jobs of the real runs of one complete cycle (compact: the fields the report reads).
REAL_JOBS = {int(key): value for key, value in json.loads(r'''{"45218662124": [{"completed_at": "2026-11-23T16:50:30Z", "conclusion": "success", "id": 137846629376, "labels": ["ubuntu-24.04"], "name": "Run the DEV cycle", "run_attempt": 1, "started_at": "2026-11-23T16:37:54Z", "status": "completed"}], "45218732526": [{"completed_at": "2026-11-23T16:39:37Z", "conclusion": "success", "id": 137846867968, "labels": ["ubuntu-24.04"], "name": "Build and scan the unit", "run_attempt": 1, "started_at": "2026-11-23T16:38:15Z", "status": "completed"}, {"completed_at": "2026-11-23T16:40:06Z", "conclusion": "success", "id": 137847795419, "labels": ["ubuntu-24.04"], "name": "Publish the unit by digest to DEV ECR", "run_attempt": 1, "started_at": "2026-11-23T16:39:39Z", "status": "completed"}], "45219187420": [{"completed_at": "2026-11-23T16:42:04Z", "conclusion": "success", "id": 137848493705, "labels": ["ubuntu-24.04"], "name": "Sign and attest the unit by digest", "run_attempt": 1, "started_at": "2026-11-23T16:40:43Z", "status": "completed"}], "45219536906": [{"completed_at": "2026-11-23T16:43:02Z", "conclusion": "success", "id": 137849732086, "labels": ["ubuntu-24.04"], "name": "Register DEV Release", "run_attempt": 1, "started_at": "2026-11-23T16:42:37Z", "status": "completed"}], "45219696716": [{"completed_at": "2026-11-23T16:44:11Z", "conclusion": "success", "id": 137850311872, "labels": ["ubuntu-24.04-arm"], "name": "Consumer smoke (linux/arm64)", "run_attempt": 1, "started_at": "2026-11-23T16:43:33Z", "status": "completed"}, {"completed_at": "2026-11-23T16:44:07Z", "conclusion": "success", "id": 137850312455, "labels": ["ubuntu-24.04"], "name": "Consumer smoke (linux/amd64)", "run_attempt": 1, "started_at": "2026-11-23T16:43:30Z", "status": "completed"}, {"completed_at": "2026-11-23T16:44:33Z", "conclusion": "success", "id": 137850784766, "labels": ["ubuntu-24.04"], "name": "Consumer smoke summary", "run_attempt": 1, "started_at": "2026-11-23T16:44:14Z", "status": "completed"}], "45219950520": [{"completed_at": "2026-11-23T16:46:41Z", "conclusion": "success", "id": 137851221099, "labels": ["ubuntu-24.04"], "name": "Approve DEV Release by policy", "run_attempt": 1, "started_at": "2026-11-23T16:44:53Z", "status": "completed"}], "45220417813": [{"completed_at": "2026-11-23T16:49:07Z", "conclusion": "success", "id": 137852838253, "labels": ["ubuntu-24.04"], "name": "Promote DEV", "run_attempt": 1, "started_at": "2026-11-23T16:47:19Z", "status": "completed"}], "45220862278": [{"completed_at": "2026-11-23T16:50:09Z", "conclusion": "success", "id": 137854429641, "labels": ["ubuntu-24.04"], "name": "Independent DEV reads", "run_attempt": 1, "started_at": "2026-11-23T16:49:44Z", "status": "completed"}]}''').items()}
CYCLE_RUN = 45218662124
STAGE_RUNS = {45218732526: 'build-scan-publish-dev.yml', 45219187420: 'sign-dev.yml', 45219536906: 'release-register-dev.yml',
              45219696716: 'consumer-smoke-dev.yml', 45219950520: 'approve-policy-dev.yml', 45220417813: 'promote-dev.yml',
              45220862278: 'independent-read-dev.yml'}
# By hand, from the timestamps: seconds of each job and its minutes rounded up to a whole minute.
#   cycle 756 s -> 13; build and scan 82 -> 2; publish 27 -> 1; sign 81 -> 2; register 25 -> 1; smoke arm64 38 -> 1;
#   smoke amd64 37 -> 1; smoke summary 19 -> 1; approve 108 -> 2; promote 108 -> 2; independent read 25 -> 1.
TOTAL_SECONDS, TOTAL_MINUTES, TOTAL_JOBS = 1306, 27, 11
CYCLE_SECONDS, CYCLE_MINUTES = 756, 13


def listing_of(jobs_by_run, calls=None):
    def listing(path, query, key):
        if calls is not None:
            calls.append((path, dict(query), key))
        run_id = int(path.split('/')[-2])
        if run_id not in jobs_by_run:
            return 'UNREADABLE', 'status 500'
        return 'OK', jobs_by_run[run_id]
    return listing


def runs_of(workflows, unit='python3-13', cycle='dev-v2-cycle-r45218662124'):
    return [{'run_id': run_id, 'workflow': workflow, 'cycle': cycle, 'unit': unit} for run_id, workflow in workflows.items()]


ALL_RUNS = {**STAGE_RUNS, CYCLE_RUN: 'cycle-dev.yml'}


class MeasureRealCycleTests(unittest.TestCase):
    def test_the_real_cycle_is_measured_to_the_second_and_the_minute(self):
        calls = []
        report = finops.measure(listing_of(REAL_JOBS, calls), R, runs_of(ALL_RUNS))
        self.assertEqual((report['complete'], report['problems'], report['runs_read']), (True, [], 8))
        total = report['total']
        self.assertEqual((total['jobs']['value'], total['measured_seconds']['value'], total['billable_minutes']['value']),
                         (TOTAL_JOBS, TOTAL_SECONDS, TOTAL_MINUTES))
        # the origin of every number: a time read from the API is measured, a minute is an estimate (a round-up)
        self.assertEqual((total['measured_seconds']['origin'], total['billable_minutes']['origin']),
                         ('MEDIDO_API_RUNS', 'ESTIMADO'))
        self.assertEqual(sorted(path for path, _, _ in calls), sorted(f'/repos/{R}/actions/runs/{run}/jobs' for run in ALL_RUNS))
        self.assertTrue(all(query == {'filter': 'all'} and key == 'jobs' for _, query, key in calls))   # earlier attempts too

    def test_by_workflow_unit_architecture_and_run(self):
        report = finops.measure(listing_of(REAL_JOBS), R, runs_of(ALL_RUNS))
        minutes = {name: item['billable_minutes']['value'] for name, item in report['by_workflow'].items()}
        self.assertEqual(minutes, {
            'cycle-dev.yml': 13, 'build-scan-publish-dev.yml': 3, 'sign-dev.yml': 2, 'release-register-dev.yml': 1,
            'consumer-smoke-dev.yml': 3, 'approve-policy-dev.yml': 2, 'promote-dev.yml': 2, 'independent-read-dev.yml': 1})
        self.assertEqual({name: item['billable_minutes']['value'] for name, item in report['by_arch'].items()},
                         {'x64': TOTAL_MINUTES - 1, 'arm64': 1})
        self.assertEqual(report['architectures_not_measured'], [])
        self.assertEqual(list(report['by_unit']), ['python3-13'])
        self.assertEqual(report['by_run'][str(CYCLE_RUN)]['measured_seconds']['value'], CYCLE_SECONDS)
        self.assertEqual(report['by_run'][str(CYCLE_RUN)]['billable_minutes']['value'], CYCLE_MINUTES)
        self.assertEqual(report['by_run']['45219696716']['jobs']['value'], 3)

    def test_a_cycle_without_an_arm64_job_says_the_architecture_was_not_measured(self):
        jobs = copy.deepcopy(REAL_JOBS)
        for rows in jobs.values():
            for item in rows:
                item['labels'] = ['ubuntu-24.04']
        report = finops.measure(listing_of(jobs), R, runs_of(ALL_RUNS))
        self.assertEqual(report['architectures_not_measured'], ['arm64'])
        self.assertEqual(list(report['by_arch']), ['x64'])

    def test_the_peak_of_jobs_at_the_same_time_is_measured(self):
        report = finops.measure(listing_of(REAL_JOBS), R, runs_of(ALL_RUNS))
        # the cycle job runs during every stage, and the two smoke jobs overlap: three jobs at the most
        self.assertEqual(report['peak_concurrent_jobs']['value'], 3)

    def test_the_run_in_progress_is_named_and_the_report_cannot_say_complete(self):
        report = finops.measure(listing_of(REAL_JOBS), R, runs_of(ALL_RUNS), in_progress=[45299999999])
        self.assertEqual((report['complete'], report['problems']), (False, ['RUN_IN_PROGRESS_NOT_COUNTED run=45299999999']))
        self.assertEqual(report['total']['billable_minutes']['value'], TOTAL_MINUTES)   # the numbers are what was read

    def test_a_run_whose_jobs_are_not_read_makes_the_report_incomplete_and_a_lower_bound(self):
        partial = {run: rows for run, rows in REAL_JOBS.items() if run != 45219950520}
        report = finops.measure(listing_of(partial), R, runs_of(ALL_RUNS))
        self.assertEqual((report['complete'], report['problems']), (False, ['JOBS_NOT_READ run=45219950520']))
        self.assertEqual(report['total']['billable_minutes']['value'], TOTAL_MINUTES - 2)

    def test_a_job_that_has_not_ended_is_not_counted_and_the_report_says_so(self):
        jobs = copy.deepcopy(REAL_JOBS)
        jobs[CYCLE_RUN][0].update(status='in_progress', conclusion=None, completed_at=None)
        report = finops.measure(listing_of(jobs), R, runs_of(ALL_RUNS))
        self.assertEqual((report['complete'], report['jobs_not_counted']), (False, {'incomplete': [jobs[CYCLE_RUN][0]['id']]}))
        self.assertEqual(report['total']['measured_seconds']['value'], TOTAL_SECONDS - CYCLE_SECONDS)

    def test_a_run_listed_twice_is_counted_once_and_a_skipped_job_costs_nothing(self):
        jobs = copy.deepcopy(REAL_JOBS)
        jobs[45220862278][0].update(conclusion='skipped')
        report = finops.measure(listing_of(jobs), R, runs_of(ALL_RUNS) + runs_of({45218732526: 'build-scan-publish-dev.yml'}))
        self.assertEqual(report['runs_read'], 8)
        self.assertEqual(report['total']['billable_minutes']['value'], TOTAL_MINUTES - 1)

    def test_a_job_with_a_time_that_is_not_valid_is_not_counted(self):
        jobs = copy.deepcopy(REAL_JOBS)
        jobs[45220862278][0].update(completed_at='2000-01-01T00:00:00Z')
        report = finops.measure(listing_of(jobs), R, runs_of(ALL_RUNS))
        self.assertEqual((report['complete'], list(report['jobs_not_counted'])), (False, ['invalid']))

    def test_the_report_has_no_amount_of_money_and_no_rate(self):
        report = finops.measure(listing_of(REAL_JOBS), R, runs_of(ALL_RUNS))
        text = json.dumps(report)
        for word in ('usd', 'cost', 'rate_', 'budget'):
            self.assertNotIn(word, text.lower().replace('not_covered', ''))


def document(**over):
    base = {'budget_usd': 500, 'hold_percent': 80, 'rates': {'x64': '0.008', 'arm64': '0.005'}, 'max_age_seconds': 3600,
            'limits': {'max_attempts': 3, 'max_duration_seconds': 1800, 'max_concurrent_jobs': 4},
            'planned_jobs': [{'arch': 'x64', 'minutes': 11}], 'alert_destination': 'record',
            'consumed': {'usd': '100', 'origin': 'COBRANCA_REAL'}, 'observed_at': '2026-11-24T12:00:00Z'}
    base.update(over)
    return base


NOW = 1795521600 + 600   # 2026-11-24T12:10:00Z: ten minutes after the reading above


def params(**over):
    return finops.load_params(json.dumps(document(**over)))


def technical_only(**over):
    """The parameters with no financial block at all: no budget, no rate, no reading of the consumption."""
    base = {'limits': {'max_attempts': 3, 'max_duration_seconds': 1800, 'max_concurrent_jobs': 4}}
    base.update(over)
    return finops.load_params(json.dumps(base))


class ParamsTests(unittest.TestCase):
    def test_a_complete_document_is_read(self):
        loaded = params()
        self.assertEqual((loaded.on_threshold, loaded.alert_destination, loaded.alert_percents, loaded.financial),
                         ('report', 'record', (50, 75, 90), True))
        self.assertEqual(loaded.limits, {'max_attempts': 3, 'max_duration_seconds': 1800, 'max_concurrent_jobs': 4})

    def test_the_limits_alone_are_a_document_and_no_amount_of_money_has_a_default(self):
        loaded = technical_only()
        self.assertEqual((loaded.financial, loaded.budget_usd, loaded.rates, loaded.consumed, loaded.planned_jobs,
                          loaded.alert_destination, loaded.on_threshold), (False, None, None, None, (), 'log', 'report'))

    def test_the_financial_block_is_all_of_it_or_none_of_it(self):
        full = {key: value for key, value in document().items() if key not in ('consumed', 'observed_at')}
        for name in finops.FINANCIAL:   # no other key could make a partial block fail by another rule
            broken = {key: value for key, value in full.items() if key != name}
            with self.subTest(missing=name), self.assertRaises(finops.ParamsError):
                finops.load_params(json.dumps(broken))
        for name in ('consumed', 'observed_at', 'alert_percents'):   # they mean nothing without a budget
            with self.subTest(alone=name), self.assertRaises(finops.ParamsError):
                technical_only(**{name: document()[name] if name in document() else [50]})
        with self.assertRaises(finops.ParamsError):   # the projection needs the plan
            finops.load_params(json.dumps({k: v for k, v in full.items() if k != 'planned_jobs'}))

    def test_a_planned_architecture_with_no_rate_is_refused_before_the_cycle_starts(self):
        for rates in ({'x64': '0.008'}, {'arm64': '0.005'}):
            with self.subTest(rates=rates), self.assertRaises(finops.ParamsError):
                params(rates=rates, planned_jobs=[{'arch': 'x64', 'minutes': 5}, {'arch': 'arm64', 'minutes': 5}])
        self.assertEqual(params(rates={'x64': '0.008'}).financial, True)   # the plan of x64 only needs the rate of x64

    def test_an_amount_the_arithmetic_cannot_take_is_refused_and_not_a_crash(self):
        with self.assertRaises(finops.ParamsError):
            params(budget_usd='1e-999999')
        with self.assertRaises(finops.ParamsError):
            params(consumed={'usd': '1e999999', 'origin': 'COBRANCA_REAL'}, budget_usd='1e-999999')

    def test_the_reading_of_the_consumption_is_optional_but_not_half_of_it(self):
        bare = document()
        del bare['consumed'], bare['observed_at']
        loaded = finops.load_params(json.dumps(bare))
        self.assertEqual((loaded.consumed, loaded.observed_at), (None, None))
        for broken in (dict(bare, consumed={'usd': '1', 'origin': 'ESTIMADO'}), dict(bare, observed_at='2026-11-24T12:00:00Z'),
                       document(observed_at='2026-11-24T12:00:00'), document(observed_at=None),
                       document(consumed={'usd': '1', 'origin': 'GUESS'}), document(consumed={'usd': '1'}),
                       document(consumed={'usd': -1, 'origin': 'ESTIMADO'}), document(consumed={'usd': True, 'origin': 'ESTIMADO'})):
            with self.subTest(broken=broken), self.assertRaises(finops.ParamsError):
                finops.load_params(json.dumps(broken))

    def test_the_limits_are_required_and_no_other_key_is_accepted(self):
        broken = document()
        del broken['limits']
        with self.assertRaises(finops.ParamsError):
            finops.load_params(json.dumps(broken))
        with self.assertRaises(finops.ParamsError):
            finops.load_params(json.dumps(document(extra=1)))
        for text in ('', 'not json', '[]', '3', 'null'):
            with self.subTest(text=text), self.assertRaises(finops.ParamsError):
                finops.load_params(text)

    def test_the_limits_are_the_canonical_ones_of_the_shared_contract(self):
        good = {'max_attempts': 3, 'max_duration_seconds': 1800, 'max_concurrent_jobs': 4}
        cases = (dict(good, max_concurrency=2), {'max_attempts': 3, 'max_job_duration_minutes': 30, 'max_concurrent_jobs': 4},
                 dict(good, max_duration_seconds=3001), dict(good, max_duration_seconds=0), dict(good, max_attempts=True),
                 dict(good, max_attempts='3'), dict(good, max_concurrent_jobs=1.5), {'max_attempts': 3}, [], None)
        for limits in cases:
            with self.subTest(limits=limits), self.assertRaises(finops.ParamsError):
                params(limits=limits)

    def test_money_rates_and_the_threshold_are_validated_like_the_report_module(self):
        for name, value in (('budget_usd', 0), ('budget_usd', -1), ('budget_usd', True), ('hold_percent', 0), ('hold_percent', 101),
                            ('max_age_seconds', 0), ('max_age_seconds', 1.5), ('rates', {}), ('rates', {'riscv': 1}),
                            ('rates', {'x64': -1}), ('planned_jobs', []), ('planned_jobs', [{'arch': 'x64'}]),
                            ('planned_jobs', [{'arch': 'unknown', 'minutes': 1}]), ('planned_jobs', [{'arch': 'x64', 'minutes': 0}]),
                            ('alert_percents', []), ('alert_percents', [0]), ('alert_percents', [101]), ('alert_percents', [True]),
                            ('alert_destination', 'email'), ('alert_destination', None), ('on_threshold', 'ignore')):
            with self.subTest(name=name, value=value), self.assertRaises(finops.ParamsError):
                params(**{name: value})

    def test_the_destinations_in_code_are_the_record_and_the_log_and_the_log_is_the_default(self):
        self.assertEqual(finops.DESTINATIONS, ('record', 'log'))
        self.assertEqual(params(alert_destination='log').alert_destination, 'log')
        self.assertEqual(finops.DEFAULT_DESTINATION, 'log')


class CheckTests(unittest.TestCase):
    def test_a_dispatch_inside_every_limit_passes_with_nothing_reported(self):
        result = finops.check(params(), attempts=1, now=NOW)
        self.assertEqual((result['decision'], result['state'], result['reasons'], result['blocking'], result['reported']),
                         ('PASS', 'KNOWN', [], [], []))
        self.assertEqual(result['projected_percent_of_budget']['origin'], 'ESTIMADO')

    def test_the_record_of_a_check_has_a_percentage_and_no_amount(self):
        text = json.dumps(finops.check(params(), attempts=1, now=NOW))
        for amount in ('100', '500', '0.008'):
            self.assertNotIn(f'"{amount}"', text)
        self.assertNotIn('usd', text)

    def test_the_threshold_is_reported_and_stops_nothing_by_default_and_holds_when_the_owner_says_so(self):
        crossing = document(consumed={'usd': '420', 'origin': 'COBRANCA_REAL'})
        reported = finops.check(finops.load_params(json.dumps(crossing)), attempts=1, now=NOW)
        self.assertEqual((reported['decision'], reported['blocking'], reported['reported']), ('PASS', [], ['ACIMA_DO_LIMIAR']))
        holding = finops.check(finops.load_params(json.dumps(dict(crossing, on_threshold='hold'))), attempts=1, now=NOW)
        self.assertEqual((holding['decision'], holding['blocking'], holding['reported']), ('HOLD', ['ACIMA_DO_LIMIAR'], []))

    def test_with_no_financial_block_nothing_is_held_for_money_and_only_the_technical_limits_are_checked(self):
        for mode in ('report', 'hold'):
            with self.subTest(mode=mode):
                bare = technical_only(on_threshold=mode, planned_jobs=[{'arch': 'x64', 'minutes': 11}])
                ok = finops.check(bare, attempts=1, now=NOW)
                self.assertEqual((ok['decision'], ok['financial'], ok['reasons'], ok['projected_percent_of_budget']),
                                 ('PASS', False, [], None))
                self.assertEqual(finops.check(bare, attempts=4, now=NOW)['blocking'], ['TENTATIVAS_ACIMA_DO_LIMITE'])
                long_job = technical_only(on_threshold=mode, planned_jobs=[{'arch': 'arm64', 'minutes': 31}])
                self.assertEqual(finops.check(long_job, attempts=1, now=NOW)['blocking'], ['DURACAO_ACIMA_DO_LIMITE'])
        self.assertEqual(finops.check(technical_only(), attempts=3, now=NOW)['decision'], 'PASS')   # no plan: no duration

    def test_the_cap_read_from_an_estimate_is_only_reported_by_default_and_a_real_one_holds(self):
        estimate = params(consumed={'usd': '500', 'origin': 'ESTIMADO'})
        reported = finops.check(estimate, attempts=1, now=NOW)
        self.assertEqual((reported['decision'], reported['blocking'], 'TETO_ATINGIDO' in reported['reported']), ('PASS', [], True))
        held = finops.check(params(consumed={'usd': '500', 'origin': 'ESTIMADO'}, on_threshold='hold'), attempts=1, now=NOW)
        self.assertEqual((held['decision'], 'TETO_ATINGIDO' in held['blocking']), ('HOLD', True))
        real = finops.check(params(consumed={'usd': '500', 'origin': 'COBRANCA_REAL'}), attempts=1, now=NOW)
        self.assertEqual((real['decision'], 'TETO_ATINGIDO' in real['blocking']), ('HOLD', True))

    def test_the_cap_is_a_hold_that_is_unknown_in_either_mode(self):
        for mode in ('report', 'hold'):
            with self.subTest(mode=mode):
                at_cap = params(consumed={'usd': '500', 'origin': 'COBRANCA_REAL'}, on_threshold=mode)
                result = finops.check(at_cap, attempts=1, now=NOW)
                self.assertEqual((result['decision'], result['state'], 'TETO_ATINGIDO' in result['blocking']),
                                 ('HOLD', 'UNKNOWN', True))

    def test_the_attempts_the_duration_and_the_concurrency_of_the_limits_hold_in_either_mode(self):
        for mode in ('report', 'hold'):
            with self.subTest(mode=mode, limit='attempts'):
                result = finops.check(params(on_threshold=mode), attempts=4, now=NOW)
                self.assertEqual((result['decision'], result['blocking']), ('HOLD', ['TENTATIVAS_ACIMA_DO_LIMITE']))
            with self.subTest(mode=mode, limit='duration'):
                long_job = params(on_threshold=mode, planned_jobs=[{'arch': 'x64', 'minutes': 31}])
                result = finops.check(long_job, attempts=1, now=NOW)
                self.assertEqual((result['decision'], result['blocking']), ('HOLD', ['DURACAO_ACIMA_DO_LIMITE']))
            with self.subTest(mode=mode, limit='concurrency'):
                one_job = params(on_threshold=mode, limits={'max_attempts': 3, 'max_duration_seconds': 1800, 'max_concurrent_jobs': 1})
                self.assertEqual(finops.check(one_job, attempts=1, now=NOW)['decision'], 'PASS')   # the runner plans one job at a time

    def test_the_limits_at_their_edges(self):
        self.assertEqual(finops.check(params(), attempts=3, now=NOW)['decision'], 'PASS')
        self.assertEqual(finops.check(params(planned_jobs=[{'arch': 'x64', 'minutes': 30}]), attempts=1, now=NOW)['decision'], 'PASS')
        self.assertEqual(finops.check(params(), attempts=4, now=NOW)['decision'], 'HOLD')

    def test_a_reading_that_is_missing_or_old_is_reported_by_default_and_holds_in_hold_mode(self):
        bare = document()
        del bare['consumed'], bare['observed_at']
        old = document(observed_at='2026-11-24T10:00:00Z')    # two hours before NOW, the limit is one hour
        future = document(observed_at='2026-11-24T13:00:00Z')
        for name, body, reasons in (('missing', bare, ['CONSUMO_AUSENTE_OU_ILEGIVEL', 'LEITURA_SEM_HORARIO']),
                                    ('old', old, ['LEITURA_VELHA']), ('future', future, ['LEITURA_NO_FUTURO'])):
            with self.subTest(case=name):
                reported = finops.check(finops.load_params(json.dumps(body)), attempts=1, now=NOW)
                self.assertEqual((reported['decision'], reported['state'], reported['reported']), ('PASS', 'UNKNOWN', reasons))
                held = finops.check(finops.load_params(json.dumps(dict(body, on_threshold='hold'))), attempts=1, now=NOW)
                self.assertEqual((held['decision'], held['blocking']), ('HOLD', reasons))

    def test_the_reasons_that_always_stop_a_dispatch_are_the_technical_ones_and_no_others(self):
        self.assertEqual(finops.TECHNICAL_HOLD, {'ENTRADA_INVALIDA', 'TENTATIVAS_ACIMA_DO_LIMITE', 'DURACAO_ACIMA_DO_LIMITE',
                                                 'CONCORRENCIA_ACIMA_DO_LIMITE'})
        self.assertEqual(finops.CAP, 'TETO_ATINGIDO')
        for reason in ('ACIMA_DO_LIMIAR', 'CONSUMO_AUSENTE_OU_ILEGIVEL', 'LEITURA_VELHA', 'LEITURA_NO_FUTURO',
                       'LEITURA_SEM_HORARIO', 'ARQUITETURA_SEM_TARIFA', 'TETO_ATINGIDO'):
            self.assertNotIn(reason, finops.TECHNICAL_HOLD)

    def test_a_plan_the_module_cannot_read_is_a_hold_with_its_detail_not_an_exception(self):
        loaded = params()
        broken = loaded.__class__(**dict(loaded.__dict__, planned_jobs=({'arch': 'x64'},)))
        result = finops.check(broken, attempts=1, now=NOW)
        self.assertEqual((result['decision'], result['blocking']), ('HOLD', ['ENTRADA_INVALIDA']))
        self.assertTrue(result['detail'])   # the reason is kept, not lost

    def test_an_amount_the_arithmetic_cannot_take_is_a_hold_with_its_detail_not_an_exception(self):
        loaded = params()
        broken = loaded.__class__(**dict(loaded.__dict__, budget_usd='1e-999999'))
        result = finops.check(broken, attempts=1, now=NOW)
        self.assertEqual((result['decision'], result['blocking']), ('HOLD', ['ENTRADA_INVALIDA']))
        self.assertTrue(result['detail'].startswith('arithmetic: '), result['detail'])

    def test_an_invalid_input_found_by_the_report_module_keeps_its_detail(self):
        loaded = params()
        broken = loaded.__class__(**dict(loaded.__dict__, rates={'x64': -1}))
        result = finops.check(broken, attempts=1, now=NOW)
        self.assertEqual((result['decision'], result['blocking']), ('HOLD', ['ENTRADA_INVALIDA']))
        self.assertIn('rates.x64', result['detail'])


class AlertTests(unittest.TestCase):
    def alerts(self, usd, destination='log', percents=None):
        said = []
        over = {'alert_destination': destination, 'consumed': {'usd': usd, 'origin': 'COBRANCA_REAL'}}
        if percents is not None:
            over['alert_percents'] = percents
        return finops.Alerts(params(**over), said.append), said

    def test_the_level_is_the_highest_threshold_reached(self):
        for usd, level in (('0', None), ('249', None), ('250', 50), ('374', 50), ('375', 75), ('449', 75), ('450', 90), ('900', 90)):
            with self.subTest(usd=usd):
                alerts, _ = self.alerts(usd)
                self.assertEqual(alerts.level()['level'], level)

    def test_the_levels_come_from_the_parameters(self):
        alerts, _ = self.alerts('100', percents=[10, 20])
        self.assertEqual(alerts.level()['level'], 20)
        self.assertEqual([item['percent'] for item in alerts.level()['thresholds']], [10, 20])

    def test_a_level_is_emitted_once_to_the_log_as_a_notice_at_the_first_level_and_a_warning_above_it(self):
        alerts, said = self.alerts('300')
        self.assertIsNotNone(alerts.consider())
        self.assertIsNone(alerts.consider())
        self.assertEqual(len(said), 1)
        self.assertTrue(said[0].startswith('::notice::FinOps:') and '50% level' in said[0])
        for usd, level in (('400', 75), ('480', 90)):
            top, said = self.alerts(usd)
            top.consider()
            self.assertTrue(said[0].startswith('::warning::FinOps:') and f'{level}% level' in said[0])
        self.assertFalse(any(line.startswith('::error::') for line in said))   # an alert is not a failure of the run

    def test_the_levels_an_earlier_run_of_the_cycle_emitted_are_not_said_again(self):
        for earlier, said_again in (([], True), ([50], False), ([50, 75, 90], False), ([75], True), ([True, 'x', None], True)):
            with self.subTest(earlier=earlier):
                said = []
                alerts = finops.Alerts(params(alert_destination='log', consumed={'usd': '300', 'origin': 'COBRANCA_REAL'}),
                                       said.append, emitted=earlier)
                self.assertEqual((alerts.consider() is not None, len(said)), (said_again, 1 if said_again else 0))
        later = finops.Alerts(params(alert_destination='log', consumed={'usd': '300', 'origin': 'COBRANCA_REAL'}), print)
        later.seed([50])
        self.assertIsNone(later.consider())
        self.assertEqual(later.level()['emitted_levels'], [50])

    def test_the_alert_of_the_record_has_the_shape_the_daily_summary_reads(self):
        alerts, said = self.alerts('400', destination='log')
        alerts.consider()
        found = alerts.level()
        self.assertEqual(sorted(found), ['basis_origin', 'destination', 'emitted_levels', 'level', 'observed_at',
                                         'percent_of_budget', 'schema', 'thresholds'])
        self.assertEqual((found['schema'], found['level'], found['emitted_levels'], found['destination'], found['observed_at']),
                         (1, 75, [75], 'log', '2026-11-24T12:00:00Z'))
        self.assertEqual(found['percent_of_budget'], {'value': '80.0', 'origin': 'COBRANCA_REAL'})

    def test_nothing_is_said_below_the_first_level_and_the_record_destination_says_nothing_on_the_log(self):
        low, said = self.alerts('10')
        self.assertIsNone(low.consider())
        quiet, said_quiet = self.alerts('480', destination='record')
        self.assertIsNotNone(quiet.consider())
        self.assertEqual((said, said_quiet), ([], []))

    def test_without_a_reading_there_is_no_alert(self):
        bare = document()
        del bare['consumed'], bare['observed_at']
        said = []
        alerts = finops.Alerts(finops.load_params(json.dumps(bare)), said.append)
        self.assertEqual((alerts.level(), alerts.consider(), said), (None, None, []))
        alerts = finops.Alerts(technical_only(), said.append)   # no budget: no percentage to say
        self.assertEqual((alerts.level(), alerts.consider(), said), (None, None, []))

    def test_what_is_emitted_has_a_percentage_and_no_amount_of_money(self):
        alerts, said = self.alerts('480')
        alerts.consider()
        text = said[0] + json.dumps(alerts.level())
        for amount in ('480', '500', '"usd"', 'budget_usd'):
            self.assertNotIn(amount, text)
        self.assertEqual(alerts.level()['basis_origin'], 'COBRANCA_REAL')


FIXTURE = json.loads((ROOT / 'build_tests/fixtures/finops_measurement_d54_46795777125_a1.json').read_text(encoding='utf-8'))
D54_RUNS = {46795880386: ('build-scan-publish-dev.yml', [(100, 'ubuntu-24.04'), (31, 'ubuntu-24.04-arm')]),
            46796256575: ('sign-dev.yml', [(80, 'ubuntu-24.04')]),
            46796486177: ('release-register-dev.yml', [(25, 'ubuntu-24.04')]),
            46796586960: ('consumer-smoke-dev.yml', [(28, 'ubuntu-24.04')] * 3),
            46796748410: ('approve-policy-dev.yml', [(98, 'ubuntu-24.04')])}


def d54_jobs(label_of=None):
    """Eight jobs rebuilt so that their per-run seconds and per-job minutes equal the real measurement of the D54 cycle.

    The real timestamps are not in the fixture (the record keeps only the sums), so the split inside a run is chosen;
    what the test fixes is every sum the record carries."""
    jobs, serial = {}, 0
    for run_id, (_, items) in D54_RUNS.items():
        rows = []
        for seconds, label in items:
            serial += 1
            # every job runs alone, except the two jobs of the first run (amd64 and arm64), which overlap: the peak is 2
            hour = serial if run_id != 46795880386 else 1
            rows.append({'id': serial, 'status': 'completed', 'conclusion': 'success', 'name': 'job', 'run_attempt': 1,
                         'labels': [label_of or label],
                         'started_at': f'2026-11-23T{hour:02d}:00:00Z',
                         'completed_at': f'2026-11-23T{hour:02d}:{seconds // 60:02d}:{seconds % 60:02d}Z'})
        jobs[run_id] = rows
    return jobs


def d54_measure(**kwargs):
    runs = [{'run_id': run_id, 'workflow': name, 'cycle': 'c', 'unit': 'nodejs24'} for run_id, (name, _) in D54_RUNS.items()]
    return finops.measure(listing_of(d54_jobs(kwargs.pop('label_of', None))), R, runs, in_progress=[46795777125], **kwargs)


class D54FixtureTests(unittest.TestCase):
    """The 418 s of the D54 cycle are a partial measurement of eight jobs, not a proven invoice."""

    def test_the_fixture_is_the_partial_measurement_and_has_no_money_nor_identifiers(self):
        measurement = FIXTURE['finops']['measurement']
        self.assertEqual((measurement['complete'], measurement['problems']), (False, ['RUN_IN_PROGRESS_NOT_COUNTED run=46795777125']))
        total = measurement['total']
        self.assertEqual((total['measured_seconds']['value'], total['jobs']['value'], total['runs']['value'],
                          total['billable_minutes']['value']), (418, 8, 5, 11))
        self.assertEqual((FIXTURE['finops']['alert'], FIXTURE['finops']['financial'], FIXTURE['finops']['configured']),
                         (None, False, False))
        text = json.dumps(FIXTURE).lower()
        for word in ('usd', 'arn:', 'bucket', 'role', 'budget'):
            self.assertNotIn(word, text)
        self.assertIsNone(re.search(r'\d{12}', text))

    def test_the_module_rebuilds_the_fixture_numbers_and_the_old_keys_are_unchanged(self):
        report = d54_measure()
        expected = FIXTURE['finops']['measurement']
        self.assertEqual({key: value for key, value in report.items() if key != 'billing_concepts'}, expected)
        self.assertEqual(report['by_arch']['x64']['measured_seconds']['value'], 387)
        self.assertEqual(report['by_arch']['arm64']['measured_seconds']['value'], 31)

    def test_without_the_visibility_the_billable_minutes_are_unavailable_and_the_418_seconds_stay_partial(self):
        view = d54_measure()['billing_concepts']
        self.assertEqual(view['technical_seconds'], {'value': 418, 'origin': 'MEDIDO_API_RUNS', 'partial': True})
        self.assertEqual(view['rounded_minutes'], {'value': 11, 'origin': 'ESTIMADO'})
        self.assertEqual((view['billable_minutes']['status'], view['billable_minutes']['value']), ('INDISPONIVEL', None))
        self.assertEqual(view['billable_minutes']['codes'], ['VISIBILIDADE_DESCONHECIDA'])
        self.assertEqual(view['observed_charge'], {'status': 'INDISPONIVEL', 'value': None, 'code': 'CUSTO_OBSERVADO_AUSENTE'})


class ThreeConceptsTests(unittest.TestCase):
    def test_a_standard_runner_in_a_public_repository_is_free_by_the_policy_and_the_cost_is_still_not_observed(self):
        view = d54_measure(visibility='public')['billing_concepts']
        self.assertEqual(view['billable_minutes']['status'], 'PARCIAL')   # the cycle run in progress is not counted
        self.assertEqual((view['billable_minutes']['value'], view['billable_minutes']['origin']), (0, 'POLITICA_DOCUMENTADA'))
        self.assertEqual(view['billable_minutes']['codes'], ['MEDICAO_INCOMPLETA'])
        self.assertEqual(view['rounded_minutes']['value'], 11)           # the rounding is not the policy
        self.assertEqual(view['technical_seconds']['value'], 418)        # the technical time is not the policy
        self.assertEqual(view['observed_charge']['status'], 'INDISPONIVEL')  # free by policy is not an observed zero
        self.assertEqual(view['repository_visibility'], {'value': 'public', 'origin': 'DECLARADO_PELO_CHAMADOR'})
        self.assertEqual(view['by_runner_kind']['standard_hosted']['jobs'], 8)
        self.assertIn('docs.github.com', view['policy']['source'])

    def test_the_same_jobs_in_a_private_or_internal_repository_are_billable_by_the_rounded_minutes(self):
        for visibility in ('private', 'internal'):
            with self.subTest(visibility=visibility):
                view = d54_measure(visibility=visibility)['billing_concepts']
                self.assertEqual((view['billable_minutes']['value'], view['billable_minutes']['status']), (11, 'PARCIAL'))
                self.assertEqual(view['by_runner_kind']['standard_hosted']['billable_minutes'], 11)

    def test_a_complete_measurement_of_a_public_repository_is_determined_as_zero_billable_minutes(self):
        report = finops.measure(listing_of(REAL_JOBS), R, runs_of(ALL_RUNS), visibility='public')
        view = report['billing_concepts']
        self.assertTrue(report['complete'])
        self.assertEqual((view['billable_minutes']['status'], view['billable_minutes']['value']), ('DETERMINADO', 0))
        self.assertEqual(view['rounded_minutes']['value'], TOTAL_MINUTES)
        private = finops.measure(listing_of(REAL_JOBS), R, runs_of(ALL_RUNS), visibility='private')['billing_concepts']
        self.assertEqual((private['billable_minutes']['status'], private['billable_minutes']['value']),
                         ('DETERMINADO', TOTAL_MINUTES))

    def test_a_larger_or_self_hosted_runner_is_never_taken_as_free_in_a_public_repository(self):
        for label in ('ubuntu-latest-4-cores', 'self-hosted', 'some-custom-runner'):
            with self.subTest(label=label):
                jobs = copy.deepcopy(REAL_JOBS)
                for rows in jobs.values():
                    for item in rows:
                        item['labels'] = [label] if label != 'self-hosted' else ['self-hosted', 'linux']
                report = finops.measure(listing_of(jobs), R, runs_of(ALL_RUNS), visibility='public')
                view = report['billing_concepts']
                self.assertEqual((view['billable_minutes']['status'], view['billable_minutes']['value']), ('INDISPONIVEL', None))
                self.assertEqual(view['billable_minutes']['codes'], ['RUNNER_NAO_CLASSIFICADO'])
                self.assertEqual(view['billable_minutes']['unavailable_rounded_minutes'], TOTAL_MINUTES)

    def test_a_mix_of_standard_and_larger_runners_is_partial_with_the_unknown_part_named(self):
        jobs = copy.deepcopy(REAL_JOBS)
        jobs[CYCLE_RUN][0]['labels'] = ['ubuntu-latest-8-cores']   # the 13 minutes of the cycle job
        view = finops.measure(listing_of(jobs), R, runs_of(ALL_RUNS), visibility='private')['billing_concepts']
        self.assertEqual((view['billable_minutes']['status'], view['billable_minutes']['value']),
                         ('PARCIAL', TOTAL_MINUTES - CYCLE_MINUTES))
        self.assertEqual(view['billable_minutes']['unavailable_rounded_minutes'], CYCLE_MINUTES)

    def test_an_invalid_visibility_is_refused_and_a_billing_read_is_the_only_observed_charge(self):
        with self.assertRaises(usage.FinopsError):
            finops.measure(listing_of(REAL_JOBS), R, runs_of(ALL_RUNS), visibility='open')
        with self.assertRaises(usage.FinopsError):
            finops.measure(listing_of(REAL_JOBS), R, runs_of(ALL_RUNS), billing={'gross_usd': '1'})   # no scope
        view = finops.measure(listing_of(REAL_JOBS), R, runs_of(ALL_RUNS), visibility='public',
                              billing={'scope': 'organisation, month', 'gross_usd': '0'})['billing_concepts']
        self.assertEqual(view['observed_charge'], {'status': 'OBSERVADO', 'value': '0', 'origin': 'COBRANCA_REAL',
                                                 'scope': 'organisation, month'})

    def test_no_job_read_is_unavailable_and_not_zero_unless_the_read_was_complete(self):
        none = finops.measure(listing_of({}), R, runs_of({CYCLE_RUN: 'cycle-dev.yml'}), visibility='private')['billing_concepts']
        self.assertEqual((none['billable_minutes']['status'], none['billable_minutes']['value']), ('INDISPONIVEL', None))
        self.assertEqual(none['billable_minutes']['codes'], ['SEM_JOB_LIDO'])
        empty = finops.measure(listing_of({}), R, [], visibility='private')['billing_concepts']
        self.assertEqual((empty['billable_minutes']['status'], empty['billable_minutes']['value']), ('DETERMINADO', 0))


class AlertAvailabilityTests(unittest.TestCase):
    def test_a_missing_financial_input_is_unavailable_with_a_code_and_never_no_alert(self):
        self.assertEqual(finops.alert_status(None), {'state': 'INDISPONIVEL', 'code': 'PARAMETROS_AUSENTES'})
        self.assertEqual(finops.alert_status(technical_only()), {'state': 'INDISPONIVEL', 'code': 'BLOCO_FINANCEIRO_AUSENTE'})
        bare = document()
        del bare['consumed'], bare['observed_at']
        self.assertEqual(finops.alert_status(finops.load_params(json.dumps(bare))),
                         {'state': 'INDISPONIVEL', 'code': 'LEITURA_DE_CONSUMO_AUSENTE'})
        self.assertEqual(finops.alert_status(params()), {'state': 'DISPONIVEL', 'code': None})

    def test_the_alert_levels_and_the_idempotence_are_the_current_ones_over_repeated_reads(self):
        said = []
        alerts = finops.Alerts(params(consumed={'usd': '460', 'origin': 'COBRANCA_REAL'}, alert_destination='log'), said.append)
        first = alerts.consider()
        for _ in range(3):
            self.assertIsNone(alerts.consider())
        self.assertEqual((first['level'], first['emitted_levels'], len(said)), (90, [90], 1))
        resumed = finops.Alerts(params(consumed={'usd': '460', 'origin': 'COBRANCA_REAL'}, alert_destination='log'),
                                said.append, emitted=first['emitted_levels'])
        self.assertIsNone(resumed.consider())
        self.assertEqual(len(said), 1)


if __name__ == '__main__':
    unittest.main()
