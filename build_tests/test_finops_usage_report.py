"""Offline tests for pipeline/scripts/finops_usage_report.py (#238), outside the CI discovery.

The module lives in pipeline/scripts, so it is imported by path. No test touches the network:
the transport is a canned function and every API reply is simulated.

Run, from the repository root:

    <python> -I -B -m unittest discover -s build_tests -t build_tests -v
"""
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest
from decimal import Decimal

_SCRIPT = Path(__file__).resolve().parents[1] / 'pipeline' / 'scripts' / 'finops_usage_report.py'


def _load():
    spec = importlib.util.spec_from_file_location('finops_usage_report_under_test', _SCRIPT)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


U = _load()
REPO = 'org/repo'
RATES = {'x64': '0.006', 'arm64': '0.005'}
LIMITS = {'max_attempts': 3, 'max_duration_seconds': 1800, 'max_concurrent_jobs': 2}


def run(rid, name='wf', sha='a', event='push', conclusion='success', created='2026-11-20T10:00:00Z',
        attempt=1, repo=REPO):
    return {'id': rid, 'name': name, 'head_sha': sha, 'event': event, 'status': 'completed',
            'conclusion': conclusion, 'created_at': created, 'run_attempt': attempt,
            'repository': {'full_name': repo}}


def job(jid, start, end, labels=('ubuntu-24.04',), name='build (python3-13)',
        conclusion='success', status='completed'):
    return {'id': jid, 'name': name, 'status': status, 'conclusion': conclusion,
            'started_at': start, 'completed_at': end, 'labels': list(labels)}


def report(runs, jobs, **kw):
    args = dict(rates=RATES, budget_usd='10', anomaly_factor='3', min_baseline_runs=2)
    args.update(kw)
    return U.build_report(runs, jobs, **args)


class Transport:
    def __init__(self, runs, jobs, total=None):
        self.runs, self.jobs, self.total, self.calls = runs, jobs, total, []

    def __call__(self, path, params):
        self.calls.append((path, dict(params)))
        size, page = params['per_page'], params['page']
        if path == '/actions/runs':
            return {'total_count': len(self.runs) if self.total is None else self.total,
                    'workflow_runs': self.runs[(page - 1) * size:page * size]}
        rid = int(path.split('/')[3])
        data = self.jobs.get(rid, [])
        return {'total_count': len(data), 'jobs': data[(page - 1) * size:page * size]}


class CollectTests(unittest.TestCase):
    def test_reads_all_pages_and_jobs_of_every_attempt(self):
        runs = [run(i) for i in (1, 2, 3)]
        t = Transport(runs, {i: [job(i, '2026-11-20T10:00:00Z', '2026-11-20T10:01:00Z')]
                             for i in (1, 2, 3)})
        got = U.collect(t, repository=REPO, per_page=2, max_pages=5)
        self.assertEqual([r['id'] for r in got['runs']], [1, 2, 3])
        self.assertTrue(got['complete'])
        self.assertTrue(all(p['filter'] == 'all' for path, p in t.calls
                            if path.endswith('/jobs')))

    def test_page_cap_marks_incomplete(self):
        t = Transport([run(i) for i in range(1, 6)], {})
        got = U.collect(t, repository=REPO, per_page=2, max_pages=2)
        self.assertFalse(got['complete'])
        self.assertIn('TRUNCADO_PELO_LIMITE_DE_PAGINAS', got['problems'])

    def test_total_disagreement_marks_incomplete(self):
        t = Transport([run(1)], {}, total=4)
        got = U.collect(t, repository=REPO, per_page=5, max_pages=3)
        self.assertFalse(got['complete'])
        self.assertTrue(any(p.startswith('TOTAL_DIVERGENTE') for p in got['problems']))

    def test_other_repository_and_duplicates_are_excluded(self):
        t = Transport([run(1), run(2, repo='org/other'), run(1)], {})
        got = U.collect(t, repository=REPO, per_page=10, max_pages=2)
        self.assertEqual([r['id'] for r in got['runs']], [1])
        self.assertFalse(got['complete'])

    def test_invalid_reply_is_a_problem_not_a_crash(self):
        got = U.collect(lambda path, params: {'message': 'x'}, repository=REPO,
                        per_page=2, max_pages=2)
        self.assertFalse(got['complete'])
        self.assertEqual(got['runs'], [])

    def test_exact_full_last_page_is_complete(self):
        t = Transport([run(1), run(2)], {})
        self.assertTrue(U.collect(t, repository=REPO, per_page=2, max_pages=1)['complete'])

    def test_bad_paging_parameters_are_rejected(self):
        with self.assertRaises(U.FinopsError):
            U.collect(lambda p, q: {}, repository=REPO, per_page=0, max_pages=1)
        with self.assertRaises(U.FinopsError):
            U.collect(lambda p, q: {}, repository=REPO, per_page=1, max_pages=True)


class MeasureTests(unittest.TestCase):
    def test_minutes_round_up_per_job_edges(self):
        for seconds, minutes in ((0, 0), (1, 1), (59, 1), (60, 1), (61, 2), (120, 2)):
            self.assertEqual(U.billable_minutes(seconds), minutes)

    def test_job_states(self):
        self.assertEqual(U.job_seconds(job(1, '2026-11-20T10:00:00Z', '2026-11-20T10:02:30Z')),
                         (150, 'ok'))
        self.assertEqual(U.job_seconds(job(1, None, None, conclusion='skipped')), (0, 'skipped'))
        self.assertEqual(U.job_seconds(job(1, '2026-11-20T10:00:00Z', None,
                                           status='in_progress'))[1], 'incomplete')
        self.assertEqual(U.job_seconds(job(1, '2026-11-20T10:05:00Z',
                                           '2026-11-20T10:00:00Z'))[1], 'invalid')
        self.assertEqual(U.job_seconds(job(1, '2026-11-20T10:00:00', '2026-11-20T10:01:00'))[1],
                         'invalid')

    def test_arch_classification_never_guesses(self):
        self.assertEqual(U.classify_arch(['ubuntu-24.04-arm']), 'arm64')
        self.assertEqual(U.classify_arch(['ubuntu-latest']), 'x64')
        self.assertEqual(U.classify_arch(['self-hosted', 'linux', 'arm64']), 'unknown')
        self.assertEqual(U.classify_arch(['macos-14']), 'unknown')
        self.assertEqual(U.classify_arch([]), 'unknown')
        self.assertEqual(U.classify_arch(['ubuntu-warm']), 'x64')

    def test_incomplete_and_invalid_jobs_are_not_counted_and_flagged(self):
        runs = [run(1)]
        jobs = {1: [job(10, '2026-11-20T10:00:00Z', '2026-11-20T10:01:00Z'),
                    job(11, '2026-11-20T10:00:00Z', None, status='in_progress'),
                    job(12, '2026-11-20T10:05:00Z', '2026-11-20T10:00:00Z')]}
        rep = report(runs, jobs)
        self.assertEqual(rep['total']['jobs']['value'], 1)
        self.assertFalse(rep['complete'])
        self.assertEqual(rep['jobs_not_counted'], {'incomplete': [11], 'invalid': [12]})


class ReportTests(unittest.TestCase):
    def setUp(self):
        self.runs = [run(1, name='cycle', created='2026-11-20T10:00:00Z'),
                     run(2, name='promote', created='2026-11-20T11:00:00Z')]
        self.jobs = {
            1: [job(10, '2026-11-20T10:00:00Z', '2026-11-20T10:02:30Z',
                    name='build (python3-13)'),
                job(11, '2026-11-20T10:00:00Z', '2026-11-20T10:01:00Z',
                    labels=('ubuntu-24.04-arm',), name='build (java25)')],
            2: [job(20, '2026-11-20T11:00:00Z', '2026-11-20T11:00:10Z', name='promote')]}

    def test_every_number_has_an_origin_and_values_are_exact(self):
        rep = report(self.runs, self.jobs, attribution={1: {'cycle': 'c1'}},
                     unit_pattern=r'\((?P<unit>[a-z0-9-]+)\)')
        total = rep['total']
        self.assertEqual(total['billable_minutes'], {'value': 5, 'origin': 'ESTIMADO'})
        self.assertEqual(total['measured_seconds'], {'value': 160 + 60, 'origin': 'MEDIDO_API_RUNS'})
        self.assertEqual(Decimal(total['cost_usd']['value']), Decimal('0.006') * 4 + Decimal('0.005'))
        self.assertEqual(total['cost_usd']['origin'], 'ESTIMADO')
        for section in ('by_workflow', 'by_cycle', 'by_unit', 'by_arch'):
            for row in rep[section].values():
                for field in row.values():
                    self.assertIn('origin', field)

    def test_attribution_by_cycle_and_unit_and_unattributed(self):
        rep = report(self.runs, self.jobs, attribution={1: {'cycle': 'c1'}},
                     unit_pattern=r'\((?P<unit>[a-z0-9-]+)\)')
        self.assertEqual(set(rep['by_cycle']), {'c1', 'NAO_ATRIBUIDO'})
        self.assertEqual(set(rep['by_unit']), {'python3-13', 'java25', 'NAO_ATRIBUIDO'})
        self.assertIn('cycle | c1 | python3-13', rep['by_workflow_cycle_unit'])
        self.assertEqual(rep['dimension_origin']['cycle_unit'], 'ATRIBUIDO')

    def test_explicit_attribution_wins_over_name_pattern(self):
        rep = report(self.runs, self.jobs, attribution={1: {'cycle': 'c1', 'unit': 'u9'}},
                     unit_pattern=r'\((?P<unit>[a-z0-9-]+)\)')
        self.assertIn('u9', rep['by_unit'])
        self.assertNotIn('python3-13', rep['by_unit'])

    def test_arm64_not_measured_is_explicit(self):
        jobs = {1: [self.jobs[1][0]], 2: self.jobs[2]}
        rep = report(self.runs, jobs)
        self.assertEqual(rep['architectures_not_measured'],
                         [{'value': 'arm64', 'origin': 'NAO_MEDIDO'}])
        self.assertNotIn('arm64', rep['by_arch'])

    def test_unknown_arch_minutes_have_no_cost(self):
        jobs = {1: [job(10, '2026-11-20T10:00:00Z', '2026-11-20T10:01:00Z', labels=('macos-14',))]}
        rep = report([self.runs[0]], jobs)
        self.assertEqual(rep['by_arch']['unknown']['cost_usd']['value'], '0')
        self.assertEqual(rep['by_arch']['unknown']['minutes_without_rate'],
                         {'value': 1, 'origin': 'NAO_MEDIDO'})

    def test_billing_is_the_alert_basis_and_needs_a_scope(self):
        rep = report(self.runs, self.jobs, billing={'gross_usd': '8', 'scope': 'organizacao'})
        self.assertEqual(rep['alerts']['basis_origin'], 'COBRANCA_REAL')
        self.assertEqual(rep['alerts']['level'], 75)
        self.assertEqual(rep['reconciliation']['billing_scope'], 'organizacao')
        with self.assertRaises(U.FinopsError):
            report(self.runs, self.jobs, billing={'gross_usd': '8'})

    def test_without_billing_the_basis_is_the_estimate(self):
        rep = report(self.runs, self.jobs)
        self.assertEqual(rep['alerts']['basis_origin'], 'ESTIMADO')
        self.assertIsNone(rep['reconciliation'])

    def test_missing_required_parameters_have_no_default(self):
        with self.assertRaises(TypeError):
            U.build_report(self.runs, self.jobs, rates=RATES, budget_usd='10')
        with self.assertRaises(U.FinopsError):
            report(self.runs, self.jobs, rates={})
        with self.assertRaises(U.FinopsError):
            report(self.runs, self.jobs, rates={'riscv': '1'})
        with self.assertRaises(U.FinopsError):
            report(self.runs, self.jobs, budget_usd='0')

    def test_problems_from_collection_make_the_report_incomplete(self):
        rep = report(self.runs, self.jobs, complete=False, problems=['TRUNCADO_PELO_LIMITE_DE_PAGINAS'])
        self.assertFalse(rep['complete'])
        self.assertIn('TRUNCADO_PELO_LIMITE_DE_PAGINAS', rep['problems'])
        self.assertTrue(report(self.runs, self.jobs)['complete'])

    def test_report_is_json_serialisable(self):
        json.dumps(report(self.runs, self.jobs, limits=LIMITS))


class AlertTests(unittest.TestCase):
    def test_thresholds_at_the_edges(self):
        for used, level in (('4.99', None), ('5', 50), ('7.49', 50), ('7.5', 75),
                            ('8.99', 75), ('9', 90), ('10', 90), ('25', 90)):
            self.assertEqual(U.alerts(used, 'ESTIMADO', '10')['level'], level, used)

    def test_configurable_thresholds_and_flags(self):
        out = U.alerts('3', 'ESTIMADO', '10', (20, 40, 30))
        self.assertEqual([t['percent'] for t in out['thresholds']], [20, 30, 40])
        self.assertEqual([t['reached'] for t in out['thresholds']], [True, True, False])
        self.assertEqual(out['percent_of_budget']['origin'], 'ESTIMADO')

    def test_invalid_alert_input(self):
        for percents in ((), (0,), (101,), (True,), ('50',)):
            with self.assertRaises(U.FinopsError):
                U.alerts('1', 'ESTIMADO', '10', percents)
        for budget in ('0', '-1', 'x', True, None):
            with self.assertRaises(U.FinopsError):
                U.alerts('1', 'ESTIMADO', budget)
        with self.assertRaises(U.FinopsError):
            U.alerts('-1', 'ESTIMADO', '10')
        with self.assertRaises(U.FinopsError):
            U.alerts('NaN', 'ESTIMADO', '10')


class AnomalyTests(unittest.TestCase):
    def _runs(self, minutes):
        runs, jobs = [], {}
        for i, m in enumerate(minutes, start=1):
            runs.append(run(i, created=f'2026-11-20T10:0{i}:00Z'))
            jobs[i] = [job(i * 10, '2026-11-20T10:00:00Z', f'2026-11-20T{10 + m // 60:02d}:{m % 60:02d}:00Z')]
        return runs, jobs

    def test_run_far_above_the_median_is_flagged_at_the_edge(self):
        runs, jobs = self._runs([2, 2, 7])
        kinds = [(a['kind'], a['run_id']) for a in report(runs, jobs)['anomalies']]
        self.assertEqual(kinds, [('MINUTOS_ACIMA_DA_MEDIANA', 3)])
        runs, jobs = self._runs([2, 2, 6])
        self.assertEqual(report(runs, jobs)['anomalies'], [])

    def test_small_baseline_is_not_judged(self):
        runs, jobs = self._runs([2, 50])
        self.assertEqual(report(runs, jobs)['anomalies'], [])

    def test_limits_come_by_parameter_and_are_checked(self):
        runs = [run(1, attempt=4)]
        jobs = {1: [job(10, '2026-11-20T10:00:00Z', '2026-11-20T10:31:00Z'),
                    job(11, '2026-11-20T10:10:00Z', '2026-11-20T10:20:00Z'),
                    job(12, '2026-11-20T10:12:00Z', '2026-11-20T10:18:00Z')]}
        kinds = {a['kind'] for a in report(runs, jobs, limits=LIMITS)['anomalies']}
        self.assertEqual(kinds, {'TENTATIVAS_ACIMA_DO_LIMITE', 'DURACAO_ACIMA_DO_LIMITE',
                                 'CONCORRENCIA_ACIMA_DO_LIMITE'})
        self.assertEqual(report(runs, jobs)['anomalies'], [])

    def test_limits_at_the_limit_are_not_anomalies(self):
        runs = [run(1, attempt=3)]
        jobs = {1: [job(10, '2026-11-20T10:00:00Z', '2026-11-20T10:30:00Z'),
                    job(11, '2026-11-20T10:00:00Z', '2026-11-20T10:30:00Z')]}
        self.assertEqual(report(runs, jobs, limits=LIMITS)['anomalies'], [])

    def test_invalid_limits_are_refused_without_defaults(self):
        runs, jobs = self._runs([1])
        for bad in ({}, {'max_attempts': 3}, dict(LIMITS, max_concurrent_jobs=0),
                    dict(LIMITS, max_attempts=True), dict(LIMITS, max_attempts='3'), []):
            with self.assertRaises(U.FinopsError):
                report(runs, jobs, limits=bad)

    def test_back_to_back_jobs_are_not_concurrent(self):
        recs = [{'start': U.parse_ts('2026-11-20T10:00:00Z'), 'end': U.parse_ts('2026-11-20T10:01:00Z'),
                 'seconds': 60},
                {'start': U.parse_ts('2026-11-20T10:01:00Z'), 'end': U.parse_ts('2026-11-20T10:02:00Z'),
                 'seconds': 60}]
        self.assertEqual(U.peak_concurrency(recs), 1)

    def test_bad_anomaly_parameters(self):
        runs, jobs = self._runs([1])
        for kw in ({'anomaly_factor': '0'}, {'anomaly_factor': True},
                   {'min_baseline_runs': 0}):
            with self.assertRaises(U.FinopsError):
                report(runs, jobs, **kw)


class RedundancyTests(unittest.TestCase):
    def _jobs(self, ids, minutes=2):
        return {i: [job(i * 10, '2026-11-20T10:00:00Z', f'2026-11-20T10:0{minutes}:00Z')]
                for i in ids}

    def test_duplicate_success_cancelled_and_retry(self):
        runs = [run(1, conclusion='failure', created='2026-11-20T10:00:00Z'),
                run(2, conclusion='success', created='2026-11-20T10:05:00Z'),
                run(3, conclusion='success', created='2026-11-20T10:10:00Z'),
                run(4, conclusion='cancelled', created='2026-11-20T10:11:00Z'),
                run(5, sha='b', conclusion='success')]
        got = report(runs, self._jobs([1, 2, 3, 4, 5]))['redundancy_candidates']
        self.assertEqual([(g['run_id'], g['kind'], g['counts_as_redundant']) for g in got],
                         [(1, 'RETRY_ANTES_DO_SUCESSO', False), (3, 'SUCESSO_DUPLICADO', True),
                          (4, 'CANCELADA_COM_CONSUMO', True)])
        self.assertEqual(got[1]['billable_minutes'], {'value': 2, 'origin': 'ESTIMADO'})

    def test_cancelled_without_minutes_and_other_events_are_not_flagged(self):
        runs = [run(1), run(2, event='schedule'), run(3, conclusion='cancelled')]
        got = report(runs, {1: [], 2: [], 3: []})['redundancy_candidates']
        self.assertEqual(got, [])

    def test_failure_after_the_success_is_not_a_retry(self):
        runs = [run(1, created='2026-11-20T10:00:00Z'),
                run(2, conclusion='failure', created='2026-11-20T10:09:00Z')]
        self.assertEqual(report(runs, self._jobs([1, 2]))['redundancy_candidates'], [])

    def test_in_progress_runs_are_ignored(self):
        runs = [run(1), dict(run(2), status='in_progress', conclusion=None)]
        self.assertEqual(report(runs, self._jobs([1, 2]))['redundancy_candidates'], [])


class RunnerClassTests(unittest.TestCase):
    def test_only_exact_standard_hosted_labels_are_standard(self):
        for labels in (['ubuntu-latest'], ['ubuntu-24.04'], ['ubuntu-24.04-arm'], ['windows-latest'], ['macos-14']):
            with self.subTest(labels=labels):
                self.assertEqual(U.classify_runner(labels), 'standard_hosted')
        for labels in (['ubuntu-latest-4-cores'], ['macos-14-xlarge'], ['ubuntu-24.04', 'gpu'], ['x'], [], None):
            with self.subTest(labels=labels):
                self.assertEqual(U.classify_runner(labels), 'unclassified')
        self.assertEqual(U.classify_runner(['self-hosted', 'linux']), 'self_hosted')


class BillingConceptsTests(unittest.TestCase):
    JOBS = {1: [job(10, '2026-11-20T10:00:00Z', '2026-11-20T10:00:50Z'),
                job(11, '2026-11-20T10:00:00Z', '2026-11-20T10:01:10Z', labels=('ubuntu-24.04-arm',))]}

    def view(self, jobs=None, **kw):
        return report([run(1)], jobs or self.JOBS, **kw)['billing_concepts']

    def test_three_concepts_are_separate_for_a_public_repository(self):
        view = self.view(visibility='public')
        self.assertEqual(view['technical_seconds'], {'value': 120, 'origin': 'MEDIDO_API_RUNS', 'partial': False})
        self.assertEqual(view['rounded_minutes'], {'value': 3, 'origin': 'ESTIMADO'})
        self.assertEqual((view['billable_minutes']['status'], view['billable_minutes']['value']), ('DETERMINADO', 0))
        self.assertEqual(view['observed_charge']['status'], 'INDISPONIVEL')
        self.assertIsNone(view['observed_charge']['value'])

    def test_a_private_repository_bills_the_rounded_minutes_and_a_larger_runner_never_free(self):
        self.assertEqual(self.view(visibility='private')['billable_minutes']['value'], 3)
        larger = {1: [job(10, '2026-11-20T10:00:00Z', '2026-11-20T10:00:50Z', labels=('ubuntu-latest-8-cores',))]}
        view = self.view(larger, visibility='public')
        self.assertEqual((view['billable_minutes']['status'], view['billable_minutes']['codes']),
                         ('INDISPONIVEL', ['RUNNER_NAO_CLASSIFICADO']))

    def test_unknown_visibility_is_unavailable_and_the_other_numbers_do_not_change(self):
        view = self.view()
        self.assertEqual((view['billable_minutes']['status'], view['billable_minutes']['value'],
                          view['billable_minutes']['codes']), ('INDISPONIVEL', None, ['VISIBILIDADE_DESCONHECIDA']))
        self.assertEqual(view['repository_visibility']['code'], 'VISIBILIDADE_DESCONHECIDA')
        base = report([run(1)], self.JOBS)
        self.assertEqual({k: v for k, v in base.items() if k != 'billing_concepts'},
                         {k: v for k, v in report([run(1)], self.JOBS, visibility='public').items()
                          if k != 'billing_concepts'})

    def test_an_incomplete_measurement_is_partial_and_never_a_total(self):
        view = report([run(1)], self.JOBS, visibility='private', complete=False)['billing_concepts']
        self.assertEqual((view['billable_minutes']['status'], view['billable_minutes']['codes']),
                         ('PARCIAL', ['MEDICAO_INCOMPLETA']))
        self.assertTrue(view['technical_seconds']['partial'])

    def test_observed_charge_comes_only_from_the_injected_billing_read(self):
        view = self.view(visibility='public', billing={'scope': 'org month', 'gross_usd': '1.5'})
        self.assertEqual(view['observed_charge'], {'status': 'OBSERVADO', 'value': '1.5', 'origin': 'COBRANCA_REAL',
                                                 'scope': 'org month'})
        with self.assertRaises(U.FinopsError):
            self.view(visibility='public', billing={'gross_usd': '1'})
        with self.assertRaises(U.FinopsError):
            self.view(visibility='open')


class CliTests(unittest.TestCase):
    def test_main_reads_files_and_writes_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            data = Path(tmp, 'in.json')
            params = Path(tmp, 'params.json')
            data.write_text(json.dumps({'runs': [run(1)], 'complete': True, 'jobs_by_run': {
                '1': [job(10, '2026-11-20T10:00:00Z', '2026-11-20T10:01:00Z')]}}))
            params.write_text(json.dumps({'rates': RATES, 'budget_usd': '10',
                                          'anomaly_factor': '3', 'min_baseline_runs': 2,
                                          'attribution': {'1': {'cycle': 'c', 'unit': 'u'}}}))
            from io import StringIO
            from contextlib import redirect_stdout, redirect_stderr
            out = StringIO()
            with redirect_stdout(out):
                self.assertEqual(U.main(['x', str(data), str(params)]), 0)
            self.assertIn('u', json.loads(out.getvalue())['by_unit'])
            with redirect_stderr(StringIO()):
                self.assertEqual(U.main(['x']), 2)
                self.assertEqual(U.main(['x', str(data), str(Path(tmp, 'none.json'))]), 1)


if __name__ == '__main__':
    unittest.main()
