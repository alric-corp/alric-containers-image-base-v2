"""Offline tests of pipeline/scripts/cycle_failure_evidence.py (#235, #179), outside the CI discovery.

What is proven here, and how:

* the shapes that exist: ``REAL`` holds the jobs and steps of two real runs of this repository as the API listed them
  (compact: only the fields the module reads): a build whose build job failed at the build step with the publish job
  skipped, and a CI run that a person cancelled while a step ran. The module reads them and names no cause for the
  first (a job failed: a gate or a defect) and, for the second, names an interruption only when the cancelled job is a
  writer of the destination;
* the closed rules, by constructed answers of the documented shape: ``timed_out`` of the run or of a job is a TIMEOUT
  unless a job failed; a cancelled run is an INTERRUPTED_OPERATION only for a writer job cancelled while a step ran;
  everything else, and everything unread, has no code;
* that no text decides anything: a step named like a timeout, on a failed job, proves nothing.

What is not proven: that the real service ends a job that exceeds its time limit with the ``timed_out`` conclusion (no
run of this repository ended so yet: the real shapes cover a failure and a cancellation).

Run from the repository root:
    <python> -m unittest discover -s build_tests -t build_tests -p 'test_cycle_failure_evidence.py' -v
"""
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('cycle_failure_evidence', ROOT / 'pipeline/scripts/cycle_failure_evidence.py')
evidence = importlib.util.module_from_spec(spec)
spec.loader.exec_module(evidence)

# Jobs and steps of real runs (the API listing, compact): run 43643604346 (build-scan-publish DEV, failure) and run
# 45321880706 (CI of a pull request, cancelled by a person while step 7 ran).
REAL = json.loads(r'''{"cancelled_ci":[{"conclusion":"cancelled","name":"Suite and architecture tests (Python 3.15)","status":"completed","steps":[{"conclusion":"success","name":"Set up job","number":1},{"conclusion":"success","name":"Check out the repository","number":2},{"conclusion":"success","name":"Set up Python 3.15","number":3},{"conclusion":"success","name":"Show the interpreter","number":4},{"conclusion":"success","name":"Install the package from the checkout","number":5},{"conclusion":"success","name":"Check that the installed package is the one imported","number":6},{"conclusion":"cancelled","name":"Run the full suite outside the source tree","number":7},{"conclusion":"skipped","name":"Prepare locked build-test wheels","number":8},{"conclusion":"skipped","name":"Install a pinned package for build_tests","number":9},{"conclusion":"skipped","name":"Run build_tests outside the source tree","number":10},{"conclusion":"skipped","name":"Run tests/architecture on its own","number":11},{"conclusion":"skipped","name":"Run hosted/ecr_conformance/tests on its own","number":12},{"conclusion":"skipped","name":"Run hosted/ecr_model_conformance/tests on its own","number":13},{"conclusion":"skipped","name":"Post Set up Python 3.15","number":25},{"conclusion":"success","name":"Post Check out the repository","number":26},{"conclusion":"success","name":"Complete job","number":27}]}],"failed_build":[{"conclusion":"failure","name":"Build and scan the unit","status":"completed","steps":[{"conclusion":"success","name":"Set up job","number":1},{"conclusion":"success","name":"Check the dispatch inputs","number":2},{"conclusion":"success","name":"Check out the authorized commit","number":3},{"conclusion":"success","name":"Confirm the checked-out commit","number":4},{"conclusion":"success","name":"Set up Python","number":5},{"conclusion":"success","name":"Install the pinned CLI (CL-17 \u00a75)","number":6},{"conclusion":"success","name":"Resolve the unit from the catalog and check its build definitions","number":7},{"conclusion":"success","name":"Set up QEMU for arm64","number":8},{"conclusion":"success","name":"Record the melange version","number":9},{"conclusion":"success","name":"Generate an ephemeral melange signing key","number":10},{"conclusion":"success","name":"Build the reviewed CA anchors package (amd64 + arm64)","number":11},{"conclusion":"success","name":"Install the pinned apko","number":12},{"conclusion":"failure","name":"Build each image to a multi-arch OCI layout","number":13},{"conclusion":"skipped","name":"Install the pinned Trivy","number":14},{"conclusion":"skipped","name":"Record the Trivy version","number":15},{"conclusion":"skipped","name":"Scan each image, preserve the JSON and the severity counts","number":16},{"conclusion":"skipped","name":"Record each index digest","number":17},{"conclusion":"skipped","name":"Stage the artifacts of the members","number":18},{"conclusion":"skipped","name":"Preserve the SBOMs and the build inputs","number":19},{"conclusion":"success","name":"Preserve the scan evidence","number":20},{"conclusion":"skipped","name":"Preserve the OCI layouts for the publish job","number":21},{"conclusion":"success","name":"Post Set up QEMU for arm64","number":40},{"conclusion":"skipped","name":"Post Set up Python","number":41},{"conclusion":"success","name":"Post Check out the authorized commit","number":42},{"conclusion":"success","name":"Complete job","number":43}]},{"conclusion":"skipped","name":"Publish the unit by digest to DEV ECR","status":"completed","steps":[]}]}''')
BUILD_JOB = 'Build and scan the unit'
PUBLISH_JOB = 'Publish the unit by digest to DEV ECR'
CI_JOB = 'Suite and architecture tests (Python 3.15)'


def job(name, conclusion, steps=(), status='completed'):
    return {'name': name, 'status': status, 'conclusion': conclusion,
            'steps': [{'number': number, 'name': f'step {number}', 'conclusion': value}
                      for number, value in enumerate(steps, 1)]}


def judged(conclusion, rows, writers=()):
    return evidence.judge(conclusion, evidence.read_jobs(rows), writers)


class RealRunsTests(unittest.TestCase):
    def test_a_real_failed_build_has_no_proven_cause_and_the_record_names_the_step_that_failed(self):
        result = judged('failure', REAL['failed_build'], writers=(PUBLISH_JOB,))
        self.assertEqual((result['code'], result['basis']), (None, evidence.BASIS_A_JOB_FAILED))
        build = next(item for item in result['jobs'] if item['name'] == BUILD_JOB)
        self.assertEqual((build['conclusion'], build['steps_ran'] < build['steps']), ('failure', True))
        self.assertEqual(build['steps_not_success'], [
            {'number': 13, 'name': 'Build each image to a multi-arch OCI layout', 'conclusion': 'failure'}])
        publish = next(item for item in result['jobs'] if item['name'] == PUBLISH_JOB)
        self.assertEqual((publish['conclusion'], publish['steps'], publish['steps_ran']), ('skipped', 0, 0))

    def test_a_real_cancelled_run_is_an_interrupted_operation_only_when_the_cancelled_job_is_a_writer(self):
        as_writer = judged('cancelled', REAL['cancelled_ci'], writers=(CI_JOB,))
        self.assertEqual((as_writer['code'], as_writer['basis']),
                         (evidence.INTERRUPTED_OPERATION, evidence.BASIS_WRITER_CANCELLED_MID_STEP))
        self.assertEqual(as_writer['jobs'][0]['steps_not_success'],
                         [{'number': 7, 'name': 'Run the full suite outside the source tree', 'conclusion': 'cancelled'}])
        not_a_writer = judged('cancelled', REAL['cancelled_ci'], writers=('another job',))
        self.assertEqual((not_a_writer['code'], not_a_writer['basis']), (None, evidence.BASIS_NONE))
        self.assertEqual(judged('cancelled', REAL['cancelled_ci'])['code'], None)

    def test_the_real_answers_are_read_whole(self):
        for name, rows in REAL.items():
            with self.subTest(name=name):
                jobs = evidence.read_jobs(rows)
                self.assertEqual([item['name'] for item in jobs], [item['name'] for item in rows])
                self.assertTrue(all(step['number'] is not None for item in jobs for step in item['steps']))


class TimeoutTests(unittest.TestCase):
    def test_a_run_or_a_job_that_ended_timed_out_is_a_timeout(self):
        by_run = judged('timed_out', [job('writer', 'cancelled', ['success', 'cancelled'])], writers=('writer',))
        self.assertEqual((by_run['code'], by_run['basis']), (evidence.TIMEOUT, evidence.BASIS_RUN_TIMED_OUT))
        by_job = judged('failure', [job('build', 'timed_out', ['success', 'cancelled']), job('publish', 'skipped')])
        self.assertEqual((by_job['code'], by_job['basis']), (evidence.TIMEOUT, evidence.BASIS_JOB_TIMED_OUT))

    def test_a_job_that_failed_is_never_read_as_a_timeout(self):
        for run in ('timed_out', 'failure'):
            with self.subTest(run=run):
                result = judged(run, [job('build', 'timed_out', ['success', 'cancelled']), job('scan', 'failure', ['failure'])])
                self.assertEqual((result['code'], result['basis']), (None, evidence.BASIS_A_JOB_FAILED))

    def test_a_run_whose_jobs_were_not_read_has_no_code_not_even_when_it_ended_timed_out(self):
        for conclusion in ('timed_out', 'failure', 'cancelled', 'success', None):
            with self.subTest(conclusion=conclusion):
                result = evidence.judge(conclusion, None, ('writer',))
                self.assertEqual((result['code'], result['basis']), (None, evidence.BASIS_JOBS_NOT_READ))

    def test_a_timeout_is_not_named_from_the_text_of_a_step(self):
        result = judged('failure', [job('build', 'failure', ['success', 'failure'])])
        rows = [dict(item, steps=[dict(step, name='The job exceeded the maximum execution time')
                                  for step in item['steps']]) for item in [job('build', 'failure', ['success', 'failure'])]]
        self.assertEqual(result['code'], None)
        self.assertEqual(judged('failure', rows)['code'], None)
        cancelled = [dict(job('writer', 'cancelled', ['success', 'cancelled']))]
        cancelled[0]['steps'][1]['name'] = 'The runner has received a shutdown signal'
        self.assertEqual(judged('cancelled', cancelled, writers=('writer',))['code'], evidence.INTERRUPTED_OPERATION)
        quiet = [job('writer', 'cancelled', ['success', 'skipped'])]
        quiet[0]['steps'][1]['name'] = 'The operation was canceled'
        self.assertEqual(judged('cancelled', quiet, writers=('writer',))['code'], None)


class InterruptionTests(unittest.TestCase):
    def test_only_a_writer_cancelled_while_a_step_ran_is_an_interruption(self):
        cases = (
            # (name, run conclusion, jobs, writers, code)
            ('writer cancelled mid-step', 'cancelled', [job('writer', 'cancelled', ['success', 'cancelled', 'skipped'])],
             ('writer',), evidence.INTERRUPTED_OPERATION),
            ('writer cancelled before any step', 'cancelled', [job('writer', 'cancelled', [])], ('writer',), None),
            ('writer cancelled, its steps skipped', 'cancelled', [job('writer', 'cancelled', ['skipped', 'skipped'])],
             ('writer',), None),
            ('writer cancelled, steps without a conclusion', 'cancelled',
             [dict(job('writer', 'cancelled'), steps=[{}, {}])], ('writer',), None),
            ('a job that is not a writer was cancelled mid-step', 'cancelled',
             [job('reader', 'cancelled', ['success', 'cancelled'])], ('writer',), None),
            ('writer succeeded, run cancelled', 'cancelled', [job('writer', 'success', ['success'])], ('writer',), None),
            ('a step failed before the cancelled one', 'cancelled',
             [job('writer', 'cancelled', ['success', 'failure', 'cancelled'])], ('writer',), None),
            ('a step timed out in the cancelled writer', 'cancelled',
             [job('writer', 'cancelled', ['timed_out', 'cancelled'])], ('writer',), None),
            ('a failed job beside the cancelled writer', 'cancelled',
             [job('writer', 'cancelled', ['cancelled']), job('other', 'failure', ['failure'])], ('writer',), None),
            ('run failed, writer cancelled mid-step', 'failure', [job('writer', 'cancelled', ['cancelled'])],
             ('writer',), None),
            ('no writer declared', 'cancelled', [job('writer', 'cancelled', ['cancelled'])], (), None),
        )
        for name, conclusion, jobs, writers, code in cases:
            with self.subTest(name=name):
                self.assertEqual(judged(conclusion, jobs, writers)['code'], code)

    def test_a_run_that_succeeded_or_that_has_no_conclusion_has_no_code(self):
        for conclusion in ('success', 'skipped', 'neutral', 'startup_failure', 'action_required', None):
            with self.subTest(conclusion=conclusion):
                self.assertEqual(judged(conclusion, [job('writer', 'success', ['success'])], ('writer',))['code'], None)


class ReadingTests(unittest.TestCase):
    def test_an_answer_that_is_not_of_the_shape_is_not_read(self):
        for rows in (None, 'jobs', {}, [None], [{}], [{'name': 'a'}], [{'name': 'a', 'status': 'completed', 'conclusion': 3}],
                     [{'name': 5, 'status': 'completed', 'conclusion': None}]):
            with self.subTest(rows=rows):
                self.assertIsNone(evidence.read_jobs(rows))

    def test_a_step_that_does_not_say_its_conclusion_did_not_begin(self):
        jobs = evidence.read_jobs([{'name': 'a', 'status': 'completed', 'conclusion': 'cancelled',
                                    'steps': [{'number': 1, 'name': 'x'}, 'not a step', {'number': True, 'conclusion': 'cancelled'}]}])
        self.assertEqual([step['conclusion'] for step in jobs[0]['steps']], [None, None, 'cancelled'])
        self.assertIsNone(jobs[0]['steps'][2]['number'])   # a boolean is not a step number
        self.assertEqual(evidence.describe(jobs)[0]['steps_ran'], 1)
        self.assertEqual(evidence.read_jobs([{'name': 'a', 'status': 'queued', 'conclusion': None}])[0]['steps'], [])

    def test_the_record_keeps_at_most_five_steps_that_did_not_succeed(self):
        rows = [job('build', 'failure', ['failure'] * 9)]
        described = evidence.describe(evidence.read_jobs(rows))
        self.assertEqual((described[0]['steps_ran'], len(described[0]['steps_not_success'])), (9, evidence.MAX_FAILED_STEPS))

    def test_the_vocabulary_is_the_one_of_the_policy(self):
        spec = importlib.util.spec_from_file_location('cycle_retry_policy', ROOT / 'pipeline/scripts/cycle_retry_policy.py')
        policy = importlib.util.module_from_spec(spec)
        import sys
        saved = list(sys.path)
        try:
            spec.loader.exec_module(policy)
        finally:
            sys.path[:] = saved
        self.assertIn(evidence.TIMEOUT, policy.TRANSIENT_CODES)
        self.assertIn(evidence.INTERRUPTED_OPERATION, policy.REMEDIABLE_CODES)
        self.assertEqual(policy.REMEDIABLE_CODES[evidence.INTERRUPTED_OPERATION], 'RECONCILE')


if __name__ == '__main__':
    unittest.main()
