"""Contract of the job time limits in ``.github/workflows/ci.yml``.

The required check "Suite and architecture tests (Python 3.15)" used to be one job that ran every suite in
sequence. Measured durations of that job grew by about one minute per change (9:39, 11:54, 12:05, 13:46, 14:05,
14:38), and a run slower than the limit is cancelled, which fails the required check and blocks every merge. The
limit was 25 minutes: 10 minutes of headroom over the worst measured run. It was pinned between 20 and 30 so
nobody returned it to 15 nor raised it without a review.

Since D59 section 10 the job is an aggregator (the required check, under its exact name) over parallel shard
jobs (tests/contracts/test_ci_shards.py has the rest of that contract). Each job has its own limit: the jobs that
run tests keep the range of 20 to 30 minutes, which is several times the longest measured shard, and the
aggregator, which only reads the outputs of the others, has at most 10. A hung shard therefore costs at most its
own limit, and the other shards still report.

The file is read as text (its flow sequences are outside the YAML subset of the other contract tests).
Standard library only; nothing runs.
"""
import re
import unittest
from pathlib import Path

WORKFLOW = Path(__file__).resolve().parents[2] / '.github' / 'workflows' / 'ci.yml'
FULL_TEXT = WORKFLOW.read_text(encoding='utf-8')
# D36 (#217): the jobs of the alternative routes come after the aggregator, outside the required check; their limits
# are in their own contract (tests/contracts/test_route_ci_job.py). This contract reads the workflow up to them.
ROUTE_JOBS = ['route-plan', 'route-build', 'route-summary']
TEXT = FULL_TEXT.split('\n  route-plan:\n', 1)[0]
MINIMUM = 20
MAXIMUM = 30
AGGREGATOR_MAXIMUM = 10
CHECK_NAME = 'Suite and architecture tests (Python 3.15)'
JOB_KEY = re.compile(r'^  ([A-Za-z0-9_-]+):$', re.MULTILINE)
JOB_LIMIT = re.compile(r'^    timeout-minutes: (\S+)$', re.MULTILINE)
ANY_LIMIT = re.compile(r'^\s*timeout-minutes:\s*(\S+)', re.MULTILINE)


def job_blocks(text):
    body = text.split('\njobs:\n', 1)[1]
    marks = list(JOB_KEY.finditer(body))
    return {mark.group(1): body[mark.start():(marks[i + 1].start() if i + 1 < len(marks) else len(body))]
            for i, mark in enumerate(marks)}


class CiTimeoutContract(unittest.TestCase):
    def test_job_limit_is_one_integer_between_the_declared_bounds(self):
        blocks = job_blocks(TEXT)
        self.assertEqual(list(blocks), ['light', 'unit', 'build', 'tests'])
        for job, block in blocks.items():
            with self.subTest(job=job):
                found = JOB_LIMIT.findall(block)
                self.assertEqual(len(found), 1, 'exactly one job-level limit')
                self.assertRegex(found[0], r'^[1-9][0-9]*$')
                if job == 'tests':
                    self.assertLessEqual(int(found[0]), AGGREGATOR_MAXIMUM, 'the aggregator only reads outputs')
                else:
                    self.assertGreaterEqual(int(found[0]), MINIMUM, 'below the measured worst case plus headroom')
                    self.assertLessEqual(int(found[0]), MAXIMUM, 'raising the limit needs a review')

    def test_the_route_jobs_are_the_only_jobs_after_the_aggregator(self):
        self.assertEqual(list(job_blocks(FULL_TEXT)), ['light', 'unit', 'build', 'tests'] + ROUTE_JOBS)
        self.assertTrue(FULL_TEXT.startswith(TEXT + '\n  route-plan:\n'))

    def test_no_limit_in_the_file_undoes_the_job_limit(self):
        values = ANY_LIMIT.findall(TEXT)
        self.assertEqual(len(values), 4, 'one limit per job and none on a step')
        for value in values:
            self.assertRegex(value, r'^[1-9][0-9]*$')

    def test_the_required_check_name_and_matrix_are_unchanged(self):
        self.assertEqual(TEXT.count(f'    name: {CHECK_NAME}\n'), 1)
        self.assertEqual(re.findall(r'^    name: (Suite and architecture tests .*)$', TEXT, re.MULTILINE), [CHECK_NAME])
        self.assertIn(f'  tests:\n    name: {CHECK_NAME}\n', TEXT)
        self.assertEqual(set(re.findall(r'^\s+python-version: (.+?)\s*$', TEXT, re.MULTILINE)), {"'3.15'"})


if __name__ == '__main__':
    unittest.main()
