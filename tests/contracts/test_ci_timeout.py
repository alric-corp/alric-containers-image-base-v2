"""Contract of the job time limit in ``.github/workflows/ci.yml``.

The required check "Suite and architecture tests (Python 3.15)" runs every suite in one job. Measured
durations of that job grew by about one minute per change (9:39, 11:54, 12:05, 13:46, 14:05, 14:38), and
a run slower than the limit is cancelled, which fails the required check and blocks every merge. The
limit is 25 minutes: 10 minutes of headroom over the worst measured run. It is pinned between 20 and 30
so nobody returns it to 15 nor raises it without a review.

The file is read as text (its flow sequences are outside the YAML subset of the other contract tests).
Standard library only; nothing runs.
"""
import re
import unittest
from pathlib import Path

WORKFLOW = Path(__file__).resolve().parents[2] / '.github' / 'workflows' / 'ci.yml'
TEXT = WORKFLOW.read_text(encoding='utf-8')
MINIMUM = 20
MAXIMUM = 30
JOB_LIMIT = re.compile(r'^    timeout-minutes: (\S+)$', re.MULTILINE)
ANY_LIMIT = re.compile(r'^\s*timeout-minutes:\s*(\S+)', re.MULTILINE)


class CiTimeoutContract(unittest.TestCase):
    def test_job_limit_is_one_integer_between_the_declared_bounds(self):
        found = JOB_LIMIT.findall(TEXT)
        self.assertEqual(len(found), 1, 'exactly one job-level limit')
        self.assertRegex(found[0], r'^[1-9][0-9]*$')
        self.assertGreaterEqual(int(found[0]), MINIMUM, 'below the measured worst case plus headroom')
        self.assertLessEqual(int(found[0]), MAXIMUM, 'raising the limit needs a review')

    def test_no_limit_in_the_file_undoes_the_job_limit(self):
        for value in ANY_LIMIT.findall(TEXT):
            self.assertRegex(value, r'^[1-9][0-9]*$')
            self.assertGreaterEqual(int(value), MINIMUM)

    def test_the_required_check_name_and_matrix_are_unchanged(self):
        self.assertIn('    name: Suite and architecture tests (Python ${{ matrix.python-version }})\n', TEXT)
        self.assertIn("        python-version: ['3.15']\n", TEXT)


if __name__ == '__main__':
    unittest.main()
