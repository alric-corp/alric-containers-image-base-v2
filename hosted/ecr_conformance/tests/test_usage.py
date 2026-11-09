"""Step 1 of the harness: every usage refusal happens before any client, with exit 2 and no value echoed."""
import datetime
import os
import pathlib
import tempfile
import unittest

from hosted.ecr_conformance import run_conformance as rc
from hosted.ecr_conformance.tests import support


class UsageTests(support.OfflineCase):
    def refused(self, *, changes=None, environ=None, git=None, clock=None):
        ecr, sts = support.FakeEcr(), support.FakeSts()
        code, report, out = self.run_main(ecr, sts, changes=changes, environ=environ, git=git, clock=clock)
        self.assertEqual(code, rc.EXIT_USAGE, out)
        self.assertIsNone(report)
        self.assertEqual((ecr.calls, sts.calls), ([], []))
        self.assertIn('usage:', out)
        return out

    def test_each_endpoint_variable_is_refused(self):
        for name in ('AWS_ENDPOINT_URL', 'AWS_ENDPOINT_URL_ECR', 'AWS_ENDPOINT_URL_STS', 'AWS_USE_FIPS_ENDPOINT',
                     'AWS_USE_DUALSTACK_ENDPOINT'):
            with self.subTest(variable=name):
                out = self.refused(environ={name: 'https://attacker.example'})
                self.assertIn(name, out)
                self.assertNotIn('attacker', out)
        # even set to an empty value, and with another AWS_ variable that is not refused next to it
        self.refused(environ={'AWS_ENDPOINT_URL_ECR': '', 'AWS_EC2_METADATA_DISABLED': 'true'})

    def test_other_variables_are_not_refused(self):
        self.assertEqual(rc.environment_problems({'AWS_EC2_METADATA_DISABLED': 'true', 'AWS_ENDPOINTS': 'x',
                                                  'AWS_CONFIG_FILE': '/x'}), [])

    def test_the_d_a2_pair_is_fixed(self):
        for change in ({'--account': '111122223333'}, {'--region': 'us-east-2'}, {'--region': 'sa-east-1'}):
            with self.subTest(change=change):
                out = self.refused(changes=change)
                self.assertNotIn('111122223333', out)

    def test_the_role_arn(self):
        cases = {
            'other account': f'arn:aws:iam::111122223333:role/{support.ROLE_NAME}',
            'a path': f'arn:aws:iam::{support.ACCOUNT}:role/path/{support.ROLE_NAME}',
            'a user': f'arn:aws:iam::{support.ACCOUNT}:user/{support.ROLE_NAME}',
            'another partition': f'arn:aws-cn:iam::{support.ACCOUNT}:role/{support.ROLE_NAME}',
            'empty': '',
        }
        for case, value in cases.items():
            with self.subTest(case=case):
                out = self.refused(changes={'--role-arn': value})
                self.assertNotIn(support.ROLE_NAME, out)

    def test_the_session_name_carries_the_utc_date_of_the_window(self):
        today = support.TODAY
        accepted = [f'kiro-ki10-{today:%Y%m%d}', f'kiro-ki10-{today - datetime.timedelta(days=1):%Y%m%d}']
        refused = [f'kiro-ki10-{today - datetime.timedelta(days=2):%Y%m%d}',
                   f'kiro-ki10-{today + datetime.timedelta(days=1):%Y%m%d}',
                   'kiro-ki10-20260230', 'kiro-ki10-20261305', 'kiro-ki10-2026115', 'kiro-ki08-20261105',
                   'github-r1-a1-ki10', 'kiro-ki10-20261105-01']
        for name in accepted:
            with self.subTest(name=name):
                self.assertIsNone(rc.session_date_problem(name, today))
        for name in refused:
            with self.subTest(name=name):
                self.assertIsNotNone(rc.session_date_problem(name, today))
        self.refused(changes={'--session-name': refused[0]})

    def test_a_run_past_midnight_keeps_the_start_date(self):
        clock = support.Clock(datetime.datetime(2026, 11, 6, 0, 0, 5, tzinfo=datetime.timezone.utc))
        self.assertIsNone(rc.session_date_problem(support.SESSION, clock.moment.date()))

    def test_only_the_names_of_cl10_and_cl13(self):
        for flag in ('--repository', '--absent-repository'):
            for value in ('image-base-go1-26', 'distroless-v2-conformance-other', 'image-base-', ''):
                with self.subTest(flag=flag, value=value):
                    out = self.refused(changes={flag: value})
                    self.assertNotIn('image-base-go1-26', out)
        self.refused(changes={'--repository': support.ABSENT, '--absent-repository': support.REPOSITORY})

    def test_the_window(self):
        for value in ('ab', '-abc', 'Abc', 'a' * 64, 'ki10_window', 'ki10 window', ''):
            with self.subTest(value=value):
                self.refused(changes={'--window': value})
        self.assertIsNotNone(rc.WINDOW_PATTERN.fullmatch('a' * 63))

    def test_the_sha_and_the_checkout(self):
        self.refused(changes={'--sha': 'F' * 40})
        self.refused(changes={'--sha': 'f' * 39})
        self.refused(git=support.FakeGit(head='e' * 40))
        self.refused(git=support.FakeGit(head=None))
        self.refused(git=support.FakeGit(clean=False))
        self.refused(git=support.FakeGit(clean=None))

    def test_the_out_directory(self):
        existing = tempfile.mkdtemp(prefix='ki10-existing-')
        self.addCleanup(os.rmdir, existing)
        self.refused(changes={'--out': existing})
        self.refused(changes={'--out': 'relative/report'})
        self.refused(changes={'--out': os.path.join(existing, 'missing-parent', 'report')})
        worktree = tempfile.mkdtemp(prefix='ki10-worktree-')
        self.addCleanup(lambda: __import__('shutil').rmtree(worktree, ignore_errors=True))
        pathlib.Path(worktree, '.git').write_text('gitdir: elsewhere\n')
        pathlib.Path(worktree, 'deep').mkdir()
        self.refused(changes={'--out': os.path.join(worktree, 'deep', 'report')})
        self.refused(changes={'--out': os.path.join(worktree, 'report')})

    def test_the_profile(self):
        for value in ('default', 'DEFAULT', '', '-x', 'a b'):
            with self.subTest(value=value):
                self.refused(changes={'--profile': value})
        self.refused(changes={'--profile': None})

    def test_arguments_off_the_documented_ones_echo_nothing(self):
        stdout = __import__('io').StringIO()
        code = rc.main(support.argv(**{'--unknown': 'secret-value-123'}), environ={}, stdout=stdout,
                       git=support.FakeGit())
        self.assertEqual(code, rc.EXIT_USAGE)
        self.assertNotIn('secret-value-123', stdout.getvalue())
        code = rc.main(['--account'], environ={}, stdout=stdout, git=support.FakeGit())
        self.assertEqual(code, rc.EXIT_USAGE)

    def test_check_config_creates_no_client(self):
        ecr, sts = support.FakeEcr(), support.FakeSts()
        stdout = __import__('io').StringIO()
        calls = []
        code = rc.main(support.argv(**{'--check-config': None}) + ['--check-config'], environ={}, stdout=stdout,
                       git=support.FakeGit(), now=support.Clock().now, session_factory=lambda cfg: calls.append(cfg))
        self.assertEqual(code, rc.EXIT_OK, stdout.getvalue())
        self.assertEqual((calls, ecr.calls, sts.calls), ([], [], []))
        self.assertIn('configuration accepted', stdout.getvalue())

    def test_no_message_repeats_a_configured_value(self):
        config = support.config(account='111122223333', region='eu-west-1',
                                role_arn='arn:aws:iam::444455556666:role/secret-role', session_name='kiro-ki10-x',
                                repository='image-base-go1-26', absent_repository='secret-absent', window='!',
                                sha='nope', profile='default', out='relative')
        problems = rc.configuration_problems(config, today=support.TODAY, git=support.FakeGit(), run=True)
        self.assertGreaterEqual(len(problems), 10)
        text = '\n'.join(problems)
        for value in ('111122223333', 'eu-west-1', '444455556666', 'secret-role', 'image-base-go1-26',
                      'secret-absent', 'relative'):
            self.assertNotIn(value, text)


if __name__ == '__main__':
    unittest.main()
