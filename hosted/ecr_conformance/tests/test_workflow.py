"""Static checks of the dispatch workflow (stdlib only; nothing runs on GitHub)."""
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[3]
WORKFLOW = ROOT / '.github' / 'workflows' / 'ki10-ecr-conformance.yml'
# The actions of ci.yml (develop 5e50bca), of the KI-21 workflow (f99ffde) and of the KI-11 phase-1 one
# (6b6682d), pinned by full SHA; this base has no ci.yml, so the pins are written here.
PINNED_ACTIONS = {
    'actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1',
    'actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0',
    'actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9',
}
VARIABLES = ('FACTORY_V2_DEV_ACCOUNT', 'FACTORY_V2_DEV_OPERATOR_ROLE_ARN', 'FACTORY_V2_DEV_ECR_CONFORMANCE_REPOSITORY',
             'FACTORY_V2_DEV_ECR_CONFORMANCE_ABSENT_REPOSITORY', 'FACTORY_V2_DEV_ECR_CONFORMANCE_REGION')


def steps(text):
    """(name, body) of every step, in order, from the YAML text (two-space indentation of this file)."""
    found = re.split(r'\n      - name: ', text.split('\n    steps:\n', 1)[1])
    return [(chunk.split('\n', 1)[0], chunk) for chunk in found[1:]]


class WorkflowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.text = WORKFLOW.read_text(encoding='utf-8')
        cls.steps = steps(cls.text)
        cls.names = [name for name, _ in cls.steps]

    def body(self, name):
        return dict(self.steps)[name]

    def test_only_a_manual_dispatch_with_sha_and_window(self):
        on = self.text.split('\non:\n', 1)[1].split('\npermissions:\n', 1)[0]
        self.assertEqual(re.findall(r'^  ([a-z_]+):', on, re.M), ['workflow_dispatch'])
        self.assertEqual(re.findall(r'^      ([a-z_]+):$', on, re.M), ['sha', 'window'])

    def test_permissions_environment_and_concurrency(self):
        self.assertIn('\npermissions:\n  contents: read\n', self.text)
        job = self.text.split('\njobs:\n', 1)[1].split('\n    steps:\n', 1)[0]
        self.assertIn('    permissions:\n      contents: read\n      id-token: write\n', job)
        self.assertNotRegex(self.text, r'\n\s+environment:')
        self.assertIn('    concurrency:\n      group: factory-v2-ki10-ecr-conformance\n'
                      '      cancel-in-progress: false\n', job)
        self.assertNotIn('pull_request', self.text)

    def test_a_timeout_on_the_job_and_on_every_step_and_the_job_covers_them(self):
        job_limit = int(re.search(r'\n    timeout-minutes: (\d+)\n', self.text)[1])
        limits = []
        for name, body in self.steps:
            with self.subTest(step=name):
                match = re.search(r'\n        timeout-minutes: (\d+)\n', body)
                self.assertIsNotNone(match)
                limits.append(int(match[1]))
        self.assertGreaterEqual(job_limit, sum(limits))

    def test_the_inputs_are_checked_before_anything_else(self):
        body = self.body('Check the dispatch inputs')
        self.assertIn('[ "$DISPATCH_SHA" = "$GITHUB_SHA" ]', body)
        self.assertIn('^refs/heads/.+$', body)
        self.assertIn('^[a-z0-9][a-z0-9-]{2,62}$', body)
        self.assertLess(self.names.index('Check the dispatch inputs'), self.names.index('Check the configuration'))

    def test_the_variables_reach_one_step_only_and_it_masks_them_before_writing_them(self):
        uses = [(name, var) for name, body in self.steps for var in re.findall(r'\$\{\{ vars\.([A-Z0-9_]+) \}\}', body)]
        self.assertEqual(sorted(var for _, var in uses), sorted(VARIABLES))
        self.assertEqual({name for name, _ in uses}, {'Check the configuration'})
        self.assertEqual(self.text.count('${{ vars.'), len(VARIABLES))
        body = self.body('Check the configuration')
        mask = body.index('::add-mask::')
        self.assertLess(body.index('fail "FACTORY_V2_DEV_ACCOUNT is not 12 digits"'), mask)
        self.assertLess(mask, body.index('> "$base/config/account"'))
        for value in ('"$account"', '"$role_arn"', '"$role_name"', '"$repository"', '"$absent"', '"$session"'):
            self.assertIn(value, body.split('for value in', 1)[1].split('done', 1)[0])
        self.assertIn('umask 077', body)

    def test_the_header_of_the_configuration_step_is_declared_without_promising_to_hide_it(self):
        # Addendum 6664410261: the identifiers are configuration and may appear in the job log, also in the
        # header of the step that receives them; add-mask stays as a defense from where it is registered and
        # no text promises that it hides what the runner already printed. No value goes to secrets.
        body = self.body('Check the configuration')
        comment = ' '.join(line.strip()[1:].strip() for line in body.splitlines() if line.strip().startswith('#'))
        self.assertIn('WHAT THE HEADER SHOWS', comment)
        self.assertIn('the header of this step shows the five values', comment)
        self.assertIn('they do not hide what the runner printed before them', comment)
        self.assertNotIn('KNOWN EXPOSURE', self.text)
        self.assertNotIn('secrets.', self.text)

    def test_no_message_repeats_a_value(self):
        body = self.body('Check the configuration')
        for line in body.splitlines():
            if 'fail "' in line:
                message = line.split('fail "', 1)[1]
                self.assertNotRegex(message, r'\$(account|role_arn|role_name|repository|absent|region|session|name)\b')

    def test_the_session_is_kiro_ki10_with_the_utc_date(self):
        self.assertIn('session="kiro-ki10-$(date -u +%Y%m%d)"', self.body('Check the configuration'))

    def test_the_actions_are_pinned_by_full_sha(self):
        uses = set(re.findall(r'uses: (\S+)', self.text))
        self.assertEqual(uses, PINNED_ACTIONS)

    def test_the_checkout_is_the_requested_commit_without_credentials(self):
        body = self.body('Check out the requested commit')
        self.assertIn('ref: ${{ inputs.sha }}', body)
        self.assertIn('persist-credentials: false', body)
        confirm = self.body('Confirm the checked-out commit')
        self.assertIn('status --porcelain', confirm)

    def test_the_configuration_is_checked_by_the_harness_before_the_token(self):
        self.assertLess(self.names.index('Check the configuration and the catalog'),
                        self.names.index('Run the conformance against hosted ECR'))
        self.assertIn('--check-config', self.body('Check the configuration and the catalog'))
        self.assertNotIn('oidc_token', self.body('Check the configuration and the catalog'))

    def test_the_profile_is_the_web_identity_one_only(self):
        body = self.body('Prepare the web identity profile')
        keys = re.findall(r'"([a-z_]+) = ', body)
        self.assertEqual(keys, ['role_arn', 'web_identity_token_file', 'role_session_name', 'region'])
        self.assertNotIn('source_profile', self.text)

    def test_the_harness_runs_with_a_clean_environment_and_the_token_is_removed(self):
        body = self.body('Run the conformance against hosted ECR')
        self.assertIn('oidc_token.py" "$base/identity/oidc-token"', body)
        self.assertIn('env -i PATH=/usr/bin:/bin', body)
        for name in ('AWS_EC2_METADATA_DISABLED=true', 'AWS_CONFIG_FILE=', 'AWS_SHARED_CREDENTIALS_FILE=',
                     'BOTO_CONFIG='):
            self.assertIn(name, body)
        self.assertIn('-E -s -m hosted.ecr_conformance.run_conformance', body)
        self.assertIn('--profile factory-v2-dev-operator --out "$base/report"', body)
        # The same rm is in two lines: the trap set before the token exists, and the explicit removal after the
        # command. Each is told by its whole line, never by the first occurrence of the text.
        lines = [line.strip() for line in body.splitlines()]
        trap = 'trap \'rm -f -- "$base/identity/oidc-token"\' EXIT'
        removal = 'rm -f -- "$base/identity/oidc-token"'
        self.assertEqual((lines.count(trap), lines.count(removal)), (1, 1))
        write = [index for index, line in enumerate(lines) if 'oidc_token.py" "$base/identity/oidc-token"' in line]
        command = [index for index, line in enumerate(lines) if line.endswith('|| rc=$?')]
        exit_file = [index for index, line in enumerate(lines) if line.endswith('> "$base/run/exit"')]
        self.assertEqual((len(write), len(command), len(exit_file)), (1, 1, 1))
        self.assertLess(lines.index(trap), write[0])
        self.assertLess(command[0], lines.index(removal))
        self.assertLess(lines.index(removal), exit_file[0])

    def test_the_only_evidence_is_the_report_as_an_artifact(self):
        body = self.body('Upload the masked report (retention pending RD-09)')
        self.assertIn('if: always()', body)
        self.assertIn('path: ${{ runner.temp }}/ki10/report/', body)
        self.assertIn('retention-days: 90', body)
        self.assertIn('PENDING RD-09', body)
        self.assertIn('-r${{ github.run_id }}-a${{ github.run_attempt }}', body)
        self.assertNotRegex(self.text, r'aws s3|s3api|put-object')

    def test_the_verdict_is_the_exit_status_of_the_harness(self):
        body = self.body('Verdict')
        self.assertIn('rc="$(cat "$RUNNER_TEMP/ki10/run/exit")"', body)
        self.assertIn('exit "$rc"', body)
        self.assertIn('4) meaning="cleanup not confirmed or a possible residue"', body)
        self.assertEqual(self.names[-1], 'Verdict')


if __name__ == '__main__':
    unittest.main()
