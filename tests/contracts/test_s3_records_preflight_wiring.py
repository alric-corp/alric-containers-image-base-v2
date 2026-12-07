"""The S3 records preflight is the first AWS call of every workflow that writes records to DEV (#237).

``pipeline/scripts/s3_records_preflight.py`` is the automatic form of item 2 of CL-09 §10.3. These checks read
``release-register-dev.yml``, ``approve-policy-dev.yml`` and ``promote-dev.yml`` as documents and hold, without
network, AWS or dispatch:

- the step exists once in each of the three, with the name of the contract;
- it comes before every other step that reads or writes AWS, so before the first write of the records bucket;
- it fails the job on any exit status other than 0 (no ``continue-on-error``, no ``if``, no ``|| true``, the status
  is never swallowed), and its token leaves the disk on any exit of the step;
- it runs the script of the checkout with exactly the arguments the script reads, over the configuration the job
  wrote, the foundation record of the repository and a report directory that the job keeps;
- it uses a profile that the job's own preparation creates, with the venv that holds the pinned SDK;
- no other workflow runs it: sign-dev and build-scan-publish-dev write no record of the bucket.

What it does not cover: the hosted run (the real answers of S3 and of the role) and the order of the steps in a
run that fails earlier. Standard library only.
"""
import re
import unittest
from pathlib import Path

from tests.contracts.test_promote_dev_workflow import load

ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = ROOT / '.github' / 'workflows'
STEP_NAME = 'S3 records preflight (CL-09 §10.3, item 2)'
SCRIPT = ROOT / 'pipeline' / 'scripts' / 's3_records_preflight.py'
FOUNDATION = ROOT / 'pipeline' / 's3-records-foundation-dev.json'

# workflow file -> (job, profile label of the step, report directory it keeps, the token client)
WRITERS = {
    'release-register-dev.yml': ('register-release', 'register', '$base/run', '$base/identity/register/oidc_token.py'),
    'approve-policy-dev.yml': ('approve-policy-dev', 'p1-ready', '$base/reports', '$base/bin/oidc_token.py'),
    'promote-dev.yml': ('promote-dev', '1-inspect', '$base/reports', '$base/bin/oidc_token.py'),
}
TEXTS = {name: (WORKFLOWS / name).read_text(encoding='utf-8') for name in WRITERS}
STEPS = {name: load(TEXTS[name])['jobs'][job]['steps'] for name, (job, *_rest) in WRITERS.items()}
# A step that talks to AWS builds its profile with this variable, whatever the tool it runs.
AWS_CALL = re.compile(r'AWS_CONFIG_FILE=')


def preflight_index(name):
    found = [at for at, step in enumerate(STEPS[name]) if step.get('name') == STEP_NAME]
    assert len(found) == 1, f'{name} has {len(found)} steps named {STEP_NAME!r}'
    return found[0]


class WiringTests(unittest.TestCase):
    def test_the_step_exists_once_in_each_of_the_three_writers(self):
        for name in WRITERS:
            with self.subTest(workflow=name):
                self.assertIsInstance(preflight_index(name), int)

    def test_only_the_s3_writers_and_the_first_ecr_writer_run_the_preflight(self):
        runners = sorted(path.name for path in WORKFLOWS.glob('*.yml') if 's3_records_preflight.py' in path.read_text(encoding='utf-8'))
        self.assertEqual(runners, sorted((*WRITERS, 'build-scan-publish-dev.yml')))

    def test_it_comes_before_every_other_step_that_calls_aws(self):
        for name in WRITERS:
            with self.subTest(workflow=name):
                at = preflight_index(name)
                earlier = [step['name'] for step in STEPS[name][:at] if AWS_CALL.search(step.get('run') or '')]
                self.assertEqual(earlier, [], 'a step that calls AWS runs before the preflight')
                # ... and it is not alone: the steps after it are the ones that call AWS, so the guard is not vacuous.
                later = [step['name'] for step in STEPS[name][at + 1:] if AWS_CALL.search(step.get('run') or '')]
                self.assertTrue(later)

    def test_it_comes_after_the_step_that_writes_the_configuration_and_the_profiles(self):
        marker = {'release-register-dev.yml': 'Prepare the configuration and the identity profile',
                  'approve-policy-dev.yml': 'Prepare the configuration, the profiles and the helpers (shared with promote-dev)',
                  'promote-dev.yml': 'Prepare the configuration and the profiles'}
        for name in WRITERS:
            with self.subTest(workflow=name):
                names = [step['name'] for step in STEPS[name]]
                self.assertEqual(names.index(STEP_NAME), names.index(marker[name]) + 1)

    def test_it_fails_the_job_on_any_status_other_than_zero(self):
        for name in WRITERS:
            with self.subTest(workflow=name):
                step = STEPS[name][preflight_index(name)]
                run = step['run']
                self.assertNotIn('continue-on-error', step)
                self.assertNotIn('if', step)
                self.assertNotIn('|| true', run)
                self.assertNotIn('|| :', run)
                self.assertIn('|| rc=$?', run)
                self.assertRegex(run, r'\[ "\$rc" = 0 \] \|\| \{ echo "::error::NO_GO: [^"]*"; exit "\$rc"; \}')
                self.assertIn('set -euo pipefail', run)

    def test_the_token_is_removed_on_any_exit_and_written_after_the_trap(self):
        for name, (_job, label, _out, client) in WRITERS.items():
            with self.subTest(workflow=name):
                run = STEPS[name][preflight_index(name)]['run']
                trap = run.index('''trap 'rm -f -- "$base/identity/$label/oidc-token"' EXIT''')
                write = run.index(f'python3 -I "{client}" "$base/identity/$label/oidc-token"')
                self.assertLess(trap, write)
                self.assertIn(f'label={label}', run)
                self.assertIn('rm -f -- "$base/identity/$label/oidc-token"\n', run)

    def test_it_runs_the_script_of_the_checkout_with_the_arguments_the_script_reads(self):
        for name, (_job, label, out, _client) in WRITERS.items():
            with self.subTest(workflow=name):
                run = STEPS[name][preflight_index(name)]['run']
                self.assertIn('"$base/venv/bin/python" -I "$GITHUB_WORKSPACE/pipeline/scripts/s3_records_preflight.py"', run)
                after_script = run.split('s3_records_preflight.py', 1)[1]
                self.assertEqual(sorted(set(re.findall(r'(?:^|\s)--([a-z]+) ', after_script))), ['config', 'foundation', 'out'])
                self.assertIn('--config "$base/config/dev.toml"', run)
                self.assertIn('--foundation "$GITHUB_WORKSPACE/pipeline/s3-records-foundation-dev.json"', run)
                self.assertIn(f'--out "{out}"', run)
                # the script's own parser accepts exactly these flags
                text = SCRIPT.read_text(encoding='utf-8')
                for flag in ('--config', '--foundation', '--out'):
                    self.assertIn(f"'{flag}'", text)

    def test_it_runs_in_an_environment_without_the_variables_of_the_runner(self):
        for name in WRITERS:
            with self.subTest(workflow=name):
                run = STEPS[name][preflight_index(name)]['run']
                self.assertIn('env -i PATH=/usr/bin:/bin HOME="$base/identity/$label" LANG=C.UTF-8', run)
                self.assertIn('AWS_SHARED_CREDENTIALS_FILE="$base/identity/$label/no-credentials"', run)
                self.assertNotIn('AWS_ACCESS_KEY_ID', run)
                self.assertNotIn('AWS_PROFILE', run)

    def test_the_profile_it_uses_is_created_by_the_preparation_of_the_job(self):
        for name, (_job, label, _out, _client) in WRITERS.items():
            with self.subTest(workflow=name):
                text = TEXTS[name]
                if name == 'release-register-dev.yml':
                    self.assertIn('$base/identity/register/aws-config', text)
                elif name == 'approve-policy-dev.yml':
                    self.assertIn('for label in p1-ready p2-approve; do', text)
                else:
                    self.assertIn('for label in 1-inspect 2-plan 2b-prefetch 3-promote 4-close; do', text)

    def test_the_report_lands_in_the_directory_the_job_keeps(self):
        for name in ('release-register-dev.yml', 'promote-dev.yml'):
            with self.subTest(workflow=name):
                _, _, source, _ = WRITERS[name]
                projection = next(step for step in STEPS[name] if step.get('id') == 'public_reports')
                self.assertIn(f'"{source}" "$base/public" "$base/config/dev.toml"', projection['run'])
                expected = ('${{ steps.public_reports.outputs.path }}' if name == 'promote-dev.yml'
                            else '${{ runner.temp }}/factory-v2/public/')
                self.assertEqual(STEPS[name][-1]['with']['path'], expected)
        self.assertIn('python3 -I - "$base/reports" "$base/public" <<\'PY\'', TEXTS['approve-policy-dev.yml'])
        self.assertIn('path: ${{ runner.temp }}/factory-v2/public/', TEXTS['approve-policy-dev.yml'])

    def test_the_summary_of_the_run_carries_the_decision(self):
        for name in WRITERS:
            with self.subTest(workflow=name):
                run = STEPS[name][preflight_index(name)]['run']
                self.assertRegex(run, r'cat "[^"]*s3-records-preflight\.stdout\.txt" \| tee -a "\$GITHUB_STEP_SUMMARY"')

    def test_the_script_and_the_foundation_record_exist(self):
        self.assertTrue(SCRIPT.is_file())
        self.assertTrue(FOUNDATION.is_file())

    def test_signing_does_not_request_the_records_bucket(self):
        self.assertNotIn('FACTORY_V2_DEV_RECORDS_BUCKET', (WORKFLOWS / 'sign-dev.yml').read_text())

    def test_the_first_ecr_effect_follows_identity_preflight_retention_and_confirmation(self):
        job = load((WORKFLOWS / 'build-scan-publish-dev.yml').read_text())['jobs']['publish']
        steps = job['steps']
        names = [s['name'] for s in steps]
        at = names.index('Confirm the assumed identity and the registry account')
        capture, retain, confirm, writer = steps[at + 1:at + 5]
        self.assertEqual([s['name'] for s in (capture, retain, confirm, writer)], [
            'Check the DEV records bucket before publishing', 'Preserve the DEV preflight receipt and report',
            'Confirm the retained receipt for this DEV publisher', 'Publish each image by digest and read it back (signed ECR API)'])
        for s in (capture, confirm, writer):
            self.assertNotIn('if', s)
        for s in (capture, retain, confirm, writer):
            self.assertNotIn('continue-on-error', s)
        self.assertIn('archive "$GITHUB_SHA" -- pipeline/scripts/s3_records_preflight.py', capture['run'])
        self.assertIn('capture "$base/reports"', capture['run'])
        self.assertIn('sha256sum "$base/reports/publish-preflight-receipt.json"', capture['run'])
        self.assertEqual(capture['id'], 'records_preflight')
        self.assertEqual(retain['if'], "${{ !cancelled() && steps.records_preflight.outcome != 'skipped' }}")
        self.assertEqual(retain['with']['if-no-files-found'], 'error')
        self.assertEqual(retain['with']['retention-days'], 90)
        self.assertIn('confirm "$base/reports" "$RECEIPT_SHA256"', confirm['run'])
        self.assertEqual(confirm['env']['RECEIPT_SHA256'], '${{ steps.records_preflight.outputs.receipt_sha256 }}')
        self.assertIn('scripts/publish_ecr.py "$REGISTRY_ID" us-east-1', writer['run'])


if __name__ == '__main__':
    unittest.main()
