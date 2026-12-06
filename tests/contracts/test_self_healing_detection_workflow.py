"""The detector reads trusted DEV observations and hands one report to the daily summary."""

import json
from pathlib import Path
import re
import subprocess
import unittest

from tests.contracts.test_promote_dev_workflow import load


ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = 'self-healing-detection-dev.yml'
ORIGIN = 'alric-corp/alric-containers-image-base-v2'
PREFIX = 'self-healing-detection-r'
MONITOR_PREFIX = 'self-healing-wolfi-monitor-r'
# the intent of the scheduled link of #215 only names the run; empty, the title is the one of before
TITLE = "run-name: detecta DEV at ${{ github.sha }}${{ inputs.intent && format(' intent {0}', inputs.intent) || '' }}"


class DetectorWorkflowTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.workflow = load((ROOT / '.github/workflows' / WORKFLOW).read_text())
        cls.job = cls.workflow['jobs']['detect']
        cls.steps = {step['name']: step for step in cls.job['steps']}

    def test_manual_protected_develop_and_exact_sha(self):
        self.assertEqual(set(self.workflow['on']), {'workflow_dispatch'})
        self.assertEqual(set(self.workflow['on']['workflow_dispatch']['inputs']), {'sha', 'stable_reads', 'intent'})
        origin = self.steps['Verify the protected dispatch']['run']
        sha = '1' * 40
        environment = {'GITHUB_EVENT_NAME': 'workflow_dispatch', 'GITHUB_REPOSITORY': ORIGIN,
                       'GITHUB_REF': 'refs/heads/develop', 'GITHUB_REF_PROTECTED': 'true',
                       'DETECTOR_WORKFLOW_REF': f'{ORIGIN}/.github/workflows/{WORKFLOW}@refs/heads/develop',
                       'GITHUB_SHA': sha, 'DISPATCH_SHA': sha}
        self.assertEqual(subprocess.run(['bash', '-c', origin], env=environment).returncode, 0)
        for key, value in [('GITHUB_REF_PROTECTED', 'false'), ('GITHUB_EVENT_NAME', 'schedule'),
                           ('GITHUB_REPOSITORY', 'other/repository'), ('DISPATCH_SHA', '2' * 40)]:
            with self.subTest(key=key):
                self.assertNotEqual(subprocess.run(['bash', '-c', origin], env={**environment, key: value}).returncode, 0)
        check = self.steps['Check out the authorized commit']['with']
        self.assertEqual(check['ref'], '${{ inputs.sha }}')
        self.assertIs(check['persist-credentials'], False)

    def test_the_intent_only_names_the_run(self):
        text = (ROOT / '.github/workflows' / WORKFLOW).read_text()
        self.assertEqual(next(line for line in text.splitlines() if line.startswith('run-name:')), TITLE)
        intent = self.workflow['on']['workflow_dispatch']['inputs']['intent']
        self.assertEqual((intent['type'], intent['required'], intent['default']), ('string', False, ''))
        self.assertNotIn('intent', json.dumps(self.workflow['jobs']))
        self.assertEqual(text.count('inputs.intent'), 2)
        # the scheduled link passes stable_reads=auto; the reads are still authenticated by the collect step
        self.assertIn('ou auto', self.workflow['on']['workflow_dispatch']['inputs']['stable_reads']['description'])
        self.assertIn('--read-runs "$STABLE_READS"', self.steps['Authenticate the stable reports and SPDX']['run'])

    def test_github_read_token_is_confined_to_fetching_bounded_evidence(self):
        self.assertEqual(self.workflow['permissions'], {'contents': 'read'})
        self.assertEqual(self.job['permissions'], {'contents': 'read', 'actions': 'read'})
        token_steps = [step for step in self.job['steps'] if 'GITHUB_TOKEN' in step.get('env', {})]
        self.assertEqual([step['id'] for step in token_steps], ['stable'])
        self.assertIn('self_healing_detection_inputs.py collect', token_steps[0]['run'])
        for step in self.steps.values():
            if 'uses' in step:
                self.assertRegex(step['uses'], re.compile(r'^[^@\s]+@[0-9a-f]{40}$'))

    def test_scanner_download_requires_a_pinned_checksum_and_authenticated_stable_input(self):
        setup = self.steps['Prepare the pinned Trivy and its current database']
        self.assertEqual(setup['if'], "steps.stable.outputs.available == 'true'")
        self.assertLess(setup['run'].index('sha256sum -c'), setup['run'].index('tar -xzf'))
        self.assertIn('ghcr.io/aquasecurity/trivy-db:2', setup['run'])
        self.assertNotIn('GITHUB_TOKEN', self.steps['Scan the SPDX and capture the detection']['run'])

    def test_the_consumer_receives_an_exact_attempt_and_reports_availability(self):
        report = self.steps['Upload the detection receipt']
        self.assertEqual(report['with']['name'], PREFIX + '${{ github.run_id }}-a${{ github.run_attempt }}')
        self.assertEqual(report['with']['path'], '${{ runner.temp }}/self-healing-report/deteccao.json')
        self.assertIn("steps.checkout_verified.outcome == 'success'", report['if'])
        self.assertIn('failure()', self.steps['Record missing detection evidence']['if'])
        self.assertIn('self_healing_detection_inputs.py unavailable',
                      self.steps['Record missing detection evidence']['run'])
        policy = json.loads((ROOT / '.github/artifact-retention.json').read_bytes())
        rows = [row for row in policy['artifacts'] if row['workflow'] == WORKFLOW]
        self.assertEqual(rows, [{'workflow': WORKFLOW, 'name_prefix': prefix, 'retention_days': 90, 'basis': 'RD-09'}
                                for prefix in (PREFIX, MONITOR_PREFIX)])
        self.assertEqual(report['with']['retention-days'], rows[0]['retention_days'])

    def test_monitor_publishes_its_own_report_and_provenance_after_the_detector(self):
        scan = self.steps['Scan the SPDX and capture the detection']
        self.assertEqual(scan['id'], 'detect')
        self.assertIn('[ -f "$monitor/relatorio.json" ] && [ -f "$monitor/procedencia.json" ]', scan['run'])
        self.assertIn("echo 'monitor_report=true' >> \"$GITHUB_OUTPUT\"", scan['run'])
        upload = self.steps['Upload the Wolfi monitor evidence']
        self.assertEqual(upload['if'], "${{ !cancelled() && steps.detect.outputs.monitor_report == 'true' }}")
        self.assertEqual(upload['with']['name'], MONITOR_PREFIX + '${{ github.run_id }}-a${{ github.run_attempt }}')
        self.assertEqual(upload['with']['path'].splitlines(), [
            '${{ runner.temp }}/self-healing-monitor/relatorio.json',
            '${{ runner.temp }}/self-healing-monitor/procedencia.json',
        ])
        self.assertEqual(upload['with']['retention-days'], 90)
        self.assertEqual(upload['with']['if-no-files-found'], 'error')


if __name__ == '__main__':
    unittest.main()
