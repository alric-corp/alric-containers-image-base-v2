"""Contract of coverage-capture-proof.yml (#218): the functioning proof of the consumer on an authenticated capture, on the protected develop, read-only,
with no secret and no identity, publishing proof.json only (also after a refusal)."""
from pathlib import Path
import re
import unittest

from tests.contracts.test_promote_dev_workflow import load

ROOT = Path(__file__).resolve().parents[2]
TEXT = (ROOT / '.github' / 'workflows' / 'coverage-capture-proof.yml').read_text(encoding='utf-8')
DOC = load(TEXT)
JOB = DOC['jobs']['prove']
STEPS = JOB['steps']
NAMES = [step['name'] for step in STEPS]
CHECKOUT = 'actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1'
SETUP_PYTHON = 'actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0'
UPLOAD = 'actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9'
QEMU = 'docker/setup-qemu-action@1f40c72289eff860ee54a304f1438e3cff362e0a'  # its contract: test_coverage_measurement_runtime


def step(name):
    found = [s for s in STEPS if s['name'] == name]
    assert len(found) == 1, name
    return found[0]


class CoverageCaptureProofWorkflowTests(unittest.TestCase):
    def test_only_a_manual_dispatch_with_the_identity_of_the_capture_on_the_protected_develop(self):
        self.assertEqual(list(DOC['on']), ['workflow_dispatch'])
        inputs = DOC['on']['workflow_dispatch']['inputs']
        self.assertEqual(sorted(inputs), ['capture_attempt', 'capture_digest', 'capture_run', 'unit', 'version'])
        for name in inputs:
            self.assertEqual((inputs[name]['required'], inputs[name]['type']), (True, 'string'))
        self.assertEqual(list(DOC['jobs']), ['prove'])
        self.assertEqual(JOB['if'], "${{ github.repository == 'alric-corp/alric-containers-image-base-v2' && "
                                    "github.ref == 'refs/heads/develop' && github.ref_protected }}")

    def test_read_only_no_identity_no_secret_no_environment_and_the_token_only_in_the_proof_step(self):
        self.assertEqual(DOC['permissions'], {'contents': 'read'})
        self.assertEqual(JOB['permissions'], {'contents': 'read', 'actions': 'read'})
        code = '\n'.join(line for line in TEXT.splitlines() if not line.lstrip().startswith('#'))
        self.assertNotRegex(code, r'(?i)id-token|secrets\.|environment:|role-to-assume|aws-|actions:\s*write|contents:\s*write|pull-requests|'
                                  r'GITHUB_TOKEN|pull_request|schedule|PAT\b')
        holders = [s['name'] for s in STEPS if 'GH_TOKEN' in str(s.get('env', ''))]
        self.assertEqual(holders, ['Prove the consumer on the capture'])
        self.assertEqual(step('Prove the consumer on the capture')['env']['GH_TOKEN'], '${{ github.token }}')

    def test_the_steps_in_order_and_the_pinned_actions(self):
        self.assertEqual(NAMES, ['Check out the protected develop', 'Set up Python', 'Check the tools of the proof',
                                 'Set up QEMU for the arm64 measurement', 'Pull the measurement runtime by digest',
                                 'Prove the consumer on the capture', 'Publish the proof'])
        self.assertEqual(step('Check out the protected develop')['with'], {'ref': '${{ github.sha }}', 'persist-credentials': False})
        self.assertEqual(sorted({s['uses'] for s in STEPS if 'uses' in s}), sorted([CHECKOUT, SETUP_PYTHON, QEMU, UPLOAD]))
        self.assertEqual(str(step('Set up Python')['with']['python-version']), '3.15')
        self.assertIn('for tool in gpg gpgv docker git; do', step('Check the tools of the proof')['run'])
        self.assertLessEqual(JOB['timeout-minutes'], 90)

    def test_the_inputs_reach_the_shell_only_as_variables_and_are_validated_first(self):
        proof = step('Prove the consumer on the capture')
        self.assertEqual({k: v for k, v in proof['env'].items() if k != 'GH_TOKEN'},
                         {'UNIT': '${{ inputs.unit }}', 'VERSION': '${{ inputs.version }}', 'CAPTURE_RUN': '${{ inputs.capture_run }}',
                          'CAPTURE_ATTEMPT': '${{ inputs.capture_attempt }}', 'CAPTURE_DIGEST': '${{ inputs.capture_digest }}',
                          'PROOF_PYTHON': '${{ steps.setup-python.outputs.python-path }}', 'REPO': '${{ github.repository }}'})
        run = proof['run']
        self.assertNotIn('${{', run)
        self.assertLess(run.index('^sha256:[0-9a-f]{64}$'), run.index('mechanical_update_prove.py'))
        self.assertIn('"$PROOF_PYTHON" -B "$GITHUB_WORKSPACE/pipeline/scripts/mechanical_update_prove.py"', run)
        self.assertIn('--trusted-dir "$GITHUB_WORKSPACE" --trusted-sha "$GITHUB_SHA"', run)
        self.assertIn('if [[ "$(git -C "$GITHUB_WORKSPACE" rev-parse --verify HEAD)" != "$GITHUB_SHA" ]]; then', run)
        self.assertLess(proof['timeout-minutes'], JOB['timeout-minutes'])

    def test_proof_json_alone_is_published_also_after_a_refusal_and_never_the_capture(self):
        publish = step('Publish the proof')
        self.assertEqual(publish['uses'], UPLOAD)
        self.assertEqual(publish['if'], '${{ always() }}')
        self.assertEqual(publish['with'], {'name': 'coverage-capture-proof-r${{ github.run_id }}-a${{ github.run_attempt }}',
                                           'path': '${{ runner.temp }}/coverage-proof/proof/proof.json', 'if-no-files-found': 'ignore', 'retention-days': 90})
        self.assertEqual(NAMES[-1], 'Publish the proof')
        self.assertEqual(len(re.findall(r'upload-artifact@', TEXT)), 1)


if __name__ == '__main__':
    unittest.main()
