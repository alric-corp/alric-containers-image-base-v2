"""Contract of coverage-capture.yml (#217/7376027022): the single capture of the D41/D46 coverage, on the protected
develop, read-only, with no token for the tools, published as one artifact only when the capture passed."""
from pathlib import Path
import re
import unittest

from tests.contracts.test_promote_dev_workflow import load

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / '.github' / 'workflows' / 'coverage-capture.yml'
TEXT = WORKFLOW.read_text(encoding='utf-8')
DOC = load(TEXT)
JOB = DOC['jobs']['capture']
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


class CoverageCaptureWorkflowTests(unittest.TestCase):
    def test_only_a_manual_dispatch_of_unit_and_version_on_the_protected_develop(self):
        self.assertEqual(list(DOC['on']), ['workflow_dispatch'])
        inputs = DOC['on']['workflow_dispatch']['inputs']
        self.assertEqual(sorted(inputs), ['unit', 'version'])
        for name in inputs:
            self.assertEqual((inputs[name]['required'], inputs[name]['type']), (True, 'string'))
        self.assertEqual(list(DOC['jobs']), ['capture'])
        self.assertEqual(JOB['if'], "${{ github.repository == 'alric-corp/alric-containers-image-base-v2' && "
                                    "github.ref == 'refs/heads/develop' && github.ref_protected }}")

    def test_read_only_with_no_identity_no_secret_and_no_environment(self):
        self.assertEqual(DOC['permissions'], {'contents': 'read'})
        self.assertEqual(JOB['permissions'], {'contents': 'read'})
        code = '\n'.join(line for line in TEXT.splitlines() if not line.lstrip().startswith('#'))
        self.assertNotRegex(code, r'(?i)id-token|secrets\.|environment:|role-to-assume|aws-|actions:\s*write|contents:\s*write|'
                                  r'GITHUB_TOKEN|GH_TOKEN|github\.token|pull_request|schedule')

    def test_the_steps_in_order_and_the_pinned_actions(self):
        self.assertEqual(NAMES, ['Check out the protected develop', 'Set up Python', 'Check the tools of the capture',
                                 'Set up QEMU for the arm64 measurement', 'Pull the measurement runtime by digest',
                                 'Capture once and derive the proposal', 'Publish the capture'])
        checkout = step('Check out the protected develop')
        self.assertEqual(checkout['uses'], CHECKOUT)
        self.assertEqual(checkout['with'], {'ref': '${{ github.sha }}', 'persist-credentials': False})
        setup = step('Set up Python')
        self.assertEqual((setup['uses'], setup['id'], str(setup['with']['python-version'])), (SETUP_PYTHON, 'setup-python', '3.15'))
        self.assertEqual(sorted({s['uses'] for s in STEPS if 'uses' in s}), sorted([CHECKOUT, SETUP_PYTHON, QEMU, UPLOAD]))
        self.assertLessEqual(JOB['timeout-minutes'], 90)
        self.assertLess(step('Capture once and derive the proposal')['timeout-minutes'], JOB['timeout-minutes'])

    def test_the_tools_are_checked_by_name_before_the_capture(self):
        run = step('Check the tools of the capture')['run']
        self.assertIn('for tool in gpg gpgv docker git; do', run)
        self.assertIn('exit 2', run)
        self.assertLess(NAMES.index('Check the tools of the capture'), NAMES.index('Capture once and derive the proposal'))

    def test_the_capture_gets_no_token_and_no_input_in_its_shell(self):
        capture = step('Capture once and derive the proposal')
        self.assertEqual(capture['env'], {'UNIT': '${{ inputs.unit }}', 'VERSION': '${{ inputs.version }}',
                                          'CAPTURE_PYTHON': '${{ steps.setup-python.outputs.python-path }}'})
        run = capture['run']
        self.assertNotIn('${{', run)  # the inputs reach the shell as variables, never as text of the script
        self.assertIn('set -euo pipefail', run)
        self.assertIn('if [[ ! "$UNIT" =~ ^nodejs(22|24)$ || ! "$VERSION" =~ ^(0|[1-9][0-9]*)\\.(0|[1-9][0-9]*)\\.(0|[1-9][0-9]*)$ ]]; then', run)
        self.assertIn('if [[ "$(git -C "$GITHUB_WORKSPACE" rev-parse --verify HEAD)" != "$GITHUB_SHA" ]]; then', run)
        self.assertIn('env -i PATH="$PATH" HOME="$base/home" LC_ALL=C.UTF-8 PYTHONDONTWRITEBYTECODE=1 \\', run)
        self.assertIn('"$CAPTURE_PYTHON" -I -B "$GITHUB_WORKSPACE/pipeline/scripts/coverage_capture.py" capturar \\', run)
        self.assertIn('--unit "$UNIT" --version "$VERSION" --out "$base/artifact" --work "$base/work"', run)

    def test_one_artifact_named_by_the_run_and_published_only_when_the_capture_passed(self):
        publish = step('Publish the capture')
        self.assertEqual(publish['uses'], UPLOAD)
        self.assertNotIn('if', publish)  # the default: only after every step before it passed
        self.assertEqual(publish['with'], {'name': 'coverage-capture-r${{ github.run_id }}-a${{ github.run_attempt }}',
                                           'path': '${{ runner.temp }}/coverage-capture/artifact',
                                           'if-no-files-found': 'error', 'retention-days': 90, 'compression-level': 0})
        self.assertEqual(NAMES[-1], 'Publish the capture')
        self.assertEqual(len(re.findall(r'upload-artifact@', TEXT)), 1)


if __name__ == '__main__':
    unittest.main()
