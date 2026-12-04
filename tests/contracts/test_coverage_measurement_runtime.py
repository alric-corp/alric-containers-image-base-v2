"""The runtime of medir on the hosted runner, in the capture and in the proof of the coverage class (#218/7402381068).

The first hosted capture (run 47273296481) ended in medir with exit 125: node_gate runs the official bin/node in the
pinned image RAW_RUNTIME with --pull=never, and a fresh runner has no copy of it, nor the arm64 emulation. Both
workflows now set up QEMU with the build's pinned action and a binfmt image fixed by digest, and pull RAW_RUNTIME by
its index digest for both platforms, proven by uname -m, before the step that runs medir. Never a tag, never a secret.
"""
from pathlib import Path
import re
import unittest

from tests.contracts.test_promote_dev_workflow import load

ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = ROOT / '.github' / 'workflows'
NODE_GATE = (ROOT / 'pipeline' / 'scripts' / 'node_gate.py').read_text(encoding='utf-8')
RAW_RUNTIME = re.search(r"^RAW_RUNTIME = '([^']+)'$", NODE_GATE, re.MULTILINE).group(1)
QEMU = 'docker/setup-qemu-action@1f40c72289eff860ee54a304f1438e3cff362e0a'
BINFMT = re.compile(r'docker\.io/tonistiigi/binfmt@sha256:[0-9a-f]{64}')
CASES = {'coverage-capture.yml': ('capture', 'Capture once and derive the proposal'),
         'coverage-capture-proof.yml': ('prove', 'Prove the consumer on the capture')}
QEMU_STEP, PULL_STEP = 'Set up QEMU for the arm64 measurement', 'Pull the measurement runtime by digest'


def steps_of(name):
    job, measuring = CASES[name]
    text = (WORKFLOWS / name).read_text(encoding='utf-8')
    return text, load(text)['jobs'][job]['steps'], measuring


def build_qemu():
    steps = load((WORKFLOWS / 'build-scan-publish-dev.yml').read_text(encoding='utf-8'))['jobs']
    found = [s['uses'] for job in steps.values() for s in job.get('steps', []) if 'setup-qemu-action' in s.get('uses', '')]
    assert len(set(found)) == 1, found
    return found[0]


class MeasurementRuntimeTests(unittest.TestCase):
    def test_the_runtime_of_medir_is_fixed_by_its_index_digest(self):
        self.assertRegex(RAW_RUNTIME, r'\Adocker\.io/library/python@sha256:[0-9a-f]{64}\Z')

    def test_qemu_comes_from_the_builds_pinned_action_with_a_binfmt_fixed_by_digest(self):
        self.assertEqual(build_qemu(), QEMU)
        for name in CASES:
            text, steps, measuring = steps_of(name)
            with self.subTest(workflow=name):
                qemu = [s for s in steps if s.get('name') == QEMU_STEP]
                self.assertEqual(len(qemu), 1)
                self.assertEqual(qemu[0]['uses'], QEMU)
                self.assertEqual(sorted(qemu[0]['with']), ['cache-image', 'image', 'platforms'])
                self.assertRegex(qemu[0]['with']['image'], BINFMT)
                self.assertEqual(qemu[0]['with']['platforms'], 'arm64')
                self.assertIs(qemu[0]['with']['cache-image'], False)  # the image comes from its digest, not a cache
                self.assertEqual(len(re.findall(r'setup-qemu-action@', text)), 1)

    def test_the_runtime_is_pulled_by_digest_for_both_platforms_and_proven_before_medir(self):
        for name in CASES:
            text, steps, measuring = steps_of(name)
            names = [s.get('name') for s in steps]
            with self.subTest(workflow=name):
                pull = steps[names.index(PULL_STEP)]
                self.assertEqual(pull['env'], {'RAW_RUNTIME': RAW_RUNTIME})
                run = pull['run']
                self.assertIn('set -euo pipefail', run)
                self.assertIn('for platform in linux/amd64 linux/arm64; do', run)
                self.assertIn('docker pull --platform "$platform" "$RAW_RUNTIME"', run)
                self.assertIn('docker run --rm --pull=never --platform "$platform" --network none '
                              '--entrypoint /usr/bin/uname "$RAW_RUNTIME" -m', run)
                self.assertNotIn('${{', run)
                self.assertLess(names.index(QEMU_STEP), names.index(PULL_STEP))
                self.assertLess(names.index(PULL_STEP), names.index(measuring))
                # every pull of the workflow is this one, by the digest: never a tag
                self.assertEqual(re.findall(r'docker pull [^\n]*', text), ['docker pull --platform "$platform" "$RAW_RUNTIME"'])
                code = '\n'.join(line for line in text.splitlines() if not line.lstrip().startswith('#'))
                self.assertNotRegex(code, r'(?i)secrets\.|binfmt:|python:[0-9]')


if __name__ == '__main__':
    unittest.main()
