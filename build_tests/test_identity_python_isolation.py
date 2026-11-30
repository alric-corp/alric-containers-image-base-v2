"""Regression contracts for checkout-root imports in privileged workflow shell steps (#234)."""
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = ROOT / '.github/workflows'
MATRIX = ROOT / 'pipeline/identity/matriz-identidades-autonomia.json'

# Module, command and stdin invocations can implicitly import from the checkout root.
# An ordinary script invocation instead prepends its script directory (protected scripts
# in this repository deliberately import siblings). Limit the check to these launch forms.
COMMAND = re.compile(
    r'''(?:\bpython(?:3(?:\.\d+)?)?|/bin/python"|"(?:\$python_bin|\$python|\$GATE_PYTHON)")'''
    r'''\s+((?:-[BEIPs]+\s+)*)(-m|-c|-(?=\s|$))(?:\s+([^\s\\]+))?'''
)
SCOPED = {
    'ki08-s3-conformance.yml': 'hosted.s3_conformance',
    'ki10-ecr-conformance.yml': 'hosted.ecr_conformance.run_conformance',
    'ki11-ecr-model-conformance.yml': 'hosted.ecr_model_conformance.harness',
}


class PythonPathTests(unittest.TestCase):
    def test_privileged_inline_stdin_and_module_launches_keep_the_checkout_off_the_path(self):
        rows = json.loads(MATRIX.read_text())['workflows']
        for row in rows:
            path = WORKFLOWS / row['file']
            workflow = path.read_text()
            if not (row['id_token'] or re.search(r'^\s*[\w-]+: write\b', workflow, re.M)):
                continue
            for step in workflow.split('      - name: '):
                prior = []
                for line in step.splitlines():
                    if line.lstrip().startswith('#'):
                        continue
                    for flags, mode, module in COMMAND.findall(line):
                        where = f'{path.name}: {line.strip()}'
                        if mode == '-m' and module == SCOPED.get(path.name):
                            if path.name.startswith('ki08-'):
                                self.assertIn('PYTHONPATH="$base/modules"', '\n'.join(prior), where)
                                self.assertIn('-P', flags, where)
                            else:
                                self.assertIn('cd "$base/modules" || exit 1', prior, where)
                                self.assertIn('-E', flags, where)
                            continue
                        self.assertIn('I', flags, where)
                        if mode == '-m' and module in ('pip', 'venv', 'build'):
                            self.assertIn('export PYTHONSAFEPATH=1', prior, where)
                            self.assertTrue(any(p.startswith('unset PYTHONPATH') for p in prior), where)
                    prior.append(line.strip())

    def test_hosted_runners_import_only_the_hosted_package_from_the_checkout(self):
        with tempfile.TemporaryDirectory() as scratch:
            folder = Path(scratch)
            (folder / 'hosted').symlink_to(ROOT / 'hosted', target_is_directory=True)
            for filename, module in SCOPED.items():
                with self.subTest(workflow=filename):
                    text = (WORKFLOWS / filename).read_text()
                    self.assertEqual(text.count('mkdir "$base/modules"'), 1)
                    self.assertEqual(text.count('ln -s "$GITHUB_WORKSPACE/hosted" "$base/modules/hosted"'), 1)
                    self.assertNotIn('PYTHONPATH="$GITHUB_WORKSPACE"', text)
                    flags = ['-P', '-s'] if filename.startswith('ki08-') else ['-E', '-s']
                    # The probe imports no candidate code. It checks real module resolution
                    # and resource paths under the same flags as each hosted harness.
                    code = ('import importlib.util,json,pathlib,sys; '
                            'print(json.dumps([importlib.util.find_spec(sys.argv[1]).origin, '
                            '[str(pathlib.Path(p).resolve()) for p in sys.path]]))')
                    run = subprocess.run([sys.executable, *flags, '-c', code, module],
                                         cwd=folder, env={'PYTHONPATH': str(folder)}, capture_output=True,
                                         text=True, check=True)
                    origin, search = json.loads(run.stdout)
                    self.assertTrue(Path(origin).resolve().is_relative_to(ROOT / 'hosted'))
                    self.assertNotIn(str(ROOT), search)
