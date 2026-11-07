"""Delta test for pipeline/scripts/build_provenance.py (J2, DEC-35), outside the CI discovery.

The script builds the provenance predicate for the signing workflow; this checks the validation
(bad inputs refused) and that the predicate binds the digest, commit, runs and workflow, and
carries nothing beyond the given values.

Run from the repository root:
    <python> -m unittest discover -s build_tests -t build_tests -p 'test_build_provenance.py' -v
"""
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest

_SCRIPT = Path(__file__).resolve().parents[1] / 'pipeline' / 'scripts' / 'build_provenance.py'


def _load():
    spec = importlib.util.spec_from_file_location('build_provenance', _SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


bp = _load()

REPO = 'alric-corp/alric-containers-image-base-v2'
COMMIT = 'a' * 40
WORKFLOW = '.github/workflows/sign-dev.yml'
DIGEST = 'sha256:' + 'b' * 64


class BuildProvenanceTests(unittest.TestCase):
    def test_a_valid_predicate_binds_the_inputs(self):
        predicate = bp.build(REPO, COMMIT, '42346308351', '42350000001', WORKFLOW, DIGEST)
        self.assertEqual(predicate['subject_digest'], DIGEST)
        self.assertEqual(predicate['invocation']['configSource']['digest']['sha1'], COMMIT)
        self.assertEqual(predicate['invocation']['environment']['buildRun'], '42346308351')
        self.assertTrue(predicate['builder']['id'].endswith(f'{WORKFLOW}@42350000001'))
        # Nothing beyond the given values: serialize and confirm no stray path or token shape.
        text = json.dumps(predicate)
        self.assertNotIn('/Users/', text)
        self.assertNotIn('AWS_', text)

    def test_each_bad_argument_is_refused(self):
        cases = {
            'repo': ('bad repo', COMMIT, '1', '1', WORKFLOW, DIGEST),
            'commit': (REPO, 'short', '1', '1', WORKFLOW, DIGEST),
            'build_run': (REPO, COMMIT, '0', '1', WORKFLOW, DIGEST),
            'workflow': (REPO, COMMIT, '1', '1', 'notaworkflow', DIGEST),
            'digest': (REPO, COMMIT, '1', '1', WORKFLOW, 'sha256:xyz'),
        }
        for name, args in cases.items():
            with self.subTest(bad=name):
                with self.assertRaises(ValueError):
                    bp.build(*args)

    def test_main_writes_the_file_and_rejects_bad_input(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / 'prov.json'
            code = bp.main([REPO, COMMIT, '1', '2', WORKFLOW, DIGEST, str(out)])
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(out.read_text())['subject_digest'], DIGEST)
            bad = bp.main([REPO, 'short', '1', '2', WORKFLOW, DIGEST, str(out)])
            self.assertEqual(bad, 2)


if __name__ == '__main__':
    unittest.main()
