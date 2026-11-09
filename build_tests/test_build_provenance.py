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
BUILD_WORKFLOW = '.github/workflows/build-scan-publish-dev.yml'
BUILD_RUN = '42346308351'
SIGN_RUN = '42350000001'


class BuildProvenanceTests(unittest.TestCase):
    def test_a_valid_predicate_is_slsa_v02_and_binds_the_build(self):
        predicate = bp.build(REPO, COMMIT, BUILD_RUN, SIGN_RUN, BUILD_WORKFLOW)
        # SLSA v0.2 body: buildType/builder/invocation/metadata, and NO subject_digest.
        self.assertEqual(predicate['buildType'], bp.BUILD_TYPE)
        self.assertNotIn('subject_digest', predicate)
        self.assertEqual(predicate['invocation']['configSource']['digest']['sha1'], COMMIT)
        # builder.id identifies who BUILT the image: the build workflow at the build run.
        self.assertTrue(predicate['builder']['id'].endswith(f'{BUILD_WORKFLOW}@{BUILD_RUN}'))
        self.assertNotIn(SIGN_RUN, predicate['builder']['id'])
        # the signing run is recorded apart.
        self.assertEqual(predicate['invocation']['environment']['signRun'], SIGN_RUN)
        self.assertEqual(predicate['invocation']['environment']['buildRun'], BUILD_RUN)
        text = json.dumps(predicate)
        self.assertNotIn('/Users/', text)
        self.assertNotIn('AWS_', text)

    def test_each_bad_argument_is_refused(self):
        cases = {
            'repo': ('bad repo', COMMIT, '1', '1', BUILD_WORKFLOW),
            'commit': (REPO, 'short', '1', '1', BUILD_WORKFLOW),
            'build_run': (REPO, COMMIT, '0', '1', BUILD_WORKFLOW),
            'sign_run': (REPO, COMMIT, '1', 'x', BUILD_WORKFLOW),
            'build_workflow': (REPO, COMMIT, '1', '1', 'notaworkflow'),
        }
        for name, args in cases.items():
            with self.subTest(bad=name):
                with self.assertRaises(ValueError):
                    bp.build(*args)

    def test_main_writes_the_file_and_rejects_bad_input(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / 'prov.json'
            code = bp.main([REPO, COMMIT, BUILD_RUN, SIGN_RUN, BUILD_WORKFLOW, str(out)])
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(out.read_text())['buildType'], bp.BUILD_TYPE)
            bad = bp.main([REPO, 'short', '1', '2', BUILD_WORKFLOW, str(out)])
            self.assertEqual(bad, 2)


if __name__ == '__main__':
    unittest.main()
