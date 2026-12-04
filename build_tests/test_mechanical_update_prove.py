"""The functioning proof of the consumer on an authenticated capture (#218): no PR, no decision; REPRODUCED with the preview as it is, or a HOLD with its code."""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'pipeline' / 'scripts'))
sys.path.insert(0, str(ROOT / 'build_tests'))
import mechanical_update_coverage as cov  # noqa: E402
import mechanical_update_prove as prove_mod  # noqa: E402
from test_mechanical_update_capture import ATTEMPT, REPO, RUN, TRUSTED, UNIT, VERSION, Path as _P, artifact, build_zip, good_files, run_facts, sha  # noqa: E402,F401
from test_mechanical_update_coverage import FRAMEWORKS, Fake, fake_candidate, proposal  # noqa: E402

PROPOSAL_FILES = {f'proposta/{p}': b for p, b in proposal().items()}


class Api:
    def __init__(self, data):
        self.data = data

    def workflow_run(self, run_id, attempt):
        return run_facts()

    def run_artifacts(self, run_id):
        return [artifact('sha256:' + sha(self.data))]


class ProveTests(unittest.TestCase):
    def go(self, *, override=None, data=None, digest=None, extra=()):
        data = data or build_zip({**good_files(), **{p: b for p, b in PROPOSAL_FILES.items()}, 'c3/MANIFEST': b'm3'})
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        (root / 'trusted' / 'pipeline').mkdir(parents=True)
        (root / 'trusted' / 'pipeline' / 'frameworks').mkdir()
        for name in (UNIT, f'{UNIT}-dev'):
            (root / 'trusted' / 'pipeline' / 'frameworks' / f'{name}.yaml').write_text('contents:\n  packages:\n    - image-base-nodejs-22\n')

        def fetch(argv, stdout, stderr, timeout, check, env):
            stdout.write(data)
            return subprocess.CompletedProcess(argv, 0, None, b'')
        out = root / 'proof.json'
        code = prove_mod.main(['--repository', REPO, '--unit', UNIT, '--version', VERSION, '--trusted-dir', str(root / 'trusted'), '--trusted-sha', TRUSTED,
                               '--capture-run', str(RUN), '--capture-attempt', str(ATTEMPT), '--capture-digest', digest or 'sha256:' + sha(data),
                               '--work-dir', str(root / 'w'), '--out', str(out)],
                              environ={'GH_TOKEN': 'T'}, api_factory=lambda repository, token: Api(data), fetch_runner=fetch,
                              tool_runner=Fake(root, override=override), make_candidate=getattr(self, 'make_candidate', fake_candidate))
        return code, json.loads(out.read_text())

    def test_the_capture_that_reproduces_the_producers_bytes_is_reproduced_and_never_an_approval(self):
        code, out = self.go()
        self.assertEqual((code, out['result'], out['approval']), (0, 'REPRODUCED', 'none'), out)
        self.assertEqual(out['chain'], {key: cov.STEP_PASS[key] for key in cov.STEPS_FACTS})
        self.assertTrue(out['gate_preview_passes'])
        self.assertEqual(out['files'], len(proposal()))

    def test_the_proof_names_the_capture_it_is_a_proof_of_and_two_captures_never_give_the_same_proof(self):
        code, one = self.go()
        data = build_zip({**good_files(), **{p: b for p, b in PROPOSAL_FILES.items()}, 'c3/MANIFEST': b'm3', 'c3/other': b'x'})
        _, other = self.go(data=data)
        self.assertEqual(one['capture'], {'run_id': RUN, 'attempt': ATTEMPT, 'digest': one['capture']['digest'], 'trusted_sha': TRUSTED})
        self.assertRegex(one['capture']['digest'], '^sha256:[0-9a-f]{64}$')
        self.assertEqual(one['proposal_sha256'], other['proposal_sha256'])  # the same proposal ...
        self.assertNotEqual(one['capture'], other['capture'])  # ... from two captures: the provenance is not erased
        self.assertNotEqual(json.dumps(one, sort_keys=True), json.dumps(other, sort_keys=True))

    def test_a_refusal_after_the_authentication_names_the_capture_too_and_two_captures_never_give_the_same_refusal(self):
        bad = {'d46_non_regression.py:verificar': lambda argv: subprocess.CompletedProcess(argv, 0, json.dumps(
            {'result': 'PASS', 'code': 'reproduced', 'differences': ['x'], 'regressions': []}).encode(), b'')}
        _, one = self.go(override=bad)
        data = build_zip({**good_files(), **{p: b for p, b in PROPOSAL_FILES.items()}, 'c3/MANIFEST': b'm3', 'c3/other': b'x'})
        _, other = self.go(override=bad, data=data)
        self.assertEqual((one['result'], one['reasons'][0]['code']), ('HOLD', 'D46_NOT_PASSED'))
        self.assertTrue(one['capture_authenticated'] and other['capture_authenticated'])
        self.assertNotEqual(one['capture'], other['capture'])
        self.assertNotEqual(json.dumps(one, sort_keys=True), json.dumps(other, sort_keys=True))
        # a refusal of the authentication names what was asked, and says it was not authenticated
        _, refused = self.go(digest='sha256:' + '0' * 64)
        self.assertEqual((refused['reasons'][0]['code'], refused['capture']['digest'], refused['capture_authenticated']), ('CAPTURE_DIGEST_MISMATCH', 'sha256:' + '0' * 64, False))

    def test_no_credential_reaches_a_tool_or_the_tree_of_the_candidate(self):
        seen = {}

        def candidate(trusted, git_dir, base_sha, produced, unit, version, target, env=None):
            seen['env'] = env
            return fake_candidate(trusted, git_dir, base_sha, produced, unit, version, target, env)
        import os
        from unittest import mock
        with mock.patch.dict(os.environ, {'GH_TOKEN': 'SYNTHETIC-MARKER', 'GITHUB_TOKEN': 'SYNTHETIC-MARKER'}):
            self.make_candidate = candidate
            code, out = self.go()
        self.assertEqual(code, 0, out)
        self.assertNotIn('GH_TOKEN', seen['env'])
        self.assertFalse(any('SYNTHETIC-MARKER' in str(value) for value in seen['env'].values()))

    def test_a_reject_preview_is_reported_as_it_is_and_the_bytes_are_still_compared(self):
        reject = lambda argv: subprocess.CompletedProcess(argv, 0, b'RESULT PROPOSED nodejs22=22.99.1 amd64=REJECT arm64=REJECT assessment=aaaaaaaaaaaa approval=none', b'')  # noqa: E731
        # the doubles write nothing in the gate folder for this override: delegate to the real double, then change only the line
        def avaliar(argv):
            done = Fake(Path(argv[argv.index('--out') + 1]).parent)(argv, None, True, 1, False, {})
            return subprocess.CompletedProcess(argv, 0, reject(argv).stdout, b'')
        code, out = self.go(override={'node_gate.py:avaliar': avaliar})
        self.assertEqual((code, out['result'], out['gate_preview_passes']), (0, 'REPRODUCED', False), out)
        self.assertIn('amd64=REJECT', out['gate_preview'])
        self.assertEqual(out['approval'], 'none')

    def test_every_refusal_is_a_hold_with_its_code_and_exit_2(self):
        for label, kwargs, code in (('another digest', {'digest': 'sha256:' + '0' * 64}, 'CAPTURE_DIGEST_MISMATCH'),
                                    ('not a zip', {'data': b'not a zip'}, 'CAPTURE_NOT_A_ZIP')):
            with self.subTest(case=label):
                exit_code, out = self.go(**kwargs)
                self.assertEqual((exit_code, out['result'], out['reasons'][0]['code']), (2, 'HOLD', code), out)
        bad = {'d46_non_regression.py:verificar': lambda argv: subprocess.CompletedProcess(argv, 0, json.dumps(
            {'result': 'PASS', 'code': 'reproduced', 'differences': ['x'], 'regressions': []}).encode(), b'')}
        exit_code, out = self.go(override=bad)
        self.assertEqual((exit_code, out['reasons'][0]['code']), (2, 'D46_NOT_PASSED'))
        exit_code, out = self.go(data=build_zip({**good_files(), **{p: b for p, b in PROPOSAL_FILES.items()}, 'proposta/pipeline/release/nodejs22/coverage/assessment.json': b'{}'}))
        self.assertEqual((exit_code, out['reasons'][0]['code']), (2, 'PROPOSAL_NOT_THE_PRODUCERS'))


if __name__ == '__main__':
    unittest.main()
