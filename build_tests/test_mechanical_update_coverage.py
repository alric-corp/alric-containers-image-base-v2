"""The class coverage_evidence of the mechanical update (#218): the scope, the closed paths, the chain of nine steps and the bytes.

Only fixtures and an injected runner: no network, no candidate fabricated, no acceptance. Each tool's real argument parser also
checks the command line this module builds (a usage error is exit 2; the tools answer a missing input with a RESULT line instead)."""
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'pipeline' / 'scripts'))
import mechanical_update_coverage as cov  # noqa: E402
import mechanical_update_eligibility as elig  # noqa: E402
from mechanical_update_eligibility import Hold  # noqa: E402
from unittest import mock  # noqa: E402

UNIT, VERSION = 'nodejs22', '22.99.1'
PROOF = 'f' * 64
BASE = 'b' * 40
IDENT = cov.capture_identity(777, 2, 'sha256:' + 'a' * 64, BASE)  # the capture the dispatch names and the PR declares
BODY = f'Coverage evidence.\n\n{cov.binding_line(IDENT)}\n\nRefs #218.\n'
RELEASE = f'pipeline/release/{UNIT}/'
FRAMEWORKS = ROOT / 'pipeline' / 'frameworks'
READY = cov.CANDIDATE_READY


def sha(data):
    return hashlib.sha256(data).hexdigest()


COMPOSED = json.dumps({'schema': 'd41-closure-proposal', 'source_proof': {'sha256': PROOF}, 'units': {}}, sort_keys=True).encode()
CARRIED_RAW = b'{"approved":"closure"}\n'
CARRIED = sha(CARRIED_RAW)
ASSESSMENT = b'{"subjects": []}\n'
EVIDENCE = b'{"evidence": "non-regression"}\n'
RELEASE_BYTES = {'PINS': b'pins', 'SHASUMS256.txt': b'sums\n', 'SHASUMS256.txt.sig': b'sig\n'}
CUT_BYTES = {'MANIFEST.json': b'{"cut": 1}\n', 'cna/CVE-2026-1.json': b'{"cve": 1}\n'}


class Fake:
    """A runner that answers each tool the way the real one does and records what it was asked, in order."""

    def __init__(self, work, *, override=None):
        self.calls, self.override = [], override or {}
        self.work = Path(work)

    def __call__(self, argv, cwd, capture_output, timeout, check, env):
        tool = Path(argv[2]).name
        mode = argv[3] if len(argv) > 3 else ''
        key = f'{tool}:{mode}'
        self.calls.append(key)
        if key in self.override:
            return self.override[key](argv)
        out = lambda text, code=0: subprocess.CompletedProcess(argv, code, (text if isinstance(text, bytes) else text.encode()) + b'', b'')  # noqa: E731
        if key == 'release_evidence.py:montar':
            produced = Path(argv[5])
            (produced / f'v{VERSION}').mkdir(parents=True)
            for name, raw in RELEASE_BYTES.items():
                (produced / f'v{VERSION}' / name).write_bytes(raw)
            return out('RESULT PASS pins_sha256=x producao_sha256=y')
        if tool == 'release_evidence.py':
            return out(json.dumps({'result': 'PASS', 'code': 'reproduced'}))
        if key == 'node_gate.py:medir':
            return out('RESULT PASS measured amd64=aaaaaaaaaaaa arm64=bbbbbbbbbbbb inventory=3 empty=-')
        if key == 'd46_non_regression.py:recortar':
            cut = Path(argv[6])
            (cut / 'cna').mkdir(parents=True)
            (cut / 'MANIFEST.json').write_bytes(CUT_BYTES['MANIFEST.json'])
            (cut / 'cna' / 'CVE-2026-1.json').write_bytes(CUT_BYTES['cna/CVE-2026-1.json'])
            return out('RESULT PASS cut')
        if key == 'd46_non_regression.py:recalcular':
            return out(EVIDENCE)
        if key == 'd46_non_regression.py:verificar':
            return out(json.dumps({'result': 'PASS', 'code': 'reproduced', 'differences': [], 'regressions': []}))
        if tool in ('d41_closure.py', 'd41_source_proof.py') and mode == 'recortar':
            return out('RESULT PASS')
        if tool in ('d41_closure.py', 'd41_source_proof.py') and mode == 'verificar':
            return out('RESULT PASS reproduced')
        if key == 'd41_closure.py:decidir':
            return out(COMPOSED)
        if key == 'node_gate.py:avaliar':
            gate = Path(argv[argv.index('--out') + 1])
            (gate / 'd41-closure').mkdir(parents=True)
            (gate / 'assessment.proposto.json').write_bytes(ASSESSMENT)
            (gate / 'd41-closure' / f'{sha(COMPOSED)}.json').write_bytes(COMPOSED)
            (gate / 'd41-closure' / f'{CARRIED}.json').write_bytes(CARRIED_RAW)
            (gate / 'proposta-avaliacao.json').write_text(json.dumps({'approval': 'none', 'approved_assessment_sha256': 'a' * 64,
                                                                        'carried_closures': [CARRIED], 'closure': {'sha256': sha(COMPOSED)}}))
            return out('RESULT PROPOSED nodejs22=22.99.1 amd64=PASS arm64=PASS assessment=aaaaaaaaaaaa approval=none')
        raise AssertionError(key)


def proposal():
    """The files the producer publishes for the doubles of the tools: exactly what the chain must recompute, as the paths of the pull request."""
    base = f'pipeline/release/{UNIT}/'
    files = {base + 'coverage/assessment.json': ASSESSMENT, base + 'coverage/non-regression.json': EVIDENCE,
             base + f'coverage/d41-closure/{sha(COMPOSED)}.json': COMPOSED, base + f'coverage/d41-closure/{CARRIED}.json': CARRIED_RAW}
    files.update({base + f'coverage/d46-sources/{rel}': raw for rel, raw in CUT_BYTES.items()})
    files.update({base + f'v{VERSION}/{name}': raw for name, raw in RELEASE_BYTES.items()})
    return files


def make_capture(root, *, proposed=None):
    """A capture folder of the layout the producer publishes (the bytes of the tools are doubles): release/, d46/, c1/, c3/ and proposta/."""
    root = Path(root)
    (root / 'release' / 'files').mkdir(parents=True)
    for arch in cov.ARCHES:
        (root / 'release' / 'files' / f'tarball-{arch}').write_bytes(b'tar-' + arch.encode())
    for part in ('d46', 'c1', 'c3'):
        (root / part).mkdir()
        (root / part / 'coleta.json').write_text('{}')
    for path, raw in (proposal() if proposed is None else proposed).items():
        (root / 'proposta' / path).parent.mkdir(parents=True, exist_ok=True)
        (root / 'proposta' / path).write_bytes(raw)
    return root


def fake_candidate(trusted, git_dir, base_sha, produced, unit, version, target, env=None):
    target.mkdir(parents=True)
    return target


class Base(unittest.TestCase):
    def enabled(self):
        """The class is OFF in the code (act 7 is the Owner's): the tests of the decision turn it on for themselves only."""
        patcher = mock.patch.object(elig, 'COVERAGE_CLASS_ENABLED', True)
        patcher.start()
        self.addCleanup(patcher.stop)

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.addCleanup(self.tmp.cleanup)
        self.trusted, self.repo = self.root / 'trusted', self.root / 'repo'
        for folder in (self.trusted, self.repo):
            folder.mkdir(parents=True)
        self.n = 0

    def recalc(self, runner=None, **over):
        self.n += 1
        runner = runner or Fake(self.root)
        args = dict(unit=UNIT, version=VERSION, trusted_dir=self.trusted, repo_dir=self.repo, base_sha=BASE,
                    work_dir=self.root / f'work{self.n}', runner=runner, env={}, ready=READY, frameworks_dir=FRAMEWORKS,
                    capture_dir=make_capture(self.root / f'capture{self.n}'), make_candidate=fake_candidate)
        args.update(over)
        return cov.recalculate(**args), runner


class RouteAndPathTests(unittest.TestCase):
    def frameworks(self, root, unit, packages, dev=None):
        for name, pkgs in ((unit, packages), (f'{unit}-dev', packages if dev is None else dev)):
            (root / f'{name}.yaml').write_text('# x\npackages:\n' + ''.join(f'    - {p}\n' for p in pkgs))

    def test_the_official_route_is_the_only_subject_and_the_real_frameworks_agree(self):
        cov.official_route('nodejs22', ROOT / 'pipeline' / 'frameworks')
        for unit in ('nodejs24', 'nodejs26'):  # Wolfi nodejs-24 / nodejs-26: no subject
            with self.assertRaises(Hold) as caught:
                cov.official_route(unit, ROOT / 'pipeline' / 'frameworks')
            self.assertEqual(caught.exception.code, 'ROUTE_NOT_OFFICIAL', unit)

    def test_a_unit_that_mixes_the_routes_or_has_no_framework_is_refused(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            self.frameworks(root, 'nodejs22', ['image-base-nodejs-22', 'nodejs-22'])
            with self.assertRaises(Hold) as caught:
                cov.official_route('nodejs22', root)
            self.assertEqual(caught.exception.code, 'ROUTE_NOT_OFFICIAL')
            self.frameworks(root, 'nodejs22', ['image-base-nodejs-22'], dev=['nodejs-22'])  # the -dev framework counts too
            with self.assertRaises(Hold):
                cov.official_route('nodejs22', root)
            self.frameworks(root, 'nodejs22', ['busybox'])  # neither route: not the official package
            with self.assertRaises(Hold) as caught:
                cov.official_route('nodejs22', root)
            self.assertEqual(caught.exception.code, 'ROUTE_NOT_OFFICIAL')
            self.frameworks(root, 'nodejs22', ['image-base-nodejs-22'])
            (root / 'nodejs22-dev.yaml').unlink()
            with self.assertRaises(Hold) as caught:
                cov.official_route('nodejs22', root)
            self.assertEqual(caught.exception.code, 'FRAMEWORK_NOT_READABLE')
            for unit in ('python3-14', '', None, 'nodejs2', 'nodejs22/../x'):
                with self.assertRaises(Hold) as caught:
                    cov.official_route(unit, root)
                self.assertEqual(caught.exception.code, 'UNIT_NOT_NODE')

    def test_only_the_closed_set_of_paths_is_allowed(self):
        good = [RELEASE + 'coverage/assessment.json', RELEASE + 'coverage/non-regression.json', RELEASE + f'coverage/d41-closure/{PROOF}.json',
                RELEASE + 'coverage/d46-sources/MANIFEST', RELEASE + 'coverage/d46-sources/a/b.json', RELEASE + 'v22.99.1/PINS',
                RELEASE + 'v22.99.1/SHASUMS256.txt', RELEASE + 'v22.99.1/SHASUMS256.txt.sig']
        for path in good:
            self.assertTrue(cov.allowed_path(UNIT, '22.99.1', path), path)
        bad = [RELEASE + 'coverage/bundled-components.tsv', RELEASE + 'verify-release.sh', RELEASE + 'coverage/d41-closure/short.json',
               RELEASE + 'coverage/d41-closure/' + 'F' * 64 + '.json', RELEASE + 'v22.99/PINS', RELEASE + 'v22.99.1/other', RELEASE + 'coverage/../keys/x',
               RELEASE + 'coverage/d46-sources/../x', RELEASE + 'coverage/d46-sources/ x', 'pipeline/release/nodejs24/coverage/assessment.json',
               'pipeline/melange/image-base-nodejs-22.yaml', '.github/workflows/x.yml', ' ' + RELEASE + 'coverage/assessment.json']
        for path in bad:
            self.assertFalse(cov.allowed_path(UNIT, '22.99.1', path), path)
        self.assertFalse(cov.allowed_path(None, '22.99.1', good[0]))
        self.assertFalse(cov.allowed_path(UNIT, '22.99.1', None))
        self.assertFalse(cov.allowed_path(UNIT, None, good[0]))
        self.assertFalse(cov.allowed_path(UNIT, '22.99.x', good[0]))
        # P2-1 (Kiro): the files of ANOTHER version of the unit (even the approved one) are not of the class
        for other in ('v22.23.5', 'v22.99.0', 'v22.99.10', 'v23.99.1'):
            for name in ('PINS', 'SHASUMS256.txt', 'SHASUMS256.txt.sig'):
                self.assertFalse(cov.allowed_path(UNIT, '22.99.1', RELEASE + f'{other}/{name}'), other)
        self.assertTrue(cov.allowed_path(UNIT, '22.99.10', RELEASE + 'v22.99.10/PINS'))
        self.assertFalse(cov.allowed_path(UNIT, '22.99.1', RELEASE + 'v22.99.10/PINS'))  # the dot is a dot, the version is not a prefix


class ChainTests(Base):
    def test_the_nine_steps_run_in_order_with_the_tools_of_the_protected_checkout(self):
        (files, facts), fake = self.recalc()
        self.assertEqual(fake.calls, ['release_evidence.py:montar', 'release_evidence.py:verificar', 'node_gate.py:medir', 'd46_non_regression.py:recortar',
                                      'd46_non_regression.py:recalcular', 'd46_non_regression.py:verificar', 'd41_closure.py:recortar', 'd41_closure.py:verificar',
                                      'd41_source_proof.py:recortar', 'd41_source_proof.py:verificar', 'd41_closure.py:decidir', 'd41_closure.py:decidir',
                                      'node_gate.py:avaliar'])  # no capture and no acquisition: nothing here reads the network
        self.assertEqual(files, proposal())
        self.assertEqual((facts['source_proof_sha256'], facts['closure_sha256'], facts['carried_closures']), (PROOF, sha(COMPOSED), [CARRIED]))

    def test_the_tarballs_and_the_assembled_release_are_the_ones_of_this_jobs_capture_and_the_trust_is_the_protected_commit(self):
        seen = {}

        class Recording(Fake):
            def __call__(inner, argv, cwd, capture_output, timeout, check, env):
                seen.setdefault(f'{Path(argv[2]).name}:{argv[3]}', [str(a) for a in argv])
                return super().__call__(argv, cwd, capture_output, timeout, check, env)
        self.recalc(Recording(self.root))
        work, capture = self.root / 'work1', self.root / 'capture1' / 'release'
        for mode in ('montar', 'verificar'):
            line = seen[f'release_evidence.py:{mode}']
            for flag, value in (('--unit', UNIT), ('--trust-commit', BASE), ('--trust-git-dir', str(self.trusted / '.git'))):
                self.assertEqual(line[line.index(flag) + 1], value, (mode, flag))
        self.assertEqual(seen['release_evidence.py:verificar'][4:6], [str(capture), str(self.repo)])  # the PR tree is the data compared
        for key in ('node_gate.py:medir', 'node_gate.py:avaliar'):
            for arch in cov.ARCHES:
                self.assertIn(f'{arch}={capture / "files" / ("tarball-" + arch)}', seen[key], key)
        self.assertEqual(seen['node_gate.py:avaliar'][seen['node_gate.py:avaliar'].index('--produzido') + 1], str(work / 'produced'))
        self.assertNotIn(str(self.repo), seen['node_gate.py:medir'] + seen['node_gate.py:avaliar'])  # the PR's own files feed neither

    def test_the_measurement_and_the_gate_read_the_assembly_of_this_job_never_a_path_of_the_pr_tree(self):
        seen = {}

        class Recording(Fake):
            def __call__(inner, argv, cwd, capture_output, timeout, check, env):
                seen.setdefault(f'{Path(argv[2]).name}:{argv[3]}', [str(a) for a in argv])
                return super().__call__(argv, cwd, capture_output, timeout, check, env)
        self.recalc(Recording(self.root))
        work = self.root / 'work1'
        self.assertEqual(seen['node_gate.py:medir'][seen['node_gate.py:medir'].index('--pins') + 1], str(work / 'produced' / f'v{VERSION}' / 'PINS'))
        for key in ('node_gate.py:medir', 'node_gate.py:avaliar'):
            self.assertFalse([a for a in seen[key] if a.startswith(str(self.repo))], key)  # no argument is a path inside the PR tree

    def test_a_tarball_of_the_capture_that_is_a_link_or_missing_and_a_dirty_or_incomplete_capture_are_refused(self):
        for label, damage in (('link', lambda tar: (tar.unlink(), tar.symlink_to(self.root))), ('missing', lambda tar: tar.unlink())):
            with self.subTest(case=label):
                capture = make_capture(self.root / f'cap-{label}')
                damage(capture / 'release' / 'files' / 'tarball-amd64')
                fake = Fake(self.root)
                with self.assertRaises(Hold) as caught:
                    self.recalc(fake, capture_dir=capture)
                self.assertEqual(caught.exception.code, 'FILE_NOT_PLAIN')
                self.assertNotIn('release_evidence.py:verificar', fake.calls)  # the chain ends before it measures anything
        for part in ('release', 'd46', 'c1', 'c3', 'proposta'):  # a capture without one of the folders is not an unpacked capture
            with self.subTest(part=part):
                capture = make_capture(self.root / f'cap-no-{part}')
                shutil.rmtree(capture / part)
                fake = Fake(self.root)
                with self.assertRaises(Hold) as caught:
                    self.recalc(fake, capture_dir=capture)
                self.assertEqual((caught.exception.code, fake.calls), ('CAPTURE_NOT_UNPACKED', []))
        for name in ('produced', 'd46', 'candidate'):
            work = self.root / f'dirty-{name}'
            (work / name).mkdir(parents=True)
            with self.assertRaises(Hold) as caught:
                self.recalc(work_dir=work)
            self.assertEqual(caught.exception.code, 'WORKDIR_NOT_EMPTY', name)

    def refused(self, override, code, **over):
        with self.assertRaises(Hold) as caught:
            self.recalc(Fake(self.root, override=override), **over)
        self.assertEqual(caught.exception.code, code, caught.exception.detail)

    def test_each_step_that_does_not_pass_ends_the_chain_with_its_own_code(self):
        bad = lambda text, code=0: (lambda argv: subprocess.CompletedProcess(argv, code, text.encode(), b''))  # noqa: E731

        def gate_says(text):
            """The real gate writes its files for any preview (a REJECT too): the double does, and only its RESULT line changes."""
            def avaliar(argv):
                Fake(self.root)(argv, None, True, 1, False, {})
                return subprocess.CompletedProcess(argv, 0, text.encode(), b'')
            return avaliar
        cases = {
            'release not reproduced': ({'release_evidence.py:verificar': bad(json.dumps({'result': 'PASS', 'code': 'differs'}))}, 'VERIFICAR_RELEASE_NOT_PASSED'),
            'release unreadable': ({'release_evidence.py:verificar': bad('not json')}, 'VERIFICAR_RELEASE_NOT_PASSED'),
            'measurement failed': ({'node_gate.py:medir': bad('RESULT FAIL ValueError: x', 1)}, 'MEDIR_NOT_PASSED'),
            'measurement not a measurement': ({'node_gate.py:medir': bad('RESULT PASS something else')}, 'MEDIR_NOT_PASSED'),
            'd46 cut failed': ({'d46_non_regression.py:recortar': bad('RESULT FAIL x', 1)}, 'D46_NOT_PASSED'),
            'd46 evidence not written': ({'d46_non_regression.py:recalcular': bad('', 1)}, 'D46_NOT_PASSED'),
            'd46 regression': ({'d46_non_regression.py:verificar': bad(json.dumps({'result': 'PASS', 'code': 'reproduced', 'differences': [],
                                                                                      'regressions': ['CVE-2026-1']}))}, 'D46_NOT_PASSED'),
            'd46 differences': ({'d46_non_regression.py:verificar': bad(json.dumps({'result': 'PASS', 'code': 'reproduced', 'differences': ['x'],
                                                                                      'regressions': []}))}, 'D46_NOT_PASSED'),
            'd46 hold': ({'d46_non_regression.py:verificar': bad(json.dumps({'result': 'HOLD', 'code': 'cve_regression'}), 2)}, 'D46_NOT_PASSED'),
            'closure not reproduced': ({'d41_closure.py:verificar': bad('RESULT FAIL differs: x', 1)}, 'FECHAMENTO_C1_NOT_PASSED'),
            'closure reproduced is not enough without the word': ({'d41_closure.py:verificar': bad('RESULT PASS')}, 'FECHAMENTO_C1_NOT_PASSED'),
            'proof not reproduced': ({'d41_source_proof.py:verificar': bad('RESULT FAIL differs', 1)}, 'PROVA_C3_NOT_PASSED'),
            'composition fails': ({'d41_closure.py:decidir': bad('RESULT FAIL ClosureError: another cvelistV5 package', 1)}, 'DECIDIR_NOT_PASSED'),
            'composition empty': ({'d41_closure.py:decidir': bad('')}, 'DECIDIR_NOT_PASSED'),
            'gate rejects': ({'node_gate.py:avaliar': gate_says('RESULT PROPOSED nodejs22=22.99.1 amd64=REJECT arm64=PASS assessment=aaaaaaaaaaaa approval=none')}, 'GATE_PREVIEW_NOT_PASS'),
            'gate one arch indeterminate': ({'node_gate.py:avaliar': gate_says('RESULT PROPOSED nodejs22=22.99.1 amd64=PASS arm64=INDETERMINATE assessment=aaaaaaaaaaaa approval=none')},
                                            'GATE_PREVIEW_NOT_PASS'),
            'gate failed': ({'node_gate.py:avaliar': bad('RESULT FAIL ValueError: x', 1)}, 'AVALIAR_NOT_PASSED'),
        }
        for label, (override, code) in cases.items():
            with self.subTest(case=label):
                self.refused(override, code)

    def test_the_composition_is_run_twice_and_different_bytes_stop_the_chain(self):
        count = []

        def decide(argv):
            count.append(1)
            return subprocess.CompletedProcess(argv, 0, COMPOSED + (b' ' if len(count) == 2 else b''), b'')
        self.refused({'d41_closure.py:decidir': decide}, 'DECIDIR_NOT_DETERMINISTIC')

    def test_a_step_that_never_ran_or_hung_is_a_hold_and_the_later_steps_do_not_run(self):
        calls = []

        def hang(argv):
            raise subprocess.TimeoutExpired(argv, 1)

        def missing(argv):
            raise FileNotFoundError('docker')
        for override, code in (({'node_gate.py:medir': hang}, 'MEDIR_TIMEOUT'), ({'node_gate.py:medir': missing}, 'MEDIR_NOT_RUNNABLE')):
            with self.subTest(code=code):
                fake = Fake(self.root, override=override)
                with self.assertRaises(Hold) as caught:
                    self.recalc(fake)
                self.assertEqual(caught.exception.code, code)
                self.assertEqual(fake.calls[-1], 'node_gate.py:medir')
                calls.append(1)

    def test_the_inputs_must_have_the_contract_shape_and_the_workdir_must_be_new(self):
        for over in ({'version': '22.99'}, {'version': None}, {'base_sha': 'main'}, {'base_sha': 'B' * 40}):
            with self.subTest(over=list(over)):
                with self.assertRaises(Hold) as caught:
                    self.recalc(**over)
                self.assertEqual(caught.exception.code, 'RECALC_INPUT_INVALID')
        work = self.root / 'reused'
        (work / 'gate').mkdir(parents=True)
        with self.assertRaises(Hold) as caught:
            self.recalc(work_dir=work)
        self.assertEqual(caught.exception.code, 'WORKDIR_NOT_EMPTY')

    def test_an_assessment_proposal_that_does_not_say_approval_none_is_refused(self):
        def avaliar(argv):
            proc = Fake(self.root)(argv, None, True, 1, False, {})
            gate = Path(argv[argv.index('--out') + 1])
            document = json.loads((gate / 'proposta-avaliacao.json').read_text())
            document['approval'] = 'approved'
            (gate / 'proposta-avaliacao.json').write_text(json.dumps(document))
            return proc
        self.refused({'node_gate.py:avaliar': avaliar}, 'PROPOSAL_NOT_NONE_APPROVAL')

    def test_more_than_eight_closures_are_refused(self):
        def avaliar(argv):
            proc = Fake(self.root)(argv, None, True, 1, False, {})
            gate = Path(argv[argv.index('--out') + 1])
            for index in range(cov.MAX_CLOSURES):
                (gate / 'd41-closure' / f'{index:064x}.json').write_bytes(b'{}')
            return proc
        self.refused({'node_gate.py:avaliar': avaliar}, 'CLOSURES_OUT_OF_BOUNDS')


class RouteInTheChainTests(Base):
    def test_a_wolfi_unit_ends_the_chain_before_any_step(self):
        fake = Fake(self.root)
        with self.assertRaises(Hold) as caught:
            self.recalc(fake, unit='nodejs24')
        self.assertEqual((caught.exception.code, fake.calls), ('ROUTE_NOT_OFFICIAL', []))
        (_, facts), _ = self.recalc()
        self.assertEqual(facts['route'], 'official')


class CandidateToolsTests(Base):
    def test_a_tool_that_cannot_evaluate_a_candidate_makes_the_chain_refuse_before_any_step(self):
        # after #348 the three tools are ready; the refusal stays for any state in which one of them is not (fail closed, nothing fetched)
        self.assertEqual(cov.CANDIDATE_READY, frozenset({'d46_non_regression.py', 'd41_closure.py', 'd41_source_proof.py'}))
        fake = Fake(self.root)
        for ready in (frozenset(), frozenset({'d46_non_regression.py'}), frozenset({'d41_closure.py', 'd41_source_proof.py'}),
                      frozenset({'d46_non_regression.py', 'd41_closure.py'}), frozenset({'d46_non_regression.py', 'd41_source_proof.py'})):
            with self.subTest(ready=sorted(ready)):
                with self.assertRaises(Hold) as caught:
                    cov.recalculate(unit=UNIT, version=VERSION, trusted_dir=self.trusted, repo_dir=self.repo, base_sha=BASE,
                                    work_dir=self.root / 'w', runner=fake, env={}, ready=ready, frameworks_dir=FRAMEWORKS,
                                    capture_dir=make_capture(self.root / f'cap-ready-{abs(hash(tuple(sorted(ready))))}'), make_candidate=fake_candidate)
                self.assertEqual(caught.exception.code, 'TOOL_NOT_FOR_CANDIDATE')
        self.assertEqual(fake.calls, [])  # nothing ran, nothing was fetched

    def test_the_closure_and_the_source_proof_name_the_candidate_with_the_same_three_arguments(self):
        # contract of #348 (IR 7369676393 §4): capturar, recortar and verificar of c1 and c3, and decidir of c1, get --repo, --version, --medicao of step 2
        fake, lines = Fake(self.root), []

        def recording(argv, cwd, capture_output, timeout, check, env):
            lines.append([str(part) for part in argv])
            return fake(argv, cwd, capture_output, timeout, check, env)
        cov.recalculate(unit=UNIT, version=VERSION, trusted_dir=self.trusted, repo_dir=self.repo, base_sha=BASE, work_dir=self.root / 'w2', runner=recording,
                        env={}, frameworks_dir=FRAMEWORKS, capture_dir=make_capture(self.root / 'cap2'), make_candidate=fake_candidate)
        measurement = self.root / 'w2' / 'measure' / 'medicao.json'
        want = ['--repo', str(self.root / 'w2' / 'candidate'), '--version', VERSION, '--medicao', str(measurement)]  # the producer's own tree, never the PR's
        seen = set()
        for argv in lines:
            tool, mode = Path(argv[2]).name, argv[3]
            if tool in ('d41_closure.py', 'd41_source_proof.py'):
                self.assertEqual([a for a in argv if a in ('--repo', '--version', '--medicao')], ['--repo', '--version', '--medicao'], (tool, mode))
                at = argv.index('--repo')
                self.assertEqual(argv[at:at + 6], want, (tool, mode))
                seen.add((tool, mode))
        self.assertEqual(seen, {(t, m) for t in ('d41_closure.py', 'd41_source_proof.py') for m in ('recortar', 'verificar')} | {('d41_closure.py', 'decidir')})


class CompareTests(Base):
    def setUp(self):
        super().setUp()
        (files, self.facts), _ = self.recalc()
        self.recomputed = files
        self.approved = self.root / 'approved'
        self.approved.mkdir()
        (self.approved / f'{CARRIED}.json').write_bytes(CARRIED_RAW)

    def compare(self, pr=None, recomputed=None, facts=None, approved=None):
        return cov.compare(unit=UNIT, version=VERSION, pr_files=dict(self.recomputed if pr is None else pr), recomputed=self.recomputed if recomputed is None else recomputed,
                           facts=self.facts if facts is None else facts, approved_closures_dir=approved or self.approved, capture=IDENT)

    def refused(self, code, **kwargs):
        with self.assertRaises(Hold) as caught:
            self.compare(**kwargs)
        self.assertEqual(caught.exception.code, code, caught.exception.detail)

    def test_the_very_recomputed_bytes_are_eligible(self):
        self.assertEqual(self.compare(), sorted(self.recomputed))

    def test_every_deviation_of_the_pr_is_refused_with_its_own_code(self):
        names = sorted(self.recomputed)
        assessment, new_closure = RELEASE + 'coverage/assessment.json', RELEASE + f'coverage/d41-closure/{sha(COMPOSED)}.json'
        carried = RELEASE + f'coverage/d41-closure/{CARRIED}.json'
        edited = lambda path, data: {**self.recomputed, path: data}  # noqa: E731
        self.refused('BYTES_NOT_THE_RECOMPUTED', pr=edited(assessment, ASSESSMENT + b' '))
        self.refused('BYTES_NOT_THE_RECOMPUTED', pr=edited(new_closure, COMPOSED + b' '))
        self.refused('RECOMPUTED_FILE_ABSENT_FROM_THE_PR', pr={p: self.recomputed[p] for p in names if p != assessment})
        self.refused('PATH_NOT_OF_THE_CLASS', pr=edited(RELEASE + 'verify-release.sh', b'#!/bin/sh\n'))
        self.refused('PATH_NOT_OF_THE_CLASS', pr=edited('.github/workflows/x.yml', b'x'))
        self.refused('BYTES_NOT_THE_RECOMPUTED', pr=edited(carried, CARRIED_RAW + b' '))  # the carried one is also recomputed, from the approved bytes
        self.refused('CLOSURES_NOT_THE_PROPOSAL', pr=edited(RELEASE + f'coverage/d41-closure/{"1" * 64}.json', b'{}'))
        self.refused('RECOMPUTED_FILE_ABSENT_FROM_THE_PR', pr={p: self.recomputed[p] for p in names if p != new_closure})  # the NEW closure must be in the PR
        self.refused('CLOSURES_NOT_THE_PROPOSAL', pr={p: self.recomputed[p] for p in names if p != new_closure}, recomputed={p: self.recomputed[p] for p in names if p != new_closure})
        self.refused('CLOSURE_NAME_NOT_ITS_DIGEST', recomputed={**self.recomputed, RELEASE + f'coverage/d41-closure/{"2" * 64}.json': b'{}'},
                     pr={**self.recomputed, RELEASE + f'coverage/d41-closure/{"2" * 64}.json': b'{}'})

    def test_a_carried_closure_the_pr_does_not_bring_passes_only_when_the_protected_checkout_has_the_same_bytes(self):
        # P2-2 (Kiro): a carried closure is already approved in the base, so the PR does not touch it: it is recomputed but not in the PR
        carried = RELEASE + f'coverage/d41-closure/{CARRIED}.json'
        pr = {p: b for p, b in self.recomputed.items() if p != carried}
        self.assertEqual(self.compare(pr=pr), sorted(pr))
        empty = self.root / 'empty2'
        empty.mkdir()
        self.refused('RECOMPUTED_FILE_ABSENT_FROM_THE_PR', pr=pr, approved=empty)  # not in the protected checkout
        (empty / f'{CARRIED}.json').write_bytes(b'tampered')
        self.refused('RECOMPUTED_FILE_ABSENT_FROM_THE_PR', pr=pr, approved=empty)  # other bytes there
        # a file that is not a closure never gets this exemption
        assessment = RELEASE + 'coverage/assessment.json'
        self.refused('RECOMPUTED_FILE_ABSENT_FROM_THE_PR', pr={p: b for p, b in self.recomputed.items() if p != assessment})
        # a closure of the PR that the proposal does not name is still refused
        self.refused('CLOSURES_NOT_THE_PROPOSAL', pr={**pr, RELEASE + f'coverage/d41-closure/{"1" * 64}.json': b'{}'})

    def test_a_step_passes_only_with_its_own_literal(self):
        for step, literal in cov.STEP_PASS.items():
            for bad in ('FAIL', 'x', True, 1, 'not-run', literal + ' '):
                with self.subTest(step=step, bad=bad):
                    self.refused('CHAIN_NOT_PASSED', facts={**self.facts, step: bad})

    def test_a_carried_closure_must_be_the_approved_one_of_the_protected_checkout(self):
        empty = self.root / 'empty'
        empty.mkdir()
        self.refused('CARRIED_CLOSURE_NOT_APPROVED', approved=empty)
        (empty / f'{CARRIED}.json').write_bytes(b'tampered')
        self.refused('CARRIED_CLOSURE_NOT_APPROVED', approved=empty)
        (empty / f'{CARRIED}.json').unlink()
        (empty / 'real.json').write_bytes(CARRIED_RAW)
        (empty / f'{CARRIED}.json').symlink_to(empty / 'real.json')
        self.refused('CARRIED_CLOSURE_NOT_APPROVED', approved=empty)

    def test_the_composed_closure_must_name_the_recomputed_source_proof_and_the_facts_must_be_whole(self):
        self.refused('SOURCE_PROOF_NOT_THE_RECOMPUTED', facts={**self.facts, 'source_proof_sha256': '0' * 64})
        self.refused('FACTS_INVALID', facts={**self.facts, 'closure_sha256': None})
        self.refused('FACTS_INVALID', facts={**self.facts, 'carried_closures': 'x'})
        self.refused('FACTS_INVALID', facts={**self.facts, 'carried_closures': ['nothex']})

    def test_more_than_eight_closures_in_the_pr_are_refused(self):
        pr = dict(self.recomputed)
        for index in range(cov.MAX_CLOSURES):
            pr[RELEASE + f'coverage/d41-closure/{index:064x}.json'] = b'{}'
        self.refused('CLOSURES_OUT_OF_BOUNDS', pr=pr)


class DecisionTests(Base):
    """The pure decision of the class on its facts (what the collector reads and the decision checks)."""

    def setUp(self):
        super().setUp()
        (files, self.chain), _ = self.recalc()
        self.recomputed = files
        self.approved = self.root / 'approved'
        self.approved.mkdir()
        (self.approved / f'{CARRIED}.json').write_bytes(CARRIED_RAW)
        self.pr = dict(self.recomputed)  # the PR holds, byte for byte, the producer's derivation
        self.changed = [{'path': p, 'status': 'added' if 'd41-closure' in p or '/v22' in p else 'modified'} for p in self.pr]

    def facts(self, **over):
        args = dict(unit=UNIT, version=VERSION, old_version='22.23.5', changed=self.changed, pr_files=self.pr, recomputed=self.recomputed, facts=self.chain,
                    approved_closures_dir=self.approved, capture=IDENT)
        args.update(over)
        return cov.coverage_facts(**args)

    def refused(self, code, cf):
        with self.assertRaises(Hold) as caught:
            cov.check(UNIT, cf)
        self.assertEqual(caught.exception.code, code, caught.exception.detail)

    def test_the_head_ref_is_the_one_decided_for_the_class(self):
        self.assertEqual(cov.head_ref(UNIT, VERSION), 'mechanical/nodejs22-coverage-22.99.1')

    def test_the_recomputed_files_plus_the_validated_ones_are_eligible_and_the_facts_are_json(self):
        cf = self.facts()
        json.dumps(cf)
        self.assertEqual(cov.check(UNIT, cf), sorted(self.pr))

    def test_statuses_and_removals(self):
        removed = RELEASE + 'coverage/d46-sources/old/MANIFEST'
        ok = self.facts(changed=[*self.changed, {'path': removed, 'status': 'removed'}])
        self.assertIn(removed, cov.check(UNIT, ok))
        for path, status, code in ((RELEASE + 'coverage/assessment.json', 'removed', 'STATUS_NOT_ALLOWED'), (removed, 'renamed', 'STATUS_NOT_ALLOWED'),
                                   (removed, 'copied', 'STATUS_NOT_ALLOWED')):
            with self.subTest(path=path, status=status):
                changed = [c for c in self.changed if c['path'] != path] + [{'path': path, 'status': status}]
                pr = {p: b for p, b in self.pr.items() if p != path}
                self.refused(code, self.facts(changed=changed, pr_files=pr))

    def test_a_path_outside_the_class_the_limits_and_a_repeated_path_are_refused(self):
        self.refused('PATH_NOT_OF_THE_CLASS', self.facts(changed=[*self.changed, {'path': '.github/x.yml', 'status': 'added'}], pr_files={**self.pr, '.github/x.yml': b'x'}))
        self.refused('FILES_INVALID', self.facts(changed=[*self.changed, self.changed[0]]))
        self.refused('FILES_INVALID', self.facts(changed=[]))
        many = [{'path': RELEASE + f'coverage/d46-sources/f{index}', 'status': 'added'} for index in range(cov.MAX_FILES + 1)]
        self.refused('FILES_INVALID', self.facts(changed=many, pr_files={}))
        big = RELEASE + 'coverage/d46-sources/big'
        self.refused('FILES_TOO_LARGE', self.facts(changed=[*self.changed, {'path': big, 'status': 'added'}], pr_files={**self.pr, big: b'x' * (cov.MAX_FILE_BYTES + 1)}))
        cf = self.facts()
        cf['sizes'] = {path: cov.MAX_FILE_BYTES for path in cf['sizes']}
        self.refused('FILES_TOO_LARGE', cf)

    def test_the_facts_must_be_exactly_the_files_the_pr_holds(self):
        cf = self.facts()
        self.refused('FACTS_INVALID', {**cf, 'pr_sha256': {p: h for p, h in cf['pr_sha256'].items() if 'PINS' not in p}})
        self.refused('FACTS_INVALID', {**cf, 'extra': 1})
        self.refused('FACTS_INVALID', {**cf, 'unit': 'nodejs24'})
        self.refused('FACTS_INVALID', {**cf, 'version': 'x'})
        self.refused('FACTS_INVALID', {**cf, 'old_version': None})
        self.refused('FACTS_INVALID', None)

    def test_every_step_of_the_chain_must_have_passed(self):
        for step in cov.STEPS_FACTS:
            with self.subTest(step=step):
                cf = self.facts()
                cf['chain'] = {**cf['chain'], step: None}
                self.refused('CHAIN_NOT_PASSED', cf)
        self.refused('CHAIN_NOT_PASSED', {**self.facts(), 'chain': {}})
        cf = self.facts()
        self.refused('CHAIN_NOT_PASSED', {**cf, 'chain': {**cf['chain'], 'd46': 'not-run'}})  # only 'reproduced' passes

    def test_the_assessment_must_be_among_the_recomputed_files_and_the_closure_digest_must_match(self):
        assessment = RELEASE + 'coverage/assessment.json'
        recomputed = {p: b for p, b in self.recomputed.items() if p != assessment}
        self.refused('RECOMPUTED_FILE_ABSENT_FROM_THE_PR', self.facts(recomputed=recomputed))
        self.refused('SOURCE_PROOF_NOT_THE_RECOMPUTED', {**self.facts(), 'closure_source_proof_sha256': None})
        self.refused('SOURCE_PROOF_NOT_THE_RECOMPUTED', {**self.facts(), 'closure_source_proof_sha256': None, 'source_proof_sha256': None})  # None on both sides is no agreement


class EligibilityClassTests(DecisionTests):
    """The class through ``mechanical_update_eligibility.decide``: its own facts, the controls of the recipe update kept."""

    def setUp(self):
        super().setUp()
        self.enabled()
        sys.path.insert(0, str(ROOT / 'build_tests'))
        import test_mechanical_update_eligibility as base
        self.base = base
        self.coverage_facts = self.facts()
        self.paths = sorted(self.pr)

    def doc(self, **over):
        b = self.base
        facts = {'pr': {'number': 302, 'state': 'open', 'draft': False, 'merged': False, 'base_ref': 'develop', 'head_sha': b.HEAD, 'base_sha': b.BASE,
                        'develop_sha': b.BASE, 'head_repo_id': 7, 'base_repo_id': 7, 'head_ref': cov.head_ref(UNIT, VERSION), 'author_id': b.AUTHOR,
                        'changed_files': len(self.paths), 'commits': 1},
                 'commit_details': [{'sha': b.HEAD, 'author_id': b.AUTHOR, 'committer_id': b.AUTHOR, 'message': 'chore: coverage evidence\n', 'parents': 1,
                                     'files': self.paths}],
                 'checks': [{'name': b.CHECK, 'head_sha': b.HEAD, 'status': 'completed', 'conclusion': 'success', 'app_slug': b.APP}],
                 'proposal': {'unit': UNIT, 'old_version': '22.23.5', 'new_version': VERSION, 'change_class': cov.CLASS},
                 'coverage': self.coverage_facts}
        for key, value in over.items():
            facts[key] = value
        return self.base.decide(facts)

    def held(self, code, **over):
        out = self.doc(**over)
        self.assertEqual((out['decision'], out['reasons'][0]['code'] if out['reasons'] else None), ('HOLD', code), out)
        self.assertNotIn('files', out)

    def test_the_class_is_eligible_with_the_decision_shape_the_executor_validates(self):
        out = self.doc()
        self.assertEqual((out['decision'], out['reasons'], out['unit'], out['old_version'], out['new_version'], out['files']),
                         ('ELIGIBLE', [], UNIT, '22.23.5', VERSION, self.paths), out)
        self.assertEqual((out['pr'], out['head_sha'], out['base_sha']), (302, self.base.HEAD, self.base.BASE))
        for key in ('policy_sha256', 'facts_sha256', 'author_id', 'checks'):
            self.assertIn(key, out)

    def test_every_control_of_the_recipe_update_still_holds_for_the_class(self):
        b = self.base
        base_pr = {'number': 302, 'state': 'open', 'draft': False, 'merged': False, 'base_ref': 'develop', 'head_sha': b.HEAD, 'base_sha': b.BASE,
                   'develop_sha': b.BASE, 'head_repo_id': 7, 'base_repo_id': 7, 'head_ref': cov.head_ref(UNIT, VERSION), 'author_id': b.AUTHOR,
                   'changed_files': len(self.paths), 'commits': 1}
        self.held('HEAD_REF_NOT_THE_OPENER', pr={**base_pr, 'head_ref': f'mechanical/{UNIT}-{VERSION}'})  # the branch of the recipe update is not the class's
        self.held('HEAD_REF_NOT_THE_OPENER', pr={**base_pr, 'head_ref': 'feature/x'})
        self.held('AUTHOR_NOT_ALLOWED', pr={**base_pr, 'author_id': 1})
        self.held('PR_NOT_OPEN', pr={**base_pr, 'draft': True})
        self.held('BASE_NOT_CURRENT', pr={**base_pr, 'develop_sha': 'c' * 40})
        self.held('FILES_INCOMPLETE', pr={**base_pr, 'changed_files': len(self.paths) + 1})
        self.held('CI_FAILED', checks=[{'name': b.CHECK, 'head_sha': b.HEAD, 'status': 'completed', 'conclusion': 'failure', 'app_slug': b.APP}])
        self.held('CI_INCONCLUSIVE', checks=[])
        files = [*self.paths, '.github/workflows/x.yml']
        self.held('COMMIT_TOUCHES_OUTSIDE_THE_UPDATE', commit_details=[{'sha': b.HEAD, 'author_id': b.AUTHOR, 'committer_id': b.AUTHOR, 'message': 'x\n',
                                                                        'parents': 1, 'files': files}])
        self.held('COMMIT_HAS_CO_AUTHOR', commit_details=[{'sha': b.HEAD, 'author_id': b.AUTHOR, 'committer_id': b.AUTHOR,
                                                           'message': 'x\n\nCo-authored-by: y <y@z>\n', 'parents': 1, 'files': self.paths}])

    def test_the_proposal_and_the_facts_of_the_class_must_agree(self):
        good = {'unit': UNIT, 'old_version': '22.23.5', 'new_version': VERSION, 'change_class': cov.CLASS}
        self.held('CHANGE_CLASS_NOT_SUPPORTED', proposal={**good, 'change_class': 'version_update'})
        self.held('FACTS_INVALID', proposal={**good, 'extra': 1})
        self.held('UNIT_MISMATCH', proposal={**good, 'unit': 'python3-14'})
        self.held('FACTS_INVALID', proposal={**good, 'unit': 'nodejs24'})  # the facts are of nodejs22
        self.held('FACTS_INVALID', proposal={**good, 'new_version': '22.99.2'})
        self.held('VERSION_NOT_NEWER', proposal={**good, 'old_version': '22.99.1'},
                  coverage={**self.coverage_facts, 'old_version': '22.99.1'})
        self.held('VERSION_NOT_NEWER', proposal={**good, 'old_version': '23.0.0'}, coverage={**self.coverage_facts, 'old_version': '23.0.0'})

    def test_a_hold_of_the_class_check_reaches_the_decision_with_its_code(self):
        cf = self.facts()
        cf['chain'] = {**cf['chain'], 'd46': None}
        self.held('CHAIN_NOT_PASSED', coverage=cf)
        cf = self.facts()
        cf['pr_sha256'] = {**cf['pr_sha256'], RELEASE + 'coverage/assessment.json': '0' * 64}
        self.held('BYTES_NOT_THE_RECOMPUTED', coverage=cf)

    def test_the_two_sets_of_facts_do_not_mix(self):
        facts = {'pr': {}, 'commit_details': [], 'checks': [], 'proposal': {}, 'coverage': {}, 'files': []}
        out = self.base.decide(facts)
        self.assertEqual((out['decision'], out['reasons'][0]['code']), ('HOLD', 'FACTS_INVALID'))
        update = self.base.update()
        incomplete = {k: v for k, v in self.base.update().items() if k != 'contract_optional'}
        out = self.base.decide(incomplete)
        self.assertEqual((out['decision'], out['reasons'][0]['code']), ('HOLD', 'FACTS_INVALID'))  # the recipe update keeps its exact set
        self.assertEqual(self.base.decide(update)['decision'], 'ELIGIBLE')  # the recipe update is unchanged


class VerifyCollectorTests(Base):
    """The collector of the verify job for the class: the PR's files from the git objects of the head, the recomputed ones from the real chain (with the
    doubles of the tools), to the real decision. The path of the recipe update is untouched (its own suite)."""

    def setUp(self):
        super().setUp()
        self.enabled()
        sys.path.insert(0, str(ROOT / 'build_tests'))
        import test_mechanical_update_verify as tv
        self.tv = tv
        for old in ('v22.23.2', 'v22.23.5', 'v22.9.9'):  # the highest by number (not by text, not the first): the old version of the class
            (self.trusted / 'pipeline' / 'release' / UNIT / old).mkdir(parents=True)
        approved = self.trusted / 'pipeline' / 'release' / UNIT / 'coverage' / 'd41-closure'
        approved.mkdir(parents=True)
        (approved / f'{CARRIED}.json').write_bytes(CARRIED_RAW)
        self.n = 0
        (files, _), _ = self.recalc()
        self.recomputed = files
        self.extra = {}  # the PR holds exactly what the producer's capture derives: nothing else
        self.repo = tv.FakeRepo(UNIT)
        self.repo.base = {'README.md': b'readme\n'}
        self.repo.head = {**self.repo.base, **self.recomputed, **self.extra}
        self.repo.pr['head_ref'] = cov.head_ref(UNIT, VERSION)
        self.repo.pr['body'] = BODY

    def loader(self, *, unit, version, trusted_sha, work_dir, bound=None):
        """The double of the authenticated capture: the folder the producer's layout has, asked with the protected base the PR names."""
        self.loaded = {'unit': unit, 'version': version, 'trusted_sha': trusted_sha, 'bound': bound}
        return make_capture(self.root / f'loaded{self.n}'), IDENT

    def chain(self, **override):
        calls = []

        def recalculation(**kwargs):
            calls.append(kwargs)
            return cov.recalculate(runner=Fake(self.root, override=override), env={}, ready=READY, frameworks_dir=FRAMEWORKS, make_candidate=fake_candidate,
                                   **kwargs)
        recalculation.calls = calls
        return recalculation

    def verify(self, recalculation=None, repo=None, expected=None, capture_loader=None, **over):
        tv = self.tv
        repo = repo or self.repo
        head_reader, file_reader = tv.readers(repo)
        self.n += 1
        recalculation = recalculation or self.chain()
        loader = self.loader if capture_loader is None else capture_loader
        return tv.verify.verify(tv.FakeReadApi(repo), 301, tv.POLICY, self.trusted, self.repo_dir(), expected or tv.HEAD, tv.stub_generator(repo),
                                head_reader, file_reader, recalculation, self.root / f'w{self.n}', loader), recalculation

    def repo_dir(self):
        return '/candidate'

    def test_the_pr_that_holds_exactly_the_recomputed_bytes_is_eligible_and_nothing_ran_from_the_candidate(self):
        out, recalculation = self.verify()
        self.assertEqual((out['decision'], out['reasons'] if out['decision'] != 'ELIGIBLE' else []), ('ELIGIBLE', []), out)
        self.assertEqual((out['unit'], out['old_version'], out['new_version']), (UNIT, '22.23.5', VERSION))
        self.assertEqual(out['files'], sorted(self.repo.head.keys() - {'README.md'}))
        kwargs = recalculation.calls[0]
        self.assertEqual((kwargs['unit'], kwargs['version'], kwargs['base_sha'], str(kwargs['repo_dir'])), (UNIT, VERSION, self.tv.BASE, '/candidate'))
        self.assertEqual(str(kwargs['trusted_dir']), str(self.trusted))  # code and keys: the protected checkout

    def test_every_difference_between_the_pr_and_the_recomputed_is_a_hold(self):
        tv = self.tv
        assessment = RELEASE + 'coverage/assessment.json'

        def with_head(**changes):
            repo = tv.FakeRepo(UNIT)
            repo.base = {'README.md': b'readme\n'}
            repo.pr['head_ref'] = cov.head_ref(UNIT, VERSION)
            repo.pr['body'] = BODY
            repo.head = {**self.repo.head}
            for path, data in changes.items():
                key = {'assessment': assessment}.get(path, path)
                if data is None:
                    repo.head.pop(key)
                else:
                    repo.head[key] = data
            return repo
        cases = (('BYTES_NOT_THE_RECOMPUTED', with_head(assessment=b'{"subjects": [1]}\n')),
                 ('RECOMPUTED_FILE_ABSENT_FROM_THE_PR', with_head(assessment=None)),
                 ('PATH_NOT_OF_THE_CLASS', with_head(**{RELEASE + 'verify-release.sh': b'#!/bin/sh\n'})),
                 ('PATH_NOT_OF_THE_CLASS', with_head(**{'.github/workflows/x.yml': b'x\n'})))
        for code, repo in cases:
            with self.subTest(code=code):
                out, _ = self.verify(repo=repo)
                self.assertEqual((out['decision'], out['reasons'][0]['code']), ('HOLD', code), out)

    def test_the_files_of_another_version_are_not_of_the_class_even_when_the_pr_only_edits_them(self):
        # P2-1 (Kiro): v22.23.5 is the approved release; a PR that also changes its PINS must not pass on the recomputation of v22.99.1
        tv = self.tv
        approved_pins = RELEASE + 'v22.23.5/PINS'
        repo = tv.FakeRepo(UNIT)
        repo.base = {'README.md': b'readme\n', approved_pins: b'approved pins\n'}
        repo.pr['head_ref'] = cov.head_ref(UNIT, VERSION)
        repo.pr['body'] = BODY
        repo.head = {**self.repo.head, approved_pins: b'tampered pins\n'}
        out, _ = self.verify(repo=repo)
        self.assertEqual((out['decision'], out['reasons'][0]['code']), ('HOLD', 'PATH_NOT_OF_THE_CLASS'), out)

    def test_a_carried_closure_already_in_the_base_does_not_make_the_class_hold_forever(self):
        # P2-2 (Kiro): from the second release on, the inherited closure is in the base and in the head: the PR does not touch it
        tv = self.tv
        carried = RELEASE + f'coverage/d41-closure/{CARRIED}.json'
        repo = tv.FakeRepo(UNIT)
        repo.base = {'README.md': b'readme\n', carried: CARRIED_RAW}
        repo.pr['head_ref'] = cov.head_ref(UNIT, VERSION)
        repo.pr['body'] = BODY
        repo.head = {**self.repo.head}
        out, _ = self.verify(repo=repo)
        self.assertEqual((out['decision'], out['reasons'] if out['decision'] != 'ELIGIBLE' else []), ('ELIGIBLE', []), out)
        self.assertNotIn(carried, out['files'])
        # the protected checkout (not the PR's base list) is what approves it: other bytes there and the carried closure is no longer approved
        (self.trusted / 'pipeline' / 'release' / UNIT / 'coverage' / 'd41-closure' / f'{CARRIED}.json').write_bytes(b'other')
        out, _ = self.verify(repo=repo)
        self.assertEqual(out['decision'], 'HOLD', out)

    def test_the_class_is_off_in_the_code_until_the_act_7_of_the_owner(self):
        # P2-3 (Kiro): without the patch of this suite the very same eligible PR ends in HOLD CLASS_NOT_ENABLED
        with mock.patch.object(elig, 'COVERAGE_CLASS_ENABLED', False):
            out, _ = self.verify()
        self.assertEqual((out['decision'], out['reasons'][0]['code']), ('HOLD', 'CLASS_NOT_ENABLED'), out)
        self.assertNotIn('files', out)
        # the class is checked before anything is downloaded or run: neither the capture nor the chain was touched
        recalculation, asked = self.chain(), []
        with mock.patch.object(elig, 'COVERAGE_CLASS_ENABLED', False):
            out, _ = self.verify(recalculation=recalculation, capture_loader=lambda **kw: asked.append(kw))
        self.assertEqual((out['reasons'][0]['code'], recalculation.calls, asked), ('CLASS_NOT_ENABLED', [], []))

    def test_the_capture_is_authenticated_against_the_protected_base_and_every_refusal_ends_before_the_chain(self):
        out, recalculation = self.verify()
        self.assertEqual(self.loaded, {'unit': UNIT, 'version': VERSION, 'trusted_sha': self.tv.BASE, 'bound': IDENT})  # the commit the PR was decided against
        self.assertEqual(str(recalculation.calls[0]['capture_dir']), str(self.root / f'loaded{self.n}'))

        def refusing(code):
            def load(**kwargs):
                raise Hold(code, 'refused')
            return load
        for code in ('CAPTURE_RUN_NOT_THE_EXPECTED', 'CAPTURE_DIGEST_MISMATCH', 'CAPTURE_ARTIFACT_NOT_UNIQUE', 'CAPTURE_MANIFEST_NOT_THE_EXPECTED', 'CAPTURE_FILE_DIGEST'):
            with self.subTest(code=code):
                recalculation = self.chain()
                out, _ = self.verify(recalculation=recalculation, capture_loader=refusing(code))
                self.assertEqual((out['decision'], out['reasons'][0]['code'], recalculation.calls), ('HOLD', code, []))
                self.assertNotIn('files', out)
        recalculation = self.chain()  # a dispatch that did not name the capture: no loader at all
        with self.assertRaises(Hold) as caught:
            self.tv.verify.collect_coverage(self.tv.FakeReadApi(self.repo), 301, elig.load_policy(self.tv.POLICY), self.trusted, '/candidate', UNIT, VERSION,
                                            {'head_sha': self.tv.HEAD, 'base_sha': self.tv.BASE}, self.root / 'wn', recalculation)
        self.assertEqual((caught.exception.code, recalculation.calls), ('CAPTURE_INPUT_MISSING', []))

    def test_a_capture_that_derives_other_bytes_than_the_pr_holds_is_a_hold_and_the_same_capture_gives_the_same_bytes(self):
        out, recalculation = self.verify()
        self.assertEqual(out['decision'], 'ELIGIBLE')
        one, two = self.recalc(repo_dir=self.root / 'prtree')[0][0], self.recalc(repo_dir=self.root / 'prtree')[0][0]
        self.assertEqual(one, two)  # the same capture, the same bytes
        first = proposal()
        victim = next(path for path in first if '/d46-sources/' in path)
        for label, damaged in (('a byte of the producer proposal', {**first, victim: first[victim] + b' '}),
                               ('a file the chain does not derive', {**first, RELEASE + 'coverage/d46-sources/extra.json': b'{}'}),
                               ('a file the producer left out', {k: v for k, v in first.items() if k != victim})):
            with self.subTest(case=label):
                with self.assertRaises(Hold) as caught:
                    self.recalc(repo_dir=self.root / 'prtree', capture_dir=make_capture(self.root / f'damaged-{abs(hash(label))}', proposed=damaged))
                self.assertEqual(caught.exception.code, 'PROPOSAL_NOT_THE_PRODUCERS')

    def main_of_the_job(self, loader, *, expected=None):
        """The command line of the verify job with the capture inputs of the dispatch: the decision files it leaves for the merge job."""
        import io
        from contextlib import redirect_stdout
        tv = self.tv
        head_reader, file_reader = tv.readers(self.repo)
        seen = {}

        def factory(api, repository, token, run_id, attempt, digest):
            seen.update(run_id=run_id, attempt=attempt, digest=digest)
            return loader
        (self.root / 'policy.json').write_bytes(tv.POLICY)
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            code = tv.verify.main(['--repository', 'owner/repo', '--pr', '301', '--trusted-dir', str(self.trusted), '--candidate-dir', '/candidate',
                                   '--policy', str(self.root / 'policy.json'), '--out-dir', str(self.root / 'decision'), '--run-id', '4242', '--run-attempt', '1',
                                   '--workflow-ref', tv.WORKFLOW_REF, '--trusted-sha', tv.BASE, '--expected-head-sha', expected or tv.HEAD,
                                   '--capture-run', '777', '--capture-attempt', '2', '--capture-digest', 'sha256:' + 'a' * 64,
                                   '--work-dir', str(self.root / 'mainwork')],
                                  environ={'GH_TOKEN': 'read-token'}, api_factory=lambda repository, token: tv.FakeReadApi(self.repo), generator=tv.stub_generator(self.repo),
                                  head_reader=head_reader, file_reader=file_reader, recalculation=self.chain(), loader_factory=factory)
        return code, json.loads(buffer.getvalue()), seen

    def test_the_job_passes_the_capture_the_dispatch_named_and_a_refusal_leaves_a_hold_the_merge_job_cannot_use(self):
        code, printed, seen = self.main_of_the_job(self.loader)
        self.assertEqual((code, printed['decision'], seen), (0, 'ELIGIBLE', {'run_id': '777', 'attempt': '2', 'digest': 'sha256:' + 'a' * 64}), printed)
        for expected, label in (('d' * 40, 'a head that is not the expected one'),):
            code, printed, _ = self.main_of_the_job(self.loader, expected=expected)
            self.assertEqual((code, printed['decision']), (2, 'HOLD'), label)
            self.assertNotIn('run', printed)  # a HOLD carries no run and no trust binding: the merge job refuses it
        def refusing(**kwargs):
            raise Hold('CAPTURE_DIGEST_MISMATCH', 'x')
        code, printed, _ = self.main_of_the_job(refusing)
        self.assertEqual((code, printed['decision'], printed['reasons'][0]['code']), (2, 'HOLD', 'CAPTURE_DIGEST_MISMATCH'))
        self.assertNotIn('run', printed)

    def test_the_capture_inputs_are_validated_before_anything_is_downloaded(self):
        import mechanical_update_verify as v
        for run_id, attempt, digest in (('', '1', 'sha256:x'), ('12', '', 'sha256:x'), ('12', '1', ''), ('1x', '1', 'sha256:x'), ('-1', '1', 'sha256:x'), ('\u00b2', '1', 'sha256:x')):
            with self.subTest(inputs=(run_id, attempt, digest)):
                load = v.capture_loader_for(None, 'owner/repo', 'T', run_id, attempt, digest)
                with self.assertRaises(Hold) as caught:
                    load(unit=UNIT, version=VERSION, trusted_sha=BASE, work_dir=self.root / 'x')
                self.assertEqual(caught.exception.code, 'CAPTURE_INPUT_MISSING')

    def test_the_pr_must_name_the_capture_the_dispatch_named_and_nothing_runs_otherwise(self):
        # P2-2: a PR whose body names another capture (run, attempt, digest or protected commit), or none, is never recalculated, even when the capture the
        # dispatch named authenticates perfectly
        other_digest = cov.capture_identity(777, 2, 'sha256:' + 'c' * 64, BASE)
        for label, body, code in (('no capture named', 'Refs #218.\n', 'CAPTURE_BINDING_MISSING'),
                                  ('another digest', f'x\n{cov.binding_line(other_digest)}\n', 'CAPTURE_NOT_THE_PRS'),
                                  ('another attempt', f'x\n{cov.binding_line(cov.capture_identity(777, 3, IDENT["digest"], BASE))}\n', 'CAPTURE_NOT_THE_PRS'),
                                  ('another run', f'x\n{cov.binding_line(cov.capture_identity(778, 2, IDENT["digest"], BASE))}\n', 'CAPTURE_NOT_THE_PRS'),
                                  ('another protected commit', f'x\n{cov.binding_line(cov.capture_identity(777, 2, IDENT["digest"], "d" * 40))}\n', 'CAPTURE_NOT_THE_PRS')):
            with self.subTest(case=label):
                self.repo.pr['body'] = body
                recalculation = self.chain()
                out, _ = self.verify(recalculation=recalculation)
                self.assertEqual((out['decision'], out['reasons'][0]['code'], recalculation.calls), ('HOLD', code, []))
        self.repo.pr['body'] = BODY

    def test_the_real_loader_refuses_a_capture_the_pr_does_not_declare_before_any_download(self):
        import mechanical_update_verify as v

        class Boom:
            def __getattr__(self, name):
                raise AssertionError('the API was asked: ' + name)
        load = v.capture_loader_for(Boom(), 'owner/repo', 'T', '777', '2', 'sha256:' + 'a' * 64)
        other = cov.capture_identity(777, 2, 'sha256:' + 'c' * 64, BASE)
        for bound in (other, None):
            with self.assertRaises(Hold) as caught:
                load(unit=UNIT, version=VERSION, trusted_sha=BASE, work_dir=self.root / 'x', bound=bound)
            self.assertEqual(caught.exception.code, 'CAPTURE_NOT_THE_PRS')

    def test_the_second_read_of_the_pr_must_still_name_the_capture_that_was_authenticated(self):
        # P2-2 (a): only the ``Capture:`` line changes between the two reads; head, base, files and checks stay: that is still a PR that moved
        other = cov.capture_identity(777, 3, IDENT['digest'], BASE)
        for label, body in (('another capture', f'x\n{cov.binding_line(other)}\n'), ('no capture', 'Refs #218.\n')):
            with self.subTest(case=label):
                self.repo.moves = {'body': body}
                out, _ = self.verify()
                self.assertEqual((out['decision'], out['reasons'][0]['code']), ('HOLD', 'MOVED_DURING_VERIFICATION' if label == 'another capture' else 'CAPTURE_BINDING_MISSING'), out)
        self.repo.moves = {}

    def test_the_eligible_decision_itself_names_the_capture(self):
        # P2-2 (b): not only a hash of the facts: the decision carries the identity the next consumer compares with the PR
        out, _ = self.verify()
        self.assertEqual((out['decision'], out['capture']), ('ELIGIBLE', IDENT), out)
        self.assertEqual(cov.parse_binding(self.repo.pr['body']), out['capture'])

    def test_the_decision_facts_name_the_capture_the_files_were_recomputed_from(self):
        out, recalculation = self.verify()
        self.assertEqual(out['decision'], 'ELIGIBLE')
        self.n += 1
        facts = self.tv.verify.collect(self.tv.FakeReadApi(self.repo), 301, elig.load_policy(self.tv.POLICY), self.trusted, '/candidate', self.tv.stub_generator(self.repo),
                                       *self.tv.readers(self.repo), recalculation, self.root / 'wf', self.loader)
        self.assertEqual(facts['coverage']['capture'], IDENT)

    def test_a_d46_refusal_names_the_regressions_so_it_is_a_reasoned_one(self):
        rows = [{'cve': f'CVE-2026-{n}', 'package': 'x'} for n in range(14)]
        bad = {'d46_non_regression.py:verificar': lambda argv: subprocess.CompletedProcess(argv, 0, json.dumps(
            {'result': 'PASS', 'code': 'reproduced', 'differences': [], 'regressions': rows}).encode(), b'')}
        with self.assertRaises(Hold) as caught:
            self.recalc(Fake(self.root, override=bad), repo_dir=self.root / 'prtree')
        self.assertEqual(caught.exception.code, 'D46_NOT_PASSED')
        detail = caught.exception.detail
        self.assertIn('regressions=14', detail)
        self.assertIn('CVE-2026-0', detail)
        self.assertIn('CVE-2026-9', detail)
        self.assertNotIn('CVE-2026-10', detail)  # bounded: the first ten, then the count
        self.assertIn('differences=0', detail)
        self.assertIn('...', detail)
        self.assertEqual(cov.d46_refusal(None), 'unreadable, regressões e diferenças têm de ser vazias')

    def test_a_file_of_the_pr_the_chain_did_not_recompute_is_a_hold(self):
        extra = RELEASE + 'coverage/d46-sources/not-derived.json'
        self.repo.head = {**self.repo.head, extra: b'{}\n'}
        out, _ = self.verify()
        self.assertEqual((out['decision'], out['reasons'][0]['code']), ('HOLD', 'PR_FILE_NOT_RECOMPUTED'), out)

    def test_the_derivation_reads_no_network_only_the_offline_modes_of_the_tools_run(self):
        online = {'adquirir', 'capturar'}
        fake = Fake(self.root, override={f'{tool}:{mode}': (lambda argv: (_ for _ in ()).throw(OSError('network down')))
                                         for tool in ('release_evidence.py', 'd46_non_regression.py', 'd41_closure.py', 'd41_source_proof.py') for mode in online})
        (files, facts), fake = self.recalc(fake, repo_dir=self.root / 'prtree')  # a network that is down changes nothing: nothing asks for it
        self.assertEqual(files, proposal())
        self.assertFalse({call.split(':')[1] for call in fake.calls} & online)

    def test_a_candidate_tree_that_is_not_the_head_or_not_the_objects_is_a_hold_before_any_step(self):
        tv = self.tv
        recalculation = self.chain()
        self.repo.candidate_head = 'c' * 40
        out, _ = self.verify(recalculation)
        self.assertEqual(out['reasons'][0]['code'], 'CANDIDATE_NOT_THE_HEAD')
        self.repo.candidate_head = tv.HEAD
        self.repo.candidate_files = {**self.repo.head, RELEASE + 'coverage/assessment.json': b'other\n'}
        out, _ = self.verify(recalculation)
        self.assertEqual(out['reasons'][0]['code'], 'CANDIDATE_TREE_DIFFERS')
        self.assertEqual(recalculation.calls, [])

    def test_a_chain_that_does_not_pass_or_a_tool_that_cannot_judge_the_candidate_is_a_hold_with_its_code(self):
        out, _ = self.verify(self.chain(**{'d46_non_regression.py:verificar': lambda argv: subprocess.CompletedProcess(argv, 0, json.dumps(
            {'result': 'PASS', 'code': 'reproduced', 'differences': [], 'regressions': [{'cve': 'x'}]}).encode(), b'')}))
        self.assertEqual(out['reasons'][0]['code'], 'D46_NOT_PASSED')

        def today(**kwargs):  # a state in which c1 and c3 cannot judge a candidate
            return cov.recalculate(runner=Fake(self.root), env={}, ready=frozenset({'d46_non_regression.py'}), frameworks_dir=FRAMEWORKS, **kwargs)
        out, _ = self.verify(today)
        self.assertEqual((out['decision'], out['reasons'][0]['code']), ('HOLD', 'TOOL_NOT_FOR_CANDIDATE'))

    def test_a_unit_of_the_wolfi_route_and_a_unit_without_an_approved_release_never_reach_the_chain(self):
        tv = self.tv
        repo = tv.FakeRepo('nodejs24')
        repo.base, repo.head = {'README.md': b'r\n'}, {'README.md': b'r\n', 'pipeline/release/nodejs24/coverage/assessment.json': b'{}\n'}
        repo.pr['head_ref'] = cov.head_ref('nodejs24', VERSION)
        repo.pr['body'] = BODY
        recalculation = self.chain()
        (self.trusted / 'pipeline' / 'release' / 'nodejs24' / 'v24.1.0').mkdir(parents=True)
        out, _ = self.verify(recalculation, repo)
        self.assertEqual(out['reasons'][0]['code'], 'ROUTE_NOT_OFFICIAL')
        repo = tv.FakeRepo('nodejs22')
        repo.base, repo.head = {'README.md': b'r\n'}, {'README.md': b'r\n', RELEASE + 'coverage/assessment.json': b'{}\n'}
        repo.pr['head_ref'] = cov.head_ref(UNIT, VERSION)
        repo.pr['body'] = BODY
        for old in ('v22.23.2', 'v22.23.5', 'v22.9.9'):
            (self.trusted / 'pipeline' / 'release' / UNIT / old).rmdir()
        out, _ = self.verify(recalculation, repo)
        self.assertEqual(out['reasons'][0]['code'], 'NO_APPROVED_RELEASE')

    def test_a_file_outside_the_closed_set_is_never_read_and_a_head_that_moves_during_the_verification_is_a_hold(self):
        tv = self.tv
        read = []

        class Counting(tv.FakeReadApi):
            def blob(inner, sha):
                read.append(sha)
                return super().blob(sha)
        repo = tv.FakeRepo(UNIT)
        repo.base, repo.pr['head_ref'] = {'README.md': b'r\n'}, cov.head_ref(UNIT, VERSION)
        repo.pr['body'] = BODY
        repo.head = {**repo.base, '.github/workflows/x.yml': b'x\n', RELEASE + 'verify-release.sh': b'y\n'}
        head_reader, file_reader = tv.readers(repo)
        out = tv.verify.verify(Counting(repo), 301, tv.POLICY, self.trusted, '/candidate', tv.HEAD, tv.stub_generator(repo), head_reader, file_reader,
                               self.chain(), self.root / 'wx', self.loader)
        self.assertEqual(out['reasons'][0]['code'], 'PATH_NOT_OF_THE_CLASS')
        self.assertEqual(read, [])
        self.repo.moves['head'] = 'd' * 40
        out, _ = self.verify()
        self.assertEqual(out['reasons'][0]['code'], 'MOVED_DURING_VERIFICATION')

    def test_the_recalculation_runs_with_a_clean_environment_that_holds_no_token(self):
        import os
        seen = {}
        original = cov.recalculate
        cov.recalculate = lambda **kwargs: seen.update(kwargs) or ({}, {})
        saved = {k: os.environ.get(k) for k in ('GH_TOKEN', 'GITHUB_TOKEN', 'FACTORY_MECHANICAL_UPDATE_PAT')}
        os.environ.update({'GH_TOKEN': 't1', 'GITHUB_TOKEN': 't2', 'FACTORY_MECHANICAL_UPDATE_PAT': 't3'})
        try:
            self.tv.verify.run_recalculation(unit=UNIT, version=VERSION, trusted_dir=self.trusted, repo_dir=self.repo, work_dir=self.root / 'w', base_sha=BASE)
        finally:
            cov.recalculate = original
            for key, value in saved.items():
                os.environ.pop(key, None) if value is None else os.environ.__setitem__(key, value)
        self.assertEqual(set(seen['env']), {'PATH', 'HOME', 'LC_ALL', 'PYTHONDONTWRITEBYTECODE'})

    def test_the_branch_of_the_recipe_update_never_takes_the_path_of_the_class(self):
        verify = self.tv.verify
        self.assertEqual(verify.coverage_target(cov.head_ref(UNIT, VERSION)), (UNIT, VERSION))
        for ref in (f'mechanical/{UNIT}-{VERSION}', 'feature/x', None, f'mechanical/nodejs2-coverage-{VERSION}', f'mechanical/{UNIT}-coverage-22.1',
                    f'mechanical/{UNIT}-coverage-{VERSION}/x', f'x/mechanical/{UNIT}-coverage-{VERSION}'):
            self.assertIsNone(verify.coverage_target(ref), ref)

    def test_a_pr_with_too_many_files_or_too_large_is_refused_before_the_chain_and_a_symlink_or_mode_is_not_a_file(self):
        recalculation = self.chain()
        repo = self.tv.FakeRepo(UNIT)
        repo.base, repo.pr['head_ref'] = {'README.md': b'r\n'}, cov.head_ref(UNIT, VERSION)
        repo.pr['body'] = BODY
        repo.head = {**repo.base, **{RELEASE + f'coverage/d46-sources/f{i}': b'x\n' for i in range(cov.MAX_FILES + 1)}}
        out, _ = self.verify(recalculation, repo)
        self.assertEqual(out['reasons'][0]['code'], 'FILES_INVALID')
        repo.head = {**repo.base, RELEASE + 'coverage/assessment.json': b'x' * (cov.MAX_FILE_BYTES + 1)}
        out, _ = self.verify(recalculation, repo)
        self.assertEqual(out['reasons'][0]['code'], 'FILES_TOO_LARGE')
        repo.head = {**repo.base, RELEASE + 'coverage/assessment.json': b'x\n'}
        repo.modes[(self.tv.HEAD, RELEASE + 'coverage/assessment.json')] = '120000'
        out, _ = self.verify(recalculation, repo)
        self.assertEqual(out['reasons'][0]['code'], 'FILE_NOT_PLAIN')
        self.assertEqual(recalculation.calls, [])


class ToolArgumentsTests(unittest.TestCase):
    """The real parsers accept the command lines the module builds. A usage error is exit 2 with ``usage:``; the tools answer a missing input
    with their own RESULT line. The modes that use the network (``capturar``) are never run here."""

    def test_the_command_lines_are_accepted_by_the_real_parsers(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            lines = []

            def recording(argv, cwd, capture_output, timeout, check, env):
                lines.append(argv)
                return Fake(root)(argv, cwd, capture_output, timeout, check, env)
            cov.recalculate(unit=UNIT, version=VERSION, trusted_dir=ROOT, repo_dir=root / 'repo', base_sha=BASE,
                            work_dir=root / 'work', runner=recording, env={}, ready=READY, frameworks_dir=FRAMEWORKS,
                            capture_dir=make_capture(root / 'capture'), make_candidate=fake_candidate)
            self.assertEqual(len(lines), 13)
            checked = 0
            for argv in lines:
                tool, mode = Path(argv[2]).name, argv[3]
                self.assertNotIn(mode, ('adquirir', 'capturar'), (tool, mode))  # the derivation never captures: no tool is asked for the network
                done = subprocess.run([sys.executable, '-B', *argv[2:]], capture_output=True, text=True, timeout=120, cwd=ROOT, check=False)
                self.assertNotIn('usage:', done.stderr, (tool, mode, done.stderr[-300:]))
                self.assertNotEqual(done.returncode, 2 if not done.stdout.startswith('RESULT') else -1, (tool, mode, done.stdout[-200:]))
                checked += 1
            self.assertGreaterEqual(checked, 10)


class OfflineEnvironmentAndPathsTests(Base):
    """The three findings of the review of the consumer (#218/7385657709): the real subprocess with the relative directories of the job, the identity of the capture
    carried to the PR, the decision and the proof, and no credential in the offline processes."""

    def stub_tree(self, root):
        scripts = root / 'trusted' / 'pipeline' / 'recipe_generator'
        scripts.mkdir(parents=True)
        (scripts / 'release_evidence.py').write_text(
            "import sys\nmode = sys.argv[1]\nprint('RESULT PASS' if mode == 'montar' else '{\"result\": \"PASS\", \"code\": \"reproduced\"}')\n")
        (root / 'trusted' / 'pipeline' / 'scripts').mkdir(parents=True)
        (root / 'trusted' / 'pipeline' / 'scripts' / 'node_gate.py').write_text("print('RESULT FAIL the stub stops the chain here')\n")
        return root / 'trusted'

    def test_the_relative_directories_of_the_verify_job_start_the_first_tools_for_real(self):
        # P2-1: ``--trusted-dir trusted --candidate-dir candidate`` with the working directory of the job. The tools run with ``cwd=trusted``: a relative path
        # was resolved a second time from inside it (trusted/trusted/...). The real interpreter must find the first two tools; the third (``medir``, whose stub
        # answers RESULT FAIL) is where the chain stops with its own code.
        import os
        root = self.root
        self.stub_tree(root)
        make_capture(root / 'cap')
        (root / 'candidate').mkdir()
        here = os.getcwd()
        os.chdir(root)
        self.addCleanup(os.chdir, here)
        with self.assertRaises(Hold) as caught:
            cov.recalculate(unit=UNIT, version=VERSION, trusted_dir=Path('trusted'), repo_dir=Path('candidate'), work_dir=Path('work'), base_sha=BASE,
                            capture_dir=Path('cap'), env={'PATH': os.environ['PATH']}, frameworks_dir=FRAMEWORKS, make_candidate=fake_candidate)
        self.assertEqual(caught.exception.code, 'MEDIR_NOT_PASSED', caught.exception.detail)  # montar and verificar ran; node_gate.py is not in the stub

    def test_the_absolute_directories_give_the_same_stop(self):
        import os
        self.stub_tree(self.root)
        make_capture(self.root / 'cap')
        (self.root / 'candidate').mkdir()
        with self.assertRaises(Hold) as caught:
            cov.recalculate(unit=UNIT, version=VERSION, trusted_dir=self.root / 'trusted', repo_dir=self.root / 'candidate', work_dir=self.root / 'work', base_sha=BASE,
                            capture_dir=self.root / 'cap', env={'PATH': os.environ['PATH']}, frameworks_dir=FRAMEWORKS, make_candidate=fake_candidate)
        self.assertEqual(caught.exception.code, 'MEDIR_NOT_PASSED', caught.exception.detail)

    def test_git_archive_runs_with_no_credential_whatever_the_process_holds(self):
        # P2-3: the synthetic marker is in the process; the real ``git archive`` of the protected checkout must not receive it.
        import os
        repo = self.root / 'protected'
        repo.mkdir()
        git = lambda *args: subprocess.run(['git', '-C', str(repo), '-c', 'user.name=t', '-c', 'user.email=t@t', *args], check=True, capture_output=True)  # noqa: E731
        git('init', '-q')
        (repo / 'file.txt').write_text('x')
        git('add', '.')
        git('commit', '-q', '-m', 'c')
        sha1 = subprocess.run(['git', '-C', str(repo), 'rev-parse', 'HEAD'], check=True, capture_output=True, text=True).stdout.strip()
        produced = self.root / 'produced'
        (produced / f'v{VERSION}').mkdir(parents=True)
        for name, raw in RELEASE_BYTES.items():
            (produced / f'v{VERSION}' / name).write_bytes(raw)
        seen = []
        real = subprocess.run

        def spy(argv, **kwargs):
            seen.append((argv, kwargs.get('env')))
            return real(argv, **kwargs)
        marker = {'GH_TOKEN': 'SYNTHETIC-MARKER', 'GITHUB_TOKEN': 'SYNTHETIC-MARKER', 'GIT_ASKPASS': 'x', 'ACTIONS_RUNTIME_TOKEN': 'SYNTHETIC-MARKER'}
        with mock.patch.dict(os.environ, marker), mock.patch.object(cov.subprocess, 'run', spy):
            tree = cov.candidate_tree(repo, None, sha1, produced, UNIT, VERSION, self.root / 'tree', env={'PATH': os.environ['PATH'], 'HOME': '/h', 'GH_TOKEN': 'SYNTHETIC-MARKER'})
        self.assertTrue((tree / 'file.txt').is_file())
        self.assertEqual(len(seen), 1)
        env = seen[0][1]
        self.assertEqual(set(env), {'PATH', 'HOME'})
        self.assertFalse(any('SYNTHETIC-MARKER' in str(value) for value in env.values()))

    def test_the_chain_hands_its_clean_environment_to_the_candidate_builder(self):
        received = {}

        def candidate(trusted, git_dir, base_sha, produced, unit, version, target, env=None):
            received['env'] = env
            return fake_candidate(trusted, git_dir, base_sha, produced, unit, version, target, env)
        clean = {'PATH': '/usr/bin', 'HOME': '/clean'}
        cov.recalculate(unit=UNIT, version=VERSION, trusted_dir=self.trusted, repo_dir=self.repo, work_dir=self.root / 'w', base_sha=BASE,
                        capture_dir=make_capture(self.root / 'cap'), runner=Fake(self.root), env=clean, ready=READY, frameworks_dir=FRAMEWORKS, make_candidate=candidate)
        self.assertEqual(received['env'], clean)

    def test_the_identity_of_the_capture_has_one_closed_form_and_one_line_in_the_pr_body(self):
        self.assertEqual(cov.parse_binding(BODY), IDENT)
        for label, body in (('no line', 'Refs #218'), ('two lines', BODY + cov.binding_line(IDENT) + '\n'), ('another digest length', BODY.replace('a' * 64, 'a' * 63)),
                            ('upper case commit', BODY.replace('b' * 40, 'B' * 40)), ('zero run', BODY.replace('run `777`', 'run `0`')),
                            ('not a string', None)):
            with self.subTest(case=label), self.assertRaises(Hold) as caught:
                cov.parse_binding(body)
            self.assertEqual(caught.exception.code, 'CAPTURE_BINDING_MISSING')
        for bad in ({}, {**IDENT, 'extra': 1}, {**IDENT, 'attempt': True}, {**IDENT, 'digest': 'a' * 64}, {**IDENT, 'trusted_sha': 'b' * 39}):
            with self.assertRaises(Hold):
                cov.check_identity(bad)

    def test_the_decision_carries_the_capture_and_refuses_facts_without_it(self):
        (files, chain), _ = self.recalc()
        changed = [{'path': p, 'status': 'added'} for p in files]
        approved = self.root / 'ap'
        approved.mkdir()
        (approved / f'{CARRIED}.json').write_bytes(CARRIED_RAW)
        cf = cov.coverage_facts(unit=UNIT, version=VERSION, old_version='22.23.5', changed=changed, pr_files=dict(files), recomputed=files, facts=chain,
                                approved_closures_dir=approved, capture=IDENT)
        self.assertEqual(cf['capture'], IDENT)
        cov.check(UNIT, cf)
        for bad in (None, {**IDENT, 'run_id': 0}):
            with self.assertRaises(Hold):
                cov.check(UNIT, {**cf, 'capture': bad})
        without = {k: v for k, v in cf.items() if k != 'capture'}
        with self.assertRaises(Hold) as caught:
            cov.check(UNIT, without)
        self.assertEqual(caught.exception.code, 'FACTS_INVALID')


if __name__ == '__main__':
    unittest.main()
