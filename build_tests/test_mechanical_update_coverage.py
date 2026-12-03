"""The class coverage_evidence of the mechanical update (#218): the scope, the closed paths, the chain of nine steps and the bytes.

Only fixtures and an injected runner: no network, no candidate fabricated, no acceptance. Each tool's real argument parser also
checks the command line this module builds (a usage error is exit 2; the tools answer a missing input with a RESULT line instead)."""
import hashlib
import json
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
RELEASE = f'pipeline/release/{UNIT}/'
FRAMEWORKS = ROOT / 'pipeline' / 'frameworks'
READY = cov.CANDIDATE_READY


def sha(data):
    return hashlib.sha256(data).hexdigest()


COMPOSED = json.dumps({'schema': 'd41-closure-proposal', 'source_proof': {'sha256': PROOF}, 'units': {}}, sort_keys=True).encode()
CARRIED_RAW = b'{"approved":"closure"}\n'
CARRIED = sha(CARRIED_RAW)
ASSESSMENT = b'{"subjects": []}\n'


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
        if key == 'release_evidence.py:adquirir':
            capture = Path(argv[4])
            (capture / 'files').mkdir(parents=True)
            for arch in cov.ARCHES:
                (capture / 'files' / f'tarball-{arch}').write_bytes(b'tar-' + arch.encode())
            return out('RESULT PASS captured into ' + str(capture))
        if key == 'release_evidence.py:montar':
            produced = Path(argv[5])
            (produced / f'v{VERSION}').mkdir(parents=True)
            (produced / f'v{VERSION}' / 'PINS').write_text('pins')
            return out('RESULT PASS pins_sha256=x producao_sha256=y')
        if tool == 'release_evidence.py':
            return out(json.dumps({'result': 'PASS', 'code': 'reproduced'}))
        if key == 'node_gate.py:medir':
            return out('RESULT PASS measured amd64=aaaaaaaaaaaa arm64=bbbbbbbbbbbb inventory=3 empty=-')
        if key == 'd46_non_regression.py:capturar':
            return out('RESULT PASS captured')
        if key == 'd46_non_regression.py:verificar':
            return out(json.dumps({'result': 'PASS', 'code': 'reproduced', 'differences': [], 'regressions': []}))
        if tool in ('d41_closure.py', 'd41_source_proof.py') and mode in ('capturar', 'recortar'):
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
                    work_dir=self.root / f'work{self.n}', runner=runner, env={}, ready=READY, frameworks_dir=FRAMEWORKS)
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
        self.assertEqual(fake.calls, ['release_evidence.py:adquirir', 'release_evidence.py:montar', 'release_evidence.py:verificar', 'node_gate.py:medir', 'd46_non_regression.py:capturar',
                                      'd46_non_regression.py:verificar', 'd41_closure.py:capturar', 'd41_closure.py:recortar', 'd41_closure.py:verificar',
                                      'd41_source_proof.py:capturar', 'd41_source_proof.py:recortar', 'd41_source_proof.py:verificar',
                                      'd41_closure.py:decidir', 'd41_closure.py:decidir', 'node_gate.py:avaliar'])
        self.assertEqual(sorted(files), sorted([RELEASE + 'coverage/assessment.json', RELEASE + f'coverage/d41-closure/{sha(COMPOSED)}.json',
                                                RELEASE + f'coverage/d41-closure/{CARRIED}.json']))
        self.assertEqual((facts['source_proof_sha256'], facts['closure_sha256'], facts['carried_closures']), (PROOF, sha(COMPOSED), [CARRIED]))

    def test_the_tarballs_and_the_assembled_release_are_the_ones_of_this_jobs_capture_and_the_trust_is_the_protected_commit(self):
        seen = {}

        class Recording(Fake):
            def __call__(inner, argv, cwd, capture_output, timeout, check, env):
                seen.setdefault(f'{Path(argv[2]).name}:{argv[3]}', [str(a) for a in argv])
                return super().__call__(argv, cwd, capture_output, timeout, check, env)
        self.recalc(Recording(self.root))
        work = self.root / 'work1'
        for mode in ('adquirir', 'montar', 'verificar'):
            line = seen[f'release_evidence.py:{mode}']
            for flag, value in (('--unit', UNIT), ('--trust-commit', BASE), ('--trust-git-dir', str(self.trusted / '.git'))):
                self.assertEqual(line[line.index(flag) + 1], value, (mode, flag))
        self.assertEqual(seen['release_evidence.py:verificar'][4:6], [str(work / 'capture'), str(self.repo)])  # the PR tree is the data compared
        for key in ('node_gate.py:medir', 'node_gate.py:avaliar'):
            for arch in cov.ARCHES:
                self.assertIn(f'{arch}={work / "capture" / "files" / ("tarball-" + arch)}', seen[key], key)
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

    def test_a_tarball_of_the_capture_that_is_a_link_or_missing_and_a_dirty_capture_folder_are_refused(self):
        def link(argv):
            capture = Path(argv[4])
            (capture / 'files').mkdir(parents=True)
            (capture / 'files' / 'tarball-amd64').symlink_to(self.root)
            (capture / 'files' / 'tarball-arm64').write_bytes(b'x')
            return subprocess.CompletedProcess(argv, 0, b'RESULT PASS captured', b'')
        fake = Fake(self.root, override={'release_evidence.py:adquirir': link})
        with self.assertRaises(Hold) as caught:
            self.recalc(fake)
        self.assertEqual(caught.exception.code, 'FILE_NOT_PLAIN')
        self.assertNotIn('release_evidence.py:verificar', fake.calls)  # the chain ends before it measures anything
        for name in ('capture', 'produced'):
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
        cases = {
            'release not reproduced': ({'release_evidence.py:verificar': bad(json.dumps({'result': 'PASS', 'code': 'differs'}))}, 'VERIFICAR_RELEASE_NOT_PASSED'),
            'release unreadable': ({'release_evidence.py:verificar': bad('not json')}, 'VERIFICAR_RELEASE_NOT_PASSED'),
            'measurement failed': ({'node_gate.py:medir': bad('RESULT FAIL ValueError: x', 1)}, 'MEDIR_NOT_PASSED'),
            'measurement not a measurement': ({'node_gate.py:medir': bad('RESULT PASS something else')}, 'MEDIR_NOT_PASSED'),
            'd46 capture failed': ({'d46_non_regression.py:capturar': bad('RESULT FAIL x', 1)}, 'D46_NOT_PASSED'),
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
            'gate rejects': ({'node_gate.py:avaliar': bad('RESULT PROPOSED nodejs22=22.99.1 amd64=REJECT arm64=PASS assessment=aaaaaaaaaaaa approval=none')}, 'GATE_PREVIEW_NOT_PASS'),
            'gate one arch indeterminate': ({'node_gate.py:avaliar': bad('RESULT PROPOSED nodejs22=22.99.1 amd64=PASS arm64=INDETERMINATE assessment=aaaaaaaaaaaa approval=none')},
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
                                    work_dir=self.root / 'w', runner=fake, env={}, ready=ready, frameworks_dir=FRAMEWORKS)
                self.assertEqual(caught.exception.code, 'TOOL_NOT_FOR_CANDIDATE')
        self.assertEqual(fake.calls, [])  # nothing ran, nothing was fetched

    def test_the_closure_and_the_source_proof_name_the_candidate_with_the_same_three_arguments(self):
        # contract of #348 (IR 7369676393 §4): capturar, recortar and verificar of c1 and c3, and decidir of c1, get --repo, --version, --medicao of step 2
        fake, lines = Fake(self.root), []

        def recording(argv, cwd, capture_output, timeout, check, env):
            lines.append([str(part) for part in argv])
            return fake(argv, cwd, capture_output, timeout, check, env)
        cov.recalculate(unit=UNIT, version=VERSION, trusted_dir=self.trusted, repo_dir=self.repo, base_sha=BASE, work_dir=self.root / 'w2', runner=recording,
                        env={}, frameworks_dir=FRAMEWORKS)
        measurement = self.root / 'w2' / 'measure' / 'medicao.json'
        want = ['--repo', str(self.repo), '--version', VERSION, '--medicao', str(measurement)]
        seen = set()
        for argv in lines:
            tool, mode = Path(argv[2]).name, argv[3]
            if tool in ('d41_closure.py', 'd41_source_proof.py'):
                self.assertEqual([a for a in argv if a in ('--repo', '--version', '--medicao')], ['--repo', '--version', '--medicao'], (tool, mode))
                at = argv.index('--repo')
                self.assertEqual(argv[at:at + 6], want, (tool, mode))
                seen.add((tool, mode))
        self.assertEqual(seen, {(t, m) for t in ('d41_closure.py', 'd41_source_proof.py') for m in ('capturar', 'recortar', 'verificar')} | {('d41_closure.py', 'decidir')})


class CompareTests(Base):
    def setUp(self):
        super().setUp()
        (files, self.facts), _ = self.recalc()
        self.recomputed = files
        self.approved = self.root / 'approved'
        self.approved.mkdir()
        (self.approved / f'{CARRIED}.json').write_bytes(CARRIED_RAW)

    def compare(self, pr=None, recomputed=None, facts=None, approved=None):
        return cov.compare(unit=UNIT, pr_files=dict(self.recomputed if pr is None else pr), recomputed=self.recomputed if recomputed is None else recomputed,
                           facts=self.facts if facts is None else facts, approved_closures_dir=approved or self.approved)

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
        extra = {RELEASE + 'coverage/non-regression.json': b'{"d46":1}\n', RELEASE + f'v{VERSION}/PINS': b'pins\n'}
        self.pr = {**self.recomputed, **extra}
        self.changed = [{'path': p, 'status': 'added' if 'd41-closure' in p or '/v22' in p else 'modified'} for p in self.pr]

    def facts(self, **over):
        args = dict(unit=UNIT, version=VERSION, old_version='22.23.5', changed=self.changed, pr_files=self.pr, recomputed=self.recomputed, facts=self.chain,
                    approved_closures_dir=self.approved)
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
        self.extra = {RELEASE + f'v{VERSION}/PINS': b'pins\n', RELEASE + 'coverage/non-regression.json': b'{}\n'}
        self.repo = tv.FakeRepo(UNIT)
        self.repo.base = {'README.md': b'readme\n'}
        self.repo.head = {**self.repo.base, **self.recomputed, **self.extra}
        self.repo.pr['head_ref'] = cov.head_ref(UNIT, VERSION)

    def chain(self, **override):
        calls = []

        def recalculation(**kwargs):
            calls.append(kwargs)
            return cov.recalculate(runner=Fake(self.root, override=override), env={}, ready=READY, frameworks_dir=FRAMEWORKS, **kwargs)
        recalculation.calls = calls
        return recalculation

    def verify(self, recalculation=None, repo=None, expected=None, **over):
        tv = self.tv
        repo = repo or self.repo
        head_reader, file_reader = tv.readers(repo)
        self.n += 1
        recalculation = recalculation or self.chain()
        return tv.verify.verify(tv.FakeReadApi(repo), 301, tv.POLICY, self.trusted, self.repo_dir(), expected or tv.HEAD, tv.stub_generator(repo),
                                head_reader, file_reader, recalculation, self.root / f'w{self.n}'), recalculation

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
        recalculation = self.chain()
        (self.trusted / 'pipeline' / 'release' / 'nodejs24' / 'v24.1.0').mkdir(parents=True)
        out, _ = self.verify(recalculation, repo)
        self.assertEqual(out['reasons'][0]['code'], 'ROUTE_NOT_OFFICIAL')
        repo = tv.FakeRepo('nodejs22')
        repo.base, repo.head = {'README.md': b'r\n'}, {'README.md': b'r\n', RELEASE + 'coverage/assessment.json': b'{}\n'}
        repo.pr['head_ref'] = cov.head_ref(UNIT, VERSION)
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
        repo.head = {**repo.base, '.github/workflows/x.yml': b'x\n', RELEASE + 'verify-release.sh': b'y\n'}
        head_reader, file_reader = tv.readers(repo)
        out = tv.verify.verify(Counting(repo), 301, tv.POLICY, self.trusted, '/candidate', tv.HEAD, tv.stub_generator(repo), head_reader, file_reader,
                               self.chain(), self.root / 'wx')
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
                            work_dir=root / 'work', runner=recording, env={}, ready=READY, frameworks_dir=FRAMEWORKS)
            self.assertEqual(len(lines), 15)
            checked = 0
            for argv in lines:
                tool, mode = Path(argv[2]).name, argv[3]
                if mode == 'capturar' and tool == 'd46_non_regression.py':  # uses the network
                    continue
                if mode == 'adquirir':  # K16: the real parser; the trust commit of this test is no commit, so the tool refuses BEFORE any network use
                    done = subprocess.run([sys.executable, '-B', *argv[2:]], capture_output=True, text=True, timeout=120, cwd=ROOT, check=False)
                    self.assertNotIn('usage:', done.stderr, (tool, mode, done.stderr[-300:]))
                    self.assertTrue(done.stdout.startswith('RESULT FAIL') and 'trust' in done.stdout, (tool, mode, done.stdout[-200:]))
                    checked += 1
                    continue
                if mode == 'capturar':  # K16: c1 and c3 capturar refuse a candidate tree that is not a directory BEFORE any network use (repo_dir here does not exist)
                    done = subprocess.run([sys.executable, '-B', *argv[2:]], capture_output=True, text=True, timeout=120, cwd=ROOT, check=False)
                    self.assertNotIn('usage:', done.stderr, (tool, mode, done.stderr[-300:]))
                    self.assertTrue(done.stdout.startswith('RESULT FAIL') and 'candidate tree' in done.stdout, (tool, mode, done.stdout[-200:]))
                    checked += 1
                    continue
                done = subprocess.run([sys.executable, '-B', *argv[2:]], capture_output=True, text=True, timeout=120, cwd=ROOT, check=False)
                self.assertNotIn('usage:', done.stderr, (tool, mode, done.stderr[-300:]))
                self.assertNotEqual(done.returncode, 2 if not done.stdout.startswith('RESULT') else -1, (tool, mode, done.stdout[-200:]))
                checked += 1
            self.assertGreaterEqual(checked, 10)


if __name__ == '__main__':
    unittest.main()
