"""coverage_capture.py (#217/7376027022): the single capture of the D41/D46 coverage and the proposal derived from it.

A fake runner plays the tools of the checkout (their effects on disk and their RESULT lines; the real tools are tested by
their own suites, and the hosted run is the proof of the act 7); git is the real one, on a small trusted repository.
What is pinned: the order and the arguments of every step (each source captured once, the c3 on the c1's very package,
the same candidate for both, no network after the proposal began, no token), the closed set of the proposal, the
MANIFEST of every file, and that any step that does not pass publishes nothing."""
import hashlib
import io
import json
import os
from contextlib import redirect_stdout
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'pipeline' / 'scripts'))
import coverage_capture as cc  # noqa: E402
import mechanical_update_coverage as cov  # noqa: E402  (the closed set of the class, read only)

UNIT, VERSION = 'nodejs22', '22.99.1'
TAG, BULK, COMMIT = 'cve_2026-12-03_0700Z', b'the cvelistV5 package', 'c' * 40
CLEAN = {'PATH', 'HOME', 'LC_ALL', 'PYTHONDONTWRITEBYTECODE'}


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class Tools:
    """The tools, played: each call is recorded with its environment; ``fail`` makes one step answer otherwise."""

    def __init__(self, fail=None):
        self.calls: list[dict] = []
        self.fail = fail or {}

    def __call__(self, argv, cwd=None, capture_output=True, timeout=None, check=False, env=None):
        if argv[0] == 'git':
            return subprocess.run(argv, capture_output=True, timeout=timeout, check=False, env=env)
        script, mode, args = Path(argv[2]).name, argv[3], argv[4:]
        self.calls.append({'tool': script, 'mode': mode, 'args': args, 'env': dict(env or {})})
        key = (script, mode)
        out = getattr(self, f"{script.split('.')[0]}_{mode}")(args)
        if key in self.fail:
            out = self.fail[key](args, out)
        code, stdout = out
        return subprocess.CompletedProcess(argv, code, stdout, b'')

    @staticmethod
    def value(args, flag):
        return args[args.index(flag) + 1]

    @staticmethod
    def write(path: Path, data: bytes) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)

    def release_evidence_adquirir(self, args):
        release = Path(args[0])
        for arch in cc.ARCHES:
            self.write(release / 'files' / f'tarball-{arch}', f'tarball {arch}'.encode())
        self.write(release / 'coleta.json', b'{"records": []}')
        return 0, b'RESULT PASS captured\n'

    def release_evidence_montar(self, args):
        produced = Path(args[1]) / f'v{VERSION}'
        for name in cc.RELEASE_FILES:
            self.write(produced / name, f'{name} of {VERSION}'.encode())
        return 0, b'RESULT PASS pins_sha256=' + sha(b'PINS of ' + VERSION.encode()).encode() + b'\n'

    def node_gate_medir(self, args):
        self.write(Path(self.value(args, '--out')) / 'medicao.json', b'{"measured": true}')
        return 0, b'RESULT PASS measured amd64=aa arm64=bb inventory=21 empty=-\n'

    def d46_non_regression_capturar(self, args):
        if '--cvelist-bulk' in args:  # the D46 keeps its copy of the c1's package, as the real one does
            self.write(Path(args[1]) / 'files' / 'cvelist-bulk', Path(self.value(args, '--cvelist-bulk')).read_bytes())
        self.write(Path(args[1]) / 'coleta.json', json.dumps({'complete': True, 'records': []}).encode())
        return 0, b'RESULT PASS captured\n'

    def capture(self, folder: Path, records: dict) -> None:
        rows = []
        for label, (body, extra) in records.items():
            if body is not None:
                self.write(folder / 'files' / label, body)
            rows.append({'label': label, 'outcome': extra.pop('outcome', 'ok'), 'file': f'files/{label}',
                         'sha256': sha(body or b''), **extra})
        self.write(folder / 'coleta.json', json.dumps({'records': rows}).encode())

    def d41_closure_capturar(self, args):
        self.capture(Path(args[0]), {
            'feed-zlib': (b'[]', {}),
            'cvelist-release': (json.dumps({'tag_name': TAG}).encode(), {}),
            'cvelist-tag': (json.dumps({'ref': f'refs/tags/{TAG}', 'object': {'sha': COMMIT, 'type': 'commit'}}).encode(), {}),
            'cvelist-bulk': (BULK, {})})
        return 0, b'RESULT PASS captured\n'

    def d41_source_proof_capturar(self, args):
        local = Path(self.value(args, '--local').split('=', 1)[1])
        self.capture(Path(args[0]), {
            'node-' + VERSION: (b'node source', {}),
            'cvelist-bulk': (local.read_bytes(), {'outcome': 'declared', 'meta': {'tag': self.value(args, '--cvelist-tag')}})})
        return 0, b'RESULT PASS captured\n'

    def d46_non_regression_recortar(self, args):
        self.write(Path(args[2]) / 'MANIFEST', b'')
        self.write(Path(args[2]) / 'cna' / 'CVE-2026-1.json', b'{}')
        return 0, b'RESULT PASS sources_manifest_sha256=' + b'0' * 64 + b'\n'

    def d46_non_regression_recalcular(self, args):
        return 0, b'{"evidence": true}\n'

    def d46_non_regression_verificar(self, args):
        return 0, json.dumps({'result': 'PASS', 'code': 'reproduced', 'regressions': []}).encode() + b'\n'

    def d41_closure_recortar(self, args):
        self.write(Path(args[1]) / 'MANIFEST', b'')
        return 0, b'RESULT PASS sources_manifest_sha256=' + b'1' * 64 + b'\n'

    d41_source_proof_recortar = d41_closure_recortar

    def d41_closure_verificar(self, args):
        return 0, b'RESULT PASS reproduced\n'

    d41_source_proof_verificar = d41_closure_verificar

    def d41_closure_decidir(self, args):
        return 0, json.dumps({'schema': 'composed', 'units': {UNIT: {}}}, sort_keys=True).encode()

    def node_gate_avaliar(self, args):
        gate = Path(self.value(args, '--out'))
        self.write(gate / 'assessment.proposto.json', b'{"assessment": true}')
        closure = b'{"closure": true}'
        self.write(gate / 'd41-closure' / f'{sha(closure)}.json', closure)
        self.write(gate / 'proposta-avaliacao.json', b'{"approval": "none"}')
        return 0, b'RESULT PROPOSED amd64=PASS arm64=PASS\n'


class CaptureCase(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(__import__('shutil').rmtree, self.tmp, True)
        self.trusted = self.tmp / 'trusted'
        (self.trusted / 'pipeline' / 'release' / UNIT).mkdir(parents=True)
        (self.trusted / 'pipeline' / 'release' / UNIT / 'README.md').write_text('approved\n')
        git = {k: v for k, v in os.environ.items() if not k.startswith('GIT_')}
        git.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM='1')
        for argv in (['init', '-q', '-b', 'develop'], ['add', '-A'],
                     ['-c', 'user.name=t', '-c', 'user.email=t@t', 'commit', '-q', '-m', 'base']):
            subprocess.run(['git', '-C', str(self.trusted), *argv], check=True, capture_output=True, env=git)
        self.head = subprocess.run(['git', '-C', str(self.trusted), 'rev-parse', 'HEAD'], check=True, capture_output=True,
                                   env=git).stdout.decode().strip()
        self.out, self.work = self.tmp / 'artifact', self.tmp / 'work'

    def run_capture(self, tools):
        with mock.patch.dict(os.environ, {'GITHUB_TOKEN': 'not-for-the-tools', 'GH_TOKEN': 'x', 'AWS_PROFILE': 'x'}):
            return cc.capture(UNIT, VERSION, self.out, self.work, self.trusted, tools)


class OneRunTests(CaptureCase):
    def test_one_run_captures_each_source_once_and_derives_the_proposal_offline(self):
        tools = Tools()
        document = self.run_capture(tools)
        steps = [(c['tool'], c['mode']) for c in tools.calls]
        self.assertEqual(steps, [
            ('release_evidence.py', 'adquirir'), ('release_evidence.py', 'montar'), ('node_gate.py', 'medir'),
            ('d41_closure.py', 'capturar'), ('d46_non_regression.py', 'capturar'), ('d41_source_proof.py', 'capturar'),
            ('d46_non_regression.py', 'recortar'), ('d46_non_regression.py', 'recalcular'), ('d46_non_regression.py', 'verificar'),
            ('d41_closure.py', 'recortar'), ('d41_closure.py', 'verificar'),
            ('d41_source_proof.py', 'recortar'), ('d41_source_proof.py', 'verificar'),
            ('d41_closure.py', 'decidir'), ('d41_closure.py', 'decidir'), ('node_gate.py', 'avaliar')])
        network = [i for i, step in enumerate(steps) if step in cc.NETWORK_MODES]
        self.assertEqual(network, [0, 3, 4, 5])  # each source once, all before the proposal
        for call in tools.calls:  # no token, nothing of the job's environment reaches a tool
            self.assertEqual(set(call['env']), CLEAN, call['mode'])
        trust = ['--unit', UNIT, '--trust-commit', self.head, '--trust-git-dir', str(self.trusted / '.git')]
        self.assertEqual(tools.calls[0]['args'][-6:], trust)
        self.assertEqual(tools.calls[1]['args'][-6:], trust)
        # the same candidate for the closure and the source proof, in every mode (the contract of #348)
        repo, medicao = self.work / 'candidate', self.work / 'measure' / 'medicao.json'
        candidate = ['--repo', str(repo), '--version', VERSION, '--medicao', str(medicao)]
        for call in tools.calls:
            if call['tool'] in ('d41_closure.py', 'd41_source_proof.py'):
                at = call['args'].index('--repo')
                self.assertEqual(call['args'][at:at + 6], candidate, (call['tool'], call['mode']))
        c3 = next(c for c in tools.calls if (c['tool'], c['mode']) == ('d41_source_proof.py', 'capturar'))
        self.assertEqual(Tools.value(c3['args'], '--cvelist-tag'), TAG)
        self.assertEqual(Tools.value(c3['args'], '--local'), f"cvelist-bulk={self.out / 'c1' / 'files' / 'cvelist-bulk'}")
        # the D46 takes its CVE 5 records from the same package of the closure (option b of the OP 1), never cveawg
        d46 = next(c for c in tools.calls if (c['tool'], c['mode']) == ('d46_non_regression.py', 'capturar'))
        self.assertEqual((Tools.value(d46['args'], '--cvelist-tag'), Tools.value(d46['args'], '--cvelist-bulk')),
                         (TAG, str(self.out / 'c1' / 'files' / 'cvelist-bulk')))
        # the candidate tree is this commit, as data, with the assembled release of the unit
        self.assertEqual((repo / 'pipeline/release' / UNIT / 'README.md').read_text(), 'approved\n')
        for name in cc.RELEASE_FILES:
            self.assertEqual((repo / f'pipeline/release/{UNIT}/v{VERSION}' / name).read_bytes(), f'{name} of {VERSION}'.encode())
        # the manifest: every file of the artifact by its SHA-256, the trust commit and the package of both
        manifest = json.loads((self.out / 'MANIFEST.json').read_text())
        self.assertEqual(set(manifest), {'schema', 'unit', 'version', 'trusted_sha', 'cvelist', 'files', 'shared'})
        # the package once: under bulk/, and named where each capture held it
        self.assertEqual(manifest['shared'], {f'{name}/files/cvelist-bulk': 'bulk/cvelist-bulk' for name in ('c1', 'c3', 'd46')})
        self.assertEqual(manifest['files']['bulk/cvelist-bulk'], sha(BULK))
        self.assertEqual((self.out / 'bulk' / 'cvelist-bulk').read_bytes(), BULK)
        for rel in manifest['shared']:
            self.assertFalse((self.out / rel).exists(), rel)
            self.assertNotIn(rel, manifest['files'])
        self.assertEqual((manifest['schema'], manifest['unit'], manifest['version'], manifest['trusted_sha']),
                         (cc.SCHEMA, UNIT, VERSION, self.head))
        self.assertEqual(manifest['cvelist'], {'tag': TAG, 'sha256': sha(BULK), 'commit': COMMIT})
        on_disk = sorted(p.relative_to(self.out).as_posix() for p in self.out.rglob('*') if p.is_file() and p.name != 'MANIFEST.json')
        self.assertEqual(sorted(manifest['files']), on_disk)
        for rel, digest in manifest['files'].items():
            self.assertEqual(sha((self.out / rel).read_bytes()), digest, rel)
        self.assertEqual({rel.split('/')[0] for rel in manifest['files']}, {'release', 'd46', 'c1', 'c3', 'proposta', 'bulk'})
        self.assertEqual(document['files'], manifest['files'])

    def test_the_proposal_is_the_closed_set_of_the_class(self):
        self.run_capture(Tools())
        proposal = sorted(p.relative_to(self.out / 'proposta').as_posix() for p in (self.out / 'proposta').rglob('*') if p.is_file())
        self.assertTrue(proposal)
        for path in proposal:
            self.assertTrue(cov.allowed_path(UNIT, VERSION, path), path)
        base = f'pipeline/release/{UNIT}/'
        self.assertIn(base + 'coverage/assessment.json', proposal)
        self.assertIn(base + 'coverage/non-regression.json', proposal)
        self.assertTrue(any(p.startswith(base + 'coverage/d46-sources/') for p in proposal))
        self.assertTrue(any(p.startswith(base + 'coverage/d41-closure/') for p in proposal))
        self.assertEqual(sorted(p for p in proposal if p.startswith(f'{base}v')), [f'{base}v{VERSION}/{n}' for n in sorted(cc.RELEASE_FILES)])
        self.assertEqual((self.out / 'proposta' / base / 'coverage/non-regression.json').read_bytes(), b'{"evidence": true}\n')


class NothingPartialTests(CaptureCase):
    def refused(self, step, fail):
        with self.assertRaises(cc.CaptureFailed) as caught:
            self.run_capture(Tools(fail))
        self.assertEqual(caught.exception.step, step)
        self.assertFalse((self.out / 'MANIFEST.json').exists())  # nothing published

    def test_any_step_that_does_not_pass_publishes_nothing(self):
        fail = lambda code=1, line=b'RESULT FAIL x\n': (lambda args, out: (code, line))
        for key, step in ((('release_evidence.py', 'adquirir'), 'adquirir'), (('release_evidence.py', 'montar'), 'montar'),
                          (('node_gate.py', 'medir'), 'medir'), (('d46_non_regression.py', 'capturar'), 'd46'),
                          (('d41_closure.py', 'capturar'), 'c1'), (('d41_source_proof.py', 'capturar'), 'c3'),
                          (('d46_non_regression.py', 'recortar'), 'd46-recortar'), (('d46_non_regression.py', 'recalcular'), 'd46-recalcular'),
                          (('d46_non_regression.py', 'verificar'), 'd46-verificar'), (('d41_closure.py', 'recortar'), 'c1-recortar'),
                          (('d41_closure.py', 'verificar'), 'c1-verificar'), (('d41_source_proof.py', 'verificar'), 'c3-verificar'),
                          (('d41_closure.py', 'decidir'), 'decidir'), (('node_gate.py', 'avaliar'), 'avaliar')):
            with self.subTest(step=step):
                self.setUp()
                self.refused(step, {key: fail()})

    def test_a_partial_or_mismatched_capture_is_never_published(self):
        def incomplete_d46(args, out):
            Tools.write(Path(args[1]) / 'coleta.json', json.dumps({'complete': False, 'records': []}).encode())
            return out

        def no_state(args, out):  # a D46 before #359 states nothing: not complete
            Tools.write(Path(args[1]) / 'coleta.json', b'{"records": []}')
            return out

        def refused_feed(args, out):
            doc = json.loads((Path(args[0]) / 'coleta.json').read_text())
            doc['records'][0]['outcome'] = 'http_403'
            (Path(args[0]) / 'coleta.json').write_text(json.dumps(doc))
            return out

        def another_package(args, out):
            doc = json.loads((Path(args[0]) / 'coleta.json').read_text())
            next(r for r in doc['records'] if r['label'] == 'cvelist-bulk')['sha256'] = '0' * 64
            (Path(args[0]) / 'coleta.json').write_text(json.dumps(doc))
            return out

        cases = {'a D46 that declares itself incomplete': ('d46', ('d46_non_regression.py', 'capturar'), incomplete_d46),
                 'a D46 that states nothing': ('d46', ('d46_non_regression.py', 'capturar'), no_state),
                 'a refused feed of the closure': ('c1', ('d41_closure.py', 'capturar'), refused_feed),
                 'a source proof on another package': ('c3', ('d41_source_proof.py', 'capturar'), another_package),
                 'a D46 cut that is not reproduced': ('d46-verificar', ('d46_non_regression.py', 'verificar'),
                                                     lambda a, o: (0, b'{"result": "FAIL", "code": "differs"}\n')),
                 'a composition that changes between two runs': ('decidir', ('d41_closure.py', 'decidir'),
                                                                 lambda a, o, n=iter(range(9)): (0, f'{{"run": {next(n)}}}'.encode())),
                 'a gate that proposes nothing': ('avaliar', ('node_gate.py', 'avaliar'), lambda a, o: (0, b'RESULT HOLD x\n'))}
        for case, (step, key, change) in cases.items():
            with self.subTest(case=case):
                self.setUp()
                self.refused(step, {key: change})

    def test_a_capture_that_holds_other_bytes_than_the_package_is_never_published(self):
        def other_copy(args, out):
            Tools.write(Path(args[1]) / 'files' / 'cvelist-bulk', b'another package')
            return out
        self.refused('manifest', {('d46_non_regression.py', 'capturar'): other_copy})

    def test_a_closure_not_named_by_its_digest_is_refused(self):
        def misnamed(args, out):
            gate = Path(Tools.value(args, '--out'))
            for path in (gate / 'd41-closure').glob('*.json'):
                path.rename(path.with_name('0' * 64 + '.json'))
            return out
        self.refused('avaliar', {('node_gate.py', 'avaliar'): misnamed})

    def test_the_inputs_and_the_folders_are_checked_before_any_step(self):
        for unit, version in (('nodejs99', VERSION), (UNIT, '22.99'), (UNIT, '022.1.1'), (UNIT, None)):
            with self.subTest(unit=unit, version=version), self.assertRaises(cc.CaptureFailed):
                cc.capture(unit, version, self.out, self.work, self.trusted, Tools())
        self.out.mkdir()
        tools = Tools()
        with self.assertRaisesRegex(cc.CaptureFailed, 'must be a new folder'):
            cc.capture(UNIT, VERSION, self.out, self.work, self.trusted, tools)
        self.assertEqual(tools.calls, [])

    def test_no_network_mode_runs_after_the_proposal_began_and_no_link_is_published(self):
        run = cc.Run(self.trusted, self.tmp, Tools())
        run.offline = True
        for script, mode in sorted(cc.NETWORK_MODES):
            with self.subTest(mode=(script, mode)), self.assertRaisesRegex(cc.CaptureFailed, 'uses the network'):
                run.tool('x', script, mode, [])
        folder = self.tmp / 'linked'
        folder.mkdir()
        (folder / 'link').symlink_to(self.trusted)
        with self.assertRaisesRegex(cc.CaptureFailed, 'is a link'):
            cc.walk_files(folder)


class CliTests(CaptureCase):
    def test_one_result_line_and_the_exit_code(self):
        buffer = io.StringIO()
        with mock.patch.object(cc, 'capture', side_effect=cc.CaptureFailed('c1', 'not captured: feed-zlib')), redirect_stdout(buffer):
            code = cc.main(['capturar', '--unit', UNIT, '--version', VERSION, '--out', str(self.out), '--work', str(self.work)])
        self.assertEqual((code, buffer.getvalue()), (1, 'RESULT FAIL c1: not captured: feed-zlib\n'))
        buffer = io.StringIO()
        with mock.patch.object(cc, 'capture', return_value={'files': {'a': 'b'}, 'cvelist': {'tag': TAG}, 'trusted_sha': self.head,
                                                             'gate_preview': 'RESULT PROPOSED'}), redirect_stdout(buffer):
            code = cc.main(['capturar', '--unit', UNIT, '--version', VERSION, '--out', str(self.out), '--work', str(self.work)])
        self.assertEqual(code, 0)
        self.assertTrue(buffer.getvalue().startswith('RESULT PASS captured 1 files'))


if __name__ == '__main__':
    unittest.main()
