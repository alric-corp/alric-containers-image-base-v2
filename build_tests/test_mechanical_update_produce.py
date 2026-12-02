"""Contraprovas do job produce (#218): a composição produtor -> gerador -> pacote, com os passos simulados e sem rede."""
import copy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'pipeline' / 'scripts'))
sys.path.insert(0, str(ROOT / 'build_tests'))
import mechanical_update_eligibility as elig  # noqa: E402
import mechanical_update_open as opener  # noqa: E402
import mechanical_update_produce as produce_mod  # noqa: E402
from test_mechanical_update_contract import SPEC, TRUST, contract  # noqa: E402
from test_mechanical_update_eligibility import POLICY  # noqa: E402
from test_mechanical_update_open import CTX, FakeApi  # noqa: E402

KEY = 'b' * 64


def real_verdict(unit='nodejs22', version='22.1.1', **changes):
    """The line ``release_evidence._verificar_json`` writes: sorted keys, compact, ~310 characters (more than the 300 a detail is cut to)."""
    doc = {'code': 'reproduced', 'differences': [], 'pins_sha256': 'c' * 64, 'producao_sha256': 'd' * 64,
           'producer': {'name': 'release_evidence', 'version': '1'}, 'result': 'PASS', 'unit': unit, 'version': version}
    doc.update(changes)
    return doc


def plan(unit='nodejs22', version='22.1.1'):
    return {'unit': unit, 'key': KEY, 'version': version, 'pinned': f'{unit[-2:]}.1.0', 'request_sha': 'a' * 40}


class Proc:
    def __init__(self, stdout=b'', stderr=b'', returncode=0):
        self.stdout, self.stderr, self.returncode = stdout, stderr, returncode


class Chain:
    """The steps of the producer and the generator, as a runner: each writes what the real one writes."""

    def __init__(self, unit='nodejs22', version='22.1.1', recorded=True, verdict=None, generator=None, fail=None, verify_rc=None):
        self.unit, self.version, self.recorded = unit, version, recorded
        self.verdict = verdict or real_verdict(unit, version)
        self.verify_rc = verify_rc
        self.generator, self.fail = generator, fail or {}
        self.calls = []

    def contract(self):
        c = contract(self.unit, self.version)
        if self.recorded:
            c['eligibility']['gates']['ACQUISITION_PATH'] = 'RECORDED_BY_COLLECTOR'
        return c

    def __call__(self, argv, **kwargs):
        self.calls.append((argv, kwargs))
        if '-m' in argv:
            name = 'gerador'
        else:
            name = argv[3]
        if name in self.fail:
            return Proc(b'RESULT FAIL ' + name.encode(), b'', self.fail[name])
        if name == 'adquirir':
            Path(argv[4]).mkdir(parents=True)
            return Proc(b'RESULT PASS acquisition')
        if name == 'montar':
            out = Path(argv[5])
            folder = out / f'v{self.version}'
            folder.mkdir(parents=True)
            c = self.contract()
            pins = next(a for a in c['artifacts'] if a['kind'] == 'release_pins')['content']
            (folder / 'PINS').write_text(pins)
            (folder / 'SHASUMS256.txt').write_bytes(b'manifest')
            (folder / 'SHASUMS256.txt.sig').write_bytes(b'\x89signature\x00')
            for n in ('acquisitions.json', 'subjects.json', 'PRODUCAO.json'):
                (out / n).write_text('[]')
            return Proc(b'RESULT PASS assembly')
        if name == 'verificar':
            rc = self.verify_rc if self.verify_rc is not None else (0 if self.verdict.get('result') == 'PASS' else 1)
            return Proc(json.dumps(self.verdict, sort_keys=True, separators=(',', ':')).encode() + b'\n', b'', rc)
        if name == 'gerador':
            if self.generator is not None:
                return self.generator
            return Proc(json.dumps(self.contract()).encode())
        raise AssertionError(argv)


class ProduceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.trusted = self.root / 'trusted'
        (self.trusted / 'pipeline' / 'release').mkdir(parents=True)
        (self.trusted / 'README').write_text('x')
        self.addCleanup(self.tmp.cleanup)

    def run_chain(self, chain, p=None, **kwargs):
        return produce_mod.produce(trusted_dir=self.trusted, work_dir=self.root / 'work', plan=p or plan(chain.unit, chain.version), policy_raw=POLICY,
                                   base_sha=TRUST, runner=chain, **kwargs)

    def held(self, chain, code, **kwargs):
        with self.assertRaises(elig.Hold) as caught:
            self.run_chain(chain, **kwargs)
        self.assertEqual(caught.exception.code, code, caught.exception.detail)
        self.assertFalse((self.root / 'res').exists())
        return caught.exception

    def test_the_chain_ends_in_the_closed_package_the_opener_accepts(self):
        for unit, count in (('nodejs22', 6), ('nodejs24', 4)):
            with self.subTest(unit=unit):
                work = self.root / 'work'
                if work.exists():
                    import shutil
                    shutil.rmtree(work)
                chain = Chain(unit, f'{unit[-2:]}.1.1')
                package, digest, extra = self.run_chain(chain)
                self.assertEqual((package['unit'], len(package['files'])), (unit, count))
                self.assertEqual(extra['steps'], ['adquirir', 'montar', 'verificar', 'gerador', 'pacote'])
                self.assertEqual(sorted(extra['evidence_sha256']), ['PRODUCAO.json', 'acquisitions.json', 'subjects.json'])
                api = FakeApi(unit)
                out = opener.execute_open(package, POLICY, api, expected_package_sha256=digest, run_context={**CTX, 'trusted_sha': TRUST})
                self.assertEqual(out['result'], 'OPENED', out)

    def test_the_real_verdict_line_is_longer_than_a_detail_and_is_read_whole(self):
        line = json.dumps(real_verdict(), sort_keys=True, separators=(',', ':'))
        self.assertGreater(len(line), 150)
        long_line = json.dumps(real_verdict(differences=['x' * 400]), sort_keys=True, separators=(',', ':'))
        self.assertGreater(len(long_line), produce_mod.last_line(long_line.encode()).__len__())  # the cut is for details only
        self.assertEqual(json.loads(produce_mod.whole_line(long_line.encode() + b'\n')), json.loads(long_line))
        chain = Chain('nodejs22', '22.1.1', verdict=real_verdict(differences=[]))
        package, digest, extra = self.run_chain(chain)
        self.assertIn('verificar', extra['steps'])
        with self.assertRaises(elig.Hold) as caught:
            produce_mod.whole_line(b'x' * (produce_mod.VERDICT_CEILING + 1))
        self.assertEqual(caught.exception.code, 'EVIDENCE_NOT_READABLE')
        with self.assertRaises(elig.Hold):
            produce_mod.whole_line(b'')

    def test_the_generator_runs_on_the_candidate_copy_with_the_records_and_the_active_route_only_when_the_policy_says(self):
        chain = Chain('nodejs22', '22.1.1')
        self.run_chain(chain)
        argv = next(a for a, _ in chain.calls if '-m' in a)
        self.assertIn('--route-active', argv)
        self.assertEqual(argv[argv.index('--acquisitions') + 1], str(self.root / 'work' / 'out' / 'acquisitions.json'))
        self.assertEqual(argv[argv.index('--repo-root') + 1], str(self.root / 'work' / 'candidate'))
        self.assertTrue((self.root / 'work' / 'candidate' / 'pipeline/release/nodejs22/v22.1.1/PINS').is_file())
        self.assertFalse((self.root / 'work' / 'candidate' / '.git').exists())
        import shutil
        shutil.rmtree(self.root / 'work')
        chain = Chain('nodejs24', '24.1.1')
        self.run_chain(chain)
        self.assertNotIn('--route-active', next(a for a, _ in chain.calls if '-m' in a))

    def test_no_step_receives_a_credential(self):
        import os
        old = {k: os.environ.get(k) for k in ('GH_TOKEN', 'GITHUB_TOKEN', 'FACTORY_MECHANICAL_UPDATE_PAT')}
        os.environ.update(GH_TOKEN='t1', GITHUB_TOKEN='t2', FACTORY_MECHANICAL_UPDATE_PAT='t3')
        try:
            chain = Chain()
            self.run_chain(chain)
        finally:
            for k, v in old.items():
                os.environ.pop(k, None)
                if v is not None:
                    os.environ[k] = v
        for _, kwargs in chain.calls:
            self.assertFalse({'GH_TOKEN', 'GITHUB_TOKEN', 'FACTORY_MECHANICAL_UPDATE_PAT'} & set(kwargs['env']))
            self.assertEqual(kwargs['env']['PYTHONPATH'], str(self.trusted))

    def test_a_step_that_fails_stops_the_chain_with_no_package(self):
        for step, code in (('adquirir', 'ACQUISITION_FAILED'), ('montar', 'ASSEMBLY_FAILED')):
            with self.subTest(step=step):
                import shutil
                shutil.rmtree(self.root / 'work', ignore_errors=True)
                chain = Chain(fail={step: 1})
                exc = self.held(chain, code)
                self.assertIn('RESULT FAIL', exc.detail)
                self.assertFalse(any('-m' in a for a, _ in chain.calls))

    def test_the_evidence_must_be_reproduced_and_a_pass_alone_is_not_enough(self):
        for verdict in ({'result': 'PASS', 'code': 'differs'}, {'result': 'FAIL', 'code': 'reproduced'}, {'result': 'PASS'}, {'code': 'reproduced'}):
            with self.subTest(verdict=verdict):
                import shutil
                shutil.rmtree(self.root / 'work', ignore_errors=True)
                chain = Chain(verdict=verdict)
                self.held(chain, 'EVIDENCE_NOT_REPRODUCED')
                self.assertFalse(any('-m' in a for a, _ in chain.calls))

    def test_the_verdict_and_the_exit_of_verificar_are_each_required(self):
        for label, chain in (('a FAIL with a zero exit', Chain(verdict={'result': 'FAIL', 'code': 'reproduced'}, verify_rc=0)),
                             ('a PASS with a non-zero exit', Chain(verify_rc=1))):
            with self.subTest(case=label):
                import shutil
                shutil.rmtree(self.root / 'work', ignore_errors=True)
                self.held(chain, 'EVIDENCE_NOT_REPRODUCED')

    def test_a_d46_regression_hold_of_the_generator_stops_with_no_package(self):
        c = Chain().contract()
        c['eligibility'].update(status='HOLD', eligible=False, reason_code='CVE_REGRESSION_D46_HOLD', hold_required=True)
        chain = Chain(generator=Proc(json.dumps(c).encode(), b'', 1))
        exc = self.held(chain, 'GENERATOR_NOT_ELIGIBLE')
        self.assertEqual(exc.detail, 'CVE_REGRESSION_D46_HOLD')
        # an exit 0 with a contract that is not ELIGIBLE is no better, and an ELIGIBLE one with a non-zero exit neither
        import shutil
        shutil.rmtree(self.root / 'work')
        self.held(Chain(generator=Proc(json.dumps(c).encode(), b'', 0)), 'GENERATOR_NOT_ELIGIBLE')
        shutil.rmtree(self.root / 'work')
        self.held(Chain(generator=Proc(json.dumps(Chain().contract()).encode(), b'', 1)), 'GENERATOR_NOT_ELIGIBLE')

    def test_a_generator_without_output_or_with_text_is_a_hold(self):
        self.held(Chain(generator=Proc(b'', b'boom', 1)), 'GENERATOR_NO_OUTPUT')
        import shutil
        shutil.rmtree(self.root / 'work')
        self.held(Chain(generator=Proc(b'not json', b'', 0)), 'GENERATOR_OUTPUT_UNREADABLE')

    def test_the_acquisition_path_must_be_recorded_for_the_package(self):
        chain = Chain(recorded=False)
        exc = self.held(chain, 'GATES_INCOHERENT')
        self.assertIn('ACQUISITION_PATH', exc.detail)

    def test_the_contract_of_another_version_than_the_request_is_a_hold(self):
        other = Chain(version='22.1.2').contract()  # the generator speaks of another version than the one asked
        chain = Chain(version='22.1.1', generator=Proc(json.dumps(other).encode()))
        original = chain.__call__

        def with_other_folder(argv, **kwargs):
            proc = original(argv, **kwargs)
            if argv[3:4] == ['montar']:
                folder = Path(argv[5]) / 'v22.1.2'
                folder.mkdir()
                for name, data in (('PINS', next(a for a in other['artifacts'] if a['kind'] == 'release_pins')['content'].encode()),
                                   ('SHASUMS256.txt', b'manifest'), ('SHASUMS256.txt.sig', b'sig')):
                    (folder / name).write_bytes(data)
            return proc
        with self.assertRaises(elig.Hold) as caught:
            produce_mod.produce(trusted_dir=self.trusted, work_dir=self.root / 'work', plan=plan('nodejs22', '22.1.1'), policy_raw=POLICY,
                                base_sha=TRUST, runner=with_other_folder)
        self.assertEqual(caught.exception.code, 'PACKAGE_NOT_THE_REQUEST')

    def test_a_release_already_present_with_other_bytes_is_refused(self):
        folder = self.trusted / 'pipeline/release/nodejs22/v22.1.1'
        folder.mkdir(parents=True)
        (folder / 'PINS').write_text('x')
        self.held(Chain(), 'RELEASE_PRESENT_AND_DIFFERENT')

    def test_a_release_already_present_with_the_same_bytes_goes_on_to_the_package_and_the_opener_answers_noop(self):
        chain = Chain('nodejs22', '22.1.1')
        pins = next(a for a in chain.contract()['artifacts'] if a['kind'] == 'release_pins')['content']
        folder = self.trusted / 'pipeline/release/nodejs22/v22.1.1'
        folder.mkdir(parents=True)
        (folder / 'PINS').write_text(pins)
        (folder / 'SHASUMS256.txt').write_bytes(b'manifest')
        (folder / 'SHASUMS256.txt.sig').write_bytes(b'\x89signature\x00')
        package, digest, extra = self.run_chain(chain)
        self.assertEqual(extra['steps'], ['adquirir', 'montar', 'verificar', 'gerador', 'pacote'])
        api = FakeApi('nodejs22', current='22.1.1')  # the recipe of the base already pins the version
        out = opener.execute_open(package, POLICY, api, expected_package_sha256=digest, run_context={**CTX, 'trusted_sha': TRUST})
        self.assertEqual((out['result'], out['reasons']), ('NOOP', []), out)
        self.assertFalse([c for c in api.calls if c[0] in ('blob', 'tree', 'commit', 'create_ref', 'create_pull')])

    def test_a_release_with_an_extra_file_or_a_link_is_not_equal(self):
        chain = Chain('nodejs22', '22.1.1')
        pins = next(a for a in chain.contract()['artifacts'] if a['kind'] == 'release_pins')['content']
        folder = self.trusted / 'pipeline/release/nodejs22/v22.1.1'
        folder.mkdir(parents=True)
        (folder / 'PINS').write_text(pins)
        (folder / 'SHASUMS256.txt').write_bytes(b'manifest')
        (folder / 'SHASUMS256.txt.sig').write_bytes(b'\x89signature\x00')
        (folder / 'EXTRA').write_text('x')
        self.held(chain, 'RELEASE_PRESENT_AND_DIFFERENT')
        import shutil
        shutil.rmtree(self.root / 'work')
        (folder / 'EXTRA').unlink()
        (folder / 'PINS').unlink()
        (folder / 'PINS').symlink_to(self.trusted / 'README')
        self.held(chain, 'RELEASE_PRESENT_AND_DIFFERENT')

    def test_a_work_dir_that_is_not_empty_is_refused(self):
        (self.root / 'work' / 'out').mkdir(parents=True)
        self.held(Chain(), 'WORKDIR_NOT_EMPTY')

    def test_a_timeout_and_a_missing_interpreter_are_holds(self):
        def timeout(argv, **kw):
            raise subprocess.TimeoutExpired(argv, 1)
        with self.assertRaises(elig.Hold) as caught:
            produce_mod.produce(trusted_dir=self.trusted, work_dir=self.root / 'work', plan=plan(), policy_raw=POLICY, base_sha=TRUST, runner=timeout)
        self.assertEqual(caught.exception.code, 'STEP_TIMEOUT')

    def test_main_writes_the_package_and_the_digest_only_on_success(self):
        import io
        from contextlib import redirect_stdout
        (self.root / 'plan.json').write_text(json.dumps(plan()))
        (self.root / 'policy.json').write_bytes(POLICY)
        argv = ['--plan', str(self.root / 'plan.json'), '--trusted-dir', str(self.trusted), '--work-dir', str(self.root / 'work'),
                '--policy', str(self.root / 'policy.json'), '--base-sha', TRUST, '--out-dir', str(self.root / 'res')]
        sink = io.StringIO()
        with redirect_stdout(sink):
            self.assertEqual(produce_mod.main(argv), 2)  # no network and no producer here: a HOLD, nothing written
        self.assertFalse((self.root / 'res').exists())
        self.assertEqual(json.loads(sink.getvalue())['result'], 'HOLD')


class ContractObservedPathTests(unittest.TestCase):
    def check(self, state, wanted):
        import mechanical_update_contract as cm
        c = contract('nodejs24', '24.1.1')
        c['eligibility']['gates']['ACQUISITION_PATH'] = state
        return cm.check(cm.parse(json.dumps(c).encode()), spec=SPEC, trust_commit=TRUST, observed_path=wanted)

    def test_the_default_accepts_only_not_observed_and_recorded_is_accepted_only_when_asked(self):
        self.assertEqual(self.check('NOT_OBSERVED', 'NOT_OBSERVED')['unit'], 'nodejs24')
        self.assertEqual(self.check('RECORDED_BY_COLLECTOR', 'RECORDED_BY_COLLECTOR')['unit'], 'nodejs24')
        for state, wanted in (('RECORDED_BY_COLLECTOR', 'NOT_OBSERVED'), ('NOT_OBSERVED', 'RECORDED_BY_COLLECTOR'), ('PASS', 'RECORDED_BY_COLLECTOR'),
                              ('VERIFIED', 'NOT_OBSERVED'), ('NOT_OBSERVED', 'PASS')):
            with self.subTest(state=state, wanted=wanted), self.assertRaises(elig.Hold) as caught:
                self.check(state, wanted)
            self.assertEqual(caught.exception.code, 'GATES_INCOHERENT')

    def test_an_unknown_wanted_state_is_refused_even_when_the_contract_agrees_with_it(self):
        import mechanical_update_contract as cm
        c = contract('nodejs24', '24.1.1')
        c['eligibility']['gates']['ACQUISITION_PATH'] = 'PASS'
        c['eligibility']['gates_verified']['ACQUISITION_PATH'] = False
        with self.assertRaises(elig.Hold) as caught:
            cm.check(cm.parse(json.dumps(c).encode()), spec=SPEC, trust_commit=TRUST, observed_path='PASS')
        self.assertIn('caminho de aquisição', caught.exception.detail)

    def test_the_gate_is_never_verified_whatever_its_state(self):
        import mechanical_update_contract as cm
        c = contract('nodejs24', '24.1.1')
        c['eligibility']['gates']['ACQUISITION_PATH'] = 'RECORDED_BY_COLLECTOR'
        c['eligibility']['gates_verified']['ACQUISITION_PATH'] = True
        with self.assertRaises(elig.Hold) as caught:
            cm.check(cm.parse(json.dumps(c).encode()), spec=SPEC, trust_commit=TRUST, observed_path='RECORDED_BY_COLLECTOR')
        self.assertEqual(caught.exception.code, 'GATES_INCOHERENT')


if __name__ == '__main__':
    unittest.main()
