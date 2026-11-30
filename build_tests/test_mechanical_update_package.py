"""Contraprovas do construtor do pacote do abridor (#218): arquivos do contrato e da pasta produzida, sem rede e sem Git."""
import copy
import hashlib
import io
import json
from contextlib import redirect_stdout
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'pipeline' / 'scripts'))
sys.path.insert(0, str(ROOT / 'build_tests'))
import mechanical_update_eligibility as elig  # noqa: E402
import mechanical_update_open as opener  # noqa: E402
import mechanical_update_package as package_mod  # noqa: E402
from test_mechanical_update_contract import SPEC, TRUST, VERSION, contract  # noqa: E402
from test_mechanical_update_eligibility import POLICY  # noqa: E402
from test_mechanical_update_open import CTX, FakeApi  # noqa: E402

MANIFEST = b'manifest'          # the fixture contract pins h('manifest') as the manifest hash
SIGNATURE = b'\x89signature\x00'


def produced_tree(root, unit='nodejs24', version=VERSION, pins=None, extra=()):
    c = contract(unit, version)
    folder = Path(root) / f'v{version}'
    folder.mkdir(parents=True)
    pins_text = pins if pins is not None else next(a for a in c['artifacts'] if a['kind'] == 'release_pins')['content']
    (folder / 'PINS').write_text(pins_text)
    (folder / 'SHASUMS256.txt').write_bytes(MANIFEST)
    (folder / 'SHASUMS256.txt.sig').write_bytes(SIGNATURE)
    for name in extra:
        (folder / name).write_text('x')
    return c


class PackageTests(unittest.TestCase):
    def build(self, c, root, base=TRUST):
        return package_mod.build_package(json.dumps(c).encode(), root, POLICY, base)

    def test_a_contract_and_its_produced_folder_make_the_closed_package(self):
        for unit, count in (('nodejs24', 4), ('nodejs22', 6)):
            with self.subTest(unit=unit), tempfile.TemporaryDirectory() as root:
                c = produced_tree(root, unit)
                package = self.build(c, root)
                self.assertEqual((package['unit'], package['version'], package['base_sha'], len(package['files'])), (unit, VERSION, TRUST, count))
                self.assertEqual([f['path'] for f in package['files']], sorted(f['path'] for f in package['files']))
                self.assertEqual(set(package), opener.PACKAGE_KEYS)

    def test_the_package_is_accepted_by_the_opener_and_opens_the_pr(self):
        for unit in ('nodejs24', 'nodejs22'):
            with self.subTest(unit=unit), tempfile.TemporaryDirectory() as root:
                version = f'{unit[-2:]}.1.4'  # the opener takes only a version of the line of the unit
                c = produced_tree(root, unit, version)
                package = self.build(c, root)
                api = FakeApi(unit)
                out = opener.execute_open(package, POLICY, api, expected_package_sha256=package_mod.package_sha256(package),
                                          run_context={**CTX, 'trusted_sha': TRUST})
                self.assertEqual((out['result'], out['branch']), ('OPENED', f'mechanical/{unit}-{version}'), out)

    def test_the_package_hash_is_the_one_the_opener_computes(self):
        with tempfile.TemporaryDirectory() as root:
            package = self.build(produced_tree(root), root)
            self.assertEqual(package_mod.package_sha256(package), hashlib.sha256(
                json.dumps(package, sort_keys=True, separators=(',', ':')).encode()).hexdigest())

    def test_the_contract_is_judged_for_the_observed_base(self):
        with tempfile.TemporaryDirectory() as root:
            c = produced_tree(root)
            with self.assertRaises(elig.Hold) as caught:
                self.build(c, root, base='c' * 40)
            self.assertEqual(caught.exception.code, 'TRUST_COMMIT_MISMATCH')
            c['eligibility']['status'] = 'HOLD'
            with self.assertRaises(elig.Hold):
                self.build(c, root)

    def test_the_pins_of_the_producer_must_be_the_pins_of_the_contract(self):
        with tempfile.TemporaryDirectory() as root:
            c = produced_tree(root, pins='pins of something else\n')
            with self.assertRaises(elig.Hold) as caught:
                self.build(c, root)
            self.assertEqual(caught.exception.code, 'PINS_NOT_THE_CONTRACT')

    def test_the_manifest_must_be_the_one_the_lock_pins_and_the_signature_is_not_judged_here(self):
        with tempfile.TemporaryDirectory() as root:
            c = produced_tree(root)
            (Path(root) / f'v{VERSION}' / 'SHASUMS256.txt').write_bytes(b'another manifest')
            with self.assertRaises(elig.Hold) as caught:
                self.build(c, root)
            self.assertEqual(caught.exception.code, 'PACKAGE_FILE_NOT_THE_CONTRACT')
        with tempfile.TemporaryDirectory() as root:
            c = produced_tree(root)
            (Path(root) / f'v{VERSION}' / 'SHASUMS256.txt.sig').write_bytes(b'a different signature')
            self.assertEqual(self.build(c, root)['version'], VERSION)  # no hash of the contract pins it: the producer verified it

    def test_the_produced_folder_has_exactly_the_three_files(self):
        for label, extra in (('an extra file', ('EXTRA',)), ('a second file', ('PINS.bak', 'notes'))):
            with self.subTest(case=label), tempfile.TemporaryDirectory() as root:
                c = produced_tree(root, extra=extra)
                with self.assertRaises(elig.Hold) as caught:
                    self.build(c, root)
                self.assertEqual(caught.exception.code, 'PRODUCED_FOLDER_NOT_THE_RELEASE')
        for victim in package_mod.RELEASE_NAMES:
            with self.subTest(missing=victim), tempfile.TemporaryDirectory() as root:
                c = produced_tree(root)
                (Path(root) / f'v{VERSION}' / victim).unlink()
                with self.assertRaises(elig.Hold) as caught:
                    self.build(c, root)
                self.assertEqual(caught.exception.code, 'PRODUCED_FOLDER_NOT_THE_RELEASE')
        with tempfile.TemporaryDirectory() as root:
            c = contract()
            with self.assertRaises(elig.Hold):
                self.build(c, root)  # no folder at all

    def test_a_link_in_the_produced_folder_is_never_followed(self):
        with tempfile.TemporaryDirectory() as root:
            c = produced_tree(root)
            target = Path(root) / 'elsewhere'
            target.write_bytes(MANIFEST)
            sig = Path(root) / f'v{VERSION}' / 'SHASUMS256.txt.sig'
            sig.unlink()
            sig.symlink_to(target)
            with self.assertRaises(elig.Hold) as caught:
                self.build(c, root)
            self.assertEqual(caught.exception.code, 'PRODUCED_FILE_UNREADABLE')
        with tempfile.TemporaryDirectory() as root:
            c = produced_tree(root)
            real = Path(root) / f'v{VERSION}'
            moved = Path(root) / 'real'
            real.rename(moved)
            real.symlink_to(moved)
            with self.assertRaises(elig.Hold) as caught:
                self.build(c, root)
            self.assertEqual(caught.exception.code, 'PRODUCED_FOLDER_NOT_THE_RELEASE')

    def test_an_artifact_the_contract_does_not_pin_to_its_hash_is_refused_by_the_consumer(self):
        with tempfile.TemporaryDirectory() as root:
            c = produced_tree(root)
            c['artifacts'][0]['content'] = 'changed'
            with self.assertRaises(elig.Hold) as caught:
                self.build(c, root)
            self.assertEqual(caught.exception.code, 'ARTIFACT_HASH_MISMATCH')

    def test_a_file_too_large_or_empty_is_refused(self):
        with tempfile.TemporaryDirectory() as root:
            c = produced_tree(root)
            (Path(root) / f'v{VERSION}' / 'SHASUMS256.txt.sig').write_bytes(b'')
            with self.assertRaises(elig.Hold) as caught:
                self.build(c, root)
            self.assertEqual(caught.exception.code, 'PACKAGE_TOO_LARGE')
        with tempfile.TemporaryDirectory() as root:
            c = produced_tree(root)
            (Path(root) / f'v{VERSION}' / 'SHASUMS256.txt.sig').write_bytes(b'x' * (opener.MAX_BYTES + 1))
            with self.assertRaises(elig.Hold) as caught:
                self.build(c, root)
            self.assertEqual(caught.exception.code, 'PACKAGE_TOO_LARGE')


class MainTests(unittest.TestCase):
    def run_main(self, root, c, base=TRUST):
        (Path(root) / 'contract.json').write_text(json.dumps(c))
        (Path(root) / 'policy.json').write_bytes(POLICY)
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            code = package_mod.main(['--contract', str(Path(root) / 'contract.json'), '--produced', str(Path(root) / 'produced'),
                                     '--policy', str(Path(root) / 'policy.json'), '--base-sha', base, '--out-dir', str(Path(root) / 'out')])
        return code, json.loads(buffer.getvalue())

    def test_the_outputs_are_the_package_and_the_hash_the_open_job_checks(self):
        with tempfile.TemporaryDirectory() as root:
            c = produced_tree(Path(root) / 'produced')
            code, printed = self.run_main(root, c)
            self.assertEqual((code, printed['result']), (0, 'PACKAGE'), printed)
            package = json.loads((Path(root) / 'out/package.json').read_text())
            self.assertEqual((Path(root) / 'out/package.sha256').read_text().strip(), package_mod.package_sha256(package))
            self.assertEqual(printed['package_sha256'], package_mod.package_sha256(package))

    def test_a_hold_writes_nothing_and_exits_nonzero(self):
        with tempfile.TemporaryDirectory() as root:
            c = produced_tree(Path(root) / 'produced', pins='other\n')
            code, printed = self.run_main(root, c)
            self.assertEqual((code, printed['result'], printed['reasons'][0]['code']), (2, 'HOLD', 'PINS_NOT_THE_CONTRACT'))
            self.assertFalse((Path(root) / 'out').exists())
        with tempfile.TemporaryDirectory() as root:
            (Path(root) / 'contract.json').write_text('{"a": 1, "a": 2}')
            (Path(root) / 'policy.json').write_bytes(POLICY)
            buffer = io.StringIO()
            with redirect_stdout(buffer):
                code = package_mod.main(['--contract', str(Path(root) / 'contract.json'), '--produced', str(root), '--policy', str(Path(root) / 'policy.json'),
                                         '--base-sha', TRUST, '--out-dir', str(Path(root) / 'out')])
            self.assertEqual(code, 2)


if __name__ == '__main__':
    unittest.main()
