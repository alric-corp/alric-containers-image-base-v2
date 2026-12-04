"""The opener of the class coverage_evidence (#218): the package, the branch, the removals and the refusals. API injected: no network, no Git, no PR."""
import base64
import hashlib
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'pipeline' / 'scripts'))
sys.path.insert(0, str(ROOT / 'build_tests'))
import mechanical_update_coverage as cov  # noqa: E402
import mechanical_update_eligibility as elig  # noqa: E402
import mechanical_update_open as opener  # noqa: E402
import mechanical_update_package as package_mod  # noqa: E402
import mechanical_update_verify as verify  # noqa: E402
from mechanical_update_eligibility import Hold  # noqa: E402
from test_mechanical_update_eligibility import BASE, POLICY  # noqa: E402
from test_mechanical_update_open import CTX, FakeApi, digest  # noqa: E402

UNIT, VERSION = 'nodejs22', '22.99.1'
PREFIX = f'pipeline/release/{UNIT}/'
OLD_CUT = [PREFIX + 'coverage/d46-sources/old/MANIFEST.json', PREFIX + 'coverage/d46-sources/old/cna/CVE-2020-1.json']


def proposal():
    closure = b'{"closure": 1}\n'
    raw = {PREFIX + 'coverage/assessment.json': b'{"subjects": []}\n', PREFIX + 'coverage/non-regression.json': b'{"d46": 1}\n',
           PREFIX + f'coverage/d41-closure/{hashlib.sha256(closure).hexdigest()}.json': closure,
           PREFIX + 'coverage/d46-sources/MANIFEST.json': b'{"cut": 1}\n', PREFIX + 'coverage/d46-sources/cna/CVE-2026-1.json': b'{"cve": 1}\n',
           PREFIX + f'v{VERSION}/PINS': b'pins\n', PREFIX + f'v{VERSION}/SHASUMS256.txt': b'sums\n', PREFIX + f'v{VERSION}/SHASUMS256.txt.sig': b'sig\n'}
    return raw


IDENT = cov.capture_identity(777, 2, 'sha256:' + 'a' * 64, BASE)


def make_package(raw=None, **over):
    raw = proposal() if raw is None else raw
    package = {'class': cov.CLASS, 'unit': UNIT, 'version': VERSION, 'base_sha': BASE, 'capture': IDENT,
               'files': [{'path': p, 'sha256': hashlib.sha256(d).hexdigest(), 'content_b64': base64.b64encode(d).decode()} for p, d in sorted(raw.items())]}
    package.update(over)
    return package


class CoverageApi(FakeApi):
    def create_pull(self, branch, base_ref, title, body):
        self.bodies = getattr(self, 'bodies', []) + [body]
        return super().create_pull(branch, base_ref, title, body)

    def __init__(self, versions=('v22.23.5', 'v22.9.9'), cut=OLD_CUT):
        super().__init__(unit=UNIT)
        self.versions, self.cut = list(versions), list(cut)

    def release_versions(self, sha, unit):
        self.calls.append(('release_versions', unit))
        return self.versions + ['coverage', 'README.md']

    def paths_under(self, sha, prefix):
        self.calls.append(('paths_under', prefix))
        return [p for p in self.cut if p.startswith(prefix)]


class CoverageOpenTests(unittest.TestCase):
    def setUp(self):
        patcher = mock.patch.object(elig, 'COVERAGE_CLASS_ENABLED', True)
        patcher.start()
        self.addCleanup(patcher.stop)

    def run_open(self, api, package=None):
        package = make_package() if package is None else package
        return opener.execute_open(package, POLICY, api, expected_package_sha256=digest(package), run_context=CTX)

    def held(self, code, package=None, api=None):
        api = api or CoverageApi()
        out = self.run_open(api, package)
        self.assertEqual((out['result'], [r['code'] for r in out['reasons']]), ('HOLD', [code]), out)
        self.assertEqual(api.writes(), [])  # a refusal never reaches the first visible write
        return out

    def test_the_package_is_opened_on_the_branch_the_verify_job_recognises_and_the_old_cut_is_removed(self):
        api = CoverageApi()
        out = self.run_open(api)
        self.assertEqual((out['result'], out['branch']), ('OPENED', 'mechanical/nodejs22-coverage-22.99.1'), out)
        self.assertEqual(verify.coverage_target(out['branch']), (UNIT, VERSION))  # the verify job takes this PR for the class, nothing else does
        tree = next(c for c in api.calls if c[0] == 'tree')
        self.assertEqual(sorted(tree[2]), sorted([*proposal(), *OLD_CUT]))
        self.assertEqual(api.commits[out['head_sha']]['parents'], [BASE])
        self.assertIn('coverage evidence', next(c for c in api.calls if c[0] == 'pull')[3])
        self.assertEqual(api.refs, {out['branch']: out['head_sha']})

    def test_only_the_files_of_the_old_cut_are_removed_never_one_the_new_package_holds_or_one_of_another_folder(self):
        kept = PREFIX + 'coverage/d46-sources/MANIFEST.json'  # present in the old tree AND in the package: replaced, not removed
        api = CoverageApi(cut=[*OLD_CUT, kept])
        removed = []
        original = api.create_tree

        def spy(base, entries):
            removed.extend(e['path'] for e in entries if e['sha'] is None)
            return original(base, entries)
        api.create_tree = spy
        self.run_open(api)
        self.assertEqual(sorted(removed), sorted(OLD_CUT))
        self.assertEqual([c[1] for c in api.calls if c[0] == 'paths_under'], [PREFIX + 'coverage/d46-sources/'])

    def test_the_class_is_off_in_the_code_nothing_is_opened_for_it(self):
        with mock.patch.object(elig, 'COVERAGE_CLASS_ENABLED', False):
            self.held('CLASS_NOT_ENABLED')

    def test_a_package_that_is_not_exactly_the_class_is_refused_before_any_write(self):
        raw = proposal()
        cases = {
            'unknown class': make_package(**{'class': 'version_update'}),
            'no class key is the recipe package, and it is not this one': {k: v for k, v in make_package().items() if k != 'class'},
            'extra key': make_package(extra=1),
            'unit outside the policy': make_package(unit='nodejs26'),
            'version of another line': make_package(version='24.1.1'),
            'a recipe file': make_package({**raw, 'pipeline/melange/image-base-nodejs-22.yaml': b'x\n'}),
            'a workflow': make_package({**raw, '.github/workflows/x.yml': b'x\n'}),
            'the release files of another version': make_package({**raw, PREFIX + 'v22.23.5/PINS': b'x\n'}),
            'a path with ..': make_package({**raw, PREFIX + 'coverage/d46-sources/../x': b'x\n'}),
            'no assessment': make_package({k: v for k, v in raw.items() if not k.endswith('coverage/assessment.json')}),
            'no closure': make_package({k: v for k, v in raw.items() if '/d41-closure/' not in k}),
            'no cut of the D46': make_package({k: v for k, v in raw.items() if '/d46-sources/' not in k}),
            'no release files': make_package({k: v for k, v in raw.items() if '/v22.99.1/' not in k}),
            'an empty file': make_package({**raw, PREFIX + 'coverage/d46-sources/empty': b''}),
            'a file over the limit of the class': make_package({**raw, PREFIX + 'coverage/d46-sources/big': b'x' * (cov.MAX_FILE_BYTES + 1)}),
            'more than the files of the class': make_package({**raw, **{PREFIX + f'coverage/d46-sources/f{i}': b'x' for i in range(cov.MAX_FILES)}}),
        }
        for label, package in cases.items():
            with self.subTest(case=label):
                api = CoverageApi()
                out = self.run_open(api, package)
                self.assertEqual(out['result'], 'HOLD', out)
                self.assertEqual(api.writes(), [])
                self.assertNotIn('tree', [c[0] for c in api.calls])
        wrong = make_package()
        wrong['files'][0]['sha256'] = '0' * 64
        self.held('PACKAGE_INVALID', wrong)
        dup = make_package()
        dup['files'].append(dict(dup['files'][0]))
        self.held('PACKAGE_INVALID', dup)
        tampered = make_package()
        out = opener.execute_open(tampered, POLICY, CoverageApi(), expected_package_sha256='0' * 64, run_context=CTX)
        self.assertEqual(out['reasons'][0]['code'], 'PACKAGE_TAMPERED')

    def test_the_pr_is_opened_naming_the_capture_and_a_package_without_a_valid_one_is_refused(self):
        # P2-2: the identity travels in the package (part of its digest) to the one line of the PR body that the verify job compares
        api = CoverageApi()
        self.assertEqual(self.run_open(api)['result'], 'OPENED')
        self.assertEqual(cov.parse_binding(api.bodies[0]), IDENT)
        other = cov.capture_identity(778, 1, 'sha256:' + 'c' * 64, BASE)
        self.assertNotEqual(package_mod.package_sha256(make_package()), package_mod.package_sha256(make_package(capture=other)))  # two captures, two packages
        for label, package in (('no capture', {k: v for k, v in make_package().items() if k != 'capture'}), ('an empty identity', make_package(capture={})),
                               ('a capture of another protected commit', make_package(capture=cov.capture_identity(777, 2, 'sha256:' + 'a' * 64, 'd' * 40))),
                               ('a digest that is not a sha256', make_package(capture={**IDENT, 'digest': 'a' * 64}))):
            with self.subTest(case=label):
                api = CoverageApi()
                out = self.run_open(api, package)
                self.assertEqual(out['result'], 'HOLD', out)
                self.assertEqual(api.writes(), [])

    def test_a_release_the_base_has_is_a_noop_an_older_one_is_a_hold_and_a_base_without_release_is_a_hold(self):
        api = CoverageApi(versions=(f'v{VERSION}', 'v22.23.5'))
        out = self.run_open(api)
        self.assertEqual((out['result'], out['current_version']), ('NOOP', VERSION))
        self.assertEqual(api.writes(), [])
        self.held('VERSION_NOT_NEWER', api=CoverageApi(versions=('v22.100.0',)))
        self.held('NO_APPROVED_RELEASE', api=CoverageApi(versions=()))

    def test_a_moved_develop_a_closed_pull_and_a_different_branch_are_refused_like_the_recipe_update(self):
        api = CoverageApi()
        api.develop = 'c' * 40
        self.held('BASE_CHANGED', api=api)
        api = CoverageApi()
        api.pulls.append({'number': 9, 'state': 'closed', 'head_sha': 'a' * 40, 'base_ref': 'develop', 'base_sha': BASE, 'head_ref': 'mechanical/nodejs22-coverage-22.99.1',
                          'draft': False})
        self.held('PULL_CLOSED_FOR_BRANCH', api=api)
        first = CoverageApi()
        self.assertEqual(self.run_open(first)['result'], 'OPENED')
        again = self.run_open(first)  # the same package on the same base: the very PR, nothing written twice
        self.assertEqual(again['result'], 'EXISTING', again)
        self.assertEqual(len([c for c in first.calls if c[0] == 'create_ref']), 1)


class CoveragePackageTests(unittest.TestCase):
    def capture(self, raw=None):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        for path, data in (proposal() if raw is None else raw).items():
            (root / 'proposta' / path).parent.mkdir(parents=True, exist_ok=True)
            (root / 'proposta' / path).write_bytes(data)
        return root

    def test_the_package_is_the_proposal_of_the_capture_copied_as_published(self):
        package = package_mod.build_coverage_package(self.capture(), UNIT, VERSION, BASE, POLICY, IDENT)
        self.assertEqual(package, make_package())
        self.assertEqual({e['path']: base64.b64decode(e['content_b64']) for e in package['files']}, proposal())

    def test_a_proposal_that_is_not_of_the_class_or_not_plain_is_refused(self):
        with self.assertRaises(Hold) as caught:
            package_mod.build_coverage_package(self.capture({**proposal(), '.github/workflows/x.yml': b'x\n'}), UNIT, VERSION, BASE, POLICY, IDENT)
        self.assertEqual(caught.exception.code, 'PACKAGE_OUTSIDE_POLICY')
        root = self.capture()
        (root / 'proposta' / 'link').symlink_to(root)
        with self.assertRaises(Hold) as caught:
            package_mod.build_coverage_package(root, UNIT, VERSION, BASE, POLICY, IDENT)
        self.assertEqual(caught.exception.code, 'FILE_NOT_PLAIN')
        empty = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, empty)
        with self.assertRaises(Hold) as caught:
            package_mod.build_coverage_package(empty, UNIT, VERSION, BASE, POLICY, IDENT)
        self.assertEqual(caught.exception.code, 'CAPTURE_NOT_UNPACKED')
        with self.assertRaises(Hold):
            package_mod.build_coverage_package(self.capture(), UNIT, VERSION, 'main', POLICY, IDENT)

    def test_the_package_json_is_stable_so_its_digest_names_the_same_bytes(self):
        one = package_mod.build_coverage_package(self.capture(), UNIT, VERSION, BASE, POLICY, IDENT)
        two = package_mod.build_coverage_package(self.capture(), UNIT, VERSION, BASE, POLICY, IDENT)
        self.assertEqual(package_mod.package_sha256(one), package_mod.package_sha256(two))
        json.dumps(one)


if __name__ == '__main__':
    unittest.main()
