"""Offline tests of pipeline/scripts/cycle_necessity.py, the second source of the need for a cycle (#239; D59 section 7).

What is proven here, and how:

* the order of apk versions, against the pairs the apk-tools grammar fixes and against REAL version histories of the Wolfi
  index of 2026-11-24 (python-3.13 and glibc, kept in the order the index lists them, which is the order they were built);
* the signed index: a signed ``APKINDEX.tar.gz`` made with a throwaway key (``support_signed_index``) and read by the
  reader of ``tools/wolfi_monitor``; a tampered index, another key, another key name, an unsigned index, a record of
  another architecture, an empty one and a stale one are all Unread;
* the SBOM of the baseline build (the SPDX documents of the real artifact of run 45294038230, reduced to the packages
  and versions the reader uses), the comparison with the index and each way it can be undecidable;
* the vendors: the real shape of the official ``releases.json`` of .NET 10 and of the signed Node manifest, the two
  channels that must agree, the band of the SDK, the closed verifier call, and the fetcher that only reads official hosts.

What is not proven here: the real sites (the local evaluation of the delivery read them), and the OpenPGP check itself (it is
the repository's ``verify-release.sh``, tested by its own suite). No network, no AWS.

Run from the repository root:
    <python> -m unittest discover -s build_tests -t build_tests -p 'test_cycle_necessity.py' -v
CYCLE_NECESSITY_SOURCE replaces the module under test (the mutants script uses it).
"""
import functools
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import tempfile
import types
import unittest
import warnings
import zipfile

import support_signed_index as signed

ROOT = Path(__file__).resolve().parents[1]
SOURCE = Path(os.environ.get('CYCLE_NECESSITY_SOURCE', ROOT / 'pipeline/scripts/cycle_necessity.py'))
spec = importlib.util.spec_from_file_location('cycle_necessity', SOURCE)
necessity = importlib.util.module_from_spec(spec)
spec.loader.exec_module(necessity)

from support_signed_index import (ARCHES, BUILT, KEY, MEMBERS, NOW, REAL_GLIBC, REAL_PYTHON, REAL_RUNTIME, digest, index_of,
                                  sbom_zip, spdx)


class VersionOrderTests(unittest.TestCase):
    ASCENDING = [
        ('1', '1.0'), ('1.0', '1.0.1'), ('1.9', '1.10'), ('1.2.3', '1.10'), ('1.0', '1.0a'), ('1.0a', '1.0b'), ('1.0z', '1.1'),
        ('1.0_alpha', '1.0_beta'), ('1.0_beta', '1.0_pre'), ('1.0_pre', '1.0_rc'), ('1.0_rc1', '1.0_rc2'), ('1.0_rc2', '1.0'),
        ('1.0', '1.0_cvs'), ('1.0_cvs', '1.0_svn'), ('1.0_svn', '1.0_git'), ('1.0_git', '1.0_hg'), ('1.0_hg', '1.0_p'),
        ('1.0_p1', '1.0_p2'), ('1.0', '1.0_p1'), ('1.0-r0', '1.0-r1'), ('1.0-r9', '1.0-r10'), ('1.0_git20260101-r0', '1.0_git20260102-r0'),
        ('1.0_p1-r5', '1.0a'), ('1.01', '1.1'), ('1.0', '1.00'), ('0_git20251111-r2', '0.1.2_git20230928-r3'),
        ('3.13.15-r8', '3.13.15_git20260912-r0'), ('3.13.18_git20261122-r0', '3.13.19-r0'), ('2.43-r9', '2.43-r10'),
        ('20230201-r40', '20230201-r41'), ('2026a-r0', '2026b-r0'), ('6.5_p20251123-r1', '6.5_p20251124-r0')]

    def test_each_pair_orders_the_way_apk_tools_does_and_the_reverse_is_the_opposite(self):
        for older, newer in self.ASCENDING:
            with self.subTest(older=older, newer=newer):
                self.assertEqual(necessity.compare_versions(older, newer), -1)
                self.assertEqual(necessity.compare_versions(newer, older), 1)
                self.assertEqual(necessity.compare_versions(older, older), 0)

    def test_the_real_histories_of_the_index_are_ascending_in_the_order_of_their_builds(self):
        for history in (REAL_PYTHON, REAL_GLIBC):
            ordered = sorted(history, key=functools.cmp_to_key(necessity.compare_versions))
            self.assertEqual(ordered, history)
            self.assertEqual(max(history, key=functools.cmp_to_key(necessity.compare_versions)), history[-1])

    def test_a_version_the_grammar_does_not_know_is_not_ordered(self):
        for bad in ('', 'x', '1.0-', '1.0-rx', '1..0', '1.0_unknown1', 'v1.0', '1.0 ', '1.0-r', None, 5, '1.0_p1_', '-r1'):
            with self.subTest(bad=bad):
                self.assertIsNone(necessity.parse_version(bad))
                self.assertIsNone(necessity.compare_versions(bad, '1.0'))
                self.assertIsNone(necessity.compare_versions('1.0', bad))

    def test_the_order_is_a_total_order_on_a_sample_of_the_real_grammar(self):
        sample = sorted({version for pair in self.ASCENDING for version in pair} | set(REAL_PYTHON) | set(REAL_GLIBC) | set(REAL_RUNTIME.values()))
        ordered = sorted(sample, key=functools.cmp_to_key(necessity.compare_versions))
        for position, left in enumerate(ordered):
            for right in ordered[position + 1:]:
                self.assertLessEqual(necessity.compare_versions(left, right), 0, (left, right))
        for left in sample:
            for middle in sample:
                for right in sample:
                    if necessity.compare_versions(left, middle) <= 0 and necessity.compare_versions(middle, right) <= 0:
                        self.assertLessEqual(necessity.compare_versions(left, right), 0, (left, middle, right))


class SignedIndexTests(unittest.TestCase):
    def read(self, raw, key=KEY, arch='x86_64', now=NOW):
        return necessity.read_index(raw, key, arch, now)

    def test_a_signed_index_is_read_with_its_facts(self):
        versions, facts = self.read(index_of({'python-3.13': ['3.13.17-r0', '3.13.18-r0'], 'glibc-2.44': ['2.44-r3']}))
        self.assertEqual(versions, {'python-3.13': ['3.13.17-r0', '3.13.18-r0'], 'glibc-2.44': ['2.44-r3']})
        self.assertEqual({key: facts[key] for key in ('arch', 'packages', 'signature', 'key_name', 'newest_package_built_at')},
                         {'arch': 'x86_64', 'packages': 3, 'signature': 'VERIFIED', 'key_name': 'wolfi-signing.rsa.pub',
                          'newest_package_built_at': '2026-11-24T06:00:00Z'})
        self.assertEqual(facts['key_sha256'], hashlib.sha256(KEY.encode()).hexdigest())

    def refused(self, raw, key=KEY, arch='x86_64', now=NOW):
        with self.assertRaises(necessity.Unread) as caught:
            self.read(raw, key, arch, now)
        self.assertEqual(caught.exception.code, 'WOLFI_INDEX_NOT_READ')
        return caught.exception.data

    def test_a_tampered_index_is_not_a_source(self):
        data = self.refused(signed.signed_index([signed.record('a', '1-r0', 'x86_64', BUILT)], tamper=True))
        self.assertIn('signature', data['reason'])

    def test_another_key_is_not_the_pinned_one(self):
        wolfi = (ROOT / necessity.WOLFI_KEY_PATH).read_text(encoding='utf-8')
        self.assertIn('signature', self.refused(index_of({'a': ['1-r0']}), key=wolfi)['reason'])          # the real Wolfi key does not verify a throwaway signature
        self.assertIn('signature', self.refused(index_of({'a': ['1-r0']}), key='not a key')['reason'])

    def test_a_key_name_that_is_not_the_pinned_one_is_refused_even_if_the_signature_verifies(self):
        raw = signed.signed_index([signed.record('a', '1-r0', 'x86_64', BUILT)], key_name='another.rsa.pub')
        self.assertIn('not the pinned one', self.refused(raw)['reason'])
        sample = (ROOT / 'tools/wolfi_monitor/tests/fixtures/APKINDEX-amostra.tar.gz').read_bytes()   # signed by openssl, not by this code
        key = (ROOT / 'tools/wolfi_monitor/tests/fixtures/chave-teste.rsa.pub').read_text(encoding='utf-8')
        data = self.refused(sample, key=key)
        self.assertIn('not the pinned one', data['reason'])                                          # it verifies; its key name is another

    def test_an_unsigned_a_broken_and_an_empty_index_are_refused(self):
        unsigned = signed._tar_gz([('APKINDEX', signed.record('a', '1-r0', 'x86_64', BUILT).encode())])
        for name, raw in (('unsigned', unsigned), ('garbage', b'not gzip at all'), ('empty', b''), ('truncated', index_of({'a': ['1-r0']})[:60])):
            with self.subTest(name):
                self.refused(raw)

    def test_a_record_of_another_architecture_or_an_index_without_records_is_refused(self):
        self.assertIn('architecture', self.refused(signed.signed_index([signed.record('a', '1-r0', 'aarch64', BUILT)]))['reason'])
        self.assertIn('architecture', self.refused(index_of({'a': ['1-r0']}), arch='aarch64')['reason'])
        self.assertIn('no package', self.refused(signed.signed_index([]))['reason'])

    def test_an_index_with_no_build_time_or_with_an_old_one_is_not_a_source(self):
        self.assertIn('no package or no build time', self.refused(signed.signed_index([signed.record('a', '1-r0', 'x86_64', None)]))['reason'])
        old = necessity.INDEX_MAX_AGE_DAYS * 86400
        self.read(index_of({'a': ['1-r0']}), now=BUILT + old)                                         # the last second it still counts
        data = self.refused(index_of({'a': ['1-r0']}), now=BUILT + old + 1)
        self.assertEqual((data['max_age_days'], data['newest_package_built_at']), (7, '2026-11-24T06:00:00Z'))
        self.assertIn('too old', data['reason'])
        self.read(index_of({'a': ['1-r0']}), now=BUILT - 86400)                                       # a clock a day behind is not an error
        self.refused(index_of({'a': ['1-r0']}), now=BUILT - 86401)                                    # an index from the future is

    def test_the_names_the_index_gives_are_text_and_a_record_may_have_any_version(self):
        versions, _ = self.read(signed.signed_index([signed.record('x++', 'not-a-version', 'x86_64', BUILT)]))
        self.assertEqual(versions, {'x++': ['not-a-version']})                                       # only the packages the baseline has are compared


class BaselineSbomTests(unittest.TestCase):
    def read(self, data, listed=None, members=MEMBERS, exclude=frozenset()):
        return necessity.baseline_packages(data, digest(data) if listed is None else listed, members, exclude)

    def refused(self, data, **kwargs):
        with self.assertRaises(necessity.Unread) as caught:
            self.read(data, **kwargs)
        self.assertEqual(caught.exception.code, 'NECESSITY_BASELINE_NOT_READ')
        return caught.exception.data

    def test_the_packages_of_the_real_sbom_are_read_per_architecture(self):
        packages = self.read(sbom_zip())
        self.assertEqual(len(packages), len(REAL_RUNTIME) * 2)
        self.assertEqual(packages[('python-3.13', 'aarch64')], '3.13.18_git20261122-r0')
        self.assertEqual(packages[('libstdc++', 'x86_64')], '16.2.0-r5')                              # a '+' in a name arrives as %2B and is decoded
        self.assertEqual({arch for _, arch in packages}, {'x86_64', 'aarch64'})

    def test_the_factory_packages_are_not_wolfi_packages(self):
        data = sbom_zip(dict(REAL_RUNTIME, **{'image-base-ca-certificates': '1-r0'}))
        self.assertIn(('image-base-ca-certificates', 'x86_64'), self.read(data))
        self.assertNotIn(('image-base-ca-certificates', 'x86_64'), self.read(data, exclude=frozenset({'image-base-ca-certificates'})))

    def test_a_zip_that_does_not_hash_to_its_listing_is_not_read(self):
        data = sbom_zip()
        for listed in ('sha256:' + '0' * 64, '', 'x', digest(data + b'x')):
            with self.subTest(listed=listed):
                self.assertIn('digest', self.refused(data, listed=listed)['reason'])
        with self.assertRaises(necessity.Unread):
            necessity.baseline_packages(data, None, MEMBERS, frozenset())             # a listing without a digest never equals one

    def test_the_sboms_must_be_exactly_those_of_the_members_and_architectures(self):
        self.assertIn('exactly', self.refused(sbom_zip(skip=(('python3-13-dev', 'aarch64'),)))['reason'])
        self.assertIn('exactly', self.refused(sbom_zip(members=('python3-13',)))['reason'])
        self.assertIn('exactly', self.refused(sbom_zip(members=MEMBERS + ('go1-26',)))['reason'])
        self.assertIn('exactly', self.refused(sbom_zip(arches=('x86_64',)))['reason'])

    def test_the_apko_lock_and_its_binding_of_each_member_are_admitted_and_not_read(self):
        """#384: the staging puts ``apko.lock.json`` and ``apko-lock-binding.json`` beside the SBOMs of each member; the reader admits exactly those two."""
        locks = tuple((f'{member}.oci/{name}', garbage) for member in MEMBERS for name in ('apko.lock.json', 'apko-lock-binding.json')
                      for garbage in ('not json at all',))
        self.assertEqual(self.read(sbom_zip(extra=locks)), self.read(sbom_zip()))                      # same packages: the lock is never a source
        self.assertEqual(self.read(sbom_zip(extra=locks[:1])), self.read(sbom_zip()))                  # one of them alone is admitted too

    def test_any_other_name_beside_the_lock_is_still_refused(self):
        for name in ('python3-13.oci/apko.lock.json.bak', 'python3-13.oci/sbom/apko.lock.json', 'python3-13.oci/other/apko.lock.json',
                     'apko.lock.json', 'python3-13.oci/apko-lock-binding.json.', 'python3-13.oci/APKO.lock.json',
                     'go1-26.oci/apko.lock.json', 'python3-13.oci/apko.lock.json/x'):
            with self.subTest(name=name):
                self.assertIn('does not know', self.refused(sbom_zip(extra=((name, '{}'),)))['reason'])

    def test_a_lock_is_admitted_once_per_name(self):
        twice = (('python3-13.oci/apko.lock.json', '{}'), ('python3-13.oci/apko.lock.json', '{}'))
        with warnings.catch_warnings():
            warnings.simplefilter('ignore')                                                          # zipfile warns about the duplicate name
            self.assertIn('does not know', self.refused(sbom_zip(extra=twice))['reason'])

    def test_a_file_the_reader_does_not_know_and_a_repeated_sbom_are_refused(self):
        self.assertIn('does not know', self.refused(sbom_zip(extra=(('python3-13.oci/sbom/sbom-riscv64.spdx.json', '{}'),)))['reason'])
        self.assertIn('does not know', self.refused(sbom_zip(extra=(('notes.txt', 'x'),)))['reason'])
        out = io.BytesIO()
        with warnings.catch_warnings(), zipfile.ZipFile(out, 'w') as archive:       # the same name twice in one zip
            warnings.simplefilter('ignore')
            for member in MEMBERS:
                for arch in ARCHES:
                    archive.writestr(f'{member}.oci/sbom/sbom-{arch}.spdx.json', json.dumps(spdx(REAL_RUNTIME, arch)))
            archive.writestr('python3-13.oci/sbom/sbom-x86_64.spdx.json', json.dumps(spdx(REAL_RUNTIME, 'x86_64')))
        self.assertIn('repeated', self.refused(out.getvalue())['reason'])

    def test_a_package_with_two_versions_or_an_sbom_of_another_shape_is_refused(self):
        out = io.BytesIO()
        with zipfile.ZipFile(out, 'w') as archive:
            for member in MEMBERS:
                for arch in ARCHES:
                    packages = dict(REAL_RUNTIME)
                    if member == 'python3-13-dev':
                        packages['xz'] = '5.8.3-r0'
                    archive.writestr(f'{member}.oci/sbom/sbom-{arch}.spdx.json', json.dumps(spdx(packages, arch)))
        self.assertEqual(self.refused(out.getvalue())['package'], 'xz')
        document = spdx(REAL_RUNTIME, 'x86_64')
        for edit in (lambda d: d.update(spdxVersion='SPDX-2.2'), lambda d: d.update(packages='x'), lambda d: d.update(packages=[]),
                     lambda d: d['packages'][1]['externalRefs'][0].update(referenceLocator=d['packages'][1]['externalRefs'][0]['referenceLocator'].replace('x86_64', 'aarch64'))):
            changed = json.loads(json.dumps(document))
            edit(changed)
            out = io.BytesIO()
            with zipfile.ZipFile(out, 'w') as archive:
                for member in MEMBERS:
                    for arch in ARCHES:
                        archive.writestr(f'{member}.oci/sbom/sbom-{arch}.spdx.json', json.dumps(changed if arch == 'x86_64' else spdx(REAL_RUNTIME, arch)))
            with self.subTest(edit=edit):
                self.refused(out.getvalue())

    def test_a_version_the_grammar_does_not_know_and_a_zip_that_is_not_a_zip_are_refused(self):
        self.refused(sbom_zip(dict(REAL_RUNTIME, zlib='one point three')))
        self.refused(b'not a zip')
        self.refused(b'')
        self.assertIn('names no APK package', self.refused(sbom_zip({}))['reason'])
        self.assertIn('no Wolfi package', self.refused(sbom_zip({'image-base-ca-certificates': '1-r0'}),
                                                       exclude=frozenset({'image-base-ca-certificates'}))['reason'])


class WolfiChangesTests(unittest.TestCase):
    def indexes(self, versions, arches=ARCHES):
        return {arch: versions for arch in arches}

    def baseline(self, **versions):
        return {(name, arch): version for name, version in versions.items() for arch in ARCHES}

    def test_the_real_baseline_against_an_index_at_the_same_versions_has_nothing_new(self):
        index = {name: [version] for name, version in REAL_RUNTIME.items()}
        baseline = {(name, arch): version for name, version in REAL_RUNTIME.items() for arch in ARCHES}
        changed, checked = necessity.wolfi_changes(baseline, self.indexes(index))
        self.assertEqual((changed, checked), ([], len(REAL_RUNTIME) * 2))

    def test_a_newer_version_in_the_index_is_a_change_with_both_versions(self):
        index = {'python-3.13': REAL_PYTHON + ['3.13.18_git20261129-r0'], 'glibc-2.44': ['2.44-r3']}
        baseline = self.baseline(**{'python-3.13': '3.13.18_git20261122-r0', 'glibc-2.44': '2.44-r3'})
        changed, checked = necessity.wolfi_changes(baseline, self.indexes(index))
        self.assertEqual(checked, 4)
        self.assertEqual(changed, [{'package': 'python-3.13', 'arch': 'aarch64', 'baseline': '3.13.18_git20261122-r0', 'available': '3.13.18_git20261129-r0'},
                                   {'package': 'python-3.13', 'arch': 'x86_64', 'baseline': '3.13.18_git20261122-r0', 'available': '3.13.18_git20261129-r0'}])

    def test_a_newer_revision_of_the_same_version_is_a_change_and_the_list_order_does_not_matter(self):
        index = {'zlib': ['1.3.1-r11', '1.3.1-r9', '1.3.1-r10']}
        changed, _ = necessity.wolfi_changes(self.baseline(zlib='1.3.1-r9'), self.indexes(index))
        self.assertEqual({item['available'] for item in changed}, {'1.3.1-r11'})

    def test_the_baseline_itself_being_the_newest_is_not_a_change_even_with_older_ones_listed(self):
        changed, _ = necessity.wolfi_changes(self.baseline(**{'python-3.13': REAL_PYTHON[-1]}), self.indexes({'python-3.13': list(reversed(REAL_PYTHON))}))
        self.assertEqual(changed, [])

    def undecided(self, baseline, index):
        with self.assertRaises(necessity.Unread) as caught:
            necessity.wolfi_changes(baseline, self.indexes(index))
        self.assertEqual(caught.exception.code, 'WOLFI_SOURCE_AMBIGUOUS')
        return caught.exception.data

    def test_a_package_the_index_does_not_list_is_undecided_never_unchanged(self):
        data = self.undecided(self.baseline(**{'python-3.13': '3.13.18-r0'}), {'glibc-2.44': ['2.44-r3']})
        self.assertEqual((data['package'], data['baseline']), ('python-3.13', '3.13.18-r0'))
        self.undecided(self.baseline(zlib='1-r0'), {'zlib': []})

    def test_an_index_whose_newest_is_older_than_the_baseline_is_undecided(self):
        data = self.undecided(self.baseline(zlib='1.3.1-r9'), {'zlib': ['1.3.1-r5', '1.3.1-r8']})
        self.assertEqual(data['newest'], '1.3.1-r8')
        changed, _ = necessity.wolfi_changes(self.baseline(zlib='1.3.1-r9'), self.indexes({'zlib': ['1.3.1-r8', '1.3.1-r9']}))   # the baseline listed: fine
        self.assertEqual(changed, [])

    def test_a_version_that_cannot_be_ordered_is_undecided(self):
        self.undecided(self.baseline(zlib='1.3.1-r9'), {'zlib': ['1.3.1-r9', 'garbage']})
        self.undecided(self.baseline(zlib='1.3.1-r9'), {'zlib': ['garbage']})

    def test_the_record_lists_the_changes_up_to_a_limit_and_counts_the_rest(self):
        baseline = {(f'p{number}', 'x86_64'): '1-r0' for number in range(60)}
        index = {f'p{number}': ['1-r0', '1-r1'] for number in range(60)}
        check = necessity.wolfi_check(baseline, {'x86_64': index}, [])
        self.assertEqual((check['changed_count'], len(check['changed']), check['checked_packages']), (60, necessity.CHANGES_LISTED, 60))
        self.assertEqual(check['reasons'], ['WOLFI_CHANGED'])
        self.assertEqual(necessity.wolfi_check({('p0', 'x86_64'): '1-r1'}, {'x86_64': index}, [])['reasons'], [])


class RecipePinTests(unittest.TestCase):
    def local(self):
        def read(path):
            target = ROOT / path
            return target.read_bytes() if target.is_file() else None
        return read, lambda folder: sorted(item.name for item in (ROOT / folder).iterdir())

    def test_the_pins_of_the_real_recipes(self):
        read, listing = self.local()
        self.assertEqual(necessity.recipe_pin(read, listing, 'factory-aspnet-10'), '10.0.15')
        self.assertEqual(necessity.recipe_pin(read, listing, 'factory-dotnet-10-sdk'), '10.0.404')
        self.assertEqual(necessity.recipe_pin(read, listing, 'image-base-nodejs-22'), '22.23.5')

    def test_a_package_no_recipe_names_or_two_recipes_name_or_a_recipe_without_one_stable_version_is_unread(self):
        recipe = 'package:\n  name: {name}\n  version: "{version}"\n  epoch: 0\n'
        def files(**recipes):
            return (lambda path: recipes.get(path.rsplit('/', 1)[-1], b'').encode() or None), (lambda folder: sorted(recipes))
        cases = {
            'none': files(**{'a.yaml': recipe.format(name='other', version='1.2.3')}),
            'two': files(**{'a.yaml': recipe.format(name='p', version='1.2.3'), 'b.yaml': recipe.format(name='p', version='1.2.4')}),
            'two versions': files(**{'a.yaml': recipe.format(name='p', version='1.2.3') + '  version: "1.2.4"\n'}),
            'a version that is not stable': files(**{'a.yaml': recipe.format(name='p', version='1.2.3-rc1')}),
            'a version without quotes': files(**{'a.yaml': 'package:\n  name: p\n  version: 1.2.3\n'}),
            'two names': files(**{'a.yaml': recipe.format(name='p', version='1.2.3') + '  name: q\n'}),
            'a recipe that is not a package': files(**{'a.yaml': 'contents:\n  packages: []\n'})}
        for name, (read, listing) in cases.items():
            with self.subTest(name), self.assertRaises(necessity.Unread) as caught:
                necessity.recipe_pin(read, listing, 'p')
            self.assertEqual(caught.exception.code, 'UPSTREAM_NOT_READ')
        read, listing = files(**{'a.yaml': recipe.format(name='p', version='1.2.3'), 'notes.txt': 'package:\n  name: p\n'})
        self.assertEqual(necessity.recipe_pin(read, listing, 'p'), '1.2.3')                          # only .yaml files are recipes


def releases(runtime='10.0.15', sdks=('10.0.404', '10.0.115'), channel='10.0', extra=()):
    """The shape of the official releases.json of a .NET channel (the fields the reader uses, as the real file has them)."""
    entries = [{'release-version': runtime, 'runtime': {'version': runtime}, 'aspnetcore-runtime': {'version': runtime},
                'sdk': {'version': sdks[0]}, 'sdks': [{'version': item} for item in sdks]}]
    entries += [{'release-version': '10.0.14', 'runtime': {'version': '10.0.14'}, 'aspnetcore-runtime': {'version': '10.0.14'},
                 'sdk': {'version': '10.0.403'}, 'sdks': [{'version': '10.0.403'}, {'version': '10.0.114'}]}]
    entries += list(extra)
    return json.dumps({'channel-version': channel, 'latest-runtime': runtime, 'latest-sdk': sdks[0], 'releases': entries}).encode()


class Fetch:
    """The fetcher of the evaluation, with the answers a test gives: ``{url: bytes | Exception}``."""

    def __init__(self, answers):
        self.answers, self.calls = answers, []

    def __call__(self, url, limit):
        self.calls.append(url)
        answer = self.answers[url]
        if isinstance(answer, Exception):
            raise answer
        return answer


class VendorTests(unittest.TestCase):
    MS = necessity.DOTNET_MICROSOFT.format(channel='10.0')
    GH = necessity.DOTNET_REPOSITORY.format(channel='10.0')

    def journal(self, answers):
        fetch = Fetch(answers)
        return necessity.Journal(fetch, lambda: NOW), fetch

    def dotnet(self, ms, gh, package='factory-aspnet-10', pin='10.0.15'):
        journal, _ = self.journal({self.MS: ms, self.GH: gh})
        return necessity.dotnet_check(journal, package, pin)

    def unread(self, call, code):
        with self.assertRaises(necessity.Unread) as caught:
            call()
        self.assertEqual(caught.exception.code, code)
        return caught.exception.data

    def test_dotnet_with_the_two_channels_in_agreement_says_what_is_newer_than_the_pin(self):
        same = self.dotnet(releases(), releases())
        self.assertEqual((same['pinned'], same['available'], same['newer'], same['line']), ('10.0.15', '10.0.15', False, '10.0'))
        newer = self.dotnet(releases('10.0.16', ('10.0.405', '10.0.116')), releases('10.0.16', ('10.0.405', '10.0.116')))
        self.assertEqual((newer['available'], newer['newer']), ('10.0.16', True))
        self.assertEqual([item['source'] for item in newer['reads']], [self.MS, self.GH])
        self.assertTrue(all(item['read_at'] == '2026-11-24T07:00:00Z' and len(item['sha256']) == 64 for item in newer['reads']))
        self.assertIn('signature_not_verified', newer)
        self.assertIn('two official channels', newer['verification'])

    def test_the_sdk_is_compared_inside_its_band_and_only_with_stable_versions(self):
        extra = [{'release-version': '10.0.500', 'sdk': {'version': '10.0.500'}, 'sdks': [{'version': '10.0.500'}, {'version': '10.0.501-preview.1'}],
                  'runtime': {'version': '10.0.15'}, 'aspnetcore-runtime': {'version': '10.0.16-rc.1'}}]
        document = releases(extra=extra)
        sdk = self.dotnet(document, document, 'factory-dotnet-10-sdk', '10.0.404')
        self.assertEqual((sdk['available'], sdk['newer'], sdk['line']), ('10.0.404', False, '10.0.4xx'))     # 10.0.500 is another band
        runtime = self.dotnet(document, document)
        self.assertEqual((runtime['available'], runtime['newer']), ('10.0.15', False))                       # a release candidate is not newer
        newer = releases(sdks=('10.0.407', '10.0.115'))
        self.assertEqual(self.dotnet(newer, newer, 'factory-dotnet-10-sdk', '10.0.404')['available'], '10.0.407')

    def test_two_channels_that_disagree_are_undecided_and_each_read_is_in_the_record(self):
        data = self.unread(lambda: self.dotnet(releases(), releases('10.0.16')), 'UPSTREAM_SOURCES_DISAGREE')
        self.assertEqual((data['versions'], [item['source'] for item in data['sources']]), (['10.0.15', '10.0.16'], [self.MS, self.GH]))

    def test_a_source_that_cannot_be_read_or_is_not_the_channel_or_is_ambiguous_is_unread(self):
        good = releases()
        for name, ms, gh in (('lost', OSError('lost'), good), ('lost twin', good, TimeoutError('late')), ('empty', b'', good),
                             ('not JSON', b'{', good), ('another channel', releases(channel='9.0'), good),
                             ('a duplicate key', b'{"channel-version": "10.0", "channel-version": "10.0", "releases": []}', good),
                             ('no releases', json.dumps({'channel-version': '10.0', 'releases': []}).encode(), good),
                             ('a release that is not an object', json.dumps({'channel-version': '10.0', 'releases': ['x']}).encode(), good),
                             ('not UTF-8', b'\xff', good), ('a list', b'[]', good)):
            with self.subTest(name):
                self.unread(lambda: self.dotnet(ms, gh), 'UPSTREAM_NOT_READ')

    def node(self, manifest=None, verify=None, pin='22.23.5', package='image-base-nodejs-22'):
        names = ('aix-ppc64.tar.gz', 'linux-arm64.tar.xz', 'linux-x64.tar.xz', 'win-x64.zip')
        text = manifest if manifest is not None else ''.join(f'{"a" * 64}  node-v22.23.5-{name}\n' for name in names)
        journal, fetch = self.journal({necessity.NODE_MANIFEST.format(major=22): text.encode() if isinstance(text, str) else text,
                                       necessity.NODE_SIGNATURE.format(major=22): b'signature'})
        calls = []

        def accept(manifest_bytes, signature, release_root):
            calls.append((manifest_bytes, signature, Path(release_root).name))
            return 'C' * 40
        result = necessity.node_check(journal, package, pin, ROOT, verify=verify or accept)
        return result, calls, fetch

    def test_node_reads_the_signed_manifest_and_compares_with_the_pin(self):
        result, calls, fetch = self.node()
        self.assertEqual((result['pinned'], result['available'], result['newer'], result['verified_signer']), ('22.23.5', '22.23.5', False, 'C' * 40))
        self.assertEqual([call[2] for call in calls], ['nodejs22'])                                      # the keys and the verifier of the route
        self.assertEqual(fetch.calls, [necessity.NODE_MANIFEST.format(major=22), necessity.NODE_SIGNATURE.format(major=22)])
        manifest = ''.join(f'{"b" * 64}  node-v22.24.0-{name}\n' for name in ('linux-x64.tar.xz', 'linux-arm64.tar.xz'))
        newer, _, _ = self.node(manifest=manifest)
        self.assertEqual((newer['available'], newer['newer']), ('22.24.0', True))

    def test_the_route_package_of_nodejs24_reads_its_own_line_and_keys(self):
        # The gate cut of #31: the reader knows image-base-nodejs-24, reads latest-v24.x and verifies it with the keys
        # of pipeline/release/nodejs24, never those of the 22 line; a manifest or a pin of the 22 line is unread for it.
        self.assertEqual(necessity.NODE_PACKAGES['image-base-nodejs-24'], (24, 'pipeline/release/nodejs24'))
        names = ('linux-arm64.tar.xz', 'linux-x64.tar.xz')
        manifest = ''.join(f'{"c" * 64}  node-v24.24.0-{name}\n' for name in names)
        journal, fetch = self.journal({necessity.NODE_MANIFEST.format(major=24): manifest.encode(),
                                       necessity.NODE_SIGNATURE.format(major=24): b'signature'})
        calls = []

        def accept(manifest_bytes, signature, release_root):
            calls.append(Path(release_root).name)
            return 'D' * 40
        result = necessity.node_check(journal, 'image-base-nodejs-24', '24.22.3', ROOT, verify=accept)
        self.assertEqual((result['line'], result['pinned'], result['available'], result['newer']), ('24', '24.22.3', '24.24.0', True))
        self.assertEqual(calls, ['nodejs24'])
        self.assertEqual(fetch.calls, [necessity.NODE_MANIFEST.format(major=24), necessity.NODE_SIGNATURE.format(major=24)])
        self.unread(lambda: necessity.node_check(journal, 'image-base-nodejs-24', '22.23.5', ROOT, verify=accept), 'UPSTREAM_NOT_READ')
        other = ''.join(f'{"c" * 64}  node-v22.24.0-{name}\n' for name in names)
        journal, _ = self.journal({necessity.NODE_MANIFEST.format(major=24): other.encode(),
                                   necessity.NODE_SIGNATURE.format(major=24): b'signature'})
        self.unread(lambda: necessity.node_check(journal, 'image-base-nodejs-24', '24.22.3', ROOT, verify=accept), 'UPSTREAM_NOT_READ')

    def test_a_pin_of_another_major_than_the_package_names_is_unread(self):
        for pin in ('24.1.0', '21.9.9', '23.23.5'):
            with self.subTest(pin=pin):
                self.unread(lambda: self.node(pin=pin), 'UPSTREAM_NOT_READ')

    def test_a_manifest_that_is_not_verified_or_is_ambiguous_is_unread(self):
        def refuse(manifest, signature, release_root):
            raise necessity.Unread('UPSTREAM_NOT_READ', reason='the signature of the manifest was not verified against the pinned keys')
        self.unread(lambda: self.node(verify=refuse), 'UPSTREAM_NOT_READ')
        two = f'{"a" * 64}  node-v22.23.5-linux-x64.tar.xz\n{"a" * 64}  node-v22.23.6-linux-x64.tar.xz\n'
        none = f'{"a" * 64}  something-else.tar.xz\n'
        other_major = f'{"a" * 64}  node-v24.1.0-linux-x64.tar.xz\n'
        not_a_line = 'this is not a checksum line\n'
        for name, manifest in (('two versions', two), ('none', none), ('another major', other_major), ('not a checksum line', not_a_line), ('empty', '')):
            with self.subTest(name):
                self.unread(lambda: self.node(manifest=manifest), 'UPSTREAM_NOT_READ')

    def test_the_verifier_call_is_closed_and_reads_its_own_status(self):
        seen = []

        def run(command, **kwargs):
            seen.append((command, kwargs))
            return types_namespace(returncode=0, stdout=f'verifier: gpg\nverified-signer {"A" * 40}\nRESULT PASS\n', stderr='')
        signer = necessity.verify_node_manifest(b'manifest', b'sig', ROOT / 'pipeline/release/nodejs22', run=run)
        self.assertEqual(signer, 'A' * 40)
        command, kwargs = seen[0]
        self.assertEqual((command[0], command[1].endswith('verify-release.sh'), command[3].endswith('keys'), command[4]), ('bash', True, True, '--latest'))
        self.assertEqual(set(kwargs['env']), {'PATH', 'LC_ALL'})                                         # nothing of the user's environment
        for name, result in (('exit 1', types_namespace(returncode=1, stdout=f'verified-signer {"A" * 40}\nRESULT PASS\n', stderr='')),
                             ('no pass', types_namespace(returncode=0, stdout=f'verified-signer {"A" * 40}\n', stderr='')),
                             ('no signer', types_namespace(returncode=0, stdout='RESULT PASS\n', stderr='')),
                             ('two signers', types_namespace(returncode=0, stdout=f'verified-signer {"A" * 40}\nverified-signer {"B" * 40}\nRESULT PASS\n', stderr='')),
                             ('a short fingerprint', types_namespace(returncode=0, stdout='verified-signer ABC\nRESULT PASS\n', stderr=''))):
            with self.subTest(name), self.assertRaises(necessity.Unread):
                necessity.verify_node_manifest(b'm', b's', ROOT / 'pipeline/release/nodejs22', run=lambda *a, **k: result)

    def test_a_verifier_that_does_not_run_or_a_release_folder_without_it_is_unread(self):
        def broken(*args, **kwargs):
            raise FileNotFoundError('bash')
        with self.assertRaises(necessity.Unread):
            necessity.verify_node_manifest(b'm', b's', ROOT / 'pipeline/release/nodejs22', run=broken)
        with tempfile.TemporaryDirectory() as folder, self.assertRaises(necessity.Unread):
            necessity.verify_node_manifest(b'm', b's', folder)

    def test_a_route_package_without_a_vendor_reader_is_unread_and_the_readers_are_the_known_ones(self):
        read, listing = RecipePinTests.local(None)
        journal, _ = self.journal({})
        data = self.unread(lambda: necessity.upstream_check(journal, read, listing, ROOT, 'no-such-route-package'), 'UPSTREAM_NOT_READ')
        self.assertIn('melange recipe', data['reason'])      # no recipe is pinned for it: the first thing it needs
        self.unread(lambda: necessity.upstream_check(journal, read, listing, ROOT, 'image-base-java-21'), 'UPSTREAM_NOT_READ')   # a recipe the readers do not know
        self.assertEqual(sorted(necessity.DOTNET_PACKAGES), ['factory-aspnet-10', 'factory-dotnet-10-sdk'])
        self.assertEqual(sorted(necessity.NODE_PACKAGES), ['image-base-nodejs-22', 'image-base-nodejs-24'])
        recipe = b'package:\n  name: some-route-package\n  version: "1.2.3"\n'
        data = self.unread(lambda: necessity.upstream_check(journal, lambda path: recipe, lambda folder: ['a.yaml'], ROOT, 'some-route-package'),
                           'UPSTREAM_UNSUPPORTED')
        self.assertEqual(data['package'], 'some-route-package')


def types_namespace(**kwargs):
    return types.SimpleNamespace(**kwargs)


class FetcherTests(unittest.TestCase):
    class Response:
        def __init__(self, body=b'data', status=200, url=None):
            self.body, self.status, self._url = body, status, url

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def geturl(self):
            return self._url

        def read(self, limit):
            return self.body[:limit]

    def source(self, **response):
        seen = []

        def opener(request, timeout):
            seen.append((request.full_url, request.get_method(), dict(request.header_items()), timeout))
            return self.Response(url=response.pop('url', request.full_url), **response)
        return necessity.HttpSource(opener=opener), seen

    def test_it_reads_an_official_https_address_with_a_get_and_no_credential(self):
        source, seen = self.source(body=b'abc')
        url = necessity.WOLFI_INDEX_URL.format(arch='x86_64')
        self.assertEqual(source.get(url, 10), b'abc')
        self.assertEqual((seen[0][0], seen[0][1]), (url, 'GET'))
        self.assertEqual({name.lower() for name in seen[0][2]}, {'user-agent', 'accept'})               # no Authorization, no Cookie
        for official in (necessity.NODE_MANIFEST.format(major=22), necessity.DOTNET_MICROSOFT.format(channel='10.0'), necessity.DOTNET_REPOSITORY.format(channel='10.0')):
            self.source()[0].get(official, 10)

    def test_an_address_that_is_not_https_on_an_official_host_is_refused_before_any_request(self):
        for url in ('http://packages.wolfi.dev/os/x86_64/APKINDEX.tar.gz', 'https://example.com/index.json', 'https://packages.wolfi.dev.evil.com/x',
                    'https://user@packages.wolfi.dev/x', 'https://packages.wolfi.dev:8443/x', 'https://nodejs.org/dist/index.json?x=1',
                    'https://nodejs.org', 'ftp://nodejs.org/x', 'file:///etc/passwd', 'https://nodejs.org/dist/ index.json', ''):
            source, seen = self.source()
            with self.subTest(url=url), self.assertRaises(ValueError):
                source.get(url, 10)
            self.assertEqual(seen, [])

    def test_an_answer_that_is_not_200_or_was_redirected_or_is_too_large_is_refused(self):
        url = 'https://nodejs.org/dist/index.json'
        for name, response in (('204', dict(status=204)), ('redirected', dict(url='https://example.com/other')), ('too large', dict(body=b'x' * 11))):
            source, _ = self.source(**response)
            with self.subTest(name), self.assertRaises(ValueError):
                source.get(url, 10)

    def test_the_hosts_are_the_four_official_ones_and_the_real_opener_follows_no_redirect(self):
        self.assertEqual(necessity.HOSTS, frozenset({'packages.wolfi.dev', 'nodejs.org', 'builds.dotnet.microsoft.com', 'raw.githubusercontent.com'}))
        self.assertIsNone(necessity._NoRedirect().redirect_request(None, None, 302, 'Found', {}, 'https://example.com/'))
        for url in (necessity.WOLFI_INDEX_URL, necessity.NODE_MANIFEST, necessity.NODE_SIGNATURE, necessity.DOTNET_MICROSOFT, necessity.DOTNET_REPOSITORY):
            self.assertIn(url.split('/')[2], necessity.HOSTS)
        self.assertEqual([name for name in dir(necessity.HttpSource) if not name.startswith('_')], ['get'])


class JournalTests(unittest.TestCase):
    def test_each_read_is_written_down_with_its_source_instant_and_hash(self):
        journal = necessity.Journal(lambda url, limit: b'abc', lambda: NOW)
        data, read = journal.get('https://nodejs.org/dist/index.json', 10, 'X')
        self.assertEqual(data, b'abc')
        self.assertEqual(read, {'source': 'https://nodejs.org/dist/index.json', 'read_at': '2026-11-24T07:00:00Z',
                                'sha256': hashlib.sha256(b'abc').hexdigest(), 'bytes': 3})
        self.assertEqual(journal.reads, [read])

    def test_a_failed_empty_oversized_or_not_bytes_read_is_unread_with_the_code_asked(self):
        for name, fetch in (('error', lambda url, limit: (_ for _ in ()).throw(OSError('lost'))), ('empty', lambda url, limit: b''),
                            ('oversized', lambda url, limit: b'x' * (limit + 1)), ('text', lambda url, limit: 'abc'), ('none', lambda url, limit: None)):
            journal = necessity.Journal(fetch, lambda: NOW)
            with self.subTest(name), self.assertRaises(necessity.Unread) as caught:
                journal.get('https://nodejs.org/x', 10, 'THE_CODE')
            self.assertEqual((caught.exception.code, caught.exception.data['source']), ('THE_CODE', 'https://nodejs.org/x'))
            self.assertEqual(journal.reads, [])


if __name__ == '__main__':
    unittest.main()
