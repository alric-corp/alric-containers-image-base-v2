"""Static checks of the image build definitions in pipeline/frameworks/ (KI-21, #126).

Nothing is built and no workflow runs here. Each definition is read line by line (no YAML), with the standard
library only: the 24 expected definitions and no other; one include per definition, to a file that exists, the
Java variants including distroless/java.yaml and the others distroless/runtime.yaml; busybox in every -dev variant
and in no run variant; and the run and -dev variants of a unit listing the same language package when the run
variant has one. No network, no AWS.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PIPELINE = ROOT / 'pipeline'
FRAMEWORKS = PIPELINE / 'frameworks'
# lista literal, independente do catálogo do pacote: as 12 unidades da D11 (#211), 24 definições.
UNITS = ('dotnet10', 'go1-25', 'go1-26', 'go1-27', 'java21', 'java25', 'nodejs22', 'nodejs24', 'nodejs26', 'python3-13',
         'python3-14', 'python3-15')
IMAGES = tuple(name for unit in UNITS for name in (unit, f'{unit}-dev'))
JAVA = frozenset({'java21', 'java25'})
LANGUAGE = frozenset({'image-base-nodejs-22', 'nodejs-24', 'nodejs-26', 'python-3.13', 'python-3.14', 'python-3.15'})
_INCLUDE = re.compile(r'include: (\S+)')
_ITEM = re.compile(r'- (\S+)')


def lines(name):
    return (FRAMEWORKS / f'{name}.yaml').read_text(encoding='utf-8').splitlines()


def includes(name):
    return [match.group(1) for line in lines(name) if (match := _INCLUDE.fullmatch(line))]


def packages(name):
    """The items of ``contents.packages``: the block opens at ``  packages:`` right under ``contents:`` and closes
    at the first line that is neither blank, a comment nor indented as its items."""
    found, inside, previous = [], False, None
    for line in lines(name):
        stripped = line.strip()
        if line == '  packages:' and previous == 'contents:':
            inside = True
        elif inside and stripped and not stripped.startswith('#'):
            if not line.startswith('    '):
                inside = False
            elif match := _ITEM.fullmatch(stripped):
                found.append(match.group(1))
        if stripped and not stripped.startswith('#'):
            previous = line
    return found


def language(name):
    return [package for package in packages(name) if package in LANGUAGE]


class DefinitionSetTests(unittest.TestCase):
    def test_the_18_definitions_and_no_other(self):
        self.assertEqual(len(IMAGES), 24)   # the name of the test keeps the ID of the base
        self.assertEqual(sorted(path.name for path in FRAMEWORKS.iterdir()), sorted(f'{name}.yaml' for name in IMAGES))


class IncludeTests(unittest.TestCase):
    def test_each_definition_includes_one_file_that_exists(self):
        for name in IMAGES:
            with self.subTest(image=name):
                found = includes(name)
                self.assertEqual(len(found), 1, found)
                self.assertTrue((PIPELINE / found[0]).is_file(), found[0])

    def test_the_java_variants_include_java_and_the_others_runtime(self):
        for name in IMAGES:
            unit = name.removesuffix('-dev')
            expected = 'distroless/java.yaml' if unit in JAVA else 'distroless/runtime.yaml'
            with self.subTest(image=name):
                self.assertEqual(includes(name), [expected])


class BusyboxTests(unittest.TestCase):
    def test_busybox_in_every_dev_variant_and_in_no_run_variant(self):
        for unit in UNITS:
            with self.subTest(unit=unit):
                self.assertIn('busybox', packages(f'{unit}-dev'))
                self.assertNotIn('busybox', packages(unit))


class LanguagePackageTests(unittest.TestCase):
    def test_the_run_and_dev_variants_list_the_same_language_package(self):
        for unit in UNITS:
            with self.subTest(unit=unit):
                if language(unit):
                    self.assertEqual(language(f'{unit}-dev'), language(unit))

    def test_the_packages_of_the_d11_definitions(self):
        # D11 (#211): each definition is the one of its family with only the language package changed.
        self.assertEqual({name: packages(name) for name in ('go1-27', 'go1-27-dev', 'nodejs26', 'nodejs26-dev',
                                                             'python3-15', 'python3-15-dev')}, {
            'go1-27': [], 'go1-27-dev': ['go-1.27', 'busybox'],
            'nodejs26': ['nodejs-26'], 'nodejs26-dev': ['nodejs-26', 'npm', 'busybox'],
            'python3-15': ['python-3.15'], 'python3-15-dev': ['python-3.15', 'py3.15-pip', 'busybox']})
        for name in ('go1-27', 'go1-27-dev', 'nodejs26', 'nodejs26-dev', 'python3-15', 'python3-15-dev'):
            with self.subTest(name=name):
                self.assertEqual(includes(name), ['distroless/runtime.yaml'])

    def test_the_language_package_of_each_run_variant(self):
        # The rule above holds only if the reader finds the packages; these are the run variants that have one.
        expected = {'nodejs22': ['image-base-nodejs-22'], 'nodejs24': ['nodejs-24'], 'nodejs26': ['nodejs-26'],
                    'python3-13': ['python-3.13'], 'python3-14': ['python-3.14'], 'python3-15': ['python-3.15']}
        for unit in UNITS:
            with self.subTest(unit=unit):
                self.assertEqual(language(unit), expected.get(unit, []))


class LineReaderTests(unittest.TestCase):
    def test_the_reader_skips_comments_and_stops_at_the_block_end(self):
        self.assertEqual(packages('go1-26'), [])
        self.assertEqual(packages('go1-26-dev'), ['go-1.26', 'busybox'])
        self.assertEqual(packages('nodejs22-dev'), ['image-base-nodejs-22', 'npm', 'busybox'])  # a comment between the items
        self.assertEqual(packages('java21'), ['openjdk-21-jre'])  # an environment block after the list
        self.assertEqual(includes('java21-dev'), ['distroless/java.yaml'])


class NodeCertificateTests(unittest.TestCase):
    def test_both_node22_members_use_the_openssl_ca_store(self):
        for name in ('nodejs22', 'nodejs22-dev'):
            with self.subTest(image=name):
                text = '\n'.join(lines(name))
                self.assertEqual(text.count('\nenvironment:\n'), 1)
                self.assertIn('\n  NODE_OPTIONS: --use-openssl-ca\n', text + '\n')
                self.assertNotIn('nodejs-22', packages(name))


if __name__ == '__main__':
    unittest.main()
