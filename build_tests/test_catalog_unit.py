"""Delta test for pipeline/scripts/catalog_unit.py (KI-21, #123), outside the CI discovery.

The script reads the unit of a dispatch and its members from the JSON of the installed CLI and
never imports the catalog. Here the CLI is the real one of the installed package, and every case is
derived from its own ``units list``: nothing below says how many units or members the catalog has,
so the tests follow a catalog change. A doctored CLI answers what the real one never would (a unit
listed with a member less, a repeated unit, another schema, no JSON), to show the script refuses
instead of trusting. A model of the two answers, held to the real CLI on the real catalog, gives the
script units of one member and of three, sizes the real catalog may not have. The script lives in
pipeline/scripts and is not the installed package, so this test imports it by path and lives in
build_tests/.

Run, without network, from the repository root, with the package installed:

    <python> -m unittest discover -s build_tests -t build_tests -p 'test_catalog_unit.py' -v
"""
from contextlib import redirect_stderr, redirect_stdout
import importlib.util
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from distroless_factory.catalog.units import canonical_units
from distroless_factory.cli import main as cli_main

_SCRIPT = Path(__file__).resolve().parents[1] / 'pipeline' / 'scripts' / 'catalog_unit.py'


def _load():
    spec = importlib.util.spec_from_file_location('catalog_unit', _SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


catalog_unit = _load()
Refused = catalog_unit.Refused

UNITS = [(unit.unit_id, unit.members) for unit in canonical_units()]
MEMBERS = [name for _, members in UNITS for name in members]
OUTSIDE = 'ruby3-4'                                        # a well-formed name the catalog does not have
PAIR = next(unit for unit in UNITS if len(unit[1]) > 1)    # a unit of more than one member
OTHER = next(unit for unit in UNITS if unit != PAIR)


def digest(number):
    return 'sha256:' + format(number, '064x')


def text_of(members, first=1):
    return ' '.join(f'{name}={digest(first + index)}' for index, name in enumerate(members))


def real(arguments):
    """The real CLI, in this process: ``units <arguments> --format json`` as (exit code, JSON)."""
    out = io.StringIO()
    with redirect_stdout(out), redirect_stderr(io.StringIO()):
        code = cli_main(['units', *arguments, '--format', 'json'])
    return code, json.loads(out.getvalue())


def never(arguments):
    raise AssertionError(f'the CLI was asked {arguments} before the dispatch was checked')


def doctored(listing=None, validation=None):
    """The real CLI with one of its two answers replaced by a function of the real answer."""
    def ask(arguments):
        code, document = real(arguments)
        change = listing if arguments[0] == 'list' else validation
        return change(code, document) if change is not None else (code, document)
    return ask


def run_main(argv, ask):
    out, err = io.StringIO(), io.StringIO()
    code = catalog_unit.main(argv, ask=ask, stdout=out, stderr=err)
    return code, out.getvalue(), err.getvalue()


def model(units):
    """An ``ask`` that answers ``list`` and ``validate`` as a CLI whose catalog is ``units`` would.

    The rules are the ones of validate_selection: an empty selection, a name given twice, a name the
    catalog does not have and a unit selected in part are refused; an accepted selection comes back
    as whole units in catalog order. It gives ``unit_id`` and ``members`` of a unit and no other
    field, and has no INVALID_NAME (an empty name), which the script never sends.
    """
    units = [(unit, tuple(members)) for unit, members in units]

    def entries(chosen):
        return [{'unit_id': unit, 'members': list(members)} for unit, members in chosen]

    def ask(arguments):
        command, names = arguments[0], list(arguments[1:])
        if command == 'list':
            return 0, {'schema_version': 1, 'units': entries(units)}
        known = {name for _, members in units for name in members}
        chosen = [(unit, members) for unit, members in units if set(members) & set(names)]
        issues = [('EMPTY_SELECTION', '')] if not names else []
        issues += [('DUPLICATE_NAME', name) for name in dict.fromkeys(names) if names.count(name) > 1]
        issues += [('UNKNOWN_NAME', name) for name in dict.fromkeys(names) if name not in known]
        issues += [('INCOMPLETE_UNIT', unit) for unit, members in chosen if not set(members) <= set(names)]
        if issues:
            return 1, {'schema_version': 1, 'valid': False,
                       'issues': [{'code': code, 'subject': subject} for code, subject in issues]}
        return 0, {'schema_version': 1, 'valid': True, 'units': entries(chosen),
                   'artifacts': [name for _, members in chosen for name in members]}
    return ask


class TheCatalogOfTheTestTests(unittest.TestCase):
    def test_the_cases_below_have_something_to_run_on(self):
        self.assertTrue(UNITS)
        self.assertNotIn(OUTSIDE, MEMBERS)
        self.assertNotIn(OUTSIDE, dict(UNITS))
        self.assertGreater(len(PAIR[1]), 1)
        self.assertNotEqual(PAIR, OTHER)


class MembersTests(unittest.TestCase):
    def test_every_unit_of_the_catalog_resolves_to_its_members_in_catalog_order(self):
        self.assertEqual(catalog_unit.catalog(real), UNITS)
        for unit, members in UNITS:
            with self.subTest(unit=unit):
                self.assertEqual(catalog_unit.members_of(real, unit), members)
                code, out, err = run_main(['members', 'cli', unit], real)
                self.assertEqual((code, out, err), (0, ''.join(f'{name}\n' for name in members), ''))

    def test_a_member_is_not_a_unit(self):
        for unit, members in UNITS:
            for name in members:
                if name in dict(UNITS):
                    continue
                with self.subTest(member=name):
                    with self.assertRaisesRegex(Refused, f'{name} is a member of the unit {unit}, not a unit'):
                        catalog_unit.members_of(real, name)

    def test_a_name_the_catalog_does_not_have_is_refused(self):
        with self.assertRaisesRegex(Refused, f'{OUTSIDE} is not a unit of the catalog'):
            catalog_unit.members_of(real, OUTSIDE)
        code, out, err = run_main(['members', 'cli', OUTSIDE], real)
        self.assertEqual((code, out), (1, ''))
        self.assertEqual(err, f'catalog_unit: {OUTSIDE} is not a unit of the catalog\n')

    def test_the_name_is_checked_before_the_cli_is_asked_anything(self):
        unit, other = PAIR[0], OTHER[0]
        for name in ('', ' ', f'{unit} {other}', f'{unit},{other}', ' '.join(PAIR[1]), f' {unit}', f'{unit} ',
                     f'{unit};id', f'$({unit})', f'`{unit}`', f'"{unit}"', f"'{unit}'", f'{unit}\n', f'\n{unit}',
                     f'{unit}\n{other}', f'{unit}\t{other}', unit.upper(), f'-{unit}', unit.replace('-', '_') + '_',
                     f'{unit}/..', f'../{unit}', f'{unit}*', f'{unit}|{other}', f'{unit}&', f'{unit}>x', '-',
                     'a' * 64, None, 5, [unit], unit.encode()):
            with self.subTest(name=name):
                with self.assertRaisesRegex(Refused, 'the unit must be one name'):
                    catalog_unit.members_of(never, name)
        # The longest well-formed name passes the check of the name and is refused only by the catalog.
        with self.assertRaisesRegex(Refused, 'is not a unit of the catalog'):
            catalog_unit.members_of(real, 'a' * 63)

    def test_a_unit_listed_with_a_member_less_is_refused_by_units_validate(self):
        unit, members = PAIR

        def shorter(code, document):
            for item in document['units']:
                if item['unit_id'] == unit:
                    item['members'] = item['members'][:-1]
            return code, document
        with self.assertRaisesRegex(Refused, 'units validate refused .*INCOMPLETE_UNIT'):
            catalog_unit.members_of(doctored(listing=shorter), unit)
        self.assertEqual(catalog_unit.members_of(doctored(), unit), members)

    def test_an_answer_of_units_validate_that_is_not_exactly_the_unit_is_refused(self):
        unit, members = PAIR
        other, others = OTHER

        def as_valid(units, artifacts):
            return lambda code, document: (0, {'schema_version': 1, 'valid': True, 'artifacts': artifacts,
                                               'units': [{'unit_id': name, 'members': list(names)}
                                                         for name, names in units]})
        answers = {
            'two units': as_valid([(unit, members), (other, others)], list(members + others)),
            'another unit': as_valid([(other, others)], list(others)),
            'the unit with other members': as_valid([(unit, members[:-1])], list(members[:-1])),
            'artifacts that are not the members': as_valid([(unit, members)], list(members[:-1])),
            'no unit': as_valid([], []),
            'valid without being true': lambda code, document: (0, {**document, 'valid': 'yes'}),
            'a refusal that exits 0': lambda code, document: (0, {'schema_version': 1, 'valid': False, 'issues': []}),
            'valid with a failing exit': lambda code, document: (1, document),
            'another schema': lambda code, document: (code, {**document, 'schema_version': 2}),
            'no object': lambda code, document: (code, [document]),
        }
        for name, change in answers.items():
            with self.subTest(answer=name):
                with self.assertRaises(Refused):
                    catalog_unit.members_of(doctored(validation=change), unit)

    def test_a_units_list_that_is_not_a_well_formed_catalog_is_refused(self):
        unit = PAIR[0]

        def units(change):
            def apply(code, document):
                document['units'] = change(document['units'])
                return code, document
            return apply
        answers = {
            'a failing exit': lambda code, document: (3, document),
            'another schema': lambda code, document: (code, {**document, 'schema_version': 2}),
            'no object': lambda code, document: (code, document['units']),
            'no list of units': lambda code, document: (code, {'schema_version': 1, 'units': {}}),
            'no unit at all': units(lambda items: []),
            'a unit repeated': units(lambda items: items + items[:1]),
            'a member in two units': units(lambda items: items + [{'unit_id': OUTSIDE, 'members': [MEMBERS[0]]}]),
            'a unit without members': units(lambda items: [{**items[0], 'members': []}] + items[1:]),
            'a unit that is no object': units(lambda items: [unit] + items[1:]),
            'a unit id that is no name': units(lambda items: [{**items[0], 'unit_id': 'a b'}] + items[1:]),
            'a member that is no name': units(lambda items: [{**items[0], 'members': ['a;b']}] + items[1:]),
            'a member that is no text': units(lambda items: [{**items[0], 'members': [1]}] + items[1:]),
        }
        for name, change in answers.items():
            with self.subTest(answer=name):
                with self.assertRaises(Refused):
                    catalog_unit.members_of(doctored(listing=change), unit)


class DigestsTests(unittest.TestCase):
    def test_every_unit_gets_the_digest_of_each_member_in_catalog_order(self):
        for unit, members in UNITS:
            expected = [(name, digest(index + 1)) for index, name in enumerate(members)]
            given = [f'{name}={value}' for name, value in expected]
            for name, text in (('catalog order', ' '.join(given)), ('reversed', ' '.join(reversed(given))),
                               ('other blanks', '\n'.join(given) + '\t\n '), ('blanks around', '  ' + '   '.join(given))):
                with self.subTest(unit=unit, text=name):
                    self.assertEqual(catalog_unit.digests_of(members, text), expected)
                    code, out, err = run_main(['digests', 'cli', unit, text], real)
                    self.assertEqual((code, out, err), (0, ''.join(f'{item}\n' for item in given), ''))

    def test_a_member_without_a_digest_is_refused(self):
        unit, members = PAIR
        for absent in members:
            with self.subTest(absent=absent):
                text = text_of([name for name in members if name != absent])
                with self.assertRaisesRegex(Refused, rf"missing \['{absent}'\], not a member \[\]"):
                    catalog_unit.digests_of(members, text)
                self.assertEqual(run_main(['digests', 'cli', unit, text], real)[:2], (1, ''))
        with self.assertRaisesRegex(Refused, 'missing'):
            catalog_unit.digests_of(members, '')

    def test_a_name_that_is_not_a_member_is_refused(self):
        unit, members = PAIR
        for extra in (OTHER[1][0], OUTSIDE):
            with self.subTest(extra=extra, digests='every member and one more'):
                text = text_of(members + (extra,))
                with self.assertRaisesRegex(Refused, rf"missing \[\], not a member \['{extra}'\]"):
                    catalog_unit.digests_of(members, text)
                self.assertEqual(run_main(['digests', 'cli', unit, text], real)[:2], (1, ''))
            with self.subTest(extra=extra, digests='a member replaced by the other name'):
                with self.assertRaisesRegex(Refused, rf"missing \['{members[0]}'\], not a member \['{extra}'\]"):
                    catalog_unit.digests_of(members, text_of((extra,) + members[1:]))

    def test_a_name_given_twice_is_refused(self):
        members = PAIR[1]
        first = members[0]
        for name, text in (('the same digest', f'{text_of(members)} {first}={digest(1)}'),
                           ('another digest after', f'{text_of(members)} {first}={digest(99)}'),
                           ('another digest before', f'{first}={digest(99)} {text_of(members)}')):
            with self.subTest(repeated=name):
                with self.assertRaisesRegex(Refused, f'the digests name {first} more than once'):
                    catalog_unit.digests_of(members, text)

    def test_a_pair_that_is_not_name_and_digest_is_refused(self):
        members = PAIR[1]
        name, good = members[0], digest(1)
        rest = text_of(members[1:], first=2)
        for bad in (f'{name}=not-a-digest', f'{name}={good.upper()}', f'{name}=sha256:' + 'F' * 64,
                    f'{name}=sha256:' + 'f' * 63, f'{name}=sha256:' + 'f' * 65, f'{name}=sha512:' + 'f' * 64,
                    f'{name}=' + 'f' * 64, f'{name}=', f'={good}', name, good, f'{name}={good}=', f'{name}=={good}',
                    f'{name}:{good}', f'{name.upper()}={good}', f'{name};id={good}', f'$(id)={good}',
                    f'{name}={good},{rest}', f'"{name}={good}"'):
            with self.subTest(bad=bad):
                with self.assertRaisesRegex(Refused, 'a digest pair is not NAME=sha256:<64 lowercase hex>'):
                    catalog_unit.digests_of(members, f'{bad} {rest}')
        for bad in (None, 5, [text_of(members)], text_of(members).encode()):
            with self.subTest(bad=bad):
                with self.assertRaisesRegex(Refused, 'the digests must be text'):
                    catalog_unit.digests_of(members, bad)


class UnitOfTheDigestsTests(unittest.TestCase):
    def test_a_dispatch_without_a_unit_takes_the_unit_whose_members_are_the_names(self):
        for unit, members in UNITS:
            expected = [f'{name}={digest(index + 1)}' for index, name in enumerate(members)]
            for name, text in (('catalog order', ' '.join(expected)), ('reversed', ' '.join(reversed(expected)))):
                with self.subTest(unit=unit, text=name):
                    self.assertEqual(catalog_unit.unit_of(real, text), (unit, members))
                    code, out, err = run_main(['digests', 'cli', '-', text], real)
                    self.assertEqual((code, out, err), (0, ''.join(f'{item}\n' for item in expected), ''))

    def test_names_that_are_not_the_members_of_one_unit_are_refused(self):
        unit, members = PAIR
        cases = {
            'a member less': (text_of(members[:-1]), 'INCOMPLETE_UNIT'),
            'the members of two units': (text_of(members + OTHER[1]), 'exactly one unit'),
            'a name outside the catalog': (text_of(members + (OUTSIDE,)), 'UNKNOWN_NAME'),
            'only a name outside the catalog': (text_of((OUTSIDE,)), 'UNKNOWN_NAME'),
            'no name': ('', 'the digests name no member'),
            'a name twice': (f'{text_of(members)} {members[0]}={digest(9)}', 'more than once'),
            'a pair without a digest': (f'{text_of(members[1:])} {members[0]}', 'a digest pair is not'),
        }
        for name, (text, reason) in cases.items():
            with self.subTest(case=name):
                with self.assertRaisesRegex(Refused, reason):
                    catalog_unit.unit_of(real, text)
                code, out, err = run_main(['digests', 'cli', '-', text], real)
                self.assertEqual((code, out), (1, ''))
                self.assertRegex(err, reason)

    def test_a_malformed_dispatch_is_refused_before_the_cli_is_asked_anything(self):
        for text in (f'{PAIR[1][0]}=x', f'$(id)={digest(1)}', f'{PAIR[1][0]}={digest(1)} {PAIR[1][0]}={digest(1)}', ''):
            with self.subTest(text=text):
                with self.assertRaises(Refused):
                    catalog_unit.unit_of(never, text)

    def test_a_units_list_that_disagrees_with_units_validate_is_refused(self):
        unit, members = PAIR

        def without(code, document):
            document['units'] = [item for item in document['units'] if item['unit_id'] != unit]
            return code, document
        with self.assertRaisesRegex(Refused, f'units list does not have the unit {unit}'):
            catalog_unit.unit_of(doctored(listing=without), text_of(members))


class AnyNumberOfMembersTests(unittest.TestCase):
    """Units of one, two and three members: the catalog decides the number, the script assumes none."""

    SIZES = [(OUTSIDE, (OUTSIDE,)), ('rust1-90', ('rust1-90', 'rust1-90-dev')),
             ('zig0-15', ('zig0-15', 'zig0-15-dev', 'zig0-15-debug'))]

    def test_the_model_answers_as_the_real_cli_on_the_real_catalog(self):
        def essentials(answer):
            code, document = answer
            return (code, document.get('schema_version'), document.get('valid'),
                    [(item['unit_id'], tuple(item['members'])) for item in document.get('units', [])],
                    document.get('artifacts'),
                    [(issue['code'], issue['subject']) for issue in document.get('issues', [])])
        unit, members = PAIR
        selections = [list(names) for _, names in UNITS] + [list(reversed(names)) for _, names in UNITS]
        selections += [[name] for name in MEMBERS]
        selections += [list(members + OTHER[1]), list(OTHER[1] + members), list(MEMBERS), [], [OUTSIDE],
                       list(members) + [OUTSIDE], [OUTSIDE, members[0], OTHER[1][-1]], list(members) + [members[0]],
                       [members[-1], members[-1]], [OUTSIDE, OUTSIDE, unit]]
        ask, accepted, refused = model(UNITS), 0, 0
        for names in selections:
            with self.subTest(validate=names):
                expected = essentials(real(['validate', *names]))
                self.assertEqual(essentials(ask(['validate', *names])), expected)
                accepted, refused = accepted + (expected[0] == 0), refused + (expected[0] != 0)
        self.assertTrue(accepted and refused)
        self.assertEqual(essentials(ask(['list'])), essentials(real(['list'])))

    def test_the_sizes_are_not_the_ones_of_the_real_catalog_alone(self):
        self.assertEqual(sorted(len(members) for _, members in self.SIZES), [1, 2, 3])
        self.assertEqual({name for unit, members in self.SIZES for name in (unit,) + members} & set(MEMBERS), set())

    def test_a_unit_of_any_number_of_members_resolves_and_takes_its_digests(self):
        ask = model(self.SIZES)
        self.assertEqual(catalog_unit.catalog(ask), self.SIZES)
        for unit, members in self.SIZES:
            given = [f'{name}={digest(index + 1)}' for index, name in enumerate(members)]
            text = ' '.join(reversed(given))
            with self.subTest(unit=unit, members=len(members)):
                self.assertEqual(catalog_unit.members_of(ask, unit), members)
                self.assertEqual(run_main(['members', 'cli', unit], ask),
                                 (0, ''.join(f'{name}\n' for name in members), ''))
                self.assertEqual(catalog_unit.unit_of(ask, text), (unit, members))
                for named in (unit, '-'):
                    self.assertEqual(run_main(['digests', 'cli', named, text], ask),
                                     (0, ''.join(f'{item}\n' for item in given), ''))

    def test_a_unit_of_any_number_of_members_wants_exactly_its_members(self):
        ask = model(self.SIZES)
        for unit, members in self.SIZES:
            other = next(names for name, names in self.SIZES if name != unit)
            more = text_of(members + other[:1])
            with self.subTest(unit=unit, members=len(members), digests='a member of another unit more'):
                self.assertEqual(run_main(['digests', 'cli', unit, more], ask)[:2], (1, ''))
                self.assertEqual(run_main(['digests', 'cli', '-', more], ask)[:2], (1, ''))
            for absent in members:
                less = text_of([name for name in members if name != absent])
                with self.subTest(unit=unit, members=len(members), without=absent):
                    self.assertEqual(run_main(['digests', 'cli', unit, less], ask)[:2], (1, ''))
                    self.assertEqual(run_main(['digests', 'cli', '-', less], ask)[:2], (1, ''))
            for name in members[1:]:
                with self.subTest(unit=unit, member_given_as_the_unit=name):
                    with self.assertRaisesRegex(Refused, f'{name} is a member of the unit {unit}, not a unit'):
                        catalog_unit.members_of(ask, name)


class CommandLineTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)

    def executable(self, name, lines):
        path = Path(self.directory.name) / name
        path.write_text('#!/bin/sh\n' + ''.join(f'{line}\n' for line in lines), encoding='utf-8')
        path.chmod(0o755)
        return str(path)

    def real_cli(self):
        return self.executable('distroless-factory', [f'exec "{sys.executable}" -m distroless_factory "$@"'])

    def script(self, *arguments):
        done = subprocess.run([sys.executable, '-B', str(_SCRIPT), *arguments], capture_output=True, text=True,
                              timeout=120, check=False)
        return done.returncode, done.stdout, done.stderr

    def test_the_script_asks_the_cli_it_is_given_as_a_process(self):
        cli = self.real_cli()
        for unit, members in UNITS[:2] + UNITS[-1:]:
            with self.subTest(unit=unit):
                self.assertEqual(self.script('members', cli, unit), (0, ''.join(f'{name}\n' for name in members), ''))
                expected = ''.join(f'{name}={digest(index + 1)}\n' for index, name in enumerate(members))
                self.assertEqual(self.script('digests', cli, unit, text_of(members)), (0, expected, ''))
                self.assertEqual(self.script('digests', cli, '-', text_of(members)), (0, expected, ''))
        code, out, err = self.script('members', cli, OUTSIDE)
        self.assertEqual((code, out, err), (1, '', f'catalog_unit: {OUTSIDE} is not a unit of the catalog\n'))

    def test_a_cli_that_does_not_answer_is_refused(self):
        unit = PAIR[0]
        cases = {
            'no JSON': (self.executable('no-json', ['echo not json']), 'did not answer JSON'),
            'nothing and a failing exit': (self.executable('silent', ['exit 3']), 'did not answer JSON'),
            'a failing exit with JSON': (self.executable('failing', ["echo '{\"schema_version\": 1, \"units\": []}'",
                                                                    'exit 3']), 'units list ended with exit 3'),
            'no such file': (str(Path(self.directory.name) / 'absent'), 'the CLI could not be run'),
            'a directory': (self.directory.name, 'the CLI could not be run'),
        }
        for name, (cli, reason) in cases.items():
            with self.subTest(cli=name):
                code, out, err = self.script('members', cli, unit)
                self.assertEqual((code, out), (1, ''))
                self.assertIn(reason, err)
                self.assertEqual(err.count('\n'), 1)

    def test_a_usage_error_exits_2_and_asks_nothing(self):
        for arguments in ([], ['members'], ['members', 'cli'], ['members', 'cli', 'a', 'b'], ['digests', 'cli', 'a'],
                          ['digests', 'cli', 'a', 'b', 'c'], ['unit', 'cli', 'a'], ['list', 'cli']):
            with self.subTest(arguments=arguments):
                code, out, err = run_main(arguments, never)
                self.assertEqual((code, out), (2, ''))
                self.assertIn('usage: catalog_unit.py', err)
        self.assertEqual(self.script()[0], 2)

    def test_the_script_imports_nothing_of_the_package(self):
        source = _SCRIPT.read_text(encoding='utf-8')
        self.assertNotIn('import distroless_factory', source)
        self.assertNotIn('from distroless_factory', source)
        code = ('import sys, runpy\n'
                'sys.argv = [sys.argv[1], "members"]\n'
                'try:\n    runpy.run_path(sys.argv[0], run_name="__main__")\n'
                'except SystemExit:\n    pass\n'
                'print(sorted(name for name in sys.modules if name.split(".")[0] == "distroless_factory"))\n')
        done = subprocess.run([sys.executable, '-B', '-c', code, str(_SCRIPT)], capture_output=True, text=True,
                              timeout=120, check=False)
        self.assertEqual(done.stdout.strip().splitlines()[-1], '[]')


if __name__ == '__main__':
    unittest.main()
