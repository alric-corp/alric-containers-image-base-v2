"""A Node release line never goes back to an older version (#218, corte 2c; D19-R1).

The release folder of a line (``pipeline/release/nodejs<major>/v<version>/``) holds the signed manifest, the PINS and the
signature of one version. A mechanical update adds the folder of a newer version; a pull request by hand could instead
point the recipe at an older signed version that is still in the repository, or delete the newer folder, and nothing
else would object: the signature of an old release is still valid. This test is the part of that guard that every pull
request goes through, on the CI of the pull request, whoever wrote it.

For each unit with a release folder (``VERSION_AGNOSTIC_UNITS`` of the route test):

- every ``v<version>`` folder is a well-formed version of the line of the unit: three numbers with no leading zero,
  the major being the line's (nodejs22 holds 22.x.y only);
- the recipe names a version, and the folder of that version exists and is the newest of the line;
- against the parent commit (the CI checks out two commits, so the base of the pull request is ``HEAD^``): the newest
  version folder that existed has not gone (an older one may be pruned), the recipe's version is not older than it was, and a folder that is new is newer than
  every folder that existed. The comparison is skipped, with the reason, only where there is no parent to read.

The rules are a pure function (``check_line``); the attacks below call it with a smaller version, an equal one, one
with a leading zero and one of another line, and the real repository goes through it last.
"""
import re
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
RELEASE = ROOT / 'pipeline' / 'release'
MELANGE = ROOT / 'pipeline' / 'melange'
UNITS = ('nodejs22', 'nodejs24')
NUMBER = r'(?:0|[1-9][0-9]*)'
FOLDER = re.compile(rf'v({NUMBER})\.({NUMBER})\.({NUMBER})')
RECIPE_VERSION = re.compile(r'^  version: "([^"\n]*)"$', re.M)


def parse(version):
    """``(major, minor, patch)`` of a version with no leading zero, or None."""
    found = FOLDER.fullmatch('v' + version) if isinstance(version, str) else None
    return tuple(int(part) for part in found.groups()) if found else None


def check_line(unit, folders, recipe_version, *, previous_folders=None, previous_recipe_version=None):
    """The reasons a release line is not allowed; the empty list is a line that did not go back."""
    problems = []
    line = int(unit.removeprefix('nodejs'))
    versions = {}
    for name in folders:
        found = FOLDER.fullmatch(name)
        if not found:
            problems.append(f'{name}: not a version folder with three numbers and no leading zero')
            continue
        version = tuple(int(part) for part in found.groups())
        if version[0] != line:
            problems.append(f'{name}: a folder of another line than {unit}')
            continue
        versions[name] = version
    wanted = parse(recipe_version)
    if wanted is None:
        problems.append(f'the recipe version {recipe_version!r} is not a version with no leading zero')
    elif wanted[0] != line:
        problems.append(f'the recipe version {recipe_version} is of another line than {unit}')
    else:
        name = 'v' + recipe_version
        if name not in versions:
            problems.append(f'the recipe names {recipe_version} and there is no {name} folder')
        elif wanted != max(versions.values()):
            newest = max(versions.values())
            problems.append(f'the recipe names {recipe_version}, older than the newest folder v{".".join(map(str, newest))}')
    if previous_folders is not None:
        before = {n: tuple(int(p) for p in FOLDER.fullmatch(n).groups()) for n in previous_folders if FOLDER.fullmatch(n)}
        if before:
            newest_before = max(before, key=before.get)
            if newest_before not in folders:
                problems.append(f'{newest_before} existed, was the newest pinned, and is gone: the newest release is never removed')
        added = [n for n in versions if n not in before]
        if before:
            for name in sorted(added):
                if versions[name] <= max(before.values()):
                    problems.append(f'{name} is new and not newer than the newest that was already pinned')
        previous = parse(previous_recipe_version) if previous_recipe_version is not None else None
        if previous is not None and wanted is not None and wanted < previous:
            problems.append(f'the recipe went from {previous_recipe_version} to {recipe_version}: a rollback')
    return problems


def git(*args):
    return subprocess.run(['git', '-C', str(ROOT), *args], capture_output=True, text=True, timeout=60)


def folders_now(unit):
    return sorted(p.name for p in (RELEASE / unit).iterdir() if p.is_dir() and p.name.startswith('v'))


def recipe_version_now(unit):
    text = (MELANGE / f'image-base-nodejs-{unit.removeprefix("nodejs")}.yaml').read_text(encoding='utf-8')
    found = RECIPE_VERSION.findall(text)
    assert len(found) == 1, found
    return found[0]


def at_parent(unit):
    """The folders and the recipe version at ``HEAD^``, or None where there is no parent to read."""
    if git('rev-parse', '--verify', '-q', 'HEAD^').returncode != 0:
        return None
    listed = git('ls-tree', '-d', '--name-only', 'HEAD^', f'pipeline/release/{unit}/')
    recipe = git('show', f'HEAD^:pipeline/melange/image-base-nodejs-{unit.removeprefix("nodejs")}.yaml')
    if listed.returncode != 0 or recipe.returncode != 0:
        return None
    names = [Path(line).name for line in listed.stdout.splitlines() if Path(line).name.startswith('v')]
    found = RECIPE_VERSION.findall(recipe.stdout)
    return (names, found[0]) if len(found) == 1 else None


class AttackTests(unittest.TestCase):
    """The rule against a release line that goes back, with made-up lines."""
    FOLDERS = ['v22.23.2', 'v22.23.5']

    def line(self, **kwargs):
        defaults = dict(unit='nodejs22', folders=list(self.FOLDERS), recipe_version='22.23.5',
                        previous_folders=list(self.FOLDERS), previous_recipe_version='22.23.5')
        return check_line(**{**defaults, **kwargs})

    def test_the_line_as_it_is_has_no_problem(self):
        self.assertEqual(self.line(), [])

    def test_a_legitimate_update_adds_a_newer_folder_and_moves_the_recipe(self):
        self.assertEqual(self.line(folders=self.FOLDERS + ['v22.23.6'], recipe_version='22.23.6'), [])
        self.assertEqual(self.line(folders=self.FOLDERS + ['v22.24.0'], recipe_version='22.24.0'), [])
        self.assertEqual(self.line(folders=self.FOLDERS + ['v22.100.0'], recipe_version='22.100.0'), [])  # numbers, not text

    def test_a_recipe_that_points_at_an_older_signed_version_is_a_rollback(self):
        self.assertTrue(self.line(recipe_version='22.23.2'))
        self.assertTrue(self.line(recipe_version='22.23.2', previous_folders=None, previous_recipe_version=None))
        problems = self.line(recipe_version='22.23.2')
        self.assertTrue(any('older than the newest' in p for p in problems))
        self.assertTrue(any('rollback' in p for p in problems))

    def test_deleting_the_newest_folder_and_pointing_the_recipe_back_is_caught_against_the_parent(self):
        problems = self.line(folders=['v22.23.2'], recipe_version='22.23.2')
        self.assertTrue(any('is gone' in p for p in problems), problems)
        self.assertTrue(any('rollback' in p for p in problems), problems)
        self.assertEqual(self.line(folders=['v22.23.5'], recipe_version='22.23.5'), [])  # pruning an older folder is not a rollback
        self.assertTrue(self.line(folders=['v22.23.2'], recipe_version='22.23.2', previous_recipe_version=None))

    def test_a_new_folder_that_is_smaller_or_equal_to_the_newest_pinned_is_refused(self):
        for new in ('v22.23.4', 'v22.23.5x', 'v22.1.9', 'v22.0.0'):
            with self.subTest(new=new):
                self.assertTrue(self.line(folders=self.FOLDERS + [new]))
        problems = self.line(folders=self.FOLDERS + ['v22.23.4'])
        self.assertTrue(any('not newer than the newest' in p for p in problems), problems)

    def test_a_recipe_equal_to_the_newest_with_a_newer_folder_beside_it_is_refused(self):
        problems = self.line(folders=self.FOLDERS + ['v22.23.6'], recipe_version='22.23.5')
        self.assertTrue(any('older than the newest folder' in p for p in problems), problems)

    def test_a_leading_zero_is_not_a_version(self):
        for folder in ('v22.23.05', 'v22.023.5', 'v022.23.5'):
            with self.subTest(folder=folder):
                self.assertTrue(self.line(folders=self.FOLDERS + [folder]))
        for version in ('22.23.05', '22.023.5', '022.23.5'):
            with self.subTest(recipe=version):
                self.assertTrue(self.line(recipe_version=version))

    def test_a_folder_or_a_recipe_of_another_line_is_refused(self):
        self.assertTrue(self.line(folders=self.FOLDERS + ['v23.0.0']))
        self.assertTrue(self.line(folders=self.FOLDERS + ['v24.22.3']))
        self.assertTrue(self.line(folders=['v24.22.3'], recipe_version='24.22.3', previous_folders=None))
        self.assertTrue(self.line(recipe_version='24.22.3'))

    def test_a_folder_that_is_not_a_version_or_a_recipe_with_no_folder_is_refused(self):
        for name in ('v22', 'v22.23', 'v22.23.5.1', 'v22.23.5-rc1', 'V22.23.5', 'v22.23.x', 'v-22.23.5', 'v22.23.5 '):
            with self.subTest(name=name):
                self.assertTrue(self.line(folders=self.FOLDERS + [name]))
        self.assertTrue(self.line(recipe_version='22.23.9'))
        for bad in (None, '', '22.23', 'latest', 22):
            with self.subTest(recipe=bad):
                self.assertTrue(self.line(recipe_version=bad))

    def test_a_first_folder_has_no_parent_to_be_older_than(self):
        self.assertEqual(self.line(folders=['v22.23.5'], recipe_version='22.23.5', previous_folders=[], previous_recipe_version=None), [])
        self.assertEqual(check_line('nodejs22', ['v22.23.5'], '22.23.5'), [])

    def test_the_parent_comparison_is_numeric_not_textual(self):
        problems = check_line('nodejs22', ['v22.9.0', 'v22.10.0'], '22.9.0', previous_folders=['v22.9.0', 'v22.10.0'],
                              previous_recipe_version='22.10.0')
        self.assertTrue(any('rollback' in p for p in problems), problems)
        self.assertEqual(check_line('nodejs22', ['v22.9.0', 'v22.10.0'], '22.10.0', previous_folders=['v22.9.0'],
                                    previous_recipe_version='22.9.0'), [])


class RealLineTests(unittest.TestCase):
    """The release lines of this checkout, against themselves and against their parent commit."""

    def test_each_line_has_no_rollback_inside_itself(self):
        for unit in UNITS:
            with self.subTest(unit=unit):
                self.assertEqual(check_line(unit, folders_now(unit), recipe_version_now(unit)), [])

    def test_each_line_did_not_go_back_against_the_parent_commit(self):
        checked = 0
        for unit in UNITS:
            before = at_parent(unit)
            if before is None:
                continue
            checked += 1
            with self.subTest(unit=unit):
                self.assertEqual(check_line(unit, folders_now(unit), recipe_version_now(unit), previous_folders=before[0],
                                            previous_recipe_version=before[1]), [])
        if not checked:
            self.skipTest('no parent commit to compare with (a shallow or single-commit checkout)')


if __name__ == '__main__':
    unittest.main()
