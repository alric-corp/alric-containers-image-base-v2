"""Canonical membership, coverage and the shared selection error contract."""
from itertools import permutations
import unittest
from unittest import mock

from distroless_factory.catalog.model import (
    IssueCode, ReleaseUnit, Selection, SelectionError, SelectionIssue,
)
from distroless_factory.catalog import units as units_module
from distroless_factory.catalog.units import (
    canonical_units, catalog_artifacts, check_coverage, validate_selection,
)


# The seven pairs of V1, which keep their place in the catalog.
V1_PAIRS = (
    ('dotnet10', 'dotnet10-dev'),
    ('go1-25', 'go1-25-dev'),
    ('go1-26', 'go1-26-dev'),
    ('java21', 'java21-dev'),
    ('java25', 'java25-dev'),
    ('nodejs22', 'nodejs22-dev'),
    ('nodejs24', 'nodejs24-dev'),
)
# Twelve units since the owner's D11 (#211): go1-27, nodejs26 and python3-15 enter, each with its -dev.
EXPECTED_MEMBERS = (
    ('dotnet10', 'dotnet10-dev'),
    ('go1-25', 'go1-25-dev'),
    ('go1-26', 'go1-26-dev'),
    ('go1-27', 'go1-27-dev'),
    ('java21', 'java21-dev'),
    ('java25', 'java25-dev'),
    ('nodejs22', 'nodejs22-dev'),
    ('nodejs24', 'nodejs24-dev'),
    ('nodejs26', 'nodejs26-dev'),
    ('python3-13', 'python3-13-dev'),
    ('python3-14', 'python3-14-dev'),
    ('python3-15', 'python3-15-dev'),
)
EXPECTED_ARTIFACTS = tuple(name for members in EXPECTED_MEMBERS for name in members)
# The catalog before the owner's decision of 2026-11-10 (point 3, #122): the seven pairs of V1 and the two
# Python units with one member. The model still accepts a one-member unit, so OneMemberUnitTests (and the
# modules that need a real one-member unit, such as tests/unit/lifecycle/test_g2_state_finalization.py) run
# over this membership, patched into the units module and into every import-time copy of the catalog. It is
# written from V1_PAIRS, not from the catalog of now, so the units D11 added never enter it.
ONE_MEMBER_CATALOG = tuple(
    ReleaseUnit(*members) for members in V1_PAIRS) + (ReleaseUnit('python3-13'), ReleaseUnit('python3-14'))


class _OneMemberCatalog:
    """Patch the catalog and its import-time copies (identity, use cases, model); undone by stop()."""

    def __init__(self):
        from distroless_factory.lifecycle import identity, model, usecases
        artifacts = tuple(name for unit in ONE_MEMBER_CATALOG for name in unit.members)
        self._patchers = (
            mock.patch.multiple(units_module, _CANONICAL_UNITS=ONE_MEMBER_CATALOG, _CATALOG_ARTIFACTS=artifacts,
                                _ARTIFACT_SET=frozenset(artifacts)),
            mock.patch.multiple(identity, _UNITS={unit.unit_id: unit for unit in ONE_MEMBER_CATALOG},
                                _POSITION={unit.unit_id: index for index, unit in enumerate(ONE_MEMBER_CATALOG)}),
            mock.patch.object(model, '_ARTIFACTS', frozenset(artifacts)),
            mock.patch.object(usecases, '_UNIT_OF', {name: identity.UnitId(unit.unit_id)
                                                     for unit in ONE_MEMBER_CATALOG for name in unit.members}),
        )

    def start(self):
        for patcher in self._patchers:
            patcher.start()

    def stop(self):
        for patcher in reversed(self._patchers):
            patcher.stop()

    def __enter__(self):
        self.start()
        return self

    def __exit__(self, *exc):
        self.stop()


def one_member_catalog():
    return _OneMemberCatalog()


class CanonicalCatalogTests(unittest.TestCase):
    def test_nine_units_have_exact_membership_identity_and_order(self):
        # The name keeps the ID of the base; the catalog has twelve units since D11 (#211).
        units = canonical_units()
        self.assertIsInstance(units, tuple)
        self.assertEqual(len(units), 12)
        self.assertTrue(all(isinstance(unit, ReleaseUnit) for unit in units))
        self.assertEqual(tuple(unit.members for unit in units), EXPECTED_MEMBERS)
        self.assertEqual(tuple(unit.unit_id for unit in units),
                         tuple(members[0] for members in EXPECTED_MEMBERS))
        self.assertEqual(len({unit.unit_id for unit in units}), 12)
        self.assertEqual(sum(unit.dev is not None for unit in units), 12)
        self.assertEqual(sum(unit.dev is None for unit in units), 0)

    def test_eighteen_artifacts_have_exact_disjoint_coverage_and_order(self):
        # The name keeps the ID of the base; the catalog has twenty-four artifacts since D11 (#211).
        artifacts = catalog_artifacts()
        self.assertIsInstance(artifacts, tuple)
        self.assertEqual(artifacts, EXPECTED_ARTIFACTS)
        self.assertEqual(len(artifacts), 24)
        self.assertEqual(len(set(artifacts)), 24)
        for name in artifacts:
            with self.subTest(name=name):
                self.assertEqual(sum(name in unit.members for unit in canonical_units()), 1)

    def test_catalog_remains_immutable_across_calls_and_validation(self):
        units = canonical_units()
        artifacts = catalog_artifacts()
        with self.assertRaises(AttributeError):
            units[0].dev = None
        with self.assertRaises(TypeError):
            artifacts[0] = 'ruby3'
        validate_selection(list(reversed(artifacts)))
        with self.assertRaises(SelectionError):
            validate_selection(['nodejs22'])
        self.assertEqual(canonical_units(), units)
        self.assertEqual(catalog_artifacts(), artifacts)


class CoverageTests(unittest.TestCase):
    def test_exact_coverage_accepts_sequences_sets_and_one_shot_iterables(self):
        for artifacts in (EXPECTED_ARTIFACTS, list(reversed(EXPECTED_ARTIFACTS)),
                          frozenset(EXPECTED_ARTIFACTS), iter(EXPECTED_ARTIFACTS),
                          (name for name in EXPECTED_ARTIFACTS)):
            with self.subTest(container=type(artifacts).__name__):
                self.assertIsNone(check_coverage(artifacts))

    def test_missing_artifact_is_rejected(self):
        with self.assertRaises(ValueError) as caught:
            check_coverage(EXPECTED_ARTIFACTS[:-1])
        self.assertIn("missing=['python3-15-dev']", str(caught.exception))
        self.assertNotIsInstance(caught.exception, SelectionError)

    def test_empty_coverage_reports_every_missing_artifact_sorted(self):
        with self.assertRaises(ValueError) as caught:
            check_coverage([])
        self.assertIn(f'missing={sorted(EXPECTED_ARTIFACTS)!r}', str(caught.exception))

    def test_unknown_artifact_is_rejected_even_when_nothing_is_missing(self):
        with self.assertRaises(ValueError) as caught:
            check_coverage((*EXPECTED_ARTIFACTS, 'ruby3'))
        self.assertIn("unknown=['ruby3']", str(caught.exception))
        self.assertIn('missing=[]', str(caught.exception))

    def test_duplicate_is_rejected_even_when_sets_match(self):
        with self.assertRaises(ValueError) as caught:
            check_coverage((*EXPECTED_ARTIFACTS, 'python3-13', 'python3-13'))
        self.assertIn("duplicates=['python3-13']", str(caught.exception))
        self.assertIn('missing=[]', str(caught.exception))
        self.assertIn('unknown=[]', str(caught.exception))

    def test_all_coverage_differences_are_reported_sorted_and_deterministically(self):
        artifacts = [name for name in EXPECTED_ARTIFACTS
                     if name not in ('java21-dev', 'dotnet10')]
        artifacts += ['ruby3', 'aardvark', 'ruby3', 'nodejs24', 'go1-25']
        messages = []
        for names in (artifacts, list(reversed(artifacts))):
            with self.assertRaises(ValueError) as caught:
                check_coverage(iter(names))
            messages.append(str(caught.exception))
        self.assertEqual(messages[0], messages[1])
        self.assertIn("missing=['dotnet10', 'java21-dev']", messages[0])
        self.assertIn("unknown=['aardvark', 'ruby3']", messages[0])
        self.assertIn("duplicates=['go1-25', 'nodejs24', 'ruby3']", messages[0])


class ValidSelectionTests(unittest.TestCase):
    def test_every_singleton_and_complete_pair_is_accepted_as_list_or_tuple(self):
        # Since #122 the real catalog has no one-member unit; OneMemberUnitTests covers that path.
        for members in EXPECTED_MEMBERS:
            for container in (list, tuple):
                names = container(reversed(members))
                with self.subTest(names=names):
                    selection = validate_selection(names)
                    self.assertIsInstance(selection, Selection)
                    self.assertEqual(selection.units, (ReleaseUnit(*members),))
                    self.assertEqual(selection.artifacts, members)

    def test_multiple_units_have_canonical_order_for_every_input_permutation(self):
        members = (*EXPECTED_MEMBERS[2], *EXPECTED_MEMBERS[5], *EXPECTED_MEMBERS[8])
        for names in permutations(members):
            with self.subTest(names=names):
                self.assertEqual(validate_selection(names).artifacts, members)

    def test_full_catalog_is_independent_of_input_rotation_and_direction(self):
        for offset in range(len(EXPECTED_ARTIFACTS)):
            rotated = EXPECTED_ARTIFACTS[offset:] + EXPECTED_ARTIFACTS[:offset]
            for names in (rotated, tuple(reversed(rotated))):
                with self.subTest(offset=offset, first=names[0]):
                    selection = validate_selection(names)
                    self.assertEqual(selection.units, canonical_units())
                    self.assertEqual(selection.artifacts, EXPECTED_ARTIFACTS)

    def test_input_list_is_not_modified(self):
        names = ['python3-14', 'go1-26-dev', 'python3-14-dev', 'go1-26']
        original = names.copy()
        validate_selection(names)
        self.assertEqual(names, original)


class InvalidSelectionTests(unittest.TestCase):
    def assert_issues(self, names, expected):
        with self.assertRaises(SelectionError) as caught:
            validate_selection(names)
        issues = caught.exception.issues
        self.assertIsInstance(issues, tuple)
        self.assertTrue(all(isinstance(issue, SelectionIssue) for issue in issues))
        self.assertEqual([(issue.code, issue.subject) for issue in issues], expected)
        self.assertTrue(all(isinstance(issue.detail, str) and issue.detail for issue in issues))
        self.assertEqual(str(caught.exception), '; '.join(issue.detail for issue in issues))
        return issues

    def test_empty_selection_reports_only_empty_selection(self):
        for names in ([], ()):
            with self.subTest(names=names):
                self.assert_issues(names, [(IssueCode.EMPTY_SELECTION, '')])

    def test_only_lists_and_tuples_are_accepted_as_containers(self):
        for names in ('python3-13', '', b'python3-13', bytearray(b'python3-13'),
                      None, 42, True, {'python3-13'}, frozenset({'python3-13'}),
                      {'python3-13': True}, iter(['python3-13']), range(1)):
            with self.subTest(container=type(names).__name__), self.assertRaises(TypeError):
                validate_selection(names)

    def test_invalid_values_include_repr_for_non_strings_without_hashing_them(self):
        for value in ('', None, 7, False, b'python3-13', [], {}, ['python3-13']):
            subject = value if isinstance(value, str) else repr(value)
            with self.subTest(value=value):
                self.assert_issues([value], [(IssueCode.INVALID_NAME, subject)])

    def test_names_are_exact_case_sensitive_and_never_trimmed(self):
        for name in ('ruby3', 'Python3-13', 'python3-13 ', ' python3-13',
                     ' ', 'python3-12-dev', 'python3-13-DEV', 'go1-26-DEV', 'go1-26\x00'):
            with self.subTest(name=name):
                self.assert_issues([name], [(IssueCode.UNKNOWN_NAME, name)])

    def test_duplicate_complete_unit_is_rejected_once_per_name(self):
        self.assert_issues(['go1-26-dev', 'go1-26', 'go1-26', 'go1-26-dev', 'go1-26'], [
            (IssueCode.DUPLICATE_NAME, 'go1-26-dev'),
            (IssueCode.DUPLICATE_NAME, 'go1-26'),
        ])
        self.assert_issues(['python3-13'] * 3, [(IssueCode.DUPLICATE_NAME, 'python3-13'),
                                                (IssueCode.INCOMPLETE_UNIT, 'python3-13')])

    def test_duplicate_order_uses_first_appearance_instead_of_first_repeat(self):
        self.assert_issues(['python3-14', 'python3-13', 'python3-13', 'python3-14'], [
            (IssueCode.DUPLICATE_NAME, 'python3-14'),
            (IssueCode.DUPLICATE_NAME, 'python3-13'),
            (IssueCode.INCOMPLETE_UNIT, 'python3-13'),
            (IssueCode.INCOMPLETE_UNIT, 'python3-14'),
        ])

    def test_repeated_unknown_names_report_both_issues_once_per_name(self):
        self.assert_issues(['ruby3', 'rust', 'rust', 'ruby3', 'ruby3'], [
            (IssueCode.DUPLICATE_NAME, 'ruby3'), (IssueCode.DUPLICATE_NAME, 'rust'),
            (IssueCode.UNKNOWN_NAME, 'ruby3'), (IssueCode.UNKNOWN_NAME, 'rust'),
        ])

    def test_invalid_occurrences_preserve_input_order_and_are_not_name_checked(self):
        self.assert_issues(['', [], '', None, []], [
            (IssueCode.INVALID_NAME, ''), (IssueCode.INVALID_NAME, '[]'),
            (IssueCode.INVALID_NAME, ''), (IssueCode.INVALID_NAME, 'None'),
            (IssueCode.INVALID_NAME, '[]'),
        ])

    def test_every_runtime_and_dev_alone_is_rejected_with_missing_companion(self):
        for runtime, dev in EXPECTED_MEMBERS:
            for present, missing in ((runtime, dev), (dev, runtime)):
                with self.subTest(present=present):
                    issues = self.assert_issues([present], [(IssueCode.INCOMPLETE_UNIT, runtime)])
                    self.assertIn(missing, issues[0].detail)

    def test_all_issue_groups_and_incomplete_units_have_contract_order(self):
        names = ['nodejs24-dev', 'ruby3', None, 'go1-25-dev', 'rust', 'go1-25-dev',
                 '', 'dotnet10', 'rust', 'ruby3', 'python3-13']
        original = names.copy()
        issues = self.assert_issues(names, [
            (IssueCode.INVALID_NAME, 'None'), (IssueCode.INVALID_NAME, ''),
            (IssueCode.DUPLICATE_NAME, 'ruby3'), (IssueCode.DUPLICATE_NAME, 'go1-25-dev'),
            (IssueCode.DUPLICATE_NAME, 'rust'),
            (IssueCode.UNKNOWN_NAME, 'ruby3'), (IssueCode.UNKNOWN_NAME, 'rust'),
            (IssueCode.INCOMPLETE_UNIT, 'dotnet10'),
            (IssueCode.INCOMPLETE_UNIT, 'go1-25'),
            (IssueCode.INCOMPLETE_UNIT, 'nodejs24'),
            (IssueCode.INCOMPLETE_UNIT, 'python3-13'),
        ])
        for issue, missing in zip(issues[-4:], ('dotnet10-dev', 'go1-25', 'nodejs24', 'python3-13-dev')):
            self.assertIn(missing, issue.detail)
        self.assertEqual(names, original)
        self.assertEqual(self.assert_issues(names, [(issue.code, issue.subject) for issue in issues]),
                         issues)

    def test_invalid_selection_does_not_poison_subsequent_valid_calls(self):
        self.assert_issues(['go1-26'], [(IssueCode.INCOMPLETE_UNIT, 'go1-26')])
        self.assertEqual(validate_selection(['python3-14-dev', 'python3-14']).artifacts,
                         ('python3-14', 'python3-14-dev'))
        self.assertEqual(validate_selection(list(EXPECTED_ARTIFACTS)).units, canonical_units())


class OneMemberUnitTests(unittest.TestCase):
    """The one-member unit path, over the pre-#122 membership patched into the units module.

    Before #122 the real python3-13 and python3-14 exercised these cases; the model still accepts
    a one-member unit (``ReleaseUnit(runtime)``), so the rules must keep holding for it.
    """

    def setUp(self):
        patcher = one_member_catalog()
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_the_patch_is_the_one_member_catalog_and_is_undone(self):
        self.assertEqual(canonical_units(), ONE_MEMBER_CATALOG)
        self.assertEqual(len(catalog_artifacts()), 16)
        self.assertEqual(sum(unit.dev is None for unit in canonical_units()), 2)

    def test_a_one_member_unit_alone_is_complete(self):
        for container in (list, tuple):
            with self.subTest(container=container.__name__):
                selection = validate_selection(container(['python3-14']))
                self.assertEqual(selection.units, (ReleaseUnit('python3-14'),))
                self.assertEqual(selection.artifacts, ('python3-14',))

    def test_one_member_and_pair_units_take_canonical_order_for_every_permutation(self):
        members = ('go1-26', 'go1-26-dev', 'nodejs22', 'nodejs22-dev', 'python3-14')
        for names in permutations(members):
            with self.subTest(names=names):
                self.assertEqual(validate_selection(names).artifacts, members)

    def test_the_dev_name_of_a_one_member_unit_is_unknown(self):
        for name in ('python3-13-dev', 'python3-14-dev'):
            with self.subTest(name=name), self.assertRaises(SelectionError) as caught:
                validate_selection([name])
            self.assertEqual([(issue.code, issue.subject) for issue in caught.exception.issues],
                             [(IssueCode.UNKNOWN_NAME, name)])

    def test_a_repeated_one_member_unit_is_only_a_duplicate(self):
        with self.assertRaises(SelectionError) as caught:
            validate_selection(['python3-13'] * 3)
        self.assertEqual([(issue.code, issue.subject) for issue in caught.exception.issues],
                         [(IssueCode.DUPLICATE_NAME, 'python3-13')])

    def test_a_complete_one_member_unit_does_not_save_an_incomplete_pair(self):
        with self.assertRaises(SelectionError) as caught:
            validate_selection(['python3-13', 'nodejs22'])
        self.assertEqual([(issue.code, issue.subject) for issue in caught.exception.issues],
                         [(IssueCode.INCOMPLETE_UNIT, 'nodejs22')])

    def test_coverage_counts_a_one_member_unit_once(self):
        self.assertIsNone(check_coverage(catalog_artifacts()))
        with self.assertRaises(ValueError) as caught:
            check_coverage([name for name in catalog_artifacts() if name != 'python3-13'])
        self.assertIn("missing=['python3-13']", str(caught.exception))
        with self.assertRaises(ValueError) as caught:
            check_coverage((*catalog_artifacts(), 'python3-13-dev'))
        self.assertIn("unknown=['python3-13-dev']", str(caught.exception))


class PatchIsolationTests(unittest.TestCase):
    def test_the_real_catalog_is_back_after_the_one_member_patch(self):
        from distroless_factory.lifecycle import identity, model, usecases
        with one_member_catalog():
            self.assertEqual(len(catalog_artifacts()), 16)
            self.assertEqual(identity.UnitId('python3-14').unit.members, ('python3-14',))
            self.assertNotIn('python3-14-dev', model._ARTIFACTS)
            self.assertNotIn('python3-14-dev', usecases._UNIT_OF)
        self.assertEqual(catalog_artifacts(), EXPECTED_ARTIFACTS)
        self.assertEqual(identity.UnitId('python3-14').unit.members, ('python3-14', 'python3-14-dev'))
        self.assertIn('python3-14-dev', model._ARTIFACTS)
        self.assertEqual(usecases._UNIT_OF['python3-14-dev'], identity.UnitId('python3-14'))
        self.assertEqual(validate_selection(['python3-13', 'python3-13-dev']).units,
                         (ReleaseUnit('python3-13', 'python3-13-dev'),))


if __name__ == '__main__':
    unittest.main()
