"""Canonical membership, coverage and the shared selection error contract."""
from itertools import permutations
import unittest

from distroless_factory.catalog.model import (
    IssueCode, ReleaseUnit, Selection, SelectionError, SelectionIssue,
)
from distroless_factory.catalog.units import (
    canonical_units, catalog_artifacts, check_coverage, validate_selection,
)


EXPECTED_MEMBERS = (
    ('dotnet10', 'dotnet10-dev'),
    ('go1-25', 'go1-25-dev'),
    ('go1-26', 'go1-26-dev'),
    ('java21', 'java21-dev'),
    ('java25', 'java25-dev'),
    ('nodejs22', 'nodejs22-dev'),
    ('nodejs24', 'nodejs24-dev'),
    ('python3-13',),
    ('python3-14',),
)
EXPECTED_ARTIFACTS = tuple(name for members in EXPECTED_MEMBERS for name in members)


class CanonicalCatalogTests(unittest.TestCase):
    def test_nine_units_have_exact_membership_identity_and_order(self):
        units = canonical_units()
        self.assertIsInstance(units, tuple)
        self.assertEqual(len(units), 9)
        self.assertTrue(all(isinstance(unit, ReleaseUnit) for unit in units))
        self.assertEqual(tuple(unit.members for unit in units), EXPECTED_MEMBERS)
        self.assertEqual(tuple(unit.unit_id for unit in units),
                         tuple(members[0] for members in EXPECTED_MEMBERS))
        self.assertEqual(len({unit.unit_id for unit in units}), 9)
        self.assertEqual(sum(unit.dev is not None for unit in units), 7)
        self.assertEqual(sum(unit.dev is None for unit in units), 2)

    def test_sixteen_artifacts_have_exact_disjoint_coverage_and_order(self):
        artifacts = catalog_artifacts()
        self.assertIsInstance(artifacts, tuple)
        self.assertEqual(artifacts, EXPECTED_ARTIFACTS)
        self.assertEqual(len(artifacts), 16)
        self.assertEqual(len(set(artifacts)), 16)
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
        self.assertIn("missing=['python3-14']", str(caught.exception))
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
        names = ['python3-14', 'go1-26-dev', 'go1-26']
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
                     ' ', 'python3-13-dev', 'go1-26-DEV', 'go1-26\x00'):
            with self.subTest(name=name):
                self.assert_issues([name], [(IssueCode.UNKNOWN_NAME, name)])

    def test_duplicate_complete_unit_is_rejected_once_per_name(self):
        self.assert_issues(['go1-26-dev', 'go1-26', 'go1-26', 'go1-26-dev', 'go1-26'], [
            (IssueCode.DUPLICATE_NAME, 'go1-26-dev'),
            (IssueCode.DUPLICATE_NAME, 'go1-26'),
        ])
        self.assert_issues(['python3-13'] * 3, [(IssueCode.DUPLICATE_NAME, 'python3-13')])

    def test_duplicate_order_uses_first_appearance_instead_of_first_repeat(self):
        self.assert_issues(['python3-14', 'python3-13', 'python3-13', 'python3-14'], [
            (IssueCode.DUPLICATE_NAME, 'python3-14'),
            (IssueCode.DUPLICATE_NAME, 'python3-13'),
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
        for runtime, dev in EXPECTED_MEMBERS[:7]:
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
        ])
        for issue, missing in zip(issues[-3:], ('dotnet10-dev', 'go1-25', 'nodejs24')):
            self.assertIn(missing, issue.detail)
        self.assertEqual(names, original)
        self.assertEqual(self.assert_issues(names, [(issue.code, issue.subject) for issue in issues]),
                         issues)

    def test_invalid_selection_does_not_poison_subsequent_valid_calls(self):
        self.assert_issues(['go1-26'], [(IssueCode.INCOMPLETE_UNIT, 'go1-26')])
        self.assertEqual(validate_selection(['python3-14']).artifacts, ('python3-14',))
        self.assertEqual(validate_selection(list(EXPECTED_ARTIFACTS)).units, canonical_units())


if __name__ == '__main__':
    unittest.main()
