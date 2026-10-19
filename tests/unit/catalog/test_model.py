"""Shared catalog types: the invariants every capability can rely on."""
import json
import unittest

from distroless_factory.catalog.model import (
    IssueCode, ReleaseUnit, Selection, SelectionError, SelectionIssue,
)


class ReleaseUnitTests(unittest.TestCase):
    def test_pair_lists_runtime_before_dev(self):
        unit = ReleaseUnit('go1-26', 'go1-26-dev')
        self.assertEqual(unit.unit_id, 'go1-26')
        self.assertEqual(unit.members, ('go1-26', 'go1-26-dev'))

    def test_singleton_has_only_its_runtime(self):
        unit = ReleaseUnit('python3-13')
        self.assertEqual(unit.unit_id, 'python3-13')
        self.assertEqual(unit.members, ('python3-13',))

    def test_dev_companion_must_be_named_after_its_runtime(self):
        for dev in ('go1-25-dev', 'go1-26', 'go1-26-DEV', ''):
            with self.subTest(dev=dev), self.assertRaises(ValueError):
                ReleaseUnit('go1-26', dev)

    def test_runtime_is_a_non_empty_non_dev_name(self):
        for runtime in ('', 'go1-26-dev', None, 3):
            with self.subTest(runtime=runtime), self.assertRaises(ValueError):
                ReleaseUnit(runtime)

    def test_units_are_immutable_values(self):
        unit = ReleaseUnit('java21', 'java21-dev')
        with self.assertRaises(AttributeError):
            unit.dev = None
        self.assertEqual(len({unit, ReleaseUnit('java21', 'java21-dev')}), 1)


class SelectionTests(unittest.TestCase):
    def test_artifacts_follow_unit_order(self):
        selection = Selection((ReleaseUnit('dotnet10', 'dotnet10-dev'), ReleaseUnit('python3-14')))
        self.assertEqual(selection.artifacts, ('dotnet10', 'dotnet10-dev', 'python3-14'))

    def test_selection_holds_at_least_one_unit_in_a_tuple(self):
        for units in ((), [ReleaseUnit('python3-13')], ('python3-13',)):
            with self.subTest(units=units), self.assertRaises(ValueError):
                Selection(units)

    def test_selection_cannot_repeat_an_artifact(self):
        unit = ReleaseUnit('nodejs22', 'nodejs22-dev')
        with self.assertRaises(ValueError):
            Selection((unit, unit))


class SelectionErrorTests(unittest.TestCase):
    def test_error_keeps_every_issue_in_order(self):
        issues = (SelectionIssue(IssueCode.UNKNOWN_NAME, 'ruby3', 'ruby3 is not a catalog artifact'),
                  SelectionIssue(IssueCode.INCOMPLETE_UNIT, 'go1-26', 'go1-26 also needs go1-26-dev'))
        error = SelectionError(issues)
        self.assertIsInstance(error, ValueError)
        self.assertEqual(error.issues, issues)
        self.assertEqual(str(error), 'ruby3 is not a catalog artifact; go1-26 also needs go1-26-dev')

    def test_error_needs_at_least_one_issue(self):
        for issues in ((), ['not an issue']):
            with self.subTest(issues=issues), self.assertRaises(ValueError) as caught:
                SelectionError(issues)
            self.assertNotIsInstance(caught.exception, SelectionError)


class IssueCodeTests(unittest.TestCase):
    def test_codes_are_frozen_and_serialize_as_their_names(self):
        self.assertEqual([code.name for code in IssueCode], [
            'EMPTY_SELECTION', 'INVALID_NAME', 'DUPLICATE_NAME', 'UNKNOWN_NAME', 'INCOMPLETE_UNIT'])
        for code in IssueCode:
            self.assertEqual(json.dumps(code), f'"{code.name}"')


if __name__ == '__main__':
    unittest.main()
