"""All 65,536 subsets against an independent, offline V1 membership oracle.

Reference: alric-corp/alric-containers-image-base at
87e59b4f2b5a5a55fa3d23da1cfcd76ab516ee0f:
  scripts/pipeline/release/release_manifest.py::release_units
  scripts/pipeline/consumer_apps/model.py::CATALOG,SCENARIOS

The oracle reproduces the V1 input and complete-pair rules using frozen literal
membership. It never imports V1 code or obtains expected data from the V2 domain.
"""
import unittest

from distroless_factory.catalog.model import IssueCode, SelectionError
from distroless_factory.catalog.units import validate_selection


_V1_MEMBERS = (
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
_V1_CATALOG = tuple(name for members in _V1_MEMBERS for name in members)


def _v1_release_units(frameworks):
    if not (isinstance(frameworks, list) and frameworks
            and all(isinstance(name, str) for name in frameworks)
            and len(frameworks) == len(set(frameworks))
            and set(frameworks) <= set(_V1_CATALOG)):
        raise ValueError('release must contain distinct catalog frameworks')
    units = []
    for members in _V1_MEMBERS:
        if set(members) & set(frameworks):
            if not set(members) <= set(frameworks):
                raise ValueError('release requires a complete consumer runtime/dev pair')
            units.append(list(members))
    return units


class ExhaustiveSelectionTests(unittest.TestCase):
    def test_all_65536_subsets_accept_exactly_511_nonempty_complete_unions(self):
        accepted = rejected = checked = 0
        for mask in range(1 << 16):
            names = [name for bit, name in enumerate(_V1_CATALOG) if mask & (1 << bit)]
            with self.subTest(mask=mask, names=names):
                try:
                    expected = _v1_release_units(names)
                except ValueError:
                    with self.assertRaises(SelectionError) as caught:
                        validate_selection(names)
                    selected = set(names)
                    incomplete = [members for members in _V1_MEMBERS
                                  if selected.intersection(members)
                                  and not set(members) <= selected]
                    expected_issues = ([(IssueCode.INCOMPLETE_UNIT, members[0])
                                        for members in incomplete] if names else
                                       [(IssueCode.EMPTY_SELECTION, '')])
                    self.assertEqual([(issue.code, issue.subject)
                                      for issue in caught.exception.issues], expected_issues)
                    for issue, members in zip(caught.exception.issues, incomplete):
                        for missing in set(members) - selected:
                            self.assertIn(missing, issue.detail)
                    rejected += 1
                else:
                    selection = validate_selection(names)
                    self.assertEqual([list(unit.members) for unit in selection.units], expected)
                    self.assertEqual(tuple(unit.unit_id for unit in selection.units),
                                     tuple(members[0] for members in expected))
                    self.assertEqual(selection.artifacts,
                                     tuple(name for members in expected for name in members))
                    self.assertEqual(set(selection.artifacts), set(names))
                    self.assertEqual(validate_selection(list(reversed(names))), selection)
                    accepted += 1
                checked += 1
        self.assertEqual(checked, 65_536)
        self.assertEqual(accepted, 511)
        self.assertEqual(rejected, 65_025)
        self.assertEqual(accepted + rejected, checked)


if __name__ == '__main__':
    unittest.main()
