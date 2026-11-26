"""All 262,144 subsets against an independent, offline membership oracle: V1 plus the Python -dev.

Reference: alric-corp/alric-containers-image-base at
87e59b4f2b5a5a55fa3d23da1cfcd76ab516ee0f:
  scripts/pipeline/release/release_manifest.py::release_units
  scripts/pipeline/consumer_apps/model.py::CATALOG,SCENARIOS

The oracle reproduces the V1 input and complete-pair rules using frozen literal
membership. It never imports V1 code or obtains expected data from the V2 domain.
The membership is the V1 one (_V1_MEMBERS, frozen) plus python3-13-dev and
python3-14-dev, which are not V1 data: they come from the owner's decision of
2026-11-10, point 3 (#122). The rules are still the V1 ones.

The 65,536 subsets of the V1 membership, with its two one-member Python units,
still run over that membership patched into the units module (the model still
accepts a one-member unit), so the one-member path keeps its exhaustive proof.

Since the owner's D11 (#211) the catalog has twelve units and 24 artifacts. All
2**24 = 16,777,216 subsets do not fit in the suite, so the proof is split in two
windows of nine units over the real module, 262,144 subsets each: the nine units
above, and _D11_WINDOW, which holds the three D11 units (go1-27, nodejs26 and
python3-15, not V1 data), the unit before each one in the canonical order, and the
first and last units of the catalog. Limit: a subset that mixes a D11 unit with a
unit outside _D11_WINDOW is not enumerated; the rules decide each unit on its own
members, and both windows run against the real twelve-unit catalog.
"""
import unittest
from unittest import mock

from distroless_factory.catalog import units as units_module
from distroless_factory.catalog.model import IssueCode, ReleaseUnit, SelectionError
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
# Not V1: the owner's decision of 2026-11-10, point 3 (OWNER_DECISION 6773150459 on #122).
_OWNER_DEV = {'python3-13': 'python3-13-dev', 'python3-14': 'python3-14-dev'}
_MEMBERS = tuple(members + ((_OWNER_DEV[members[0]],) if members[0] in _OWNER_DEV else ())
                 for members in _V1_MEMBERS)
_CATALOG = tuple(name for members in _MEMBERS for name in members)
# Not V1: the owner's D11 of 2026-11-19 (OWNER_DECISION 6998956195 on #211).
_D11_UNITS = (('go1-27', 'go1-27-dev'), ('nodejs26', 'nodejs26-dev'), ('python3-15', 'python3-15-dev'))
_D11_WINDOW = (
    ('dotnet10', 'dotnet10-dev'),
    ('go1-26', 'go1-26-dev'),
    ('go1-27', 'go1-27-dev'),
    ('java25', 'java25-dev'),
    ('nodejs24', 'nodejs24-dev'),
    ('nodejs26', 'nodejs26-dev'),
    ('python3-13', 'python3-13-dev'),
    ('python3-14', 'python3-14-dev'),
    ('python3-15', 'python3-15-dev'),
)


def _v1_release_units(frameworks, member_table):
    catalog = {name for members in member_table for name in members}
    if not (isinstance(frameworks, list) and frameworks
            and all(isinstance(name, str) for name in frameworks)
            and len(frameworks) == len(set(frameworks))
            and set(frameworks) <= catalog):
        raise ValueError('release must contain distinct catalog frameworks')
    units = []
    for members in member_table:
        if set(members) & set(frameworks):
            if not set(members) <= set(frameworks):
                raise ValueError('release requires a complete consumer runtime/dev pair')
            units.append(list(members))
    return units


def _v1_catalog_patch():
    """The units module over the V1 membership (two one-member Python units), restored on exit."""
    table = tuple(ReleaseUnit(*members) for members in _V1_MEMBERS)
    artifacts = tuple(name for members in _V1_MEMBERS for name in members)
    return mock.patch.multiple(units_module, _CANONICAL_UNITS=table, _CATALOG_ARTIFACTS=artifacts,
                               _ARTIFACT_SET=frozenset(artifacts))


class ExhaustiveSelectionTests(unittest.TestCase):
    def check_every_subset(self, member_table):
        catalog = tuple(name for members in member_table for name in members)
        accepted = rejected = checked = 0
        for mask in range(1 << len(catalog)):
            names = [name for bit, name in enumerate(catalog) if mask & (1 << bit)]
            with self.subTest(mask=mask, names=names):
                try:
                    expected = _v1_release_units(names, member_table)
                except ValueError:
                    with self.assertRaises(SelectionError) as caught:
                        validate_selection(names)
                    selected = set(names)
                    incomplete = [members for members in member_table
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
        return checked, accepted, rejected

    def test_the_membership_is_v1_plus_exactly_the_two_python_dev(self):
        self.assertEqual(len(_CATALOG), 18)
        self.assertEqual(set(_CATALOG) - {name for members in _V1_MEMBERS for name in members},
                         {'python3-13-dev', 'python3-14-dev'})
        self.assertTrue(all(len(members) == 2 for members in _MEMBERS))

    def test_all_262144_subsets_accept_exactly_511_nonempty_complete_unions(self):
        self.assertEqual(self.check_every_subset(_MEMBERS), (262_144, 511, 261_633))

    def test_the_d11_window_holds_the_three_units_and_the_catalog_is_both_memberships(self):
        self.assertEqual(len(_D11_WINDOW), 9)
        self.assertTrue(all(len(members) == 2 for members in _D11_WINDOW))
        self.assertTrue(set(_D11_UNITS) <= set(_D11_WINDOW))
        self.assertEqual({name for members in _D11_WINDOW for name in members} - set(_CATALOG),
                         {name for members in _D11_UNITS for name in members})
        self.assertEqual(sorted(units_module.catalog_artifacts()),
                         sorted(_CATALOG + tuple(name for members in _D11_UNITS for name in members)))

    def test_all_262144_subsets_of_the_d11_window_accept_exactly_511_nonempty_complete_unions(self):
        self.assertEqual(self.check_every_subset(_D11_WINDOW), (262_144, 511, 261_633))

    def test_all_65536_subsets_accept_exactly_511_nonempty_complete_unions(self):
        # The V1 membership, with its two one-member units, patched into the units module.
        with _v1_catalog_patch():
            self.assertEqual(self.check_every_subset(_V1_MEMBERS), (65_536, 511, 65_025))
        self.assertEqual(len(units_module.catalog_artifacts()), 24)


if __name__ == '__main__':
    unittest.main()
