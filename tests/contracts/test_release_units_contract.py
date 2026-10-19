"""V2 catalog.units must reproduce the V1 release-unit contract exactly.

Oracle fixtures recorded from ``release_units()`` @ 87e59b4 (see
``tests/fixtures/v1/release-units/PROVENANCE.json``). The V2 domain
(``distroless_factory.catalog.units``) is delivered in parallel by CO-01; until
it is importable these tests skip, and ONLY for that reason (CL-03 removes the
skip at integration).
"""
import importlib
import json
import unittest
from pathlib import Path

from distroless_factory.catalog.model import IssueCode, SelectionError

FIXTURES = Path(__file__).resolve().parents[1] / 'fixtures' / 'v1' / 'release-units'

try:
    units = importlib.import_module('distroless_factory.catalog.units')
except ImportError:
    units = None

_HAVE_UNITS = units is not None
_REASON = 'distroless_factory.catalog.units not yet integrated (CO-01)'


def _load(name):
    return json.loads((FIXTURES / name).read_text())


@unittest.skipUnless(_HAVE_UNITS, _REASON)
class CanonicalMembershipContract(unittest.TestCase):
    def setUp(self):
        self.catalog = _load('catalog.json')

    def test_canonical_units_match_the_recorded_nine(self):
        got = units.canonical_units()
        self.assertEqual([u.unit_id for u in got],
                         [u['unit_id'] for u in self.catalog['units']])
        for got_unit, expected in zip(got, self.catalog['units']):
            self.assertEqual(got_unit.runtime, expected['runtime'])
            self.assertEqual(got_unit.dev, expected['dev'])
            self.assertEqual(list(got_unit.members), expected['members'])

    def test_catalog_artifacts_match_the_sixteen_in_unit_order(self):
        self.assertEqual(list(units.catalog_artifacts()), self.catalog['catalog'])

    def test_check_coverage_accepts_the_exact_catalog(self):
        units.check_coverage(self.catalog['catalog'])  # must not raise

    def test_check_coverage_rejects_a_missing_or_unknown_artifact(self):
        with self.assertRaises(ValueError):
            units.check_coverage(self.catalog['catalog'][:-1])
        with self.assertRaises(ValueError):
            units.check_coverage(list(self.catalog['catalog']) + ['rust1-80'])


@unittest.skipUnless(_HAVE_UNITS, _REASON)
class AcceptedSelectionEquivalence(unittest.TestCase):
    """Every one of the 511 complete-unit selections yields the V1 members."""

    def test_all_511_accepted_selections_match_the_v1_oracle(self):
        cases = _load('accepted.json')['cases']
        self.assertEqual(len(cases), 511)
        for case in cases:
            selection = units.validate_selection(case['selection'])
            got_members = [list(u.members) for u in selection.units]
            self.assertEqual(got_members, case['units'],
                             f'members diverged for selection {case["selection"]}')
            self.assertEqual([u.unit_id for u in selection.units], case['unit_ids'],
                             f'unit order diverged for selection {case["selection"]}')

    def test_input_order_does_not_change_canonical_output(self):
        case = next(c for c in _load('accepted.json')['cases'] if len(c['unit_ids']) >= 3)
        shuffled = list(reversed(case['selection']))
        selection = units.validate_selection(shuffled)
        self.assertEqual([u.unit_id for u in selection.units], case['unit_ids'])


@unittest.skipUnless(_HAVE_UNITS, _REASON)
class RefusedSelectionContract(unittest.TestCase):
    def test_refused_selections_raise_the_expected_issue_codes(self):
        for case in _load('refused.json')['cases']:
            with self.assertRaises(SelectionError, msg=case['id']) as ctx:
                units.validate_selection(case['selection'])
            got = {issue.code for issue in ctx.exception.issues}
            expected = {IssueCode(code) for code in case['v2_issue_codes']}
            self.assertEqual(got, expected, f'{case["id"]}: issue codes diverged')

    def test_invalid_types_are_caller_errors_not_selection_errors(self):
        data = _load('refused.json')['invalid_types']
        by_id = {c['id']: c for c in data}
        # Only the cases with a concrete JSON-encodable selection are asserted
        # here; str/bytes/None are asserted directly below.
        with self.assertRaises(TypeError):
            units.validate_selection('go1-26')          # type-str
        with self.assertRaises(TypeError):
            units.validate_selection(b'go1-26')          # type-bytes
        with self.assertRaises(TypeError):
            units.validate_selection(None)               # type-none
        # non-str / empty-str members are selection issues (INVALID_NAME),
        # not caller TypeErrors, per the model contract.
        with self.assertRaises(SelectionError) as ctx:
            units.validate_selection(by_id['type-int-member']['selection'])
        self.assertIn(IssueCode.INVALID_NAME, {i.code for i in ctx.exception.issues})
        with self.assertRaises(SelectionError) as ctx:
            units.validate_selection(by_id['type-empty-str-member']['selection'])
        self.assertIn(IssueCode.INVALID_NAME, {i.code for i in ctx.exception.issues})


if __name__ == '__main__':
    unittest.main()
