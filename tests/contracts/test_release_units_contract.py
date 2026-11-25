"""V2 catalog.units must reproduce the V1 release-unit contract, plus the two Python -dev members and the D11 units.

Oracle fixtures recorded from ``release_units()`` @ 87e59b4 (see
``tests/fixtures/v1/release-units/PROVENANCE.json``). Since #122 the fixtures also carry
python3-13-dev and python3-14-dev, which are not V1 data: they come from the owner's decision of
2026-11-10 (point 3). Since D11 (#211) catalog.json also carries go1-27, nodejs26 and python3-15 with
their -dev, from the owner's D11, not from V1. ``v2_divergence`` in PROVENANCE.json says what is still
V1; test names that say nine or eighteen keep the IDs of the base. The V2 domain
(``distroless_factory.catalog.units``) is delivered in parallel by CO-01. These
tests skip ONLY while that module is genuinely absent (not yet integrated); a
module that exists but fails to import is a defect and propagates as an error,
never a silent skip. CL-03 removes the skip at integration.
"""
import importlib
import json
import unittest
from pathlib import Path

from distroless_factory.catalog.model import IssueCode, SelectionError

FIXTURES = Path(__file__).resolve().parents[1] / 'fixtures' / 'v1' / 'release-units'

_TARGET = 'distroless_factory.catalog.units'


def _import_target():
    """Import the V2 units module, distinguishing 'not yet integrated' from a
    real internal failure.

    A skip is legitimate ONLY when ``distroless_factory.catalog.units`` itself
    is absent (CO-01 not yet integrated). Any other import failure -- a broken
    submodule the target tries to import, a syntax/attribute error surfaced as
    ImportError, or a ModuleNotFoundError naming a *different* module -- is a
    genuine defect and MUST propagate so the test fails loudly instead of
    masking it as a silent skip (§8). Returns None only for true absence.
    """
    try:
        return importlib.import_module(_TARGET)
    except ModuleNotFoundError as exc:
        # Only the absence of the target module (or its parent package chain)
        # counts as 'not integrated'. A ModuleNotFoundError raised from *inside*
        # the target, naming some other module, is an internal error -> re-raise.
        missing = exc.name or ''
        if missing == _TARGET or _TARGET.startswith(missing + '.'):
            return None
        raise


units = _import_target()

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

    def test_catalog_artifacts_match_the_eighteen_in_unit_order(self):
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
    """Every one of the 511 complete-unit selections yields the recorded members (V1 plus the #122 -dev)."""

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
