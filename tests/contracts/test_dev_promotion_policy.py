"""The real policies/promotion/DEV.json covers the whole catalog but the units with a declared withdrawal (owner, 2026-11-10, round 88, point 4; #122).

The DEV policy has the units of the catalog, each with its two members, enabled, soak 0. The
expected content is derived from the catalog (``canonical_units()``), never from a list written here,
so a unit added to the catalog without the policy, or a unit left out of the policy, fails. The codec
alone does not hold this: ``decode_promotion`` accepts a policy without a unit or with another soak.

The one exception is ``WITHDRAWN``: a unit whose retirement the owner ratified (P2.1 of OD-R140, #36/7594327722; F1
of the plan #31/7596051000). It stays in the catalog and in ``infra/catalog/artifacts.json`` (taking it out of the
latter makes the IaC plan destroy its ECR repositories: that is F3, an act of the owner) and has no entry here, so its
promotion is not eligible.

What this does not prove: that a window may promote a unit (window, approval and the executor decide
that), any run of a unit's chain, or that the DEV repositories of the Python -dev exist before the apply.
"""
import json
from datetime import timedelta
from pathlib import Path
import unittest

from distroless_factory.adapters.policy_codec import decode_promotion
from distroless_factory.catalog.units import canonical_units
from distroless_factory.lifecycle.identity import UnitId
from distroless_factory.lifecycle.model import Environment, PromotionPolicy

# unit -> where the owner ratified its retirement. The evaluator and the classifier of the cycle carry the same table.
WITHDRAWN = {'go1-25': '#36/7594327722'}
CHECKOUT = Path(__file__).resolve().parents[2]
DEV_POLICY = CHECKOUT / 'policies' / 'promotion' / 'DEV.json'


def _policy_units():
    return [unit for unit in canonical_units() if unit.unit_id not in WITHDRAWN]


def _no_repeated_keys(pairs):
    keys = [key for key, _ in pairs]
    repeated = sorted({key for key in keys if keys.count(key) > 1})
    if repeated:
        raise ValueError(f'repeated keys: {repeated}')
    return dict(pairs)


class DevPromotionPolicyTests(unittest.TestCase):
    def setUp(self):
        self.content = DEV_POLICY.read_bytes()

    def test_the_document_lists_every_catalog_unit_with_its_members_enabled_and_soak_zero(self):
        document = json.loads(self.content.decode('utf-8'), object_pairs_hook=_no_repeated_keys)
        self.assertEqual(sorted(document),
                         ['enabled', 'environment', 'policy', 'schema_version', 'soak_hours', 'units'])
        self.assertEqual((document['policy'], document['schema_version'], document['environment']),
                         ('promotion', 1, 'DEV'))
        self.assertIs(document['enabled'], True)
        self.assertIs(type(document['soak_hours']), int)
        self.assertEqual(document['soak_hours'], 0)
        self.assertEqual([item['unit'] for item in document['units']], [unit.unit_id for unit in _policy_units()])
        for item, unit in zip(document['units'], _policy_units()):
            with self.subTest(unit=unit.unit_id):
                self.assertEqual(sorted(item), ['members', 'unit'])
                self.assertEqual(item['members'], list(unit.members))

    def test_the_codec_reads_a_dev_policy_of_the_whole_catalog(self):
        policy = decode_promotion('promotion/DEV.json', Environment.DEV, self.content)
        self.assertIsInstance(policy, PromotionPolicy)
        catalog = tuple(UnitId.of(unit) for unit in _policy_units())
        self.assertEqual(policy, PromotionPolicy(Environment.DEV, True, catalog, timedelta(0)))

    def test_no_catalog_unit_falls_outside_the_policy_scope(self):
        # The predicate of rules.py: a release is outside the scope unless set(release.units) <= set(policy.units).
        policy = decode_promotion('promotion/DEV.json', Environment.DEV, self.content)
        for unit in _policy_units():
            with self.subTest(unit=unit.unit_id):
                self.assertLessEqual({UnitId.of(unit)}, set(policy.units))
        self.assertLessEqual({UnitId.of(unit) for unit in _policy_units()}, set(policy.units))

    def test_a_unit_with_a_declared_withdrawal_is_in_the_catalog_and_outside_the_policy(self):
        policy = decode_promotion('promotion/DEV.json', Environment.DEV, self.content)
        catalog = {unit.unit_id for unit in canonical_units()}
        for unit, reference in WITHDRAWN.items():
            with self.subTest(unit=unit):
                self.assertIn(unit, catalog)
                self.assertNotIn(UnitId.of(next(item for item in canonical_units() if item.unit_id == unit)), policy.units)
                self.assertRegex(reference, r'#[1-9][0-9]*/[1-9][0-9]*')

    def test_the_file_is_lf_only_with_one_final_newline_and_no_trailing_blanks(self):
        text = self.content.decode('utf-8')
        self.assertTrue(text.endswith('}\n'))
        self.assertFalse(text.endswith('\n\n'))
        self.assertNotIn('\r', text)
        self.assertNotIn('\t', text)
        for number, line in enumerate(text.split('\n'), 1):
            with self.subTest(line=number):
                self.assertEqual(line, line.rstrip(' '))


if __name__ == '__main__':
    unittest.main()
