"""CL-05A §10 traceability: every catalog scenario in one group, every I1 scenario tested.

A name match only says which test claims the scenario; the behavior is checked
in test_usecases.py itself.
"""
import json
from pathlib import Path
import re
import unittest

from tests.unit.lifecycle import test_usecases

ROOT = Path(__file__).resolve().parents[3]
CONTRACT = ROOT / 'docs' / 'engineering' / 'contrato-casos-de-uso-cl-05.md'
CATALOG = ROOT / 'tests' / 'fixtures' / 'scenarios' / 'catalog.json'
SCENARIO = re.compile(r'`((?:LC|A2|G01)-[0-9]{2}|N[1-9])`')
TEST_ID = re.compile(r'\.test_((?:lc|a2|g01)_[0-9]{2}|n[1-9])_')


def groups():
    section = CONTRACT.read_text().split('\n## 10.', 1)[1]
    found = {}
    for line in section.splitlines():
        label = re.match(r'- \*\*(.+?):\*\*', line)
        if label:
            found[label.group(1)] = SCENARIO.findall(line)
    return found


def cases(suite):
    for item in suite:
        if isinstance(item, unittest.TestSuite):
            yield from cases(item)
        else:
            yield item


class UseCaseTraceabilityTests(unittest.TestCase):
    def test_every_catalog_scenario_is_in_exactly_one_group(self):
        listed = [scenario for scenarios in groups().values() for scenario in scenarios]
        catalog = [item['id'] for item in json.loads(CATALOG.read_text())['scenarios']]
        self.assertEqual(len(catalog), 77)
        self.assertEqual(len(listed), len(set(listed)), 'a scenario is listed twice')
        self.assertEqual(set(listed), set(catalog))

    def test_first_increment_holds_35_ki02_and_the_4_supplement_scenarios(self):
        first = {label: scenarios for label, scenarios in groups().items() if label.startswith('I1')}
        self.assertEqual({label: len(scenarios) for label, scenarios in first.items()}, {
            'I1, PlanPromotion': 17, 'I1, ExecutePromotion em DEV': 18, 'I1, ReconcileOperation': 4})
        scenarios = {scenario for items in first.values() for scenario in items}
        supplement = {scenario for scenario in scenarios if scenario.startswith('N')}
        self.assertEqual((len(scenarios - supplement), supplement), (35, {'N1', 'N2', 'N3', 'N4'}))

    def test_each_first_increment_scenario_has_a_test_in_its_use_case(self):
        tests = tuple(cases(unittest.defaultTestLoader.loadTestsFromModule(test_usecases)))
        claimed = {}
        for case in tests:
            match = TEST_ID.search(case.id())
            if match:
                scenario = match[1].upper().replace('_', '-')
                if scenario.startswith('N'):
                    scenario = scenario.replace('-', '')
                claimed[scenario] = type(case).__name__
        owner = {'I1, PlanPromotion': 'PlanPromotionTests', 'I1, ExecutePromotion em DEV': 'ExecutePromotionTests',
                 'I1, ReconcileOperation': 'ReconcileOperationTests'}
        expected = {scenario: owner[label] for label, scenarios in groups().items() if label in owner
                    for scenario in scenarios}
        self.assertEqual(claimed, expected)
        self.assertTrue(all(not getattr(case, '__unittest_skip__', False) and not getattr(
            getattr(case, case._testMethodName), '__unittest_skip__', False) for case in tests))


if __name__ == '__main__':
    unittest.main()
