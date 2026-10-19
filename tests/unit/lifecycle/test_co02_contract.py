"""The CO-02 handoff classifies every KI-02 failure scenario exactly once.

The classification covers the 73 KI-02 scenarios. N1-N4, added later by the CL-05B
supplement, belong to the use cases (CL-05A §10) and are excluded by name.
"""
import json
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[3]
CONTRACT = ROOT / 'docs' / 'engineering' / 'contrato-lifecycle-co-02.md'
CATALOG = ROOT / 'tests' / 'fixtures' / 'scenarios' / 'catalog.json'
SCENARIO = re.compile(r'`((?:LC|A2|G01)-[0-9]{2})`')
SUPPLEMENT = {'N1', 'N2', 'N3', 'N4'}


def classification():
    text = CONTRACT.read_text()
    section = text.split('\n## 5.', 1)[1].split('\n## 6.', 1)[0]
    groups = {}
    for line in section.splitlines():
        label = re.match(r'- \*\*(.+?)\*\*', line)
        if label:
            groups[label.group(1)] = SCENARIO.findall(line)
    return groups


class HandoffScenarioTests(unittest.TestCase):
    def test_every_scenario_is_classified_exactly_once(self):
        groups = classification()
        self.assertEqual(len(groups), 5, sorted(groups))
        listed = [scenario for scenarios in groups.values() for scenario in scenarios]
        catalog = {item['id'] for item in json.loads(CATALOG.read_text())['scenarios']}
        self.assertEqual(catalog & SUPPLEMENT, SUPPLEMENT)
        ki02 = catalog - SUPPLEMENT
        self.assertEqual(len(ki02), 73)
        self.assertEqual(len(listed), len(set(listed)), 'a scenario is listed twice')
        self.assertEqual(set(listed), ki02)

    def test_the_contract_pins_the_cl04_base(self):
        self.assertIn('`872d626cb06ba6839dc73084a63c663159d91cf7`', CONTRACT.read_text())


if __name__ == '__main__':
    unittest.main()
