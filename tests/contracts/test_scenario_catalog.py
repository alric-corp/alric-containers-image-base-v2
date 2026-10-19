"""KI-02 scenario catalog: unique ids, required fields, JSON <-> doc consistency.

The 73 original scenarios keep their ids; the CL-05B supplement adds N1-N4 in a
group of its own, never renumbering them. No code interface is used; this guards
the catalog data itself. No network/AWS.
"""
import json
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CATALOG = ROOT / 'tests' / 'fixtures' / 'scenarios' / 'catalog.json'
DOC = ROOT / 'docs' / 'engineering' / 'catalogo-cenarios-falha.md'

REQUIRED = {'id', 'group', 'source', 'v1_behavior', 'proposal', 'v2_target_step'}
VALID_PROPOSAL = {'P', 'C', 'A', 'D', 'N'}
ID_RE = re.compile(r'^(LC|A2|G01)-\d{2}$')
SUPPLEMENT = 'cl05b-supplement'
SUPPLEMENT_ID_RE = re.compile(r'^N[1-9]$')
DOC_ID_RE = re.compile(r'`((?:LC|A2|G01)-\d{2}|N[1-9])`')


class ScenarioCatalogTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cat = json.loads(CATALOG.read_text())
        cls.scenarios = cls.cat['scenarios']
        cls.doc = DOC.read_text()

    def test_ids_are_unique_and_well_formed(self):
        ids = [s['id'] for s in self.scenarios]
        self.assertEqual(len(ids), len(set(ids)), 'duplicate scenario id')
        for s in self.scenarios:
            pattern = SUPPLEMENT_ID_RE if s['group'] == SUPPLEMENT else ID_RE
            self.assertRegex(s['id'], pattern, f'malformed id: {s["id"]}')

    def test_only_the_supplement_is_new_to_v2(self):
        for s in self.scenarios:
            with self.subTest(scenario=s['id']):
                self.assertEqual(s['group'] == SUPPLEMENT, s['proposal'] == 'N')
        self.assertEqual([s['id'] for s in self.scenarios if s['group'] == SUPPLEMENT],
                         ['N1', 'N2', 'N3', 'N4'])

    def test_every_scenario_has_the_required_fields_and_a_source(self):
        for s in self.scenarios:
            missing = REQUIRED - s.keys()
            self.assertFalse(missing, f'{s["id"]} missing fields: {missing}')
            self.assertTrue(s['source'].strip(), f'{s["id"]} has an empty source')
            self.assertIn(s['proposal'], VALID_PROPOSAL, f'{s["id"]} bad proposal')

    def test_counts_reconcile_with_declared_sources(self):
        counts = self.cat['counts']
        groups = {}
        for s in self.scenarios:
            groups[s['group']] = groups.get(s['group'], 0) + 1
        self.assertEqual(groups['lifecycle'], 50)
        self.assertEqual(groups['adr0011-a2-offline'], 20)
        self.assertEqual(groups['g01-dev-recovery'], 3)
        self.assertEqual(groups[SUPPLEMENT], 4)
        self.assertEqual(set(groups), {'lifecycle', 'adr0011-a2-offline', 'g01-dev-recovery', SUPPLEMENT})
        self.assertEqual(counts['ki02_total'], 73)
        self.assertEqual(counts['cl05b_supplement'], groups[SUPPLEMENT])
        self.assertEqual(counts['total'], len(self.scenarios))
        self.assertEqual(counts['total'], counts['ki02_total'] + counts['cl05b_supplement'])
        bd = counts['lifecycle_breakdown']
        self.assertEqual(bd['test_lifecycle.py'] + bd['test_lifecycle_acceptance.py']
                         + bd['test_release_granularity.py'], 50)

    def test_lifecycle_sources_pin_the_v1_sha(self):
        for s in self.scenarios:
            if s['group'] == 'lifecycle':
                self.assertTrue(s['source'].endswith('@87e59b4'), s['id'])
                self.assertIn('::test_', s['source'], s['id'])

    def test_every_json_scenario_id_appears_in_the_document(self):
        for s in self.scenarios:
            self.assertIn(f'`{s["id"]}`', self.doc,
                          f'{s["id"]} present in JSON but missing from the document')

    def test_document_declares_no_id_absent_from_json(self):
        json_ids = {s['id'] for s in self.scenarios}
        doc_ids = set(DOC_ID_RE.findall(self.doc))
        self.assertEqual(doc_ids - json_ids, set(),
                         'document references ids not in the JSON')


if __name__ == '__main__':
    unittest.main()
