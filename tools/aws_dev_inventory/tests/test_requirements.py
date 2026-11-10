"""The requirements table: its schema, the shipped empty table and the coverage of the §4.10 map."""

import copy
import json
import unittest

from tools.aws_dev_inventory import requirements as req
from tools.aws_dev_inventory.tests.world import SYNTHETIC_TABLE

# Every requirement and prohibition the amendment's §4.10 map names (07611e5, input only).
MAP_IDS = ({f'T-R{n}' for n in range(1, 7)} | {f'RG-{n}' for n in range(1, 7)} | {f'P-{n}' for n in range(1, 5)}
           | {'TS-1', 'TS-2', 'TE-1', 'TE-2', 'TE-3'} | {f'PR-{n}' for n in range(1, 12)} | {f'PT-{n}' for n in range(1, 5)}
           | {'DEC-14(a)'})


class TableTests(unittest.TestCase):

    def setUp(self):
        self.synthetic, _ = req.load(SYNTHETIC_TABLE)

    def test_the_shipped_table_is_valid_and_empty(self):
        table, raw = req.load()
        self.assertEqual(table['rows'], [])
        self.assertIn(b'"rows": []', raw)

    def test_a_line_with_no_row_is_not_proven_never_pass(self):
        table, _ = req.load()
        for line in req.LINES:
            result, rows, detail = req.evaluate_line(table, line, [req.RoleFacts('r', True)], 'r')
            self.assertEqual((result, rows), (req.NOT_PROVEN, []))
            self.assertIn('table ships empty', detail)
        result, _, detail = req.evaluate_line(self.synthetic, 'I-07', [], 'r')
        self.assertEqual(result, req.NOT_PROVEN)

    def test_the_synthetic_table_expresses_every_line_of_the_410_map(self):
        ids = {row['id'] for row in self.synthetic['rows']}
        covered = {i for i in MAP_IDS if i in ids or any(r.startswith(i + '-') for r in ids)}
        self.assertEqual(covered, MAP_IDS)
        self.assertEqual({row['kind'] for row in self.synthetic['rows']} - set(req.KINDS), set())

    def test_no_row_carries_a_document_or_the_account_number(self):
        text = json.dumps(self.synthetic)
        self.assertNotIn('"Statement"', text)
        self.assertNotIn('712107929769', text)

    def test_invalid_tables_are_refused(self):
        def broken(mutate):
            table = copy.deepcopy(self.synthetic)
            mutate(table)
            return table
        cases = [
            lambda t: t.update(schema='other'),
            lambda t: t.update(rows={}),
            lambda t: t['rows'].append(copy.deepcopy(t['rows'][0])),
            lambda t: t['rows'][0].update(kind='unknown'),
            lambda t: t['rows'][0].update(applies_to=['R-99']),
            lambda t: t['rows'][0].update(applies_to=[]),
            lambda t: t['rows'][0].update(blocking='yes'),
            lambda t: t['rows'][0].update(params={}),
            lambda t: t['rows'][0].update(applies_to=['I-07']),
            lambda t: next(r for r in t['rows'] if r['kind'] == 'principal_exists').update(applies_to=['role']),
        ]
        for mutate in cases:
            with self.assertRaises(req.TableError):
                req.validate(broken(mutate))

    def test_the_row_placeholders_are_resolved_at_evaluation(self):
        self.assertEqual(req._substitute({'a': ['{account}:{region}:{role_name}']}, 'r'),
                         {'a': ['712107929769:us-east-1:r']})

    def test_a_non_blocking_row_never_decides_the_line(self):
        table = {'schema': req.TABLE_SCHEMA, 'rows': [
            {'id': 'A', 'applies_to': ['role'], 'blocking': True, 'kind': 'role_exists', 'params': {'equals': True}},
            {'id': 'B', 'applies_to': ['role'], 'blocking': False, 'kind': 'role_exists', 'params': {'equals': False}}]}
        req.validate(table)
        result, rows, _ = req.evaluate_line(table, 'role', [req.RoleFacts('r', True)], 'r')
        self.assertEqual(result, req.PASS)
        self.assertEqual([r['result'] for r in rows], [req.PASS, req.FAIL])
        result, _, _ = req.evaluate_line(table, 'role', [req.RoleFacts('r', None)], 'r')
        self.assertEqual(result, req.NOT_PROVEN)

    def test_a_line_with_only_non_blocking_rows_is_not_proven_even_when_they_hold(self):
        table = {'schema': req.TABLE_SCHEMA, 'rows': [
            {'id': 'B', 'applies_to': ['role'], 'blocking': False, 'kind': 'role_exists', 'params': {'equals': True}}]}
        req.validate(table)
        result, rows, detail = req.evaluate_line(table, 'role', [req.RoleFacts('r', True)], 'r')
        self.assertEqual((result, [r['result'] for r in rows]), (req.NOT_PROVEN, [req.PASS]))
        self.assertIn('no blocking requirement applies', detail)

    def test_parameters_the_engine_cannot_read_are_refused_with_the_table(self):
        def row(**changes):
            base = {'id': 'X', 'applies_to': ['role'], 'blocking': True, 'kind': 'statement_count',
                    'params': {'doc': 'trust', 'equals': 1}}
            base.update(changes)
            return {'schema': req.TABLE_SCHEMA, 'rows': [base]}
        req.validate(row())
        for table in (row(params={'doc': 'other', 'equals': 1}), row(params=['doc', 'equals']),
                      row(kind='test_prefix', params={'doc': 'inline', 'check': 'other', 'marker_action': 'a',
                                                      'arn_prefix': 'p'})):
            with self.assertRaises(req.TableError):
                req.validate(table)

    def test_the_rg4_exception_is_the_x1_row_and_must_name_itself_one_resource_and_its_actions(self):
        rows = {row['id']: row for row in self.synthetic['rows']}
        exception = rows['RG-4']['params']['exception']
        self.assertEqual((exception['name'], exception['resource'], exception['actions']),
                         ('X-1', rows['X-1']['params']['resource'], rows['X-1']['params']['actions']))

        def table(value):
            t = copy.deepcopy(self.synthetic)
            next(r for r in t['rows'] if r['id'] == 'RG-4')['params']['exception'] = value
            return t
        req.validate(table(dict(exception)))
        for broken in ('*', [], {k: v for k, v in exception.items() if k != 'name'}, dict(exception, name=''),
                       dict(exception, resource=['*']), dict(exception, actions=[]), dict(exception, actions=[1]),
                       dict(exception, actions=exception['actions'][0]), dict(exception, actions=['']),
                       dict(exception, sid='SignVerifyAuthToken')):
            with self.assertRaises(req.TableError):
                req.validate(table(broken))


if __name__ == '__main__':
    unittest.main()
