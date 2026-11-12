"""HC-1: equivalência com as capturas revisadas e recusas antes de classify.

Os 22 cenários e seus relatórios permanecem fixtures offline. Variações inválidas
são geradas em memória, inclusive os bytes JSON que um objeto não representa.
Nenhum teste produz evidência hospedada ou autentica a coleta de uma captura.
"""
import copy
import json
import unittest
from unittest.mock import Mock, patch

from distroless_factory.adapters.health_capture import CaptureRefused, decode_capture, read_capture
from distroless_factory.adapters.health_classification import (
    Read, Result, Written, classify, confirm_written, render,
)
from distroless_factory.adapters.health_contract import ContractRefused
from tests.unit.adapters.test_health_fixtures import (
    FIXTURES, SCENARIO_NAMES, contract, contract_bytes, observation_of, scenario,
)

REPORTS = {f'reports/{path.name}': path.read_bytes() for path in (FIXTURES / 'reports').glob('*.json')}
MAP_FIELDS = frozenset({'writes', 'states', 'stable', 'histories', 'run_status', 'artifacts'})


def encoded(value):
    return json.dumps(value, ensure_ascii=True, allow_nan=False).encode('ascii')


def objects(value, path=()):
    if isinstance(value, dict):
        yield path, value
        for name, item in value.items():
            yield from objects(item, (*path, name))
    elif isinstance(value, list):
        for index, item in enumerate(value):
            yield from objects(item, (*path, index))


def at(value, path):
    for part in path:
        value = value[part]
    return value


def occurrences():
    """Cada objeto concreto dos 22 cenários; mapas têm nomes dinâmicos, não campos obrigatórios."""
    for name in SCENARIO_NAMES:
        value = scenario(name)
        for path, obj in objects(value):
            if path and path[-1] in MAP_FIELDS:
                continue
            yield name, value, path, obj


class CaptureTests(unittest.TestCase):
    def assert_refused(self, value, resolve=REPORTS.__getitem__):
        body = value if isinstance(value, bytes) else encoded(value)
        with patch('distroless_factory.adapters.health_classification.classify') as classifier:
            with self.assertRaises(CaptureRefused):
                read_capture(contract_bytes(), body, resolve)
            classifier.assert_not_called()

    def test_all_22_scenarios_equal_the_independent_fixture_decoder(self):
        self.assertEqual(len(SCENARIO_NAMES), 22)
        self.assertEqual(sorted(SCENARIO_NAMES), sorted(path.stem for path in (FIXTURES / 'scenarios').glob('*.json')))
        for name in SCENARIO_NAMES:
            with self.subTest(scenario=name):
                value = scenario(name)
                expected = observation_of(value)
                found = decode_capture(encoded(value), REPORTS.__getitem__)
                self.assertEqual(found, expected)
                report = classify(contract(), found)
                self.assertEqual(report, classify(contract(), expected))
                self.assertEqual(read_capture(contract_bytes(), encoded(value), REPORTS.__getitem__), report)
                body = render(report)
                self.assertEqual(body, render(classify(contract(), expected)))
                confirmation = confirm_written(report, Read.of(body))
                self.assertEqual((confirmation.written, confirmation.result), (Written.CONFIRMED, report.result))

    def test_descriptions_and_receipt_hash_are_validated_but_not_transported(self):
        value = scenario('H-1')
        expected = observation_of(value)
        value['scenario'], value['story'] = 'outro nome', 'texto diferente: ação e \U0001f512'
        hashes = 0
        for _, obj in objects(value):
            if 'record_sha256' in obj:
                obj['record_sha256'] = 'a' * 64
                hashes += 1
        self.assertGreater(hashes, 0)
        self.assertEqual(decode_capture(encoded(value), REPORTS.__getitem__), expected)
        for field in ('scenario', 'story'):
            for wrong in (None, 1, [], {}):
                changed = copy.deepcopy(value)
                changed[field] = wrong
                with self.subTest(field=field, wrong=wrong):
                    self.assert_refused(changed)
        receipt_path = next(path for path, obj in objects(value) if 'record_sha256' in obj)
        for wrong in ('A' * 64, 'a' * 63, 'sha256:' + 'a' * 64, None, True):
            changed = copy.deepcopy(value)
            at(changed, receipt_path)['record_sha256'] = wrong
            with self.subTest(hash=wrong):
                self.assert_refused(changed)

    def test_removing_every_required_field_of_every_scenario_object_is_refused(self):
        count = 0
        for name, value, path, obj in occurrences():
            for field in obj:
                changed = copy.deepcopy(value)
                del at(changed, path)[field]
                with self.subTest(scenario=name, path=path, missing=field):
                    self.assert_refused(changed)
                count += 1
        self.assertGreater(count, 1000)

    def test_unknown_fields_at_every_object_level_are_refused(self):
        count = 0
        for name in SCENARIO_NAMES:
            value = scenario(name)
            for path, _ in objects(value):
                changed = copy.deepcopy(value)
                at(changed, path)['unexpected'] = None
                with self.subTest(scenario=name, path=path):
                    self.assert_refused(changed)
                count += 1
        self.assertGreater(count, 1000)

    def test_coherent_requires_a_boolean_without_coercion(self):
        for wrong in ('true', 'false', 1, 0, None, [], {}):
            value = scenario('H-1')
            value['coherent'] = wrong
            with self.subTest(wrong=wrong):
                self.assert_refused(value)

    def test_all_boolean_fields_require_booleans(self):
        for name, value, path, obj in occurrences():
            for field, original in obj.items():
                if type(original) is not bool:
                    continue
                for wrong in ('true', 1, None):
                    changed = copy.deepcopy(value)
                    at(changed, path)[field] = wrong
                    with self.subTest(scenario=name, path=path, field=field, wrong=wrong):
                        self.assert_refused(changed)

    def test_integer_fields_never_accept_booleans_text_or_floats(self):
        for name, value, path, obj in occurrences():
            for field, original in obj.items():
                if type(original) is not int:
                    continue
                for wrong in (True, '0', 0.0, None):
                    changed = copy.deepcopy(value)
                    at(changed, path)[field] = wrong
                    with self.subTest(scenario=name, path=path, field=field, wrong=wrong):
                        self.assert_refused(changed)

    def test_instants_require_microseconds_z_and_a_valid_calendar(self):
        fields = {'started_at', 'finished_at', 'completed_at', 'approved_at', 'read_at'}
        bad = ('2026-10-19T14:00:00.000000', '2026-10-19T14:00:00.000000+00:00',
               '2026-10-19T14:00:00Z', '2026-10-19T14:00:00.000Z',
               '2026-10-19T14:00:00.0000000Z', '2026-02-30T14:00:00.000000Z',
               '2026-10-19 14:00:00.000000Z', '2026-10-19T14:00:00.000000z', None, 0)
        seen = set()
        for name, value, path, obj in occurrences():
            for field in fields & obj.keys():
                if field in seen:
                    continue
                seen.add(field)
                for wrong in bad:
                    changed = copy.deepcopy(value)
                    at(changed, path)[field] = wrong
                    with self.subTest(scenario=name, path=path, field=field, wrong=wrong):
                        self.assert_refused(changed)
        self.assertEqual(seen, fields)

    def test_resolver_failures_and_non_bytes_are_capture_refusals(self):
        value = encoded(scenario('H-1'))
        for exception in (FileNotFoundError, PermissionError, RuntimeError, ValueError, TypeError):
            resolver = Mock(side_effect=exception('resolver failed'))
            with self.subTest(exception=exception.__name__):
                self.assert_refused(value, resolver)
                self.assertEqual(resolver.call_count, 1)
        for wrong in ('{}', None, {}, bytearray(b'{}'), 0):
            with self.subTest(result=wrong):
                self.assert_refused(value, Mock(return_value=wrong))
        self.assert_refused(value, None)

    def test_report_paths_are_lexically_relative_before_resolution(self):
        for path in ('/absolute.json', '../report.json', 'reports/../report.json',
                     'reports/../../report.json', 'C:/report.json', '\\host\\report.json',
                     'reports\\..\\report.json', '//host/report.json', 'reports/./report.json',
                     'reports//report.json', '', '.', '..', 'reports/', 'https://host/report.json',
                     'reports/%2e%2e/report.json', 'report\x00.json', None, 1):
            value = scenario('H-1')
            value['plan']['report'] = path
            resolver = Mock(return_value=REPORTS['reports/H-1.plan.json'])
            with self.subTest(path=path):
                self.assert_refused(value, resolver)
                resolver.assert_not_called()

    def test_duplicate_keys_are_refused_at_top_and_nested_levels(self):
        body = encoded(scenario('H-1'))
        for bad in (b'{"scenario":"duplicate",' + body[1:],
                    body.replace(b'"repository_id": 100', b'"repository_id":100,"repository_id":100', 1),
                    body.replace(b'"report": "reports/H-1.plan.json"',
                                 b'"report":"reports/H-1.plan.json","report":"reports/H-1.plan.json"')):
            self.assertNotEqual(bad, body)
            self.assert_refused(bad)

    def test_json_input_is_bytes_and_rejects_non_json_numbers_and_unicode_errors(self):
        for token in (b'NaN', b'Infinity', b'-Infinity'):
            body = encoded(scenario('H-1')).replace(b'"approval": null', b'"approval": ' + token)
            with self.subTest(constant=token):
                self.assert_refused(body)
        for body in (b'', b'{', b'[]', b'null', b'1', b'true', b'"text"', b'{"x":"\xff"}',
                     encoded(scenario('H-1')).replace(b'"H-1"', b'"\\ud800"', 1),
                     b'[' * 1500 + b']' * 1500):
            with self.subTest(body=body[:30]):
                self.assert_refused(body)
        for wrong in (None, {}, 'text', bytearray(b'{}'), 1):
            with self.subTest(type=type(wrong).__name__):
                with self.assertRaises(CaptureRefused):
                    decode_capture(wrong, REPORTS.__getitem__)

    def test_unknown_enums_identities_and_domain_invariants_are_refused(self):
        cases = (
            ('H-1', ('environment',), 'UNKNOWN'),
            ('H-1', ('catalog', 'units', 0), 'unknown-unit'),
            ('H-1', ('catalog', 'stable', 'go1-26', 'value', 'digest'), 'wrong digest'),
            ('H-1', ('catalog', 'states', 'go1-26', 'value', 'current'), None),
            ('H-1', ('catalog', 'histories', 'go1-26', 'value', 0, 'status'), 'UNKNOWN'),
            ('H-1', ('catalog', 'histories', 'go1-26', 'value', 0, 'failed_phase'), 'UNKNOWN'),
            ('H-1', ('plan', 'op_id'), 'op-unknown-r1-a1'),
            ('H-1', ('finished_at',), '2026-10-19T13:00:00.000000Z'),
            ('H-1', ('config_sha256',), 'A' * 64),
            ('H-3', ('catalog', 'policy', 'value', 'soak_seconds'), -1),
        )
        for name, path, wrong in cases:
            value = scenario(name)
            parent = at(value, path[:-1])
            parent[path[-1]] = wrong
            with self.subTest(path=path):
                self.assert_refused(value)
        value = scenario('H-1')
        value['inspect'] = {'read': 'UNKNOWN'}
        self.assert_refused(value)
        value = scenario('I-3.com-status')
        hold_path = next(path for path, obj in objects(value) if 'cause' in obj and 'pending' in obj)
        at(value, hold_path)['cause'] = 'UNKNOWN'
        self.assert_refused(value)

    def test_read_variants_are_closed_and_cannot_disguise_values_or_reports(self):
        for wrong in ({}, {'read': 'UNAVAILABLE', 'value': None}, {'report': 'reports/H-1.plan.json', 'read': 'UNAVAILABLE'},
                      {'value': None}, None, [], 'UNAVAILABLE'):
            value = scenario('H-1')
            value['inspect'] = wrong
            with self.subTest(inspect=wrong):
                self.assert_refused(value)
        value = scenario('H-1')
        value['catalog']['states']['go1-26'] = {'report': 'reports/H-1.plan.json'}
        self.assert_refused(value)
        value = scenario('H-1')
        value['actions']['runs'] = {'read': 'UNAVAILABLE', 'filtered': False}
        self.assert_refused(value)

    def test_domain_valueerror_and_typeerror_use_the_capture_error(self):
        for error in (ValueError, TypeError):
            with patch('distroless_factory.adapters.health_capture.Observation', side_effect=error('invalid domain')):
                with self.subTest(error=error.__name__):
                    self.assert_refused(scenario('H-1'))
                    with self.assertRaises(CaptureRefused):
                        decode_capture(encoded(scenario('H-1')), REPORTS.__getitem__)

    def test_invalid_contract_never_resolves_or_classifies(self):
        resolver = Mock(side_effect=AssertionError('must not resolve'))
        with patch('distroless_factory.adapters.health_classification.classify') as classifier:
            with self.assertRaises(ContractRefused):
                read_capture(b'{}', encoded(scenario('H-1')), resolver)
            resolver.assert_not_called()
            classifier.assert_not_called()

    def test_every_reading_unavailable_conflicting_or_indeterminate_is_never_healthy(self):
        for status in ('UNAVAILABLE', 'INDETERMINATE', 'CONFLICT'):
            value = scenario('H-1')
            for entry in (value['plan'], *value['writes'].values()):
                del entry['report']
                entry['read'] = status
            value['inspect'] = {'read': status}
            for field in ('states', 'stable', 'histories'):
                value['catalog'][field] = {key: {'read': status} for key in value['catalog'][field]}
            for field in ('approval', 'policy'):
                value['catalog'][field] = {'read': status}
            for field in ('runs', 'workflows'):
                value['actions'][field] = {'read': status}
            for field in ('run_status', 'artifacts'):
                value['actions'][field] = {key: {'read': status} for key in value['actions'][field]}
            resolver = Mock(side_effect=AssertionError('no report captured'))
            with self.subTest(status=status):
                report = read_capture(contract_bytes(), encoded(value), resolver)
                self.assertEqual(report.result, Result.FAILURE if status == 'CONFLICT' else Result.INCONCLUSIVE)
                if status != 'CONFLICT':
                    self.assertTrue(any(item.signal == 'SH-04' for item in report.findings))
                else:
                    self.assertTrue(any(item.signal == 'SC-03' for item in report.findings))
                resolver.assert_not_called()

    def test_absence_and_incomplete_maps_remain_facts_for_the_existing_classifier(self):
        for field in ('states', 'stable', 'histories'):
            value = scenario('H-1')
            value['catalog'][field] = {}
            with self.subTest(map=field):
                self.assertEqual(decode_capture(encoded(value), REPORTS.__getitem__), observation_of(value))
                self.assertNotEqual(read_capture(contract_bytes(), encoded(value), REPORTS.__getitem__).result,
                                    Result.HEALTHY)
        value = scenario('H-1')
        value['catalog'] = None
        self.assertEqual(decode_capture(encoded(value), REPORTS.__getitem__), observation_of(value))

    def test_report_bytes_are_opaque_and_schema_dispatch_stays_in_the_reader(self):
        value = scenario('H-1')
        expected = read_capture(contract_bytes(), encoded(value), REPORTS.__getitem__)

        def schema_two(path):
            document = json.loads(REPORTS[path])
            document['schema_version'] = 2
            document['verifier'] = {'channel': 'PROVIDED', 'calls': []} if document['command'] == 'promote' else None
            return encoded(document)

        self.assertEqual(render(read_capture(contract_bytes(), encoded(value), schema_two)), render(expected))
        for body in (b'not a report', b'{', encoded({'schema_version': 3})):
            def bad_plan(path):
                return body if path == value['plan']['report'] else REPORTS[path]

            with self.subTest(body=body):
                decoded = decode_capture(encoded(value), bad_plan)
                self.assertEqual(decoded.plan.report.value, body)
                self.assertNotEqual(read_capture(contract_bytes(), encoded(value), bad_plan).result, Result.HEALTHY)

    def test_readback_is_a_separate_fact_and_never_inferred_from_the_capture(self):
        report = read_capture(contract_bytes(), encoded(scenario('H-1')), REPORTS.__getitem__)
        self.assertEqual(report.result, Result.HEALTHY)
        for read_back in (Read.unavailable(), Read.indeterminate(), Read.of(b'divergent')):
            with self.subTest(read_back=read_back):
                result = confirm_written(report, read_back)
                self.assertEqual((result.written, result.result), (Written.INDETERMINATE, Result.INCONCLUSIVE))


if __name__ == '__main__':
    unittest.main()
