"""Existing real captures as the inputs of the plan resolver (#179).

The captures are written here, reduced to the fields the translation reads and sanitized, from
two real artifacts; the hash of each artifact is in the comment above its fixture. The real
plan resolver is then run on what the translation writes, over a catalog given by function.
Nothing is collected: no network, no service, no run.
"""
import ast
import contextlib
import copy
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import random
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / f'pipeline/scripts/{name}.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


epi = load('execution_plan_inputs')
ep = load('execution_plan')

# The catalog of the tree: nine units, each with its runtime image and its -dev image.
UNITS = ('dotnet10', 'go1-25', 'go1-26', 'java21', 'java25', 'nodejs22', 'nodejs24', 'python3-13', 'python3-14')
CATALOG = [{'unit': unit, 'members': [unit, unit + '-dev']} for unit in UNITS]
SOURCE = '6d2be1e26c32cbff0017134e082bc6c0b8e5c350'      # the commit release r43631324998-a1 was built from
READER = '6b9b4dfcb0c0704990eb5e061accd08a020c17e1'      # the commit the independent read ran at
BATCH = '7a62a8446549dd7358c136e12f452ab2341a49fa'       # the commit the batch build ran at
CHECKS = ('caller_matches_configured_account_and_role', 'source_github_origin_sha_attempt_workflow',
          'operation_github_origin_sha_attempt_workflow', 'release_source_sha', 'release_exact_catalog_units',
          'release_source_run_attempt', 'member_present:python3-13', 'platforms:python3-13',
          'member_present:python3-13-dev', 'platforms:python3-13-dev', 'approval_binds_release',
          'receipt_links:python3-13', 'derived_completed_event:python3-13', 'state_links:python3-13',
          'stable_links:python3-13', 'state_links:python3-13-dev', 'stable_links:python3-13-dev', 'collection_interval')
# Reduced from the report of the real independent DEV read of release r43631324998-a1, written by run
# 43765438436, attempt 1. SHA-256 of the artifact body: 5f26061efced545fe1b578b4a156a49d313bded44ee88f852b6cf839efcbb252.
READ = {
    'schema_version': 1, 'environment': 'DEV', 'complete': True, 'exit_code': 0, 'units': ['python3-13'],
    'members': [{'member': 'python3-13', 'digest': 'sha256:8292de850e0a6d6286909e320a09cd44c46350581ffa82a831c012b60716eff2'},
                {'member': 'python3-13-dev', 'digest': 'sha256:0a9bc1f63854b8c5de388ca61dd8ff56d7c94e9ce61a556cb92dc8b7cd824c4e'}],
    'checks': [{'check': name, 'matches': True} for name in CHECKS],
    'collector': {'run': 'r43765438436-a1', 'sha': READER}, 'release_id': 'r43631324998-a1', 'source_sha': SOURCE,
    'started_at': '2026-11-15T21:45:58.223719+00:00', 'completed_at': '2026-11-15T21:46:01.329786+00:00'}
READ_RUN = {'sha': READER, 'run': '43765438436', 'attempt': '1'}
# Reduced from the scan summary of the real batch build 43737597701, attempt 1 (four images, eight platform
# reports). SHA-256 of the artifact body: 9b65bd3720cc552b77bb2ce6cb8a1a976ac0fa6b7f22262e4f19114d83f1b986.
SUMMARY = {
    'schema_version': 1, 'release_id': 'r43737597701-a1',
    'dispatch_inputs': {'sha': BATCH, 'units': 'go1-26 python3-14', 'window': 'dev-v2-lote-ecr-20261115-01', 'publish': True},
    'members': {name: {'platforms': {platform: {'classification': 'CLEAN'} for platform in epi.PLATFORMS}}
                for name in ('go1-26', 'go1-26-dev', 'python3-14', 'python3-14-dev')},
    'complete': True, 'errors': []}
SUMMARY_RUN = {'sha': BATCH, 'run': 43737597701, 'attempt': 1}      # as numbers, the way a run reports them


def capture(name, kind, body, provenance=None, **declared):
    """One capture: what the manifest says of it and the bytes handed in."""
    data = body if isinstance(body, bytes) else json.dumps(body, sort_keys=True).encode()
    entry = {'name': name, 'kind': kind, 'sha256': hashlib.sha256(data).hexdigest(), 'bytes': len(data),
             'provenance': provenance, **declared}
    return entry, data


def translate(*captures, **manifest):
    document = {'schema_version': 1, 'environment': 'DEV', 'source_sha': SOURCE, 'units': copy.deepcopy(CATALOG),
                'captures': [entry for entry, _ in captures], **manifest}
    return epi.translate(document, {entry['name']: data for entry, data in captures})


def read(provenance=READ_RUN, **changes):
    return capture('independent-read.json', 'INDEPENDENT_READ', {**READ, **changes}, provenance)


def summary(provenance=SUMMARY_RUN, **changes):
    return capture('batch-summary.json', 'SCAN_BATCH_SUMMARY', {**SUMMARY, **changes}, provenance)


def field(report, unit, name):
    return next(entry for entry in report['diagnosis'] if entry['unit'] == unit)['fields'][name]


def ask(arguments):
    """The answers of the installed CLI for the catalog above, as catalog_unit reads them."""
    version = ep.catalog_unit.SCHEMA_VERSION
    units = [{'unit_id': entry['unit'], 'members': entry['members']} for entry in CATALOG]
    if arguments[0] == 'list':
        return 0, {'schema_version': version, 'units': units}
    found = [unit for unit in units if unit['members'] == list(arguments[1:])]
    return 0, {'schema_version': version, 'valid': True, 'units': found, 'artifacts': list(arguments[1:])}


def planned(report):
    """The real plan resolver on the inputs the translation wrote, with the policy of the tree."""
    policy = json.loads((ROOT / 'policies/promotion/DEV.json').read_text())
    return ep.plan(source_sha=report['source_sha'], window='synthetic-window', config_sha256='d4' * 32, policy=policy,
                   observations=report['observations'], previous=report['previous_state'], ask=ask)


class Case(unittest.TestCase):
    maxDiff = None

    def refused(self, report, code, where=None):
        self.assertFalse(report['accepted'], f'accepted, where {code} was expected')
        self.assertEqual((report['refusal']['code'], report['observations'], report['previous_state'], report['diagnosis']),
                         (code, None, None, []), report['refusal'])
        if where is not None:
            self.assertEqual(report['refusal']['where'], where)


class RealCapturesTests(Case):
    def setUp(self):
        self.report = translate(read(), summary())

    def test_the_two_real_captures_give_three_facts_each_with_the_run_it_came_from(self):
        evidence = {entry['name']: entry['sha256'] for entry in self.report['captures']}
        self.assertEqual(self.report['observations'], {'schema_version': 1, 'units': [
            {'unit': 'go1-26', 'facts': {'scan': {'value': 'PASSED', 'origin': {
                'sha': BATCH, 'run': '43737597701', 'attempt': '1', 'evidence_sha256': evidence['batch-summary.json']}}}},
            {'unit': 'python3-13', 'facts': {'release': {'value': 'CURRENT', 'origin': {
                'sha': READER, 'run': '43765438436', 'attempt': '1', 'evidence_sha256': evidence['independent-read.json']}}}},
            {'unit': 'python3-14', 'facts': {'scan': {'value': 'PASSED', 'origin': {
                'sha': BATCH, 'run': '43737597701', 'attempt': '1', 'evidence_sha256': evidence['batch-summary.json']}}}}]})
        self.assertEqual((self.report['accepted'], self.report['previous_state'], self.report['support']),
                         (True, {'schema_version': 1, 'units': []}, None))
        self.assertEqual(self.report['summary'], {'fields_translated': 3, 'gaps': 9 * 8 - 3,
                                                  'units_with_every_required_field': []})
        release = field(self.report, 'python3-13', 'release')
        self.assertEqual((release['state'], release['capture'], release['release_id'], release['release_source_sha'],
                          release['read_started_at']), ('TRANSLATED', 'independent-read.json', 'r43631324998-a1', SOURCE,
                                                        '2026-11-15T21:45:58.223719+00:00'))

    def test_every_field_that_is_a_gap_says_what_the_plan_requires_the_real_source_and_what_remains(self):
        expected = {
            'python3-13': {'source': 'NO_CAPTURE_KIND', 'components': 'NO_CAPTURE_KIND', 'reevaluation': 'NO_CAPTURE_KIND',
                           'scan': 'NO_CAPTURE', 'block': 'NO_CAPTURE_KIND', 'previous_state': 'NO_PREVIOUS_STATE',
                           'wolfi': 'NO_CAPTURE'},
            'go1-26': {'source': 'NO_CAPTURE_KIND', 'components': 'NO_CAPTURE_KIND', 'reevaluation': 'NO_CAPTURE_KIND',
                       'release': 'NO_CAPTURE', 'block': 'NO_CAPTURE_KIND', 'previous_state': 'NO_PREVIOUS_STATE',
                       'wolfi': 'NO_CAPTURE'},
            'dotnet10': dict(epi.NO_CAPTURE)}
        for unit, gaps in expected.items():
            found = next(entry for entry in self.report['diagnosis'] if entry['unit'] == unit)['fields']
            self.assertEqual({name: entry['gap'] for name, entry in found.items() if entry['state'] == 'GAP'}, gaps)
            for name, entry in found.items():
                self.assertEqual((entry['requires'], entry['real_source']), epi.REQUIRED[name])
                if entry['state'] == 'GAP':
                    self.assertEqual(entry['remains'], epi.REMAINS[entry['gap']])
        self.assertEqual(sorted(epi.REQUIRED), sorted(epi.FIELDS))

    def test_the_real_resolver_answers_insufficient_information_for_the_nine_and_selects_none(self):
        plan = planned(self.report)
        self.assertEqual({unit['reason'] for unit in plan['units']}, {'INSUFFICIENT_INFORMATION'})
        self.assertEqual([unit['unit'] for unit in plan['units'] if unit['selected'] or unit['stages']], [])
        for unit in plan['units']:
            fields = next(entry for entry in self.report['diagnosis'] if entry['unit'] == unit['unit'])['fields']
            gaps = sorted(name for name in epi.FACTS if fields[name]['state'] == 'GAP')
            # What the resolver calls missing is what the diagnosis calls a gap, field by field.
            self.assertEqual(unit['missing'], sorted(gaps + ['explicit previous state']), unit['unit'])
        # The resolver takes no Wolfi reading as a complete empty one: the gap is only in the diagnosis.
        self.assertFalse([unit['unit'] for unit in plan['units'] if any('Wolfi' in name for name in unit['missing'])])
        self.assertEqual({field(self.report, unit, 'wolfi')['state'] for unit in UNITS}, {'GAP'})

    def test_no_unit_has_every_field_today_and_the_one_with_the_most_is_named_not_resolved(self):
        counts = {entry['unit']: sum(item['state'] == 'TRANSLATED' for item in entry['fields'].values())
                  for entry in self.report['diagnosis']}
        self.assertEqual(counts, {**dict.fromkeys(UNITS, 0), 'go1-26': 1, 'python3-13': 1, 'python3-14': 1})
        self.assertEqual([entry['unit'] for entry in self.report['diagnosis'] if entry['every_required_field']], [])
        # With an explicit first cycle for one unit, the resolver still answers by the facts that are gaps.
        first = capture('previous-state.json', 'PREVIOUS_STATE', {'schema_version': 1, 'units': [
            {'unit': 'python3-13', 'last_successful': None, 'cycles': []}]})
        report = translate(read(), summary(), first)
        self.assertEqual(field(report, 'python3-13', 'previous_state')['state'], 'TRANSLATED')
        unit = next(entry for entry in planned(report)['units'] if entry['unit'] == 'python3-13')
        self.assertEqual((unit['reason'], unit['selected'], unit['missing']),
                         ('INSUFFICIENT_INFORMATION', False, ['block', 'components', 'reevaluation', 'scan', 'source']))


class CounterproofTests(Case):
    def test_01_a_capture_with_no_run_is_a_gap_with_no_run_written_and_never_nothing_to_do(self):
        report = translate(read(provenance=None), summary(provenance=None))
        self.assertEqual((report['accepted'], report['observations']), (True, {'schema_version': 1, 'units': []}))
        for unit, name in (('python3-13', 'release'), ('go1-26', 'scan'), ('python3-14', 'scan')):
            entry = field(report, unit, name)
            self.assertEqual((entry['state'], entry.get('gap'), entry.get('remains')),
                             ('GAP', 'NO_RUN_PROVENANCE', epi.REMAINS['NO_RUN_PROVENANCE']))
            self.assertEqual([item['gap'] for item in entry['captures']], ['NO_RUN_PROVENANCE'])
        self.assertNotIn('"run"', json.dumps(report['observations']))
        self.assertNotIn('"origin"', json.dumps(report['diagnosis']))
        self.assertEqual({unit['reason'] for unit in planned(report)['units']}, {'INSUFFICIENT_INFORMATION'})
        wolfi = capture('wolfi-coleta.json', 'WOLFI_COLLECTION', {'schema': 1, 'records': [{'label': 'x'}] * 51,
                                                                  'started_at': '2026-11-04T04:41:20.968628Z',
                                                                  'finished_at': '2026-11-04T04:42:21.970777Z'})
        local = translate(wolfi)
        self.assertEqual({field(local, unit, 'wolfi').get('gap') for unit in UNITS}, {'NO_RUN_PROVENANCE'})
        self.assertEqual(field(local, 'go1-26', 'wolfi')['captures'][0]['records'], 51)
        with_run = translate(capture('wolfi-coleta.json', 'WOLFI_COLLECTION', {'schema': 1, 'records': []}, READ_RUN))
        self.assertEqual({field(with_run, unit, 'wolfi').get('gap') for unit in UNITS}, {'WOLFI_SOURCES_NOT_MAPPED_TO_UNITS'})

    def test_02_a_native_format_with_no_translation_is_refused_as_the_resolver_refuses_it(self):
        native = {'schema': 1, 'tool': 'tools/wolfi_monitor', 'sources': [], 'lists': []}
        self.refused(translate(capture('wolfi-report.json', 'WOLFI_REPORT', native)), 'KIND_WITHOUT_TRANSLATION',
                     'capture wolfi-report.json')
        for kind, code in (('INDEPENDENT_READ', 'CAPTURE_VERSION'), ('SCAN_BATCH_SUMMARY', 'CAPTURE_VERSION'),
                           ('PREVIOUS_STATE', 'CAPTURE_VERSION'), ('WOLFI_COLLECTION', 'CAPTURE_FORM')):
            with self.subTest(handed_in_as=kind):
                self.refused(translate(capture('native.json', kind, native)), code)
        with self.assertRaises(ep.Refused):       # the control: the resolver itself, given the native document
            ep.plan(source_sha=SOURCE, window='synthetic-window', config_sha256='d4' * 32, observations=native,
                    policy=json.loads((ROOT / 'policies/promotion/DEV.json').read_text()),
                    previous={'schema_version': 1, 'units': []}, ask=ask)

    def test_03_a_capture_whose_hash_size_or_version_is_not_the_declared_one_is_refused(self):
        entry, data = read()
        cases = [((dict(entry, sha256='f' * 64), data), 'CAPTURE_HASH_DIVERGES'),
                 ((dict(entry, bytes=entry['bytes'] + 1), data), 'CAPTURE_HASH_DIVERGES'),
                 ((entry, data + b' '), 'CAPTURE_HASH_DIVERGES'), ((entry, data[:-1]), 'CAPTURE_HASH_DIVERGES'),
                 (read(schema_version=2), 'CAPTURE_VERSION'), (read(schema_version='1'), 'CAPTURE_VERSION'),
                 (summary(schema_version=True), 'CAPTURE_VERSION'),
                 (capture('independent-read.json', 'INDEPENDENT_READ', b'{"schema_version": 1', READ_RUN), 'CAPTURE_FORM'),
                 (capture('independent-read.json', 'INDEPENDENT_READ', b'', READ_RUN), 'CAPTURE_FORM'),
                 (capture('independent-read.json', 'INDEPENDENT_READ', b'[1]', READ_RUN), 'CAPTURE_FORM'),
                 (capture('independent-read.json', 'INDEPENDENT_READ', b'{"a": 1, "a": 2}', READ_RUN), 'CAPTURE_FORM'),
                 (capture('independent-read.json', 'INDEPENDENT_READ', b'{"schema_version": NaN}', READ_RUN), 'CAPTURE_FORM')]
        for given, code in cases:
            with self.subTest(code=code):
                others = [] if given[0]['name'] == 'batch-summary.json' else [summary()]
                self.refused(translate(given, *others), code, f"capture {given[0]['name']}")

    def test_04_an_unknown_previous_state_is_insufficient_information_with_no_selection(self):
        report = translate(read(), summary())
        self.assertEqual({field(report, unit, 'previous_state').get('gap') for unit in UNITS}, {'NO_PREVIOUS_STATE'})
        self.assertEqual(report['previous_state'], {'schema_version': 1, 'units': []})
        plan = planned(report)
        self.assertTrue(all('explicit previous state' in unit['missing'] and not unit['selected'] for unit in plan['units']))
        # A release record of the Factory is kept in the diagnosis and is not turned into a previous state.
        record = capture('release.json', 'FACTORY_RELEASE_RECORD', {
            'schema_version': 1, 'record': 'release', 'unit': 'python3-13', 'source_sha': SOURCE,
            'ref': {'release_id': 'r43631324998-a1'}})
        kept = translate(read(), record)
        entry = field(kept, 'python3-13', 'previous_state')
        self.assertEqual((entry.get('gap'), entry.get('captures'), kept['previous_state']),
                         ('FACTORY_RECORD_IS_NOT_A_PLAN_BASIS',
                          [{'capture': 'release.json', 'gap': 'FACTORY_RECORD_IS_NOT_A_PLAN_BASIS',
                            'release_id': 'r43631324998-a1', 'release_source_sha': SOURCE}],
                          {'schema_version': 1, 'units': []}))


class EdgeTests(Case):
    def test_no_capture_at_all_is_a_translation_of_gaps(self):
        report = translate()
        self.assertEqual((report['accepted'], report['observations'], report['summary']),
                         (True, {'schema_version': 1, 'units': []},
                          {'fields_translated': 0, 'gaps': 72, 'units_with_every_required_field': []}))

    def test_a_read_that_is_not_complete_gives_neither_current_nor_absent(self):
        cases = [(dict(complete=False), 'READ_NOT_COMPLETE'), (dict(exit_code=1), 'READ_NOT_COMPLETE'),
                 (dict(complete='true'), 'READ_NOT_COMPLETE'),
                 (dict(checks=[{'check': name, 'matches': name != 'stable_links:python3-13-dev'} for name in CHECKS]),
                  'RELEASE_NOT_SHOWN_CURRENT'),
                 (dict(checks=[{'check': name, 'matches': True} for name in CHECKS if not name.startswith('state_links')]),
                  'RELEASE_NOT_SHOWN_CURRENT'),
                 (dict(checks=[{'check': name, 'matches': 'true'} for name in CHECKS]), 'RELEASE_NOT_SHOWN_CURRENT')]
        for change, gap in cases:
            with self.subTest(change=sorted(change), gap=gap):
                report = translate(read(**change))
                self.assertEqual((field(report, 'python3-13', 'release').get('gap'), report['observations']['units']), (gap, []))

    def test_a_scan_with_findings_or_not_whole_is_a_gap_never_a_failure_decided_here(self):
        def members(**changes):
            found = copy.deepcopy(SUMMARY['members'])
            for path, value in changes.items():
                member, platform = path.split('__')
                if value is None:
                    del found[member]['platforms'][platform]
                else:
                    found[member]['platforms'][platform]['classification'] = value
            return found
        cases = [(dict(members=members(**{'go1-26-dev__linux/arm64': 'FINDINGS'})), 'SCAN_FINDINGS_HAVE_NO_VERDICT'),
                 (dict(members=members(**{'go1-26__linux/amd64': 'ERROR'})), 'SCAN_NOT_COMPLETE'),
                 (dict(members=members(**{'go1-26__linux/amd64': None})), 'SCAN_NOT_COMPLETE'),
                 (dict(members={name: entry for name, entry in SUMMARY['members'].items() if name != 'go1-26-dev'}),
                  'SCAN_NOT_COMPLETE'),
                 (dict(complete=False), 'SCAN_NOT_COMPLETE'), (dict(errors=['trivy did not run']), 'SCAN_NOT_COMPLETE')]
        for change, gap in cases:
            with self.subTest(gap=gap, change=sorted(change)):
                report = translate(summary(**change))
                self.assertEqual(field(report, 'go1-26', 'scan').get('gap'), gap)
                self.assertNotIn('go1-26', [unit['unit'] for unit in report['observations']['units']])
                self.assertNotIn('FAILED', json.dumps(report['observations']))
        other = translate(summary(members=members(**{'go1-26-dev__linux/arm64': 'FINDINGS'})))
        self.assertEqual(field(other, 'python3-14', 'scan')['state'], 'TRANSLATED')

    def test_a_capture_of_another_unit_of_another_environment_or_given_twice_is_refused(self):
        cases = [
            ('another environment', [read(environment='HOM')], 'CAPTURE_OF_ANOTHER_ENVIRONMENT'),
            ('a unit the catalog does not have', [read(units=['python3-12'])], 'CAPTURE_OF_ANOTHER_UNIT'),
            ('the members of another unit', [read(members=[{'member': 'go1-26'}, {'member': 'go1-26-dev'}])],
             'CAPTURE_OF_ANOTHER_UNIT'),
            ('a member more than the unit has', [read(members=READ['members'] + [{'member': 'go1-26'}])],
             'CAPTURE_OF_ANOTHER_UNIT'),
            ('an image the catalog does not have', [summary(members={**SUMMARY['members'], 'ruby3-4': {'platforms': {}}})],
             'CAPTURE_OF_ANOTHER_UNIT'),
            ('a record of another unit', [capture('r.json', 'FACTORY_RELEASE_RECORD', {
                'schema_version': 1, 'record': 'release', 'unit': 'ruby3-4', 'ref': {}})], 'CAPTURE_OF_ANOTHER_UNIT'),
            ('the same fact from two reads', [read(), capture('second-read.json', 'INDEPENDENT_READ', READ, READ_RUN)],
             'FACT_GIVEN_TWICE'),
            ('the same unit twice in a previous state', [capture('p.json', 'PREVIOUS_STATE', {'schema_version': 1, 'units': [
                {'unit': 'go1-26', 'last_successful': None, 'cycles': []}] * 2})], 'FACT_GIVEN_TWICE'),
            ('two support documents', [capture('a.json', 'CATALOG_SUPPORT_DOCUMENT', {'units': []}),
                                       capture('b.json', 'CATALOG_SUPPORT_DOCUMENT', {'units': [], 'x': 1})], 'FACT_GIVEN_TWICE'),
            ('a run the report contradicts', [read(provenance=dict(READ_RUN, attempt='2'))], 'PROVENANCE_DIVERGES'),
            ('a commit the report contradicts', [read(provenance=dict(READ_RUN, sha=SOURCE))], 'PROVENANCE_DIVERGES'),
            ('a run the summary contradicts', [summary(provenance=dict(SUMMARY_RUN, run=43737597702))], 'PROVENANCE_DIVERGES'),
            ('a commit the summary contradicts', [summary(provenance=dict(SUMMARY_RUN, sha=SOURCE))], 'PROVENANCE_DIVERGES'),
        ]
        for label, captures, code in cases:
            with self.subTest(label):
                self.refused(translate(*captures), code)
        # Two captures that are a gap for the same field are both kept; a gap and a fact keep the fact.
        both = translate(read(provenance=None), capture('second-read.json', 'INDEPENDENT_READ', READ, READ_RUN))
        self.assertEqual(field(both, 'python3-13', 'release')['capture'], 'second-read.json')

    def test_a_support_document_and_a_previous_state_are_passed_as_they_are(self):
        support = {'schema_version': 1, 'units': [{'unit': 'go1-26', 'channels': {}}]}
        state = {'schema_version': 1, 'units': [{'unit': 'go1-26', 'last_successful': None, 'cycles': []}]}
        report = translate(capture('support.json', 'CATALOG_SUPPORT_DOCUMENT', support),
                           capture('previous.json', 'PREVIOUS_STATE', state))
        self.assertEqual((report['support'], report['previous_state']), (support, state))
        self.assertEqual((field(report, 'go1-26', 'previous_state')['state'], field(report, 'go1-25', 'previous_state').get('gap')),
                         ('TRANSLATED', 'NO_PREVIOUS_STATE'))

    def test_what_the_manifest_may_not_say_is_refused(self):
        entry, data = read()
        base = {'schema_version': 1, 'environment': 'DEV', 'source_sha': SOURCE, 'units': CATALOG, 'captures': [entry]}
        cases = [(['schema_version'], 2, 'SCHEMA_VERSION'), (['schema_version'], True, 'SCHEMA_VERSION'),
                 (['environment'], 'HOM', 'ENVIRONMENT'), (['source_sha'], 'develop', 'SOURCE_SHA'),
                 (['units'], {}, 'NOT_A_LIST'), (['captures'], None, 'NOT_A_LIST'), (['window'], 'x', 'FIELD_UNKNOWN'),
                 (['units', 0, 'unit'], 'Go', 'UNIT'), (['units', 0, 'members'], [], 'UNIT'),
                 (['units', 1], dict(CATALOG[0]), 'CATALOG_REPEATS'), (['units', 0, 'channel'], 'x', 'FIELD_UNKNOWN'),
                 (['captures', 0, 'name'], '../read.json', 'CAPTURE_NAME'), (['captures', 0, 'name'], '', 'CAPTURE_NAME'),
                 (['captures', 0, 'sha256'], 'sha256:' + 'a' * 64, 'CAPTURE_HASH'), (['captures', 0, 'bytes'], -1, 'CAPTURE_HASH'),
                 (['captures', 0, 'bytes'], '10', 'CAPTURE_HASH'), (['captures', 0, 'origin'], {}, 'FIELD_UNKNOWN'),
                 (['captures', 0, 'provenance'], {'sha': READER, 'run': '0', 'attempt': '1'}, 'PROVENANCE'),
                 (['captures', 0, 'provenance'], {'sha': READER, 'run': True, 'attempt': '1'}, 'PROVENANCE'),
                 (['captures', 0, 'provenance'], {'sha': 'develop', 'run': '1', 'attempt': '1'}, 'PROVENANCE'),
                 (['captures', 0, 'provenance'], {'sha': READER, 'run': '1'}, 'FIELD_MISSING'),
                 (['captures', 0, 'provenance'], 'run 43765438436', 'NOT_AN_OBJECT'),
                 (['captures', 1], dict(entry), 'CAPTURE_REPEATED')]
        for path, value, code in cases:
            with self.subTest(path=path, code=code):
                changed = copy.deepcopy(base)
                place = changed
                for key in path[:-1]:
                    place = place[key]
                if isinstance(place, list) and path[-1] == len(place):
                    place.append(value)
                else:
                    place[path[-1]] = value
                self.refused(epi.translate(changed, {entry['name']: data}), code)
        for name in epi.MANIFEST_FIELDS:
            self.refused(epi.translate({key: value for key, value in base.items() if key != name}, {}), 'FIELD_MISSING')
        self.refused(epi.translate(base, {}), 'CAPTURE_NOT_GIVEN')
        self.refused(epi.translate(base, {entry['name']: data.decode()}), 'CAPTURE_NOT_GIVEN')
        self.refused(epi.translate(base, {entry['name']: data, 'stray.json': b'{}'}), 'CAPTURE_NOT_IN_THE_MANIFEST')
        self.refused(epi.translate(None, {}), 'NOT_AN_OBJECT')


class PurityTests(Case):
    def test_the_same_captures_give_the_same_bytes_in_any_order(self):
        captures = [read(), summary(), capture('previous.json', 'PREVIOUS_STATE', {'schema_version': 1, 'units': [
            {'unit': 'go1-26', 'last_successful': None, 'cycles': []}]})]
        first = epi.canonical(translate(*captures))
        chance = random.Random(179)
        for _ in range(20):
            chance.shuffle(captures)
            entries = [dict(sorted(entry.items(), key=lambda item: chance.random())) for entry, _ in captures]
            document = {'captures': entries, 'units': copy.deepcopy(CATALOG), 'source_sha': SOURCE, 'environment': 'DEV',
                        'schema_version': 1}
            again = epi.translate(document, {entry['name']: data for entry, data in captures})
            self.assertEqual(epi.canonical(again), first)
        # Another collection is another capture: its bytes differ and so does what is written from it.
        later = translate(*[item for item in captures if item[0]['kind'] != 'INDEPENDENT_READ'],
                          read(started_at='2026-11-16T03:00:00+00:00'))
        self.assertNotEqual(epi.canonical(later), first)

    def test_the_inputs_are_not_changed(self):
        entry, data = read()
        document = {'schema_version': 1, 'environment': 'DEV', 'source_sha': SOURCE, 'units': copy.deepcopy(CATALOG),
                    'captures': [entry]}
        before = copy.deepcopy(document)
        epi.translate(document, {entry['name']: data})
        self.assertEqual(document, before)

    def test_the_module_imports_nothing_that_reaches_outside_and_reads_no_clock(self):
        tree = ast.parse((ROOT / 'pipeline/scripts/execution_plan_inputs.py').read_text(encoding='utf-8'))
        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(alias.name.split('.')[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom):
                imported.add(node.module.split('.')[0])
        self.assertEqual(imported, {'argparse', 'hashlib', 'json', 're', 'sys'})
        opened = [[ast.literal_eval(argument) for argument in node.args[1:]] for node in ast.walk(tree)
                  if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == 'open']
        self.assertEqual(sorted(opened), [['rb'], ['rb'], ['x']])

    def test_the_command_line_reads_the_named_captures_and_writes_only_the_report(self):
        captures = [read(), summary()]
        with tempfile.TemporaryDirectory() as folder:
            folder = Path(folder)
            (folder / 'captures').mkdir()
            for entry, data in captures:
                (folder / 'captures' / entry['name']).write_bytes(data)
            (folder / 'captures' / 'not-named.json').write_bytes(b'{}')
            manifest = {'schema_version': 1, 'environment': 'DEV', 'source_sha': SOURCE, 'units': CATALOG,
                        'captures': [entry for entry, _ in captures]}
            (folder / 'manifest.json').write_text(json.dumps(manifest))
            out = io.StringIO()
            code = epi.main(['--manifest', str(folder / 'manifest.json'), '--captures', str(folder / 'captures')], stdout=out)
            self.assertEqual((code, out.getvalue()), (0, epi.canonical(translate(*captures))))
            target = folder / 'report.json'
            arguments = ['--manifest', str(folder / 'manifest.json'), '--captures', str(folder / 'captures'), '--out', str(target)]
            self.assertEqual((epi.main(arguments), target.read_text()), (0, epi.canonical(translate(*captures))))
            self.assertEqual(epi.main(arguments, stderr=io.StringIO()), 2)
            (folder / 'captures' / 'batch-summary.json').unlink()
            out = io.StringIO()
            code = epi.main(['--manifest', str(folder / 'manifest.json'), '--captures', str(folder / 'captures')], stdout=out)
            self.assertEqual((code, json.loads(out.getvalue())['refusal']),
                             (3, {'code': 'CAPTURE_NOT_GIVEN', 'where': 'capture batch-summary.json'}))
            out = io.StringIO()
            code = epi.main(['--manifest', str(folder / 'absent.json'), '--captures', str(folder)], stdout=out)
            self.assertEqual((code, json.loads(out.getvalue())['refusal']['code']), (3, 'MANIFEST_UNREADABLE'))
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(epi.main(['--manifest', 'x']), 2)
            self.assertEqual(sorted(path.name for path in folder.iterdir()), ['captures', 'manifest.json', 'report.json'])


if __name__ == '__main__':
    unittest.main()
