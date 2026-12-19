"""Existing real captures as the inputs of the plan resolver (#179).

The captures are written here, reduced to the fields the translation reads and sanitized, from
two real artifacts; the hash of each artifact is in the comment above its fixture. The real
plan resolver is then run on what the translation writes, over a catalog given by function.
Nothing is collected: no network, no service, no run.

The facts of a checkout are written by the facts producer itself, from the files of this tree, with
an origin that is a fixture: no run produced them. The observation of a cycle is written by hand
from the contract of the observer candidate the module names; it is not a capture of a real
observation, and that candidate has no approved successor yet.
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
cf = epi.producer

# The catalog of the tree: twelve units, each with its runtime image and its -dev image.
UNITS = ('dotnet10', 'go1-25', 'go1-26', 'go1-27', 'java21', 'java25', 'nodejs22', 'nodejs24', 'nodejs26', 'python3-13',
         'python3-14', 'python3-15')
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


# A fixture of a run of the facts workflow at SOURCE: none of this happened.
FACTS_RUN = {'sha': SOURCE, 'run': '900000001', 'attempt': '2'}
FACTS_ORIGIN = {'repository': 'fixture-owner/fixture-name', 'run_id': '900000001', 'run_attempt': '2', 'sha': SOURCE,
                'ref': 'refs/heads/develop', 'workflow_sha': SOURCE,
                'workflow_ref': 'fixture-owner/fixture-name/.github/workflows/cycle-facts.yml@refs/heads/develop'}
OBSERVER = '0b' * 20                                     # a fixture of the commit the observer ran at
OBSERVER_RUN = {'sha': OBSERVER, 'run': '900000002', 'attempt': '1'}
PILOT = 'python3-13'
STATE_DIGESTS = {member['member']: member['digest'] for member in READ['members']}


def facts_of(unit=PILOT, origin=FACTS_ORIGIN, without_policy=False, prefix=''):
    """The two documents the producer writes for one unit of this tree, as two captures with their run."""
    reader = cf._reader(ROOT)
    read = (lambda path: None if path == cf.POLICY else reader(path)) if without_policy else reader
    files, _ = cf.produce(unit, origin, CATALOG, read, cf._lister(ROOT))
    run = {'sha': origin['sha'], 'run': origin['run_id'], 'attempt': origin['run_attempt']}
    return (capture(f'{prefix}{unit}.cycle-facts.json', 'CYCLE_FACTS', files[cf.OUTPUT[0]], run),
            capture(f'{prefix}{unit}.cycle-facts-origin.json', 'CYCLE_FACTS_ORIGIN', files[cf.OUTPUT[1]], run))


def platform_digest(member, arch):
    """A fixture of the digest of the manifest of one platform of the image of a member."""
    return 'sha256:' + hashlib.sha256(f'{member} {arch}'.encode()).hexdigest()


def observed(provenance=OBSERVER_RUN, unit=PILOT, states=None, stable=None, job=None, scan=None, build=None, images=None,
             **changes):
    """The report of the observer for one cycle of one unit, reduced to what the translation reads.

    scan gives other fields to the step of the scan, build to the run the observer read for it by its id, images
    to what it read of the published image of a member; a field given as KeyError is left out. The run and the
    attempt are numbers, as the observer writes them."""
    members = [unit, unit + '-dev']
    digests = {member: STATE_DIGESTS.get(member, 'sha256:' + 'ab' * 32) for member in members}
    published = {member: {'read': 'FOUND', 'repository': f'image-base-{member}', 'digest': digests[member],
                          'digest_origin': 'RELEASE_RECORD',
                          'platforms': {f'linux/{arch}': platform_digest(member, arch) for arch in ('amd64', 'arm64')},
                          'manifests': {'linux/amd64': 'FOUND', 'linux/arm64': 'FOUND'},
                          **({} if (images or {}).get(member, {}) is KeyError else (images or {}).get(member, {}))}
                 for member in members}
    run = {'run': 43631324998, 'attempt': 1, 'linked_by': ['RUN_ID'], 'head_sha': SOURCE, 'head_branch': 'develop',
           'event': 'workflow_dispatch', 'status': 'completed', 'conclusion': 'success', **(build or {})}
    step = {'granularity': 'JOB_BUILD_AND_SCAN', 'runs_read': 'FOUND',
            'runs': [{key: value for key, value in run.items() if value is not KeyError}],
            'latest_attempt': {'read': 'FOUND', 'attempt': 1},
            'job': {'read': 'FOUND', 'name': 'Build and scan the unit', 'status': 'completed', 'conclusion': 'success',
                    **(job or {})},
            'evidence_artifacts': {'read': 'FOUND', 'artifacts': [{'name': 'scan-evidence-1'},
                                                                  {'name': 'sbom-and-build-inputs-1'}]},
            **(scan or {})}
    body = {
        'record': 'cycle-observation', 'schema_version': 1, 'environment': 'DEV', 'complete': True, 'consistent': True,
        'cycle': {'release': 'r43631324998-a1', 'build_run': 43631324998, 'build_attempt': 1, 'units': [unit]},
        'observer': {'run': 'r900000002-a1', 'sha': OBSERVER}, 'identity': {'binding': 'PIPELINE_ROLE'},
        'started_at': '2026-11-17T01:00:00+00:00', 'completed_at': '2026-11-17T01:00:09+00:00',
        'units': [{'unit': unit, 'members': members, 'steps': {
            'scan': {key: value for key, value in step.items() if value is not KeyError},
            'publish': {'images': {member: {key: value for key, value in image.items() if value is not KeyError}
                                   for member, image in published.items() if (images or {}).get(member) is not KeyError}},
            'promote': {
                'states': {member: {'read': 'FOUND', 'digest': digests[member], 'hold': False, 'current': 'r43631324998-a1',
                                    'current_is_release': True, 'watermark': 'r43631324998-a1', **(states or {}).get(member, {})}
                           for member in members},
                'stable': {member: {'read': 'FOUND', 'digest': digests[member], 'is_release_digest': True,
                                    **(stable or {}).get(member, {})} for member in members}}}}],
        **changes}
    return capture('cycle-observation.json', 'CYCLE_OBSERVATION', body, provenance)


BUILD_RUN = {'sha': SOURCE, 'run': '43631324998', 'attempt': '1'}     # the run release r43631324998-a1 was built in


def evidence(member=PILOT, arch='amd64', provenance=BUILD_RUN, name=None, **changes):
    """One file of the scan evidence of the build of one unit, in the fields scan_counts.py writes; written by hand."""
    body = {'platform': f'linux/{arch}', 'layout': f'{member}.oci',
            'index_digest': STATE_DIGESTS.get(member, 'sha256:' + 'ab' * 32),
            'manifest_digest': platform_digest(member, arch), 'exit_code': 0,
            'scanned_architecture': arch, 'counts': dict.fromkeys(epi.SEVERITIES, 0), **changes}
    body = {key: value for key, value in body.items() if value is not KeyError}
    return capture(name or f'{member}.evidence-{arch}.json', 'SCAN_EVIDENCE', body, provenance)


def scanned(unit=PILOT, change=None, **every):
    """The four files of a unit: both members, both architectures. change gives other fields to (member, arch)."""
    change = change or {}
    return [evidence(member, arch, **{**every, **change.get((member, arch), {})})
            for member in (unit, unit + '-dev') for arch in ('amd64', 'arm64')]


def first_cycle(*units):
    return capture('previous-state.json', 'PREVIOUS_STATE', {'schema_version': 1, 'units': [
        {'unit': unit, 'last_successful': None, 'cycles': []} for unit in units]})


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


def dev_policy():
    # These tests run on the whole catalog. A unit with a declared withdrawal (go1-25, F1 of #31) has no entry in the real
    # policy, so it is put back here, where its entry would be, to keep what they say about the planner.
    document = json.loads((ROOT / 'policies/promotion/DEV.json').read_text())
    document['units'].insert(1, {'unit': 'go1-25', 'members': ['go1-25', 'go1-25-dev']})
    return document


def planned(report):
    """The real plan resolver on the inputs the translation wrote, with the policy of the tree."""
    policy = dev_policy()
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
        self.assertEqual(self.report['summary'], {'fields_translated': 3, 'gaps': 12 * 8 - 3,
                                                  'units_with_every_required_field': []})
        release = field(self.report, 'python3-13', 'release')
        self.assertEqual((release['state'], release['capture'], release['release_id'], release['release_source_sha'],
                          release['read_started_at']), ('TRANSLATED', 'independent-read.json', 'r43631324998-a1', SOURCE,
                                                        '2026-11-15T21:45:58.223719+00:00'))

    def test_every_field_that_is_a_gap_says_what_the_plan_requires_the_real_source_and_what_remains(self):
        expected = {
            'python3-13': {'source': 'NO_CAPTURE', 'components': 'NO_CAPTURE', 'reevaluation': 'NO_CAPTURE',
                           'scan': 'NO_CAPTURE', 'block': 'NO_CAPTURE', 'previous_state': 'NO_PREVIOUS_STATE',
                           'wolfi': 'NO_CAPTURE'},
            'go1-26': {'source': 'NO_CAPTURE', 'components': 'NO_CAPTURE', 'reevaluation': 'NO_CAPTURE',
                       'release': 'NO_CAPTURE', 'block': 'NO_CAPTURE', 'previous_state': 'NO_PREVIOUS_STATE',
                       'wolfi': 'NO_CAPTURE'},
            'dotnet10': dict(epi.NO_CAPTURE)}
        self.assertEqual(sorted(set(epi.NO_CAPTURE.values())), ['NO_CAPTURE', 'NO_PREVIOUS_STATE'])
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
                    policy=dev_policy(),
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
                          {'fields_translated': 0, 'gaps': 96, 'units_with_every_required_field': []}))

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
        last = {'basis': dict.fromkeys(ep.BASIS, 'c' * 64),
                'origin': {'sha': SOURCE, 'run': '5', 'attempt': '1', 'evidence_sha256': 'e' * 64}}
        state = {'schema_version': 1, 'units': [{'unit': 'go1-26', 'last_successful': last, 'cycles': []},
                                                {'unit': PILOT, 'last_successful': None, 'cycles': []}]}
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


class FactsOfACheckoutTests(Case):
    """CYCLE_FACTS with CYCLE_FACTS_ORIGIN: what the producer wrote, validated by the producer, with its run."""

    def setUp(self):
        self.facts, self.origin = facts_of()
        self.report = translate(self.facts, self.origin)

    def test_the_three_material_facts_of_the_unit_come_with_the_run_the_origin_names(self):
        document = json.loads(self.facts[1])['units'][0]
        expected = {'sha': SOURCE, 'run': '900000001', 'attempt': '2', 'evidence_sha256': self.facts[0]['sha256']}
        self.assertEqual(self.report['observations'], {'schema_version': 1, 'units': [{'unit': PILOT, 'facts': {
            name: {'value': document[name]['sha256'], 'origin': expected} for name in ('source', 'components', 'reevaluation')}}]})
        self.assertEqual(json.loads(self.origin[1])['facts_sha256'], self.facts[0]['sha256'])
        entry = field(self.report, PILOT, 'source')
        self.assertEqual((entry['state'], entry['capture'], entry['origin_capture'], entry['facts_commit'],
                          entry['workflow_sha'], entry['repository']),
                         ('TRANSLATED', 'python3-13.cycle-facts.json', 'python3-13.cycle-facts-origin.json', SOURCE, SOURCE,
                          'fixture-owner/fixture-name'))
        self.assertEqual(len({document[name]['sha256'] for name in ('source', 'components', 'reevaluation')}), 3)
        # The other eight units have no facts: theirs stay gaps, and nothing of this unit is lent to them.
        self.assertEqual({field(self.report, unit, 'source').get('gap') for unit in UNITS if unit != PILOT}, {'NO_CAPTURE'})

    def test_the_resolver_takes_the_facts_as_they_are_written(self):
        unit = next(entry for entry in planned(translate(self.facts, self.origin, first_cycle(PILOT)))['units']
                    if entry['unit'] == PILOT)
        self.assertEqual((unit['reason'], unit['missing'], sorted(unit['basis'])),
                         ('INSUFFICIENT_INFORMATION', ['block', 'release', 'scan'], sorted(ep.BASIS)))

    def test_facts_of_another_commit_than_the_one_of_the_manifest_are_a_gap(self):
        other = '9c' * 20
        report = translate(*facts_of(origin={**FACTS_ORIGIN, 'sha': other, 'workflow_sha': other}))
        for name in ('source', 'components', 'reevaluation'):
            entry = field(report, PILOT, name)
            self.assertEqual((entry['state'], entry['gap'], entry['captures'][0]['facts_commit']),
                             ('GAP', 'FACTS_OF_ANOTHER_COMMIT', other))
        self.assertEqual(report['observations']['units'], [])

    def test_a_reevaluation_that_was_not_read_is_a_gap_and_the_other_two_facts_stay(self):
        report = translate(*facts_of(without_policy=True))
        self.assertEqual([field(report, PILOT, name)['state'] for name in ('source', 'components', 'reevaluation')],
                         ['TRANSLATED', 'TRANSLATED', 'GAP'])
        entry = field(report, PILOT, 'reevaluation')
        self.assertEqual((entry['gap'], entry['captures'][0]['reason'], entry['remains']),
                         ('REEVALUATION_NOT_READ', 'POLICY_ABSENT', epi.REMAINS['REEVALUATION_NOT_READ']))
        self.assertNotIn('reevaluation', report['observations']['units'][0]['facts'])
        unit = next(entry for entry in planned(report)['units'] if entry['unit'] == PILOT)
        self.assertEqual((unit['reason'], 'reevaluation' in unit['missing'], unit['basis']),
                         ('INSUFFICIENT_INFORMATION', True, None))

    def test_a_refusal_written_in_the_place_of_the_facts_is_a_gap_of_the_three(self):
        files = cf.output_of(cf.refused_facts(SOURCE, PILOT, cf.Refused('MATERIAL_ABSENT', 'pipeline/frameworks/x.yaml')),
                             FACTS_ORIGIN, PILOT)
        report = translate(capture('f.json', 'CYCLE_FACTS', files[cf.OUTPUT[0]], FACTS_RUN),
                           capture('o.json', 'CYCLE_FACTS_ORIGIN', files[cf.OUTPUT[1]], FACTS_RUN))
        self.assertEqual({(field(report, PILOT, name)['gap'], field(report, PILOT, name)['captures'][0]['refusal'])
                          for name in ('source', 'components', 'reevaluation')}, {('FACTS_REFUSED', 'MATERIAL_ABSENT')})
        self.assertEqual(report['observations']['units'], [])

    def test_facts_with_no_run_or_with_no_origin_document_are_gaps_with_no_run_written(self):
        for label, captures, gap in (
                ('no run declared for the facts', [(dict(self.facts[0], provenance=None), self.facts[1]), self.origin],
                 'NO_RUN_PROVENANCE'),
                ('no run declared for the origin', [self.facts, (dict(self.origin[0], provenance=None), self.origin[1])],
                 'NO_RUN_PROVENANCE'),
                ('no origin document', [self.facts], 'FACTS_WITHOUT_THEIR_ORIGIN')):
            with self.subTest(label):
                report = translate(*captures)
                self.assertEqual({field(report, PILOT, name).get('gap') for name in ('source', 'components', 'reevaluation')},
                                 {gap})
                self.assertEqual((report['accepted'], report['observations']['units']), (True, []))
        refusal = cf.output_of(cf.refused_facts(SOURCE, 'go1-26', cf.Refused('UNIT', 'unit')), FACTS_ORIGIN, 'go1-26')
        alone = translate(capture('f.json', 'CYCLE_FACTS', refusal[cf.OUTPUT[0]], FACTS_RUN))
        self.assertEqual(field(alone, 'go1-26', 'source').get('gap'), 'FACTS_WITHOUT_THEIR_ORIGIN')

    def test_what_the_producer_does_not_validate_or_the_manifest_contradicts_is_refused(self):
        facts, origin = self.facts, self.origin
        document, declared = json.loads(facts[1]), json.loads(origin[1])

        def again(body, kind, name, run=FACTS_RUN):
            return capture(name, kind, cf.canonical(body).encode(), run)

        def paired(changed):
            """The facts changed and sealed again with an origin that names the new bytes."""
            new = again(changed, 'CYCLE_FACTS', 'f.json')
            return [new, again({**declared, 'facts_sha256': new[0]['sha256']}, 'CYCLE_FACTS_ORIGIN', 'o.json')]

        edited = copy.deepcopy(document)
        edited['units'][0]['source']['sha256'] = 'a' * 64
        longer = copy.deepcopy(document)
        longer['units'][0]['members'].append('python3-13-extra')
        cases = [
            ('a fact edited and sealed again', paired(edited), 'FACTS_NOT_COHERENT',
             'capture f.json: OUTPUT_FACT_DIVERGES'),
            ('an origin of another unit', [facts, again({**declared, 'unit': 'go1-26'}, 'CYCLE_FACTS_ORIGIN', 'o.json')],
             'FACTS_NOT_COHERENT', 'capture python3-13.cycle-facts.json: OUTPUT_ORIGIN_DIVERGES'),
            ('an origin of another commit', [facts, again({**declared, 'sha': '9c' * 20}, 'CYCLE_FACTS_ORIGIN', 'o.json')],
             'FACTS_NOT_COHERENT', 'capture python3-13.cycle-facts.json: OUTPUT_ORIGIN_DIVERGES'),
            ('facts that are not canonical', [capture('f.json', 'CYCLE_FACTS', facts[1] + b' ', FACTS_RUN), origin],
             'ORIGIN_WITHOUT_ITS_FACTS', 'capture python3-13.cycle-facts-origin.json'),
            ('an origin with a field more', [facts, again({**declared, 'actor': 'someone'}, 'CYCLE_FACTS_ORIGIN', 'o.json')],
             'FACTS_NOT_COHERENT', 'capture python3-13.cycle-facts.json: OUTPUT_FORM'),
            ('an origin that names no facts', [facts, again({**declared, 'facts_sha256': None}, 'CYCLE_FACTS_ORIGIN', 'o.json')],
             'CAPTURE_FORM', 'capture o.json'),
            ('an origin whose facts were not given', [origin], 'ORIGIN_WITHOUT_ITS_FACTS',
             'capture python3-13.cycle-facts-origin.json'),
            ('two origins for the same facts', [facts, origin, capture('second.json', 'CYCLE_FACTS_ORIGIN', origin[1], FACTS_RUN)],
             'FACT_GIVEN_TWICE', 'capture second.json'),
            ('the same facts twice', [facts, origin, capture('second.json', 'CYCLE_FACTS', facts[1], FACTS_RUN)],
             'FACT_GIVEN_TWICE', None),
            ('a run the origin contradicts', [(dict(facts[0], provenance=dict(FACTS_RUN, run='900000009')), facts[1]), origin],
             'PROVENANCE_DIVERGES', 'capture python3-13.cycle-facts.json'),
            ('an attempt the origin contradicts',
             [facts, (dict(origin[0], provenance=dict(FACTS_RUN, attempt='1')), origin[1])],
             'PROVENANCE_DIVERGES', 'capture python3-13.cycle-facts-origin.json'),
            ('a commit the origin contradicts', [(dict(facts[0], provenance=dict(FACTS_RUN, sha=READER)), facts[1]), origin],
             'PROVENANCE_DIVERGES', 'capture python3-13.cycle-facts.json'),
            ('members the catalog does not have for the unit', paired(longer), 'FACTS_NOT_COHERENT', None),
            ('another version', [again({**document, 'schema_version': 2}, 'CYCLE_FACTS', 'f.json'), origin],
             'CAPTURE_VERSION', 'capture f.json'),
            ('a document that is not of facts, with no origin', [again({'schema_version': 1, 'units': []}, 'CYCLE_FACTS', 'f.json')],
             'CAPTURE_FORM', 'capture f.json'),
        ]
        for label, captures, code, where in cases:
            with self.subTest(label):
                self.refused(translate(*captures), code, where)
        # A unit the catalog of the manifest does not have, or has with other members.
        fewer = [entry for entry in CATALOG if entry['unit'] != PILOT]
        self.refused(translate(facts, origin, units=fewer), 'CAPTURE_OF_ANOTHER_UNIT', 'capture python3-13.cycle-facts.json')
        other = [dict(entry, members=[PILOT]) if entry['unit'] == PILOT else entry for entry in CATALOG]
        self.refused(translate(facts, origin, units=other), 'CAPTURE_OF_ANOTHER_UNIT')
        self.refused(translate(facts, units=fewer), 'CAPTURE_OF_ANOTHER_UNIT')

    def test_the_facts_of_two_units_are_two_pairs_and_each_keeps_its_own(self):
        both = translate(*facts_of(), *facts_of('go1-26'))
        found = {unit['unit']: unit['facts'] for unit in both['observations']['units']}
        self.assertEqual(sorted(found), ['go1-26', PILOT])
        self.assertNotEqual(found['go1-26']['source']['value'], found[PILOT]['source']['value'])
        self.assertNotEqual(found['go1-26']['source']['origin']['evidence_sha256'],
                            found[PILOT]['source']['origin']['evidence_sha256'])
        # The facts of a commit are the same bytes in any run: two runs are two origins of one document of facts,
        # and one is not chosen over the other.
        first, second = facts_of(), facts_of(origin={**FACTS_ORIGIN, 'run_id': '900000003'}, prefix='again-')
        self.assertEqual((first[0][1], first[0][0]['sha256']), (second[0][1], second[0][0]['sha256']))
        self.assertNotEqual(first[1][1], second[1][1])
        self.refused(translate(*first, *second), 'FACT_GIVEN_TWICE', 'capture python3-13.cycle-facts-origin.json')


class ObservationTests(Case):
    """CYCLE_OBSERVATION: release and block of each unit observed; never the scan. The report of the integrated observer."""

    def run_of(self):
        return {'sha': OBSERVER, 'run': '900000002', 'attempt': '1'}

    def test_a_complete_observation_gives_release_and_block_with_the_run_of_the_observer(self):
        entry, data = observed()
        report = translate((entry, data))
        expected = {**self.run_of(), 'evidence_sha256': entry['sha256']}
        self.assertEqual(report['observations'], {'schema_version': 1, 'units': [{'unit': PILOT, 'facts': {
            'release': {'value': 'CURRENT', 'origin': expected}, 'block': {'value': 'CLEAR', 'origin': expected}}}]})
        release = field(report, PILOT, 'release')
        self.assertEqual((release['observed_release'], release['read_started_at'], release['read_completed_at'],
                          release['identity_binding']),
                         ('r43631324998-a1', '2026-11-17T01:00:00+00:00', '2026-11-17T01:00:09+00:00', 'PIPELINE_ROLE'))
        # The build the report names goes with the release it shows current, apart from the run of the observer.
        self.assertEqual((release['observed_build'], 'observed_build' in field(report, PILOT, 'block')), (BUILD_RUN, False))
        self.assertNotEqual(release['observed_build']['sha'], release['origin']['sha'])
        self.assertEqual(epi.OBSERVER_CONTRACT, '08cf7e6b2dc35a2ff107d945595627f27f638e48')

    def test_the_job_of_a_run_is_never_the_scan_whatever_its_conclusion(self):
        for job in ({}, {'conclusion': 'failure'}, {'conclusion': None, 'status': 'in_progress'}, {'read': 'ABSENT_CONFIRMED'},
                    {'read': 'INDETERMINATE'}):
            with self.subTest(job=job):
                report = translate(observed(job=job))
                scan = field(report, PILOT, 'scan')
                self.assertEqual((scan['state'], scan['gap'], scan['remains']),
                                 ('GAP', 'SCAN_JOB_IS_NOT_A_VERDICT', epi.REMAINS['SCAN_JOB_IS_NOT_A_VERDICT']))
                self.assertEqual(scan['captures'][0]['evidence_artifacts'], ['sbom-and-build-inputs-1', 'scan-evidence-1'])
                self.assertNotIn('scan', report['observations']['units'][0]['facts'])
                text = json.dumps(report['observations'])
                self.assertFalse([word for word in ('PASSED', 'FAILED') if word in text])
        green = field(translate(observed()), PILOT, 'scan')['captures'][0]
        self.assertEqual((green['job_read'], green['job_conclusion']), ('FOUND', 'success'))

    def test_the_release_is_current_absent_or_a_gap_and_nothing_is_presumed(self):
        dev = PILOT + '-dev'
        absent = {member: {'read': 'ABSENT_CONFIRMED'} for member in (PILOT, dev)}
        cases = [
            ({}, {}, 'CURRENT'), (absent, absent, 'ABSENT'),
            ({dev: {'current_is_release': False}}, {}, None), ({}, {dev: {'is_release_digest': False}}, None),
            ({PILOT: {'current_is_release': 'true'}}, {}, None), ({}, {PILOT: {'read': 'ABSENT_CONFIRMED'}}, None),
            (absent, {}, None), ({PILOT: {'read': 'ABSENT_CONFIRMED'}}, absent, None),
            ({PILOT: {'read': 'INDETERMINATE'}}, {}, None), ({}, {dev: {'read': 'ACCESS_DENIED'}}, None)]
        for states, stable, value in cases:
            with self.subTest(states=states, stable=stable):
                clean = {member: {'read': 'ABSENT_CONFIRMED', 'hold': None} for member in states} if states is absent else states
                report = translate(observed(states=clean, stable=stable))
                entry = field(report, PILOT, 'release')
                self.assertEqual((entry.get('value'), entry.get('gap')),
                                 (value, None if value else 'RELEASE_NOT_SHOWN_CURRENT'))

    def test_the_block_is_the_hold_of_the_state_of_each_member_and_an_unread_state_is_not_clear(self):
        dev = PILOT + '-dev'
        cases = [({}, 'CLEAR'), ({dev: {'hold': True}}, 'BLOCKED'), ({PILOT: {'hold': True}, dev: {'hold': True}}, 'BLOCKED'),
                 ({PILOT: {'read': 'ABSENT_CONFIRMED', 'hold': None}}, 'CLEAR'),
                 ({PILOT: {'hold': True}, dev: {'read': 'INDETERMINATE'}}, 'BLOCKED'),
                 ({dev: {'read': 'INDETERMINATE'}}, None), ({dev: {'read': 'ACCESS_DENIED', 'hold': False}}, None),
                 ({dev: {'hold': None}}, None), ({dev: {'hold': 'false'}}, None), ({dev: {'hold': 0}}, None)]
        for states, value in cases:
            with self.subTest(states=states):
                entry = field(translate(observed(states=states)), PILOT, 'block')
                self.assertEqual((entry.get('value'), entry.get('gap')), (value, None if value else 'STATE_READ_NOT_CONCLUDED'))

    def test_an_observation_that_is_not_complete_or_has_no_run_gives_nothing(self):
        for label, given, gap in (('not complete', observed(complete=False), 'OBSERVATION_NOT_COMPLETE'),
                                  ('complete said as text', observed(complete='true'), 'OBSERVATION_NOT_COMPLETE'),
                                  ('not consistent', observed(consistent=False), 'OBSERVATION_NOT_COMPLETE'),
                                  ('no run', observed(provenance=None), 'NO_RUN_PROVENANCE'),
                                  ('no run, and the observer says none',
                                   observed(provenance=None, observer={'run': None, 'sha': None}), 'NO_RUN_PROVENANCE')):
            with self.subTest(label):
                report = translate(given)
                self.assertEqual({field(report, PILOT, name).get('gap') for name in ('release', 'block', 'scan')}, {gap})
                self.assertEqual(report['observations']['units'], [])
        # A hold in an observation that is not complete is still not read as a block, nor as clear.
        held = translate(observed(complete=False, states={PILOT: {'hold': True}}))
        self.assertEqual(field(held, PILOT, 'block').get('gap'), 'OBSERVATION_NOT_COMPLETE')

    def test_an_observation_of_another_place_or_outside_the_contract_is_refused(self):
        body = json.loads(observed()[1])

        def changed(path, value):
            other = copy.deepcopy(body)
            place = other
            for key in path[:-1]:
                place = place[key]
            if value is KeyError:
                del place[path[-1]]
            else:
                place[path[-1]] = value
            return capture('cycle-observation.json', 'CYCLE_OBSERVATION', other, OBSERVER_RUN)
        unit = ['units', 0]
        cases = [(['environment'], 'HOM', 'CAPTURE_OF_ANOTHER_ENVIRONMENT'), (['record'], 'cycle-report', 'CAPTURE_FORM'),
                 (['schema_version'], 2, 'CAPTURE_VERSION'), (['cycle'], None, 'CAPTURE_FORM'),
                 (['observer'], 'r1-a1', 'CAPTURE_FORM'), (['units'], [], 'CAPTURE_FORM'), (['units'], {}, 'CAPTURE_FORM'),
                 (unit + ['unit'], 'ruby3-4', 'CAPTURE_OF_ANOTHER_UNIT'),
                 (unit + ['members'], [PILOT], 'CAPTURE_OF_ANOTHER_UNIT'),
                 (unit + ['members'], [PILOT + '-dev', PILOT], 'CAPTURE_OF_ANOTHER_UNIT'),
                 (['units', 1], body['units'][0], 'CAPTURE_OF_ANOTHER_UNIT'),
                 (unit + ['steps'], [], 'CAPTURE_FORM'), (unit + ['steps', 'promote'], KeyError, 'CAPTURE_FORM'),
                 (unit + ['steps', 'promote', 'states'], KeyError, 'CAPTURE_FORM'),
                 (unit + ['steps', 'promote', 'stable', PILOT], KeyError, 'CAPTURE_FORM'),
                 (unit + ['steps', 'promote', 'states', 'go1-26'], {'read': 'FOUND', 'hold': False}, 'CAPTURE_FORM'),
                 (unit + ['steps', 'promote', 'states', PILOT], 'FOUND', 'CAPTURE_FORM'),
                 (unit + ['steps', 'scan'], KeyError, 'CAPTURE_FORM'), (unit + ['steps', 'scan', 'job'], None, 'CAPTURE_FORM'),
                 (['observer', 'run'], 'r900000002-a2', 'PROVENANCE_DIVERGES'), (['observer', 'sha'], SOURCE, 'PROVENANCE_DIVERGES'),
                 (['observer'], {'run': 'r900000002-a1', 'sha': OBSERVER, 'actor': 'x'}, 'PROVENANCE_DIVERGES')]
        for path, value, code in cases:
            with self.subTest(path=path, code=code):
                given = changed(path, value) if path != ['units', 1] else capture(
                    'cycle-observation.json', 'CYCLE_OBSERVATION', {**body, 'units': body['units'] * 2}, OBSERVER_RUN)
                self.refused(translate(given), code)
        self.refused(translate(observed(), capture('second.json', 'CYCLE_OBSERVATION', json.loads(observed()[1]), OBSERVER_RUN)),
                     'FACT_GIVEN_TWICE')
        # An independent read and an observation that both show the release: two reads of one fact are not chosen between.
        self.refused(translate(observed(), read()), 'FACT_GIVEN_TWICE', f'unit {PILOT} field release')


class ScanEvidenceTests(Case):
    """SCAN_EVIDENCE: the scan the build of one unit kept, tied to the image the release has now by its digest."""

    def gap(self, report, unit=PILOT):
        """The gap the evidence is, among the gaps of the scan: an observation is one too, for the job of its run."""
        scan = field(report, unit, 'scan')
        self.assertEqual(scan['state'], 'GAP')
        found = [item['gap'] for item in scan['captures'] if 'evidence' in item]
        self.assertEqual(len(found), 1, scan)
        self.assertEqual(scan['remains'], epi.REMAINS[scan['gap']])
        return found[0]

    def test_clean_evidence_of_the_image_the_release_has_is_the_scan_of_the_unit_with_its_run(self):
        files = scanned()
        report = translate(observed(), *files)
        listed = [{'member': member, 'platform': f'linux/{arch}', 'sha256': entry['sha256']}
                  for (member, arch), (entry, _) in zip(((m, a) for m in (PILOT, PILOT + '-dev') for a in ('amd64', 'arm64')), files)]
        whole = hashlib.sha256(epi.canonical(listed).encode()).hexdigest()
        self.assertEqual(report['observations']['units'][0]['facts']['scan'], {
            'value': 'PASSED', 'origin': {**BUILD_RUN, 'evidence_sha256': whole}})
        scan = field(report, PILOT, 'scan')
        self.assertEqual((scan['state'], [item['capture'] for item in scan['evidence']], scan['image_digests'],
                          scan['observed_build']),
                         ('TRANSLATED', ['python3-13.evidence-amd64.json', 'python3-13.evidence-arm64.json',
                                         'python3-13-dev.evidence-amd64.json', 'python3-13-dev.evidence-arm64.json'],
                          STATE_DIGESTS, BUILD_RUN))
        self.assertEqual(scan['platform_digests'], {member: {f'linux/{arch}': platform_digest(member, arch)
                                                             for arch in ('amd64', 'arm64')} for member in (PILOT, PILOT + '-dev')})
        self.assertNotIn(whole, [entry['sha256'] for entry, _ in files])
        # Another file is another evidence: the hash written changes with any of the four.
        other = translate(observed(), *scanned(change={(PILOT, 'arm64'): {'scanner': 'another byte in the file'}}))
        self.assertNotEqual(other['observations']['units'][0]['facts']['scan']['origin']['evidence_sha256'], whole)

    def test_without_the_image_of_the_release_or_with_another_image_the_scan_is_a_gap(self):
        dev = PILOT + '-dev'
        cases = [
            ('no observation', [], 'SCAN_NOT_LINKED_TO_THE_CURRENT_RELEASE'),
            ('an observation that does not show the release current', [observed(states={dev: {'current_is_release': False}})],
             'SCAN_NOT_LINKED_TO_THE_CURRENT_RELEASE'),
            ('an observation that is not complete', [observed(complete=False)], 'SCAN_NOT_LINKED_TO_THE_CURRENT_RELEASE'),
            ('an observation with no run', [observed(provenance=None)], 'SCAN_NOT_LINKED_TO_THE_CURRENT_RELEASE'),
            ('an independent read in the place of the observation', [read()], 'SCAN_NOT_LINKED_TO_THE_CURRENT_RELEASE'),
            ('stable at another digest than the evidence', [observed(stable={dev: {'digest': 'sha256:' + 'ef' * 32}})],
             'SCAN_OF_ANOTHER_IMAGE'),
            ('stable with no digest said', [observed(stable={PILOT: {'digest': None}})], 'SCAN_OF_ANOTHER_IMAGE')]
        for label, others, gap in cases:
            with self.subTest(label):
                report = translate(*others, *scanned())
                self.assertEqual(self.gap(report), gap)
                self.assertNotIn('scan', [name for unit in report['observations']['units'] for name in unit['facts']])
        one = translate(observed(), *scanned(change={(dev, 'arm64'): {'index_digest': 'sha256:' + 'ef' * 32}}))
        self.assertEqual(self.gap(one), 'SCAN_OF_ANOTHER_IMAGE')
        # A release the observation shows absent has no image: evidence handed in with it is linked to nothing.
        nothing = {member: {'read': 'ABSENT_CONFIRMED', 'hold': None, 'digest': None} for member in (PILOT, dev)}
        absent = translate(observed(states=nothing, stable=nothing), *scanned())
        self.assertEqual((field(absent, PILOT, 'release')['value'], self.gap(absent)),
                         ('ABSENT', 'SCAN_NOT_LINKED_TO_THE_CURRENT_RELEASE'))
        # Only the release that is current names an image, and only in the field of the release.
        current = translate(observed())
        self.assertEqual(('image_digests' in field(current, PILOT, 'release'), 'image_digests' in field(current, PILOT, 'block'),
                          'image_digests' in field(absent, PILOT, 'release')), (True, False, False))

    def test_evidence_of_a_platform_manifest_the_observation_did_not_read_in_the_index_is_a_gap(self):
        dev = PILOT + '-dev'
        other = 'sha256:' + 'cd' * 32
        both = {'linux/amd64': platform_digest(dev, 'amd64'), 'linux/arm64': platform_digest(dev, 'arm64')}
        cases = [
            ('the evidence of one platform is of another manifest', {}, {(dev, 'arm64'): {'manifest_digest': other}}),
            ('the evidence of one platform has the manifest of the other', {},
             {(PILOT, 'amd64'): {'manifest_digest': platform_digest(PILOT, 'arm64')}}),
            ('the evidence has the manifest of the same platform of the other member', {},
             {(PILOT, 'amd64'): {'manifest_digest': platform_digest(dev, 'amd64')}}),
            ('the index has another manifest for one platform', {dev: {'platforms': dict(both, **{'linux/arm64': other})}}, {}),
            ('the index does not have one platform', {dev: {'platforms': {'linux/amd64': both['linux/amd64']}}}, {}),
            ('the manifest of one platform was not found', {dev: {'manifests': {'linux/amd64': 'FOUND',
                                                                               'linux/arm64': 'ABSENT_CONFIRMED'}}}, {}),
            ('the read of one manifest did not conclude', {dev: {'manifests': {'linux/amd64': 'FOUND',
                                                                              'linux/arm64': 'INDETERMINATE'}}}, {}),
            ('no read of the manifests said', {dev: {'manifests': KeyError}}, {}),
            ('the index was not read', {dev: {'read': 'NOT_READ', 'platforms': {}, 'manifests': {}}}, {}),
            ('the read of the index did not conclude', {dev: {'read': 'INDETERMINATE'}}, {}),
            ('the index read is of another digest than stable', {dev: {'digest': other}}, {}),
            ('the index read has no digest said', {dev: {'digest': None}}, {}),
            ('the platforms are not an object', {dev: {'platforms': [both['linux/amd64'], both['linux/arm64']]}}, {}),
            ('a platform digest that is not a digest', {dev: {'platforms': dict(both, **{'linux/arm64': 'cd' * 32})}}, {}),
            ('the image of one member is not in the report', {dev: KeyError}, {})]
        for label, images, change in cases:
            with self.subTest(label):
                report = translate(observed(images=images), *scanned(change=change))
                self.assertEqual(self.gap(report), 'SCAN_OF_ANOTHER_IMAGE')
                self.assertEqual((field(report, PILOT, 'release')['value'], field(report, PILOT, 'block')['value']),
                                 ('CURRENT', 'CLEAR'))
                self.assertNotIn('PASSED', json.dumps(report['observations']))
        # The same text on both sides is not an agreement when it is not a digest: of a platform, or of the index read.
        loose = 'cd' * 32
        same = translate(observed(images={dev: {'platforms': dict(both, **{'linux/arm64': loose})}}),
                         *scanned(change={(dev, 'arm64'): {'manifest_digest': loose}}))
        every = translate(observed(states={dev: {'digest': loose}}, stable={dev: {'digest': loose}}, images={dev: {'digest': loose}}),
                          *scanned(change={(dev, arch): {'index_digest': loose} for arch in ('amd64', 'arm64')}))
        self.assertEqual((self.gap(same), self.gap(every)), ('SCAN_OF_ANOTHER_IMAGE', 'SCAN_OF_ANOTHER_IMAGE'))
        # A manifest the observation did not read is written as none, never as the one the evidence names.
        unread = field(translate(observed(images={dev: {'read': 'INDETERMINATE'}}), *scanned()), PILOT, 'release')
        self.assertEqual(unread['platform_digests'][dev], {'linux/amd64': None, 'linux/arm64': None})
        # With no publish step at all the release and the block stay, and no evidence is of that image.
        body = json.loads(observed()[1])
        del body['units'][0]['steps']['publish']
        bare = translate(capture('cycle-observation.json', 'CYCLE_OBSERVATION', body, OBSERVER_RUN), *scanned())
        self.assertEqual((field(bare, PILOT, 'release')['value'], self.gap(bare)), ('CURRENT', 'SCAN_OF_ANOTHER_IMAGE'))
        # Evidence that names no manifest is not whole: a manifest absent on both sides is not an agreement.
        for missing in (KeyError, None, 7):
            with self.subTest(missing=missing):
                nameless = translate(observed(images={dev: {'read': 'INDETERMINATE'}}),
                                     *scanned(change={(dev, 'arm64'): {'manifest_digest': missing}}))
                self.assertEqual(self.gap(nameless), 'SCAN_NOT_COMPLETE')

    def test_evidence_declared_of_another_run_attempt_or_commit_is_a_gap_and_never_passed(self):
        cases = [('another run', dict(BUILD_RUN, run='43631324999')), ('another attempt', dict(BUILD_RUN, attempt='2')),
                 ('another commit', dict(BUILD_RUN, sha=BATCH)),
                 ('the commit of the observer in the place of the one of the build', dict(BUILD_RUN, sha=OBSERVER)),
                 ('the run of the observer', OBSERVER_RUN), ('the run of the independent read', READ_RUN),
                 ('the run as a number, of another build', {'sha': SOURCE, 'run': 43631324999, 'attempt': 1})]
        for label, declared in cases:
            with self.subTest(label):
                report = translate(observed(), *scanned(provenance=declared))
                self.assertEqual(self.gap(report), 'SCAN_OF_ANOTHER_BUILD')
                found = next(item for item in field(report, PILOT, 'scan')['captures'] if 'evidence' in item)
                # Both are said as they are: the run declared is not replaced by the one the observation names.
                self.assertEqual((found['declared_build'], found['observed_build']),
                                 ({key: str(value) for key, value in declared.items()}, BUILD_RUN))
                self.assertEqual(sorted(report['observations']['units'][0]['facts']), ['block', 'release'])
                self.assertFalse([word for word in ('PASSED', 'FAILED') if word in json.dumps(report['observations'])])
        # The build is its own role: the same run said as numbers is the same run, and no other commit has to be equal to it.
        numbers = translate(observed(), *scanned(provenance={'sha': SOURCE, 'run': 43631324998, 'attempt': 1}))
        self.assertEqual(numbers['observations']['units'][0]['facts']['scan']['origin']['run'], '43631324998')
        self.assertEqual(len({SOURCE, OBSERVER, READER, BATCH}), 4)
        # Which gap comes first: another image is said before another build, and another build before a finding.
        dev = PILOT + '-dev'
        other = dict(BUILD_RUN, attempt='2')
        image = translate(observed(stable={dev: {'digest': 'sha256:' + 'ef' * 32}}), *scanned(provenance=other))
        finding = translate(observed(), *scanned(provenance=other, change={(dev, 'amd64'): {'exit_code': 1}}))
        self.assertEqual((self.gap(image), self.gap(finding)), ('SCAN_OF_ANOTHER_IMAGE', 'SCAN_OF_ANOTHER_BUILD'))
        # Evidence with no run declared stays what it was: nothing to compare, and no run is written for it.
        absent = translate(observed(), *scanned(provenance=None))
        self.assertEqual(self.gap(absent), 'NO_RUN_PROVENANCE')
        self.assertNotIn('declared_build', next(item for item in field(absent, PILOT, 'scan')['captures'] if 'evidence' in item))
        self.assertNotIn(BUILD_RUN['run'], json.dumps(absent['observations']))

    def test_an_observation_that_does_not_name_its_build_gives_no_scan_and_nothing_is_filled(self):
        cycle = {'release': 'r43631324998-a1', 'build_run': 43631324998, 'build_attempt': 1, 'units': [PILOT]}
        run = json.loads(observed()[1])['units'][0]['steps']['scan']['runs'][0]
        cases = [('no run read', {'scan': {'runs': KeyError}}), ('an empty list of runs', {'scan': {'runs': []}}),
                 ('two runs', {'scan': {'runs': [run, dict(run, attempt=2)]}}), ('runs that are not a list', {'scan': {'runs': run}}),
                 ('a run that is not an object', {'scan': {'runs': ['43631324998']}}),
                 ('the read of the run not said', {'scan': {'runs_read': KeyError}}),
                 ('the run confirmed absent', {'scan': {'runs_read': 'ABSENT_CONFIRMED'}}),
                 ('the read of the run not concluded', {'scan': {'runs_read': 'INDETERMINATE'}}),
                 ('no commit', {'build': {'head_sha': None}}), ('the commit left out', {'build': {'head_sha': KeyError}}),
                 ('a commit that is not one', {'build': {'head_sha': SOURCE[:12]}}),
                 ('no run id', {'build': {'run': None}}), ('a run id that is not a number', {'build': {'run': 'r43631324998-a1'}}),
                 ('no attempt', {'build': {'attempt': KeyError}}), ('attempt zero', {'build': {'attempt': 0}}),
                 ('an attempt said as true', {'build': {'attempt': True}}),
                 ('a run found by a label', {'build': {'linked_by': ['RUN_NAME_LABEL']}}),
                 ('a run found by its id and by a label', {'build': {'linked_by': ['RUN_ID', 'RUN_NAME_LABEL']}}),
                 ('no link said', {'build': {'linked_by': KeyError}}),
                 ('the cycle of another run', {'cycle': dict(cycle, build_run=43631324999)}),
                 ('the cycle of another attempt', {'cycle': dict(cycle, build_attempt=2)}),
                 ('the cycle with no run', {'cycle': {key: value for key, value in cycle.items() if key != 'build_run'}}),
                 ('the cycle with no attempt', {'cycle': dict(cycle, build_attempt=None)}),
                 # What is absent on both sides is not an agreement: no run, or no attempt, is no build.
                 ('no run id in the run nor in the cycle', {'build': {'run': None}, 'cycle': dict(cycle, build_run=None)}),
                 ('no attempt in the run nor in the cycle', {'build': {'attempt': KeyError},
                                                            'cycle': {key: value for key, value in cycle.items()
                                                                      if key != 'build_attempt'}})]
        for label, change in cases:
            with self.subTest(label):
                report = translate(observed(**change), *scanned())
                self.assertEqual(self.gap(report), 'SCAN_BUILD_NOT_IDENTIFIED')
                # The release and the block the observation shows stay; the build it does not name is written as none.
                release = field(report, PILOT, 'release')
                self.assertEqual((release['value'], release['observed_build'], field(report, PILOT, 'block')['value']),
                                 ('CURRENT', None, 'CLEAR'))
                self.assertEqual(sorted(report['observations']['units'][0]['facts']), ['block', 'release'])
                self.assertNotIn('PASSED', json.dumps(report['observations']))
        self.assertTrue(all(code in epi.REMAINS for code in ('SCAN_BUILD_NOT_IDENTIFIED', 'SCAN_OF_ANOTHER_BUILD')))
        # The evidence declared of the very run the cycle says does not make up for a run the observer did not read.
        unread = translate(observed(scan={'runs': KeyError, 'runs_read': 'INDETERMINATE'}), *scanned(provenance=BUILD_RUN))
        self.assertEqual(self.gap(unread), 'SCAN_BUILD_NOT_IDENTIFIED')
        # The run and the attempt of the cycle said as text are the same build.
        text = translate(observed(cycle=dict(cycle, build_run='43631324998', build_attempt='1')), *scanned())
        self.assertEqual(text['observations']['units'][0]['facts']['scan']['value'], 'PASSED')

    def test_evidence_that_is_not_whole_or_has_a_finding_is_a_gap_and_never_a_failure_decided_here(self):
        dev = PILOT + '-dev'
        cases = [({(dev, 'arm64'): {'error': 'scanner read amd64, expected arm64'}}, 'SCAN_NOT_COMPLETE'),
                 ({(PILOT, 'amd64'): {'scanned_architecture': 'arm64'}}, 'SCAN_NOT_COMPLETE'),
                 ({(PILOT, 'amd64'): {'exit_code': KeyError}}, 'SCAN_NOT_COMPLETE'),
                 ({(PILOT, 'amd64'): {'exit_code': '0'}}, 'SCAN_NOT_COMPLETE'),
                 ({(PILOT, 'amd64'): {'counts': KeyError}}, 'SCAN_NOT_COMPLETE'),
                 ({(PILOT, 'amd64'): {'counts': {'CRITICAL': 0}}}, 'SCAN_NOT_COMPLETE'),
                 ({(PILOT, 'amd64'): {'counts': {**dict.fromkeys(epi.SEVERITIES, 0), 'LOW': '0'}}}, 'SCAN_NOT_COMPLETE'),
                 ({(PILOT, 'amd64'): {'index_digest': KeyError}}, 'SCAN_NOT_COMPLETE'),
                 ({(dev, 'amd64'): {'exit_code': 1}}, 'SCAN_FINDINGS_HAVE_NO_VERDICT'),
                 ({(dev, 'amd64'): {'exit_code': 2}}, 'SCAN_FINDINGS_HAVE_NO_VERDICT'),
                 ({(PILOT, 'arm64'): {'counts': {**dict.fromkeys(epi.SEVERITIES, 0), 'LOW': 1}}}, 'SCAN_FINDINGS_HAVE_NO_VERDICT'),
                 ({(PILOT, 'arm64'): {'exit_code': 1, 'counts': {**dict.fromkeys(epi.SEVERITIES, 0), 'CRITICAL': 3}}},
                  'SCAN_FINDINGS_HAVE_NO_VERDICT')]
        for change, gap in cases:
            with self.subTest(change=change):
                report = translate(observed(), *scanned(change=change))
                self.assertEqual(self.gap(report), gap)
                text = json.dumps(report['observations'])
                self.assertFalse([word for word in ('PASSED', 'FAILED') if word in text])
        for missing in range(4):
            with self.subTest(missing=missing):
                files = scanned()
                del files[missing]
                self.assertEqual(self.gap(translate(observed(), *files)), 'SCAN_NOT_COMPLETE')
        self.assertEqual(self.gap(translate(observed(), *scanned(provenance=None))), 'NO_RUN_PROVENANCE')
        partly = scanned()
        partly[2] = evidence(PILOT + '-dev', 'amd64', provenance=None)
        self.assertEqual(self.gap(translate(observed(), *partly)), 'NO_RUN_PROVENANCE')

    def test_evidence_of_no_unit_given_twice_or_of_two_runs_is_refused(self):
        cases = [('a layout that is not a member', [evidence(layout='reports/python3-13.oci', name='x.json')], 'CAPTURE_FORM'),
                 ('a layout that is not text', [evidence(layout=None, name='x.json')], 'CAPTURE_FORM'),
                 ('a platform the images do not have', [evidence(platform='linux/riscv64', name='x.json')], 'CAPTURE_FORM'),
                 ('a member the catalog does not have', [evidence('ruby3-4')], 'CAPTURE_OF_ANOTHER_UNIT'),
                 ('the same member and architecture twice', scanned() + [evidence(name='again.json')], 'FACT_GIVEN_TWICE'),
                 ('two runs in the evidence of one unit',
                  scanned()[:3] + [evidence(PILOT + '-dev', 'arm64', provenance=dict(BUILD_RUN, attempt='2'))],
                  'PROVENANCE_DIVERGES')]
        for label, files, code in cases:
            with self.subTest(label):
                self.refused(translate(observed(), *files), code)
        # The scan of a unit from its evidence and from the summary of a batch: two reads of one fact.
        go = [entry for entry in scanned('go1-26')]
        both = translate(observed(unit='go1-26'), *go, summary())
        self.refused(both, 'FACT_GIVEN_TWICE', 'unit go1-26 field scan')

    def test_the_evidence_of_each_unit_is_its_own(self):
        report = translate(observed(), *scanned(), *scanned('go1-26'))
        self.assertEqual((field(report, PILOT, 'scan')['state'], self.gap(report, 'go1-26')),
                         ('TRANSLATED', 'SCAN_NOT_LINKED_TO_THE_CURRENT_RELEASE'))
        self.assertEqual(len(field(report, 'go1-26', 'scan')['captures'][0]['evidence']), 4)


class FirstCycleTests(Case):
    """The explicit first cycle is taken for the pilot only, and no history is written for any unit."""

    def test_the_first_cycle_is_taken_for_the_pilot_and_is_a_gap_for_any_other_unit(self):
        self.assertEqual(epi.FIRST_CYCLE_PILOT, (PILOT,))
        report = translate(first_cycle(*UNITS))
        self.assertEqual(report['previous_state'], {'schema_version': 1, 'units': [
            {'unit': PILOT, 'last_successful': None, 'cycles': []}]})
        for unit in UNITS:
            entry = field(report, unit, 'previous_state')
            if unit == PILOT:
                self.assertEqual((entry['state'], entry['explicit_first_cycle']), ('TRANSLATED', True))
            else:
                self.assertEqual((entry['state'], entry['gap'], entry['remains']),
                                 ('GAP', 'FIRST_CYCLE_OUTSIDE_THE_PILOT', epi.REMAINS['FIRST_CYCLE_OUTSIDE_THE_PILOT']))
        plan = planned(report)
        self.assertEqual([unit['unit'] for unit in plan['units'] if 'explicit previous state' not in unit['missing']], [PILOT])

    def test_a_state_with_history_is_passed_as_it_is_and_none_is_written_here(self):
        stage = {'stage': 'build', 'status': 'FAILED',
                 'origin': {'sha': SOURCE, 'run': '7', 'attempt': '1', 'evidence_sha256': 'e' * 64}}
        history = {'unit': 'go1-26', 'last_successful': None, 'cycles': [{'key': 'a' * 64, 'stages': [stage]}]}
        report = translate(capture('previous-state.json', 'PREVIOUS_STATE', {'schema_version': 1, 'units': [
            history, {'unit': PILOT, 'last_successful': None, 'cycles': []}]}))
        self.assertEqual(report['previous_state']['units'], [history, {'unit': PILOT, 'last_successful': None, 'cycles': []}])
        self.assertNotIn('explicit_first_cycle', field(report, 'go1-26', 'previous_state'))
        # With no previous state given, none is derived for the pilot either: not from facts, not from an observation.
        bare = translate(*facts_of(), observed())
        self.assertEqual((bare['previous_state'], field(bare, PILOT, 'previous_state')['gap']),
                         ({'schema_version': 1, 'units': []}, 'NO_PREVIOUS_STATE'))
        # A state that only looks like the first cycle is not it: the two fields are read as they are.
        for looks in ({'last_successful': None, 'cycles': None}, {'last_successful': 0, 'cycles': []}, {'cycles': []},
                      {'last_successful': None}):
            with self.subTest(looks=looks):
                entry = capture('previous-state.json', 'PREVIOUS_STATE', {'schema_version': 1, 'units': [{'unit': 'go1-26', **looks}]})
                self.assertEqual(field(translate(entry), 'go1-26', 'previous_state')['state'], 'TRANSLATED')


class PilotTests(Case):
    """Facts, an observation and the first cycle of the pilot, through the real resolver. Every origin is a fixture."""

    def setUp(self):
        self.report = translate(*facts_of(), observed(), first_cycle(PILOT))

    def test_the_pilot_lacks_only_the_scan_and_the_other_eight_units_stay_with_what_they_lack(self):
        fields = next(entry for entry in self.report['diagnosis'] if entry['unit'] == PILOT)['fields']
        self.assertEqual({name: entry['state'] for name, entry in fields.items()},
                         {'source': 'TRANSLATED', 'components': 'TRANSLATED', 'reevaluation': 'TRANSLATED',
                          'release': 'TRANSLATED', 'block': 'TRANSLATED', 'previous_state': 'TRANSLATED',
                          'scan': 'GAP', 'wolfi': 'GAP'})
        self.assertEqual(self.report['summary']['units_with_every_required_field'], [])
        plan = planned(self.report)
        pilot = next(unit for unit in plan['units'] if unit['unit'] == PILOT)
        self.assertEqual((pilot['reason'], pilot['selected'], pilot['missing'], pilot['changes']),
                         ('INSUFFICIENT_INFORMATION', False, ['scan'], ['FIRST_EXPLICIT_CYCLE']))
        self.assertEqual({unit['reason'] for unit in plan['units']}, {'INSUFFICIENT_INFORMATION'})
        self.assertEqual([unit['unit'] for unit in plan['units'] if unit['stages']], [])

    def test_with_the_scan_evidence_the_pilot_alone_is_selected_and_its_build_is_the_one_step_prepared(self):
        cc = load('cycle_composition')
        report = translate(*facts_of(), observed(), *scanned(), first_cycle(PILOT))
        self.assertEqual(report['summary']['units_with_every_required_field'], [PILOT])
        reader = '7d' * 20                    # the commit of the reader workflow: a role apart from the source
        policy = dev_policy()
        plan = ep.plan(source_sha=SOURCE, window='synthetic-window', config_sha256='d4' * 32, policy=policy,
                       observations=report['observations'], previous=report['previous_state'], ask=ask,
                       reader_workflow_sha=reader)
        self.assertEqual([(unit['unit'], unit['changes']) for unit in plan['units'] if unit['selected']],
                         [(PILOT, ['FIRST_EXPLICIT_CYCLE'])])
        self.assertEqual({unit['reason'] for unit in plan['units'] if unit['unit'] != PILOT}, {'INSUFFICIENT_INFORMATION'})
        translated, left = cc.to_core_plan(plan)
        found = cc.compose(dict(cc.CANDIDATES), plan, plan,
                           {'schema_version': 1, 'cycle': plan['correlation_key'], 'results': []})
        self.assertEqual((found['accepted'], [unit['unit'] for unit in translated['units']], len(left)), (True, [PILOT], 11))
        self.assertEqual(found['adapter_document']['steps'], [{
            'units': [PILOT], 'workflow': 'build-scan-publish-dev.yml', 'ref': 'develop', 'source_sha': SOURCE,
            'destination': 'DEV', 'inputs': {'sha': SOURCE, 'unit': PILOT, 'window': 'synthetic-window', 'publish': True}}])
        self.assertEqual((found['current_basis'][0]['verdict'], found['current_basis'][0]['same_read'],
                          found['requirements'][0]['state'], found['requirements'][0]['verified_here'],
                          found['pending_for_the_operator'], found['to_observe']),
                         ('SAME_BASIS', True, 'REQUIRED', False, [], []))
        self.assertEqual(found['current_basis'][0]['planned_reads']['source'],
                         report['observations']['units'][0]['facts']['source']['origin'])
        prepared = cc.adapter.prepare_document(found['adapter_document'], ROOT / cc.adapter.WORKFLOWS_DIRECTORY)
        self.assertEqual((prepared['accepted'], [step['outcome'] for step in prepared['steps']]), (True, ['PREPARED']))
        # The origin of the unit the core is handed is the run of its source fact, as the facts named it.
        self.assertEqual(translated['units'][0]['origin'], {'sha': SOURCE, 'run': '900000001', 'attempt': '2',
                                                             'evidence_sha256': facts_of()[0][0]['sha256']})
        # The scan the resolver read as PASSED is not written as a gate that passed: the requirement stays required.
        self.assertEqual(plan['units'][UNITS.index(PILOT)]['origin']['facts']['scan']['value'], 'PASSED')
        self.assertNotIn('PASSED', cc.core.canonical({key: value for key, value in found.items() if key != 'core_report'}))
        # The reader of the last stage runs at its own commit, and the source is still the commit that is built.
        last = plan['units'][UNITS.index(PILOT)]['stages'][-1]
        self.assertEqual((last['workflow_sha'], last['inputs']['sha'], last['inputs']['source_sha']), (reader, reader, SOURCE))


class PurityTests(Case):
    def test_the_same_captures_give_the_same_bytes_in_any_order(self):
        captures = [read(), summary(), first_cycle(PILOT), *facts_of(), *facts_of('go1-26'),
                    observed(states={PILOT: {'current_is_release': False}})]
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
        self.assertEqual(imported, {'argparse', 'hashlib', 'importlib', 'json', 'pathlib', 're', 'sys'})
        # The one module it loads is the facts producer, by its path; and that one imports nothing that reaches out.
        self.assertEqual((Path(cf.__file__).name, [node.args[0].value for node in ast.walk(tree)
                                                   if isinstance(node, ast.Call) and getattr(node.func, 'id', '') == '_sibling']),
                         ('cycle_facts.py', ['cycle_facts']))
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
