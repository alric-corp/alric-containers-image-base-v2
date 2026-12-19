"""Offline #179 plan tests, using the installed CLI catalog and inline fixtures.

    .venv/bin/python -I -B -m unittest discover -s build_tests -t build_tests \
        -p test_execution_plan.py -v

The six scenarios are reproducible examples: observations(), previous() and
arguments() produce the files/arguments of the CLI exercised by CommandTests.
There are no credentials, collection, dispatch or operational effects.
"""
import ast
from contextlib import redirect_stderr, redirect_stdout
import copy
import importlib.util
import io
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from distroless_factory._build_info import REVISION
from distroless_factory.cli import main as cli_main

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / 'pipeline/scripts/execution_plan.py'
spec = importlib.util.spec_from_file_location('execution_plan', SCRIPT)
ep = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ep)
SHA = REVISION or '1' * 40
READER_SHA = 'c' * 40  # Synthetic, explicitly supplied workflow consumer context.
CONFIG = '2' * 64


def real(arguments):
    out = io.StringIO()
    with redirect_stdout(out), redirect_stderr(io.StringIO()):
        code = cli_main(['units', *arguments, '--format', 'json'])
    return code, json.loads(out.getvalue())


UNITS = ep.catalog_unit.catalog(real)
FIRST, SECOND = UNITS[:2]


def origin(sha=SHA):
    return {'sha': sha, 'run': '101', 'attempt': '1', 'evidence_sha256': '3' * 64}


def policy():
    # The planner tests run on the whole catalog. A unit with a declared withdrawal (go1-25, F1 of #31) has no entry in the
    # real policy, so it is put back here, where its entry would be, to keep what these tests say about the planner.
    document = json.loads((ROOT / 'policies/promotion/DEV.json').read_text())
    document['units'].insert(1, {'unit': 'go1-25', 'members': ['go1-25', 'go1-25-dev']})
    return document


def observations():
    return {'schema_version': 1, 'units': [
        {'unit': unit, 'facts': {key: {'value': value, 'origin': origin()}
                                for key, value in zip(ep.FACTS, ('4' * 64, '5' * 64, '6' * 64,
                                                                 'ABSENT', 'ABSENT', 'CLEAR'))}}
        for unit, _ in UNITS]}


def previous():
    return {'schema_version': 1, 'units': [
        {'unit': unit, 'last_successful': None, 'cycles': []} for unit, _ in UNITS]}


def arguments(**changes):
    values = dict(source_sha=SHA, window='dev-plan-test', config_sha256=CONFIG, policy=policy(),
                  observations=observations(), previous=previous(), ask=real,
                  reader_workflow_sha=READER_SHA)
    values.update(changes)
    return values


def settled():
    args = arguments()
    initial = ep.plan(**args)
    for old, row in zip(args['previous']['units'], initial['units']):
        old['last_successful'] = {'basis': row['basis'], 'origin': origin()}
    for item in args['observations']['units']:
        item['facts']['release']['value'] = 'CURRENT'
        item['facts']['scan']['value'] = 'PASSED'
    return args


def first(plan):
    return plan['units'][0]


def cycle(row, stages=ep.STAGES, status='SUCCEEDED', key=None):
    return {'key': key or row['cycle_key'], 'stages': [
        {'stage': name, 'status': status, 'origin': origin()} for name in stages]}


def reading(label, digest='7' * 64, start='2026-11-15T12:00:00Z', end='2026-11-15T12:01:00Z', outcome='ok'):
    return {'label': label, 'method': 'GET', 'started_at': start, 'finished_at': end,
            'outcome': outcome, 'sha256': digest}


def wolfi(records):
    return [{'source': 'recipe-tree', 'origin': origin(), 'records': records}]


def support_document():
    # Native catalog_support schema, all four channels explicitly lack evidence.
    return {'schema': 'catalog_support', 'schema_version': 1,
            'repositories': {'example': {'url': 'https://example.invalid/os'}},
            'units': [{'unit': unit, 'packages': ['example-package'], 'authorized_repositories': ['example'],
                       'review_by': {'owner': 'Example Owner', 'due': '2026-12-01'}, 'review_decision': None,
                       'channels': {name: {'state': 'SEM_EVIDENCIA',
                                          **({'declared_end': None} if name == 'upstream_support' else {}),
                                          **({'version': None, 'references': []} if name == 'fix_available' else {}),
                                          **({'architectures': {
                           arch: {'state': 'SEM_EVIDENCIA', 'evidence': []}
                           for arch in ('aarch64', 'x86_64')}} if name == 'fix_installable' else {'evidence': []})}
                                    for name in ep.support_schema.CHANNELS}}
                      for unit, _ in UNITS]}


def conclusive_support():
    document = support_document()
    def evidence(kind, result, **extra):
        return {'kind': kind, 'source': 'https://example.invalid/os/example-package',
                'read_at': '2026-11-15T12:00:00Z', 'http_status': 200, 'failure': None,
                'sha256': '7' * 64, 'result': result, **extra}
    for item in document['units']:
        channels = item['channels']
        channels['upstream_support'].update(state='MANTIDA_PELO_UPSTREAM', declared_end='2027-04-30',
                                           evidence=[evidence('upstream_policy', 'maintained')])
        channels['wolfi_public_channel'].update(state='MANTIDA_NO_CANAL', evidence=[evidence('recipe', 'present')])
        package = {'repository': 'example', 'package': 'example-package', 'version': '1.2.4-r0'}
        channels['fix_available'].update(state='CORRECAO_ANUNCIADA', version='1.2.4-r0', references=['EXAMPLE-1'],
                                         evidence=[evidence('advisory', 'announces', **package)])
        channels['fix_installable']['state'] = 'INSTALAVEL'
        for arch in channels['fix_installable']['architectures'].values():
            arch.update(state='INSTALAVEL', evidence=[evidence(kind, result, **package) for kind, result in (
                ('index', 'listed'), ('download', 'downloaded'), ('install', 'installed'))])
    return document


class SelectionTests(unittest.TestCase):
    def test_eligible_change_keeps_catalog_order_and_origin(self):
        args = settled()
        args['observations']['units'][0]['facts']['components']['value'] = 'a' * 64
        plan = ep.plan(**args)
        self.assertEqual([row['unit'] for row in plan['units']], [unit for unit, _ in UNITS])
        self.assertEqual(first(plan)['reason'], 'ELIGIBLE')
        self.assertEqual(first(plan)['changes'], ['COMPONENTS_CHANGED'])
        self.assertTrue(first(plan)['selected'])
        self.assertEqual(first(plan)['origin']['facts'], args['observations']['units'][0]['facts'])
        self.assertTrue(all(row['reason'] == 'NOTHING_TO_DO' for row in plan['units'][1:]))

    def test_no_change_is_nothing_to_do_with_explicit_complete_information(self):
        plan = ep.plan(**settled())
        self.assertTrue(all(row['reason'] == 'NOTHING_TO_DO' and not row['selected']
                            and row['stages'] == [] for row in plan['units']))

    def test_source_component_policy_and_reevaluation_each_select(self):
        for name in ('source', 'components', 'reevaluation', 'policy'):
            with self.subTest(rule=name):
                args = settled()
                if name == 'policy':
                    args['policy']['soak_hours'] += 1
                else:
                    args['observations']['units'][0]['facts'][name]['value'] = 'a' * 64
                row = first(ep.plan(**args))
                self.assertEqual((row['reason'], row['selected']), ('ELIGIBLE', True))
                self.assertIn(name.upper() + '_CHANGED', row['changes'])

    def test_documentary_sha_change_alone_does_not_rebuild(self):
        args = settled()
        original_key = first(ep.plan(**args))['cycle_key']
        args['source_sha'] = 'e' * 40
        for item in args['observations']['units']:
            item['facts']['source']['origin'] = origin(args['source_sha'])
        plan = ep.plan(**args)
        self.assertTrue(all(row['reason'] == 'NOTHING_TO_DO' for row in plan['units']))
        self.assertNotEqual(first(plan)['cycle_key'], original_key)

    def test_missing_or_unknown_facts_and_previous_state_are_insufficient(self):
        for name in ep.FACTS + ('previous', 'observation'):
            with self.subTest(missing=name):
                args = settled()
                if name == 'previous':
                    args['previous']['units'].pop(0)
                elif name == 'observation':
                    args['observations']['units'].pop(0)
                else:
                    del args['observations']['units'][0]['facts'][name]
                row = first(ep.plan(**args))
                self.assertEqual(row['reason'], 'INSUFFICIENT_INFORMATION')
                self.assertFalse(row['selected'])
                self.assertEqual(row['stages'], [])
        for name in ('release', 'scan', 'block'):
            args = settled()
            args['observations']['units'][0]['facts'][name]['value'] = 'UNKNOWN'
            self.assertEqual(first(ep.plan(**args))['reason'], 'INSUFFICIENT_INFORMATION')

    def test_source_observation_must_be_bound_to_requested_sha(self):
        args = arguments()
        args['observations']['units'][0]['facts']['source']['origin']['sha'] = 'e' * 40
        self.assertEqual(first(ep.plan(**args))['reason'], 'INSUFFICIENT_INFORMATION')

    def test_absent_release_or_scan_after_success_needs_reconciliation(self):
        for name in ('release', 'scan'):
            args = settled()
            args['observations']['units'][0]['facts'][name]['value'] = 'ABSENT'
            row = first(ep.plan(**args))
            with self.subTest(name=name):
                self.assertEqual(row['reason'], 'INSUFFICIENT_INFORMATION')
                self.assertFalse(row['selected'])
                self.assertTrue(any('reconcile' in item for item in row['missing']))

    def test_block_scan_and_policy_cannot_implicitly_authorize_a_unit(self):
        for cause in ('block', 'scan', 'enabled', 'omitted'):
            with self.subTest(cause=cause):
                args = arguments()
                if cause == 'enabled':
                    args['policy']['enabled'] = False
                elif cause == 'omitted':
                    args['policy']['units'] = [p for p in args['policy']['units'] if p['unit'] != FIRST[0]]
                else:
                    args['observations']['units'][0]['facts'][cause]['value'] = {'block': 'BLOCKED', 'scan': 'FAILED'}[cause]
                plan = ep.plan(**args)
                self.assertEqual(first(plan)['reason'], 'BLOCKED')
                self.assertIn({'block': 'RECORDED_BLOCK', 'scan': 'RECORDED_SCAN_FAILURE',
                               'enabled': 'POLICY_DISABLED', 'omitted': 'UNIT_NOT_IN_POLICY'}[cause],
                              first(plan)['blockers'])
                self.assertFalse(first(plan)['selected'])
                self.assertEqual(first(plan)['stages'], [])
                if cause != 'enabled':
                    self.assertEqual(plan['units'][1]['reason'], 'ELIGIBLE')

    def test_unknown_repeated_and_contradictory_units_are_refused(self):
        for field in ('observations', 'previous'):
            for kind in ('unknown', 'same', 'contradictory'):
                with self.subTest(field=field, kind=kind):
                    args = arguments()
                    item = copy.deepcopy(args[field]['units'][0])
                    if kind == 'unknown':
                        item['unit'] = 'outside-catalog-example'
                    elif kind == 'contradictory' and field == 'observations':
                        item['facts']['scan']['value'] = 'FAILED'
                    args[field]['units'].append(item)
                    with self.assertRaisesRegex(ep.Refused, 'unknown unit|repeated or contradictory'):
                        ep.plan(**args)

    def test_policy_requires_whole_members_and_existing_dev_interface(self):
        for change in ('member', 'duplicate', 'environment', 'boolean'):
            args = arguments()
            if change == 'member':
                args['policy']['units'][0]['members'].pop()
            elif change == 'duplicate':
                args['policy']['units'].append(copy.deepcopy(args['policy']['units'][0]))
            elif change == 'environment':
                args['policy']['environment'] = 'HOM'
            else:
                args['policy']['enabled'] = 1
            with self.subTest(change=change), self.assertRaises(ep.Refused):
                ep.plan(**args)


class IdempotencyTests(unittest.TestCase):
    def test_completed_historical_cycle_without_baseline_is_insufficient(self):
        args = arguments()
        row = first(ep.plan(**args))
        args['previous']['units'][0]['cycles'] = [cycle(row)]
        args['window'] = 'new-window'
        result = first(ep.plan(**args))
        self.assertEqual(result['reason'], 'INSUFFICIENT_INFORMATION')
        self.assertFalse(result['selected'])

    def test_completed_duplicate_is_not_selected(self):
        args = arguments()
        row = first(ep.plan(**args))
        args['previous']['units'][0]['cycles'] = [cycle(row)]
        repeated = first(ep.plan(**args))
        self.assertEqual(repeated['cycle_key'], row['cycle_key'])
        self.assertEqual(repeated['reason'], 'DUPLICATE_CYCLE')
        self.assertEqual(repeated['stages'], [])
        self.assertFalse(repeated['selected'])

    def test_incomplete_stage_stops_even_after_window_or_source_changes(self):
        for change in ('none', 'window', 'source'):
            args = arguments()
            row = first(ep.plan(**args))
            args['previous']['units'][0]['cycles'] = [cycle(row, ('build',))]
            if change == 'window':
                args['window'] = 'another-window'
            elif change == 'source':
                args['source_sha'] = 'e' * 40
                for item in args['observations']['units']:
                    item['facts']['source']['origin'] = origin(args['source_sha'])
            plan = ep.plan(**args)
            with self.subTest(change=change):
                self.assertEqual(first(plan)['reason'], 'INCOMPLETE_STAGE')
                self.assertFalse(first(plan)['selected'])
                self.assertEqual(first(plan)['stages'], [])
                self.assertEqual(plan['units'][1]['reason'], 'ELIGIBLE')

    def test_failed_running_unknown_or_unrecorded_stage_never_retries(self):
        for status in ('FAILED', 'RUNNING', 'UNKNOWN', 'unrecorded'):
            args = arguments()
            row = first(ep.plan(**args))
            prior = cycle(row, ('build',), status=status if status != 'unrecorded' else 'SUCCEEDED')
            if status == 'unrecorded':
                prior['stages'] = []
            args['previous']['units'][0]['cycles'] = [prior]
            result = first(ep.plan(**args))
            with self.subTest(status=status):
                self.assertEqual(result['reason'], 'PREVIOUS_FAILURE' if status == 'FAILED' else 'INCOMPLETE_STAGE')
                self.assertFalse(result['selected'])

    def test_a_cycle_recorded_without_the_consumer_smoke_is_never_complete(self):
        """No stage is skipped: the chain a cycle is complete in is the one of now, with the consumer smoke."""
        self.assertEqual(ep.STAGES.index('consumer_smoke'), ep.STAGES.index('register') + 1)
        self.assertEqual(ep.STAGES.index('approve'), ep.STAGES.index('consumer_smoke') + 1)
        without = tuple(name for name in ep.STAGES if name != 'consumer_smoke')
        for label, stages, outcome in (('the chain before the consumer smoke existed', without, ep.Refused),
                                       ('approved with no consumer smoke', without[:6], ep.Refused),
                                       ('stopped at the record', ep.STAGES[:5], 'INCOMPLETE_STAGE'),
                                       ('stopped at the consumer smoke', ep.STAGES[:6], 'INCOMPLETE_STAGE'),
                                       ('every stage of the chain', ep.STAGES, 'DUPLICATE_CYCLE')):
            args = arguments()
            row = first(ep.plan(**args))
            args['previous']['units'][0]['cycles'] = [cycle(row, stages)]
            with self.subTest(label):
                if outcome is ep.Refused:
                    with self.assertRaisesRegex(ep.Refused, 'a stage succeeded before its dependency'):
                        ep.plan(**args)
                else:
                    result = first(ep.plan(**args))
                    self.assertEqual((result['reason'], result['selected'], result['stages']), (outcome, False, []))
        # A consumer smoke that failed stops the unit as any failed stage does.
        args = arguments()
        row = first(ep.plan(**args))
        failed = cycle(row, ep.STAGES[:6])
        failed['stages'][5]['status'] = 'FAILED'
        args['previous']['units'][0]['cycles'] = [failed]
        self.assertEqual(first(ep.plan(**args))['reason'], 'PREVIOUS_FAILURE')

    def test_stage_before_dependency_or_repeated_cycle_is_refused(self):
        for bad in ('out_of_order', 'duplicate'):
            args = arguments()
            row = first(ep.plan(**args))
            cycles = [cycle(row, ('publish',))] if bad == 'out_of_order' else [cycle(row), cycle(row)]
            args['previous']['units'][0]['cycles'] = cycles
            with self.subTest(bad=bad), self.assertRaises(ep.Refused):
                ep.plan(**args)

    def test_identity_includes_material_inputs_source_window_config_and_members(self):
        args = arguments()
        initial = first(ep.plan(**args))['cycle_key']
        for field in ('source_sha', 'window', 'config_sha256', 'components'):
            altered = copy.deepcopy(args)
            if field == 'components':
                altered['observations']['units'][0]['facts'][field]['value'] = 'a' * 64
            elif field == 'source_sha':
                altered[field] = 'e' * 40
                altered['observations']['units'][0]['facts']['source']['origin'] = origin(altered[field])
            else:
                altered[field] = 'new-window' if field == 'window' else 'a' * 64
            with self.subTest(field=field):
                self.assertNotEqual(first(ep.plan(**altered))['cycle_key'], initial)


class MonitorReuseTests(unittest.TestCase):
    def test_monitor_origin_refresh_preserves_material_basis_with_two_sources(self):
        args = settled()
        groups = wolfi([reading('source-a', digest='7' * 64)])
        other = copy.deepcopy(groups[0])
        other['source'] = 'recipe-tree-b'
        other['records'] = [reading('source-b', digest='8' * 64)]
        groups.append(other)
        args['observations']['units'][0]['wolfi'] = groups
        baseline = first(ep.plan(**args))
        args['previous']['units'][0]['last_successful'] = {'basis': baseline['basis'], 'origin': origin()}
        before = first(ep.plan(**args))
        self.assertEqual(before['reason'], 'NOTHING_TO_DO')
        for field, value in (('evidence_sha256', 'f' * 64), ('run', '999'), ('attempt', '2'), ('sha', 'f' * 40)):
            changed = copy.deepcopy(args)
            changed['observations']['units'][0]['wolfi'][0]['origin'][field] = value
            result = ep.plan(**changed)
            after = first(result)
            with self.subTest(origin_field=field):
                self.assertEqual(after['reason'], 'NOTHING_TO_DO')
                self.assertFalse(after['selected'])
                self.assertEqual(after['stages'], [])
                self.assertEqual(after['basis'], before['basis'])
                self.assertEqual(after['cycle_key'], before['cycle_key'])
                self.assertEqual(after['origin']['wolfi'][0]['origin'][field], value)
                changed['observations']['units'][0]['wolfi'].reverse()
                self.assertEqual(ep.canonical(ep.plan(**changed)), ep.canonical(result))

    def test_conclusive_support_is_information_and_content_changes_request_evaluation(self):
        args = arguments(support=conclusive_support(), reference_date='2026-11-15')
        row = first(ep.plan(**args))
        self.assertEqual(row['reason'], 'ELIGIBLE')
        self.assertEqual({step['execution'] for step in row['stages']}, {'MANUAL_AUTHORIZATION_REQUIRED'})
        args['previous']['units'][0]['last_successful'] = {'basis': row['basis'], 'origin': origin()}
        args['observations']['units'][0]['facts']['release']['value'] = 'CURRENT'
        args['observations']['units'][0]['facts']['scan']['value'] = 'PASSED'
        args['support']['units'][0]['channels']['upstream_support']['evidence'][0]['read_at'] = '2026-11-15T12:01:00Z'
        self.assertEqual(first(ep.plan(**args))['reason'], 'NOTHING_TO_DO')
        args['support']['units'][0]['channels']['upstream_support']['evidence'][0]['sha256'] = '8' * 64
        changed = first(ep.plan(**args))
        self.assertEqual(changed['reason'], 'ELIGIBLE')
        self.assertEqual(changed['changes'], ['SUPPORT_CHANGED'])

    def test_native_wolfi_read_order_is_reused_and_changes_select(self):
        args = arguments()
        args['observations']['units'][0]['wolfi'] = wolfi([reading('old')])
        row = first(ep.plan(**args))
        args['previous']['units'][0]['last_successful'] = {'basis': row['basis'], 'origin': origin()}
        args['observations']['units'][0]['facts']['release']['value'] = 'CURRENT'
        args['observations']['units'][0]['facts']['scan']['value'] = 'PASSED'
        self.assertEqual(first(ep.plan(**args))['reason'], 'NOTHING_TO_DO')
        args['observations']['units'][0]['wolfi'][0]['records'].append(
            reading('new', digest='8' * 64, start='2026-11-15T12:02:00Z', end='2026-11-15T12:03:00Z'))
        with patch.object(ep.wolfi_observations, 'resolve', wraps=ep.wolfi_observations.resolve) as reused:
            result = first(ep.plan(**args))
        self.assertTrue(reused.called)
        self.assertEqual(result['reason'], 'ELIGIBLE')
        self.assertEqual(result['changes'], ['MONITOR_CHANGED'])

    def test_failed_overlapping_or_declared_disagreement_is_insufficient(self):
        later = reading('later', digest='8' * 64, start='2026-11-15T12:02:00Z', end='2026-11-15T12:03:00Z', outcome='http_403')
        overlap = reading('overlap', digest='8' * 64)
        declared = {'label': 'copy', 'method': 'declared', 'outcome': 'declared', 'sha256': '8' * 64,
                    'obtained_at_declared': '2026-11-15T12:03:00Z'}
        for item in (later, overlap, declared):
            args = arguments()
            args['observations']['units'][0]['wolfi'] = wolfi([reading('old'), item])
            with self.subTest(item=item['label']):
                row = first(ep.plan(**args))
                self.assertEqual(row['reason'], 'INSUFFICIENT_INFORMATION')
                self.assertFalse(row['selected'])

    def test_native_support_validator_and_missing_evidence_are_preserved(self):
        args = arguments(support=support_document(), reference_date='2026-11-15')
        with patch.object(ep, 'validate_document', wraps=ep.validate_document) as reused:
            result = ep.plan(**args)
        self.assertTrue(reused.called)
        self.assertTrue(all(row['reason'] == 'INSUFFICIENT_INFORMATION' for row in result['units']))
        for missing_date in (None, '2026-02-30'):
            args['reference_date'] = missing_date
            with self.assertRaisesRegex(ep.Refused, 'reference date'):
                ep.plan(**args)
        args['reference_date'] = '2026-11-15'
        args['support']['units'][0]['channels']['fix_available']['state'] = 'INSTALAVEL'
        with self.assertRaisesRegex(ep.Refused, 'catalog_support refused'):
            ep.plan(**args)


class WorkflowPlanTests(unittest.TestCase):
    def test_independent_read_uses_integrated_workflow_without_requiring_a_receipt(self):
        unit, members = next(row for row in UNITS if row[0] == 'go1-26')
        read = ep.chain(unit, members, SHA, 'dev-plan-test', CONFIG)[-1]
        self.assertEqual(read['workflow'], 'independent-read-dev.yml')
        self.assertEqual(read['inputs']['source_sha'], SHA)
        self.assertEqual(read['inputs']['units'], unit)
        self.assertIs(read['inputs']['observe_promotion'], True)
        self.assertEqual(set(read['bindings']), {'release', 'operation', 'operation_sha'})
        self.assertNotIn('receipt_sha256', read['inputs'] | read['bindings'])

    def test_reader_binds_real_inputs_and_every_member_with_three_separate_sha_roles(self):
        operation_sha = 'd' * 40  # Synthetic completed promotion result, never a plan literal.
        results = {'register': {'release_id': 'r101-a1'},
                   'promote': {'op_id': 'op-promote-r202-a1', 'workflow_sha': operation_sha}}
        for row in ep.plan(**arguments())['units']:
            read = row['stages'][-1]
            self.assertEqual(read['workflow_sha'], READER_SHA)
            self.assertEqual(read['inputs'], {'sha': READER_SHA, 'source_sha': SHA, 'units': row['unit'],
                                             'window': 'dev-plan-test', 'config_sha256': CONFIG,
                                             'observe_promotion': True})
            self.assertEqual(read['bindings']['release']['members'], row['members'])
            self.assertEqual(read['bindings']['release']['from_step'], 'register')
            self.assertEqual(read['bindings']['operation']['output'], 'op_id')
            self.assertEqual(read['bindings']['operation_sha']['from_step'], 'promote')
            self.assertEqual(read['bindings']['operation_sha']['output'], 'workflow_sha')
            self.assertTrue(all('member' not in b for b in read['bindings'].values()))
            self.assertFalse(read['inputs_resolved'])
            self.assertIsNone(read['interface_gap'])
            # Resolve only this fixture's already completed results; no future IDs in the plan.
            resolved = read['inputs'] | {key: results[b['from_step']][b['output']]
                                         for key, b in read['bindings'].items()}
            self.assertEqual((resolved['source_sha'], resolved['operation_sha'], resolved['sha']),
                             (SHA, operation_sha, READER_SHA))
            self.assertEqual(resolved['operation'], results['promote']['op_id'])
            self.assertTrue({'release', 'operation', 'operation_sha'}.isdisjoint(read['inputs']))

    def test_unknown_reader_commit_is_explicit_and_does_not_change_material_selection(self):
        known = ep.plan(**arguments())
        unknown = ep.plan(**arguments(reader_workflow_sha=None))
        for row in unknown['units']:
            read = row['stages'][-1]
            self.assertIsNone(read['workflow_sha'])
            self.assertNotIn('sha', read['inputs'] | read['bindings'])
            self.assertIn('reader workflow SHA', read['interface_gap'])
            self.assertFalse(read['inputs_resolved'])
        for document in (known, unknown):
            for row in document['units']:
                row.pop('stages')
        self.assertEqual(known, unknown)

    def test_reader_sha_is_validated_but_may_equal_source_sha(self):
        for value in ('', 'develop', 'C' * 40, 'a' * 39, 'a' * 41, True, 123):
            with self.subTest(value=value), self.assertRaisesRegex(ep.Refused, 'reader_workflow_sha'):
                ep.plan(**arguments(reader_workflow_sha=value))
        read = first(ep.plan(**arguments(reader_workflow_sha=SHA)))['stages'][-1]
        self.assertEqual(read['inputs']['sha'], SHA)
        self.assertIsNone(read['interface_gap'])

    def test_payload_names_and_types_match_the_workflows_at_the_reserved_base(self):
        read = []
        for step in first(ep.plan(**arguments()))['stages']:
            if not step['starts_dispatch']:
                continue
            read.append(step['workflow'])
            text = (ROOT / '.github/workflows' / step['workflow']).read_text()
            inputs = text.split('\n    inputs:\n', 1)[1].split('\npermissions:', 1)[0]
            chunks = re.split(r'^      ([a-z_][a-z0-9_]*):\s*$', inputs, flags=re.MULTILINE)
            schema = {chunks[index]: chunks[index + 1] for index in range(1, len(chunks), 2)}
            supplied = step['inputs'].keys() | step['bindings'].keys()
            self.assertTrue(supplied <= schema.keys(), step['workflow'])
            for name, definition in schema.items():
                if re.search(r'^        required: true$', definition, re.MULTILINE):
                    self.assertIn(name, supplied, (step['workflow'], name))
                if name in step['inputs']:
                    expected = bool if 'type: boolean' in definition else str
                    self.assertIs(type(step['inputs'][name]), expected)
        # Every workflow of the chain was read, the consumer smoke and the approval by policy among them.
        self.assertEqual(read, ['build-scan-publish-dev.yml', 'sign-dev.yml', 'release-register-dev.yml',
                                'consumer-smoke-dev.yml', 'approve-policy-dev.yml', 'promote-dev.yml',
                                'independent-read-dev.yml'])

    def test_the_consumer_smoke_and_the_approval_by_policy_take_exactly_the_inputs_of_their_workflows(self):
        """Every input the two workflow files require, each one a literal the plan has or a binding to a result."""
        for row in ep.plan(**arguments())['units']:
            smoke, approve = (row['stages'][ep.STAGES.index(name)] for name in ('consumer_smoke', 'approve'))
            self.assertEqual((smoke['workflow'], smoke['inputs']), ('consumer-smoke-dev.yml', {
                'sha': SHA, 'window': 'dev-plan-test', 'config_sha256': CONFIG, 'unit': row['unit']}))
            self.assertEqual({name: (item['from_step'], item['output']) for name, item in smoke['bindings'].items()},
                             {'release': ('register', 'release_id')})
            self.assertEqual((approve['workflow'], approve['inputs']), ('approve-policy-dev.yml', {
                'sha': SHA, 'units': row['unit'], 'window': 'dev-plan-test', 'config_sha256': CONFIG}))
            self.assertEqual({name: (item['from_step'], item['output']) for name, item in approve['bindings'].items()},
                             {'release': ('register', 'release_id'), 'smoke_runs': ('consumer_smoke', 'unit_run')})
            for step in (smoke, approve):
                self.assertEqual((step['starts_dispatch'], step['inputs_resolved'], step['interface_gap'],
                                  step['dispatch_group']), (True, False, None, step['stage']))
                declared = (ROOT / '.github/workflows' / step['workflow']).read_text().split(
                    '\n    inputs:\n', 1)[1].split('\npermissions:', 1)[0]
                names = re.findall(r'^      ([a-z_][a-z0-9_]*):\s*$', declared, flags=re.MULTILINE)
                blocks = re.split(r'(?m)^      (?=[a-z_][a-z0-9_]*:\s*$)', declared)[1:]
                required = sorted(block.split(':', 1)[0] for block in blocks if '        required: true\n' in block)
                self.assertEqual(sorted(step['inputs'].keys() | step['bindings'].keys()), required)
                # the optional mode of the smoke (#55) is the only input the plan does not fill; any other fails here
                self.assertEqual(sorted(set(names) - set(required)),
                                 ['mode'] if step['workflow'] == 'consumer-smoke-dev.yml' else [])
                self.assertEqual(declared.count('        required: true\n'), len(required))
            self.assertEqual(approve['depends_on'], ['consumer_smoke'])
            self.assertEqual(smoke['depends_on'], ['register'])

    def test_the_smoke_run_of_the_approval_is_a_binding_never_a_literal_and_no_stage_is_of_a_person(self):
        plan = ep.plan(**arguments())
        for row in plan['units']:
            approve = row['stages'][ep.STAGES.index('approve')]
            self.assertNotIn('smoke_runs', approve['inputs'])
            self.assertNotIn('digests', approve['inputs'] | approve['bindings'])
            self.assertEqual(approve['bindings']['smoke_runs'], {
                'from_step': 'consumer_smoke', 'output': 'unit_run',
                'resolve_when': 'consumer smoke run of this unit and this release, PASSED on every platform, '
                                'run and attempt read back',
                'format': 'UNIT=r<run_id>-a<attempt>, one pair per unit of the release, in the order of units'})
            # No run id is written anywhere in the two stages: a run is a result, and it comes from outside.
            for name in ('consumer_smoke', 'approve'):
                step = row['stages'][ep.STAGES.index(name)]
                self.assertFalse([value for value in step['inputs'].values()
                                  if re.search(r'r[0-9]+-a[0-9]+', str(value))], name)
            self.assertEqual({step['execution'] for step in row['stages']}, {'MANUAL_AUTHORIZATION_REQUIRED'})
        text = ep.canonical(plan)
        for word in ('OWNER', 'Owner', 'approve-dev.yml'):
            self.assertNotIn(word, text)
        self.assertIn('approval by policy', plan['authorization'])

    def test_stages_order_inputs_dependencies_and_required_stops(self):
        plan = ep.plan(**arguments())
        expected_workflows = ('build-scan-publish-dev.yml',) * 3 + (
            'sign-dev.yml', 'release-register-dev.yml', 'consumer-smoke-dev.yml', 'approve-policy-dev.yml',
            'promote-dev.yml', 'independent-read-dev.yml')
        self.assertEqual(ep.STAGES, ('build', 'scan', 'publish', 'sign', 'register', 'consumer_smoke', 'approve',
                                     'promote', 'independent_read'))
        for row in plan['units']:
            steps = row['stages']
            self.assertEqual([s['stage'] for s in steps], list(ep.STAGES))
            self.assertEqual(tuple(s['workflow'] for s in steps), expected_workflows)
            self.assertEqual([s['stage'] for s in steps if s['starts_dispatch']],
                             ['build', 'sign', 'register', 'consumer_smoke', 'approve', 'promote', 'independent_read'])
            self.assertIs(steps[0]['inputs']['publish'], True)
            self.assertEqual(steps[0]['inputs']['unit'], row['unit'])
            self.assertNotIn('units', steps[0]['inputs'])
            for index, step in enumerate(steps):
                self.assertTrue((ROOT / '.github/workflows' / step['workflow']).is_file())
                self.assertEqual(step['workflow_sha'], READER_SHA if step['stage'] == 'independent_read' else SHA)
                self.assertEqual(step['depends_on'], [ep.STAGES[index - 1]] if index else [])
                self.assertEqual(step['stop_on'], list(ep.STOPS))
                self.assertEqual(step['execution'], 'MANUAL_AUTHORIZATION_REQUIRED')
        self.assertIn('share one run', plan['execution_model'])
        self.assertIn('none granted', plan['authorization'])

    def test_future_digests_and_build_run_are_bindings_never_fabricated_inputs(self):
        steps = first(ep.plan(**arguments()))['stages']
        sign, register, smoke, approve, promote, read = steps[3:]
        self.assertNotIn('build_run', sign['inputs'])
        self.assertNotIn('digests', sign['inputs'])
        self.assertEqual(sign['bindings']['digests']['members'], list(FIRST[1]))
        self.assertEqual(sign['bindings']['build_run']['from_step'], 'build')
        self.assertEqual(register['bindings']['release']['format'], 'r<run_id>-a<attempt>')
        self.assertEqual(register['bindings']['signature']['from_step'], 'sign')
        self.assertEqual(smoke['bindings']['release'], approve['bindings']['release'])
        self.assertEqual((smoke['bindings']['release']['from_step'], smoke['bindings']['release']['output']),
                         ('register', 'release_id'))
        self.assertEqual((approve['bindings']['smoke_runs']['from_step'], approve['bindings']['smoke_runs']['output']),
                         ('consumer_smoke', 'unit_run'))
        self.assertNotIn('smoke_runs', approve['inputs'])
        self.assertNotIn('release', smoke['inputs'] | approve['inputs'] | promote['inputs'])
        self.assertIn('approval by policy', promote['bindings']['release']['resolve_when'])
        self.assertEqual(read['bindings']['operation_sha']['from_step'], 'promote')
        self.assertTrue(all(not step['inputs_resolved'] for step in steps[3:]))
        self.assertEqual(read['bindings']['release']['members'], list(FIRST[1]))
        self.assertNotIn('runtime_digest', read['inputs'] | read['bindings'])
        self.assertNotIn('dev_digest', read['inputs'] | read['bindings'])

    def test_future_catalog_shapes_read_the_complete_unit_without_runtime_dev_inputs(self):
        unit, members = 'example-unit', ('example-a', 'example-b', 'example-c')
        def ask(arguments):
            entries = [{'unit_id': unit, 'members': list(members)}]
            return 0, {'schema_version': 1, 'units': entries, 'valid': True, 'artifacts': list(members)}
        args = arguments(ask=ask)
        args['policy']['units'] = [{'unit': unit, 'members': list(members)}]
        args['observations']['units'] = [{**args['observations']['units'][0], 'unit': unit}]
        args['previous']['units'] = [{'unit': unit, 'last_successful': None, 'cycles': []}]
        row = first(ep.plan(**args))
        self.assertEqual(row['members'], list(members))
        read = row['stages'][-1]
        self.assertIsNone(read['interface_gap'])
        self.assertEqual(read['inputs']['units'], unit)
        self.assertEqual(read['bindings']['release']['members'], list(members))

    def test_every_stop_rule_has_a_specific_contract(self):
        self.assertEqual(set(ep.STOPS), {
            'FIRST_FAILURE_STOP_UNIT', 'UNKNOWN_RESULT_RECONCILE_BEFORE_RETRY', 'BLOCKED_UNIT_NO_CHAIN',
            'UNRESOLVED_INPUT_NO_DISPATCH', 'SOURCE_OR_POLICY_DRIFT_REPLAN', 'MANUAL_AUTHORIZATION_REQUIRED',
            'CURRENT_TRUST_AND_SCAN_EVIDENCE_REQUIRED'})


class DeterminismTests(unittest.TestCase):
    def test_support_arrays_and_previous_stage_order_do_not_change_the_bytes(self):
        args = arguments(support=conclusive_support(), reference_date='2026-11-15')
        row = first(ep.plan(**args))
        args['previous']['units'][0]['cycles'] = [cycle(row, ('build',))]
        expected = ep.canonical(ep.plan(**args))
        changed = copy.deepcopy(args)
        changed['support']['units'].reverse()
        for item in changed['support']['units']:
            for arch in item['channels']['fix_installable']['architectures'].values():
                arch['evidence'].reverse()
        self.assertEqual(ep.canonical(ep.plan(**changed)), expected)

    def test_inconclusive_cycle_correlation_still_names_source_and_window(self):
        args = arguments(observations={'schema_version': 1, 'units': []})
        old = ep.plan(**args)
        args['source_sha'] = 'e' * 40
        new = ep.plan(**args)
        self.assertNotEqual(new['correlation_key'], old['correlation_key'])
        args['window'] = 'another-window'
        self.assertNotEqual(ep.plan(**args)['correlation_key'], new['correlation_key'])

    def test_twice_and_reordered_inputs_are_byte_identical(self):
        args = settled()
        args['observations']['units'][0]['facts']['components']['value'] = 'a' * 64
        args['observations']['units'][0]['wolfi'] = wolfi([reading('one'), reading('two')])
        expected = ep.canonical(ep.plan(**args)).encode()
        self.assertEqual(ep.canonical(ep.plan(**args)).encode(), expected)
        altered = copy.deepcopy(args)
        for name in ('observations', 'previous', 'policy'):
            altered[name]['units'].reverse()
        for item in altered['policy']['units']:
            item['members'].reverse()
        altered['observations']['units'][-1]['wolfi'][0]['records'].reverse()
        self.assertEqual(ep.canonical(ep.plan(**altered)).encode(), expected)
        self.assertEqual(json.loads(expected)['schema_version'], 1)


# Run the real command with a PEP 578 guard: only catalogue CLI subprocesses are
# admitted; network, other processes and file writes are refused. Controls prove
# the guard itself without performing the forbidden effect.
PROBE = r'''
import importlib.util, json, os, subprocess, sys
script, cli, control, *arguments = sys.argv[1:]
spawn_implementation = subprocess.Popen._posix_spawn.__code__
def guard(event, args):
    if event.startswith('socket.') or event in ('os.system', 'os.fork', 'pty.spawn'):
        raise PermissionError('forbidden effect: ' + event)
    if event in ('subprocess.Popen', 'os.posix_spawn'):
        # The spawn audit omits file_actions: only Popen's implementation may use it.
        if event == 'os.posix_spawn' and sys._getframe(1).f_code is not spawn_implementation:
            raise PermissionError('forbidden direct posix_spawn')
        executable, command = args[:2]
        if executable != cli or command[0] != cli or not (
                command[1:] == ['--version'] or
                command[1:3] in (['units', 'list'], ['units', 'validate']) and command[-2:] == ['--format', 'json']):
            raise PermissionError('forbidden process')
    if event == 'open':
        path, mode, flags = args
        if (mode and any(c in mode for c in 'wax+')) or flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC):
            raise PermissionError('forbidden file write')
sys.addaudithook(guard)
if control == 'catalog-spawn':
    import subprocess
    sys.exit(subprocess.run([cli, '--version'], close_fds=False).returncode)
if control:
    try:
        if control == 'network':
            import socket
            socket.socket()
        elif control == 'process':
            import subprocess
            subprocess.run([sys.executable, '-c', 'pass'])
        elif control == 'spawn':
            os.posix_spawn(sys.executable, [sys.executable, '-c', 'pass'], os.environ)
        elif control == 'spawn-arguments':
            os.posix_spawn(cli, [cli, '--version', '--forbidden'], os.environ)
        elif control == 'spawn-catalog':
            child = os.posix_spawn(cli, [cli, '--version'], os.environ)
            os.waitpid(child, 0)
        elif control == 'spawn-file-actions':
            child = os.posix_spawn(cli, [cli, '--version'], os.environ, file_actions=[
                (os.POSIX_SPAWN_OPEN, 1, arguments[0],
                 os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)])
            os.waitpid(child, 0)
        else:
            open('must-not-exist', 'w')
    except PermissionError:
        print('CONTROL_BLOCKED')
        sys.exit(0)
    sys.exit(9)
spec = importlib.util.spec_from_file_location('execution_plan_probe', script)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
sys.exit(module.main(['--cli', cli, *arguments]))
'''


class CommandTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='execution-plan-')
        self.addCleanup(self.temp.cleanup)
        self.directory = Path(self.temp.name)
        self.cli = str(Path(sys.executable).parent / 'distroless-factory')
        self.argv = ['--source-sha', SHA, '--window', 'dev-plan-test', '--config-sha256', CONFIG,
                     '--reader-workflow-sha', READER_SHA]
        for name, value in (('policy', policy()), ('observations', observations()), ('previous-state', previous())):
            path = self.directory / (name + '.json')
            path.write_text(ep.canonical(value))
            self.argv.extend(['--' + name, str(path)])

    def test_installed_cli_executes_real_command_twice_under_effect_guard(self):
        require_pinned = REVISION is not None
        self.assertTrue(require_pinned, 'install a pinned wheel of the tested revision, not PYTHONPATH/src')
        command = [sys.executable, '-I', '-B', '-c', PROBE, str(SCRIPT), self.cli, '', *self.argv]
        first_run = subprocess.run(command, cwd=self.directory, capture_output=True, check=False)
        second_run = subprocess.run(command, cwd=self.directory, capture_output=True, check=False)
        self.assertEqual((first_run.returncode, first_run.stderr), (0, b''))
        self.assertEqual((second_run.returncode, second_run.stderr), (0, b''))
        self.assertEqual(first_run.stdout, second_run.stdout)
        plan = json.loads(first_run.stdout)
        self.assertEqual([r['unit'] for r in plan['units']], [unit for unit, _ in UNITS])
        self.assertTrue(all(r['selected'] for r in plan['units']))
        for row in plan['units']:
            self.assertEqual(row['stages'][-1]['inputs']['sha'], READER_SHA)
            self.assertEqual(row['stages'][-1]['inputs']['source_sha'], SHA)
        self.assertEqual(sorted(p.name for p in self.directory.iterdir()),
                         ['observations.json', 'policy.json', 'previous-state.json'])

    def test_effect_guard_allows_catalogue_cli_with_posix_spawn(self):
        expected = subprocess.run([self.cli, '--version'], cwd=self.directory,
                                  capture_output=True, check=False)
        self.assertEqual((expected.returncode, expected.stderr), (0, b''))
        done = subprocess.run([sys.executable, '-I', '-B', '-c', PROBE, str(SCRIPT),
                               self.cli, 'catalog-spawn'], cwd=self.directory,
                              capture_output=True, check=False)
        self.assertEqual((done.returncode, done.stdout, done.stderr),
                         (0, expected.stdout, b''))

    def test_effect_guard_positive_controls(self):
        for control in ('network', 'process', 'spawn', 'spawn-arguments', 'spawn-catalog', 'write'):
            done = subprocess.run([sys.executable, '-I', '-B', '-c', PROBE, str(SCRIPT), self.cli, control],
                                  cwd=self.directory, capture_output=True, text=True, check=False)
            with self.subTest(control=control):
                self.assertEqual((done.returncode, done.stdout, done.stderr), (0, 'CONTROL_BLOCKED\n', ''))
        self.assertFalse((self.directory / 'must-not-exist').exists())

    def test_effect_guard_refuses_direct_spawn_file_actions_outside_cwd(self):
        child_cwd = self.directory / 'child'
        child_cwd.mkdir()
        output = self.directory / 'must-not-exist'
        done = subprocess.run([sys.executable, '-I', '-B', '-c', PROBE, str(SCRIPT),
                               self.cli, 'spawn-file-actions', str(output)],
                              cwd=child_cwd, capture_output=True, text=True, check=False)
        self.assertEqual((done.returncode, done.stdout, done.stderr),
                         (0, 'CONTROL_BLOCKED\n', ''))
        self.assertFalse(output.exists())

    def test_version_mismatch_and_invalid_json_fail_with_no_plan(self):
        cases = [('duplicate', '{"schema_version":1,"schema_version":1,"units":[]}'),
                 ('nonfinite', '{"schema_version":1,"units":[],"bad":NaN}'),
                 ('broken', '{')]
        path = self.directory / 'observations.json'
        for name, text in cases:
            path.write_text(text)
            out, err = io.StringIO(), io.StringIO()
            with self.subTest(name=name), patch.object(ep, 'installed_cli', return_value=real):
                code = ep.main(['--cli', self.cli, *self.argv], stdout=out, stderr=err)
                self.assertEqual((code, out.getvalue()), (1, ''))
                self.assertIn('execution_plan:', err.getvalue())
        with patch.object(ep.subprocess, 'run', return_value=subprocess.CompletedProcess([], 0, 'revision unavailable\n', '')):
            with self.assertRaisesRegex(ep.Refused, 'version/revision'):
                ep.installed_cli(self.cli, SHA)

    def test_source_analysis_has_no_network_writer_or_other_process_path(self):
        tree = ast.parse(SCRIPT.read_text())
        imports = {node.module for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)}
        imports |= {alias.name for node in ast.walk(tree) if isinstance(node, ast.Import) for alias in node.names}
        self.assertFalse(imports & {'socket', 'urllib', 'requests', 'boto3', 'botocore', 'time', 'random', 'uuid'})
        calls = [node for node in ast.walk(tree) if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                 and isinstance(node.func.value, ast.Name) and node.func.value.id == 'subprocess']
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0].func.attr, 'run')
        self.assertEqual(ast.unparse(calls[0].args[0]), "[cli, '--version']")
        self.assertFalse(any(isinstance(n, ast.Attribute) and n.attr in ('write_text', 'write_bytes', 'unlink', 'mkdir')
                             for n in ast.walk(tree)))


if __name__ == '__main__':
    unittest.main()
