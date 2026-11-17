"""The composition of the cycle (#179): the real plan resolver, the real core and the real adapter, linked.

The plans are written by the plan resolver itself, run here over a synthetic catalog of two
units; the results are synthetic, in the interface of the core; the adapter prepares, in
dry-run, the documents this module writes, against the workflow files of this tree. Nothing
is dispatched and no service is read. The observer is not part of this composition yet.
"""
import ast
import contextlib
import copy
import hashlib
import importlib.util
import io
import itertools
import json
from pathlib import Path
import random
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / 'pipeline/scripts'


def load(name):
    spec = importlib.util.spec_from_file_location(name, SCRIPTS / f'{name}.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


cc = load('cycle_composition')
ep = load('execution_plan')
core, adapter = cc.core, cc.adapter
STAGES = core.STAGES
SOURCE, LATER = 'a1' * 20, 'b2' * 20
CONFIG, WINDOW = 'd4' * 32, 'synthetic-window'
CATALOG = (('alpha', ('alpha', 'alpha-dev')), ('beta', ('beta', 'beta-dev')))
DECLARED = dict(cc.CANDIDATES)
# A decision that does not exist: used only to show what lies behind the refusal of the stop conditions.
IF_DECIDED = {**cc.STOP_DECISIONS, 'SOURCE_OR_POLICY_DRIFT_REPLAN': 'COMPOSITION',
              'CURRENT_TRUST_AND_SCAN_EVIDENCE_REQUIRED': 'WORKFLOW_GATES'}


def sha256(text):
    return hashlib.sha256(text.encode()).hexdigest()


def ask(arguments):
    """The answers of the installed CLI for a catalog of two units, as catalog_unit reads them."""
    version = ep.catalog_unit.SCHEMA_VERSION
    units = [{'unit_id': unit, 'members': list(members)} for unit, members in CATALOG]
    if arguments[0] == 'list':
        return 0, {'schema_version': version, 'units': units}
    found = [unit for unit in units if unit['members'] == list(arguments[1:])]
    return 0, {'schema_version': version, 'valid': True, 'units': found, 'artifacts': list(arguments[1:])}


def origin():
    return {'sha': SOURCE, 'run': '77', 'attempt': '1', 'evidence_sha256': 'e5' * 32}


def resolver_plan(facts_of=('alpha', 'beta')):
    """What execution_plan.plan writes for the catalog, each named unit with every fact and a first cycle."""
    values = dict(zip(ep.FACTS, ('4' * 64, '5' * 64, '6' * 64, 'ABSENT', 'ABSENT', 'CLEAR')))
    observations = {'schema_version': 1, 'units': [
        {'unit': unit, 'facts': {name: {'value': value, 'origin': origin()} for name, value in values.items()}}
        for unit in facts_of]}
    previous = {'schema_version': 1, 'units': [{'unit': unit, 'last_successful': None, 'cycles': []}
                                               for unit, _ in CATALOG]}
    policy = {'policy': 'promotion', 'schema_version': 1, 'environment': 'DEV', 'enabled': True, 'soak_hours': 0,
              'units': [{'unit': unit, 'members': list(members)} for unit, members in CATALOG]}
    return ep.plan(source_sha=SOURCE, window=WINDOW, config_sha256=CONFIG, policy=policy, observations=observations,
                   previous=previous, ask=ask)


def with_the_read_the_adapter_admits(plan):
    """The same plan with the last stage as the resolver would have to write it for independent-read-dev.yml.

    The resolver does not write this today: it plans inspect-dev.yml. The edit is of the test.
    """
    plan = copy.deepcopy(plan)
    for unit in plan['units']:
        if unit['stages']:
            last = unit['stages'][-1]
            last['workflow'] = 'independent-read-dev.yml'
            last['inputs'] = {'sha': SOURCE, 'window': WINDOW, 'config_sha256': CONFIG, 'source_sha': SOURCE,
                              'units': unit['unit']}
            last['bindings'] = {name: {'from_step': step, 'output': output, 'resolve_when': 'read back'}
                                for name, (step, output) in {'release': ('build', 'release_id'),
                                                             'operation': ('promote', 'op_id'),
                                                             'operation_sha': ('promote', 'workflow_sha')}.items()}
    return plan


def put(document, path, value):
    document = copy.deepcopy(document)
    place = document
    for key in path[:-1]:
        place = place[key]
    place[path[-1]] = value
    return document


def proven(core_plan, name, upto=STAGES[-1], number=1, at=None, own=None):
    """The results of a healthy chain of one unit of a core plan, up to a stage and including it.

    number names the runs; own, when given, names the run of the signature, the one stage a batch runs unit by unit.
    """
    entry = next(unit for unit in core_plan['units'] if unit['unit'] == name)
    results, before, release = [], None, None
    for index, stage in enumerate(STAGES[:STAGES.index(upto) + 1]):
        run = str((1 if index < 3 else index) * 1000 + (own if own and stage == 'sign' else number))
        release = release or f'r{run}-a1'
        outputs = {'build': {'release_id': release, 'evidence_reference': f'run-{run}#artifact:build-{name}'},
                   'scan': {'evidence_reference': f'run-{run}#artifact:scan-{name}'}, 'publish': {},
                   'sign': {'evidence_reference': f'run-{run}#artifact:signing-{name}'},
                   'promote': {'release_id': release, 'op_id': f'op-promote-r{run}-a1', 'attestation': 'PROMOTED',
                               'unit_outcome': 'PROMOTED'}}.get(stage, {'release_id': release})
        proof = {'sha256': sha256(f'{name} {stage} {run}'), 'origin': f'artifact of run {run}'}
        results.append({
            'unit': name, 'stage': stage, 'status': 'SUCCEEDED', 'failure': None,
            'identity': {'workflow': entry['chain'][index]['workflow'], 'run_id': run, 'attempt': '1',
                         'workflow_sha': (at or {}).get(stage, SOURCE), 'source_sha': SOURCE},
            'previous': before, 'digests': {member: 'sha256:' + sha256(member) for member in entry['members']},
            'evidence': proof, 'outputs': outputs})
        before = {'stage': stage, 'run_id': run, 'attempt': '1', 'evidence_sha256': proof['sha256']}
    return results


def results_of(core_plan, results):
    return {'schema_version': 1, 'cycle': core_plan['cycle'], 'results': list(results)}


PLAN = resolver_plan()
READY = with_the_read_the_adapter_admits(PLAN)
CORE_PLAN, _ = cc.to_core_plan(READY, IF_DECIDED)


class Case(unittest.TestCase):
    maxDiff = None

    def refused(self, call, link, code, where=None):
        with self.assertRaises(cc.Refused) as caught:
            call()
        self.assertEqual((caught.exception.link, caught.exception.code), (link, code), caught.exception)
        if where is not None:
            self.assertEqual(caught.exception.where, where)


class CandidateTests(Case):
    def test_the_candidates_are_the_three_commits_this_composition_was_written_against(self):
        self.assertEqual(cc.check_candidates(DECLARED), cc.CANDIDATES)
        self.assertEqual(sorted(cc.CANDIDATES), ['actions_adapter', 'orchestrator', 'plan_resolver'])
        self.assertTrue(all(len(sha) == 40 and set(sha) <= set('0123456789abcdef') for sha in cc.CANDIDATES.values()))
        self.assertEqual(sorted(cc.NOT_COMPOSED), ['observer'])

    def test_a_commit_of_a_component_that_is_not_the_declared_one_refuses_the_report(self):
        for name in cc.CANDIDATES:
            for other in (LATER, cc.CANDIDATES[name][:39], cc.CANDIDATES[name].upper(), None, 1):
                with self.subTest(component=name, other=other):
                    self.refused(lambda: cc.check_candidates({**DECLARED, name: other}), 'candidates',
                                 'CANDIDATE_SHA_DIVERGES', name)
                    found = cc.compose({**DECLARED, name: other}, READY, results_of(CORE_PLAN, []), IF_DECIDED)
                    self.assertEqual((found['accepted'], found['refusal'], found['adapter_document'], found['prepared']),
                                     (False, {'link': 'candidates', 'code': 'CANDIDATE_SHA_DIVERGES', 'where': name},
                                      None, []))
        self.refused(lambda: cc.check_candidates({**DECLARED, 'observer': LATER}), 'candidates', 'FIELD_UNKNOWN')
        self.refused(lambda: cc.check_candidates({'orchestrator': DECLARED['orchestrator']}), 'candidates', 'FIELD_MISSING')
        self.refused(lambda: cc.check_candidates(list(DECLARED)), 'candidates', 'NOT_AN_OBJECT')


class PlanOfTheResolverTests(Case):
    def test_the_fixture_is_a_plan_the_resolver_writes_with_two_eligible_units(self):
        self.assertEqual([(unit['unit'], unit['reason'], len(unit['stages'])) for unit in PLAN['units']],
                         [('alpha', 'ELIGIBLE', 8), ('beta', 'ELIGIBLE', 8)])
        self.assertEqual((tuple(PLAN), tuple(PLAN['units'][0]), tuple(PLAN['units'][0]['stages'][0])),
                         (cc.PLAN_KEYS, cc.UNIT_KEYS, cc.STAGE_KEYS))
        self.assertEqual((ep.STAGES, set(ep.STOPS) >= set(core.STOPS), len(ep.STOPS)), (STAGES, True, 7))

    def test_a_stop_condition_with_no_decided_translation_refuses_the_plan_and_the_core_is_not_relaxed(self):
        self.refused(lambda: cc.to_core_plan(PLAN), 'plan', 'STOP_CONDITION_NOT_DECIDED',
                     'unit alpha CURRENT_TRUST_AND_SCAN_EVIDENCE_REQUIRED')
        self.assertEqual(sorted(cc.STOP_DECISIONS), sorted(core.STOPS))
        self.assertEqual(set(cc.STOP_DECISIONS.values()), {'ORCHESTRATOR'})
        for name in ('SOURCE_OR_POLICY_DRIFT_REPLAN', 'CURRENT_TRUST_AND_SCAN_EVIDENCE_REQUIRED'):
            with self.subTest(only=name):
                one = {**cc.STOP_DECISIONS, name: 'SOMEONE'}
                self.refused(lambda: cc.to_core_plan(READY, one), 'plan', 'STOP_CONDITION_NOT_DECIDED')
        found = cc.compose(DECLARED, PLAN, results_of(CORE_PLAN, []))
        self.assertEqual((found['accepted'], found['refusal']['code'], found['core_plan'], found['adapter_document']),
                         (False, 'STOP_CONDITION_NOT_DECIDED', None, None))
        # A decision cannot take from the core a condition it enforces, nor hand it one it does not know.
        self.refused(lambda: cc.to_core_plan(READY, {**IF_DECIDED, core.STOPS[0]: 'SOMEONE'}), 'plan',
                     'STOP_CONDITION_OF_THE_CORE_MISSING')
        self.refused(lambda: cc.to_core_plan(READY, {**IF_DECIDED, 'SOURCE_OR_POLICY_DRIFT_REPLAN': 'ORCHESTRATOR'}),
                     'plan', 'STOP_CONDITION_OF_THE_CORE_MISSING')
        self.assertEqual(core.STOPS, ('FIRST_FAILURE_STOP_UNIT', 'UNKNOWN_RESULT_RECONCILE_BEFORE_RETRY',
                                      'BLOCKED_UNIT_NO_CHAIN', 'UNRESOLVED_INPUT_NO_DISPATCH',
                                      'MANUAL_AUTHORIZATION_REQUIRED'))

    def test_behind_the_stop_conditions_the_independent_read_the_resolver_plans_cannot_be_carried(self):
        self.refused(lambda: cc.to_core_plan(PLAN, IF_DECIDED), 'plan', 'BINDING_SELECTS_ONE_MEMBER',
                     'unit alpha stage independent_read binding dev_digest')
        self.assertEqual(PLAN['units'][0]['stages'][-1]['workflow'], 'inspect-dev.yml')
        self.assertNotIn('inspect-dev.yml', [name for name, _ in adapter.CHAIN])

    def test_each_difference_is_translated_as_the_table_says(self):
        translated, left = cc.to_core_plan(READY, IF_DECIDED)
        self.assertEqual((left, translated['cycle'], translated['source_sha'], translated['stop_on']),
                         ([], PLAN['correlation_key'], SOURCE, list(core.STOPS)))
        self.assertEqual([(unit['unit'], unit['origin'], unit['batch']) for unit in translated['units']],
                         [('alpha', origin(), None), ('beta', origin(), None)])
        sign, theirs = translated['units'][0]['chain'][3], READY['units'][0]['stages'][3]
        self.assertEqual((sign['workflow'], sign['inputs']), (theirs['workflow'], theirs['inputs']))
        self.assertEqual(sign['bindings'], {name: {'from_stage': binding['from_step'], 'output': binding['output']}
                                           for name, binding in theirs['bindings'].items()})
        self.assertEqual(sorted(sign), ['bindings', 'inputs', 'stage', 'workflow'])
        self.assertEqual(core.read_plan(translated)['cycle'], PLAN['correlation_key'])
        self.assertEqual([name for name, _ in cc.DIFFERENCES], [
            'cycle key', 'origin of a unit', 'stop conditions', 'binding source', 'binding detail', 'way of running',
            'commit of a stage', 'interface gap', 'empty input', 'not consumed', 'batch'])
        register, planned = translated['units'][0]['chain'][4], READY['units'][0]['stages'][4]
        self.assertEqual((planned['inputs']['units'], planned['inputs']['signatures']), ('', ''))
        self.assertEqual(register['inputs'], {'sha': SOURCE, 'unit': 'alpha'})

    def test_a_unit_the_resolver_left_out_with_no_source_fact_is_listed_and_not_carried(self):
        partial = with_the_read_the_adapter_admits(resolver_plan(facts_of=('alpha',)))
        self.assertEqual([(unit['unit'], unit['reason']) for unit in partial['units']],
                         [('alpha', 'ELIGIBLE'), ('beta', 'INSUFFICIENT_INFORMATION')])
        translated, left = cc.to_core_plan(partial, IF_DECIDED)
        self.assertEqual(([unit['unit'] for unit in translated['units']], left),
                         (['alpha'], [{'unit': 'beta', 'reason': 'INSUFFICIENT_INFORMATION',
                                       'why': 'NO_SOURCE_FACT_TO_NAME_ITS_ORIGIN'}]))
        # Insufficient information is never nothing to do, and never a chain.
        found = cc.compose(DECLARED, partial, results_of(translated, []), IF_DECIDED)
        self.assertEqual(([item['units'] for item in found['prepared']], found['units_not_carried']), ([['alpha']], left))

    def test_what_the_plan_says_outside_the_declared_format_or_the_assumed_way_of_running_is_refused(self):
        stage = ['units', 0, 'stages', 3]
        cases = [
            (['priority'], 1, 'FIELD_UNKNOWN'), (['units', 0, 'retry'], True, 'FIELD_UNKNOWN'),
            (stage + ['timeout'], 5, 'FIELD_UNKNOWN'), (stage + ['bindings', 'digests', 'transform'], 'x', 'FIELD_UNKNOWN'),
            (['mode'], 'execute', 'MODE'), (['units'], {}, 'UNITS'),
            (['schema_version'], 2, 'SCHEMA_VERSION'), (['schema_version'], True, 'SCHEMA_VERSION'),
            (['schema_version'], '1', 'SCHEMA_VERSION'), (['schema_version'], 1.0, 'SCHEMA_VERSION'),
            (['schema_version'], None, 'SCHEMA_VERSION'), (['schema_version'], 0, 'SCHEMA_VERSION'),
            (stage + ['interface_gap'], 'sign-dev.yml takes one unit', 'INTERFACE_GAP'),
            (stage + ['execution'], 'AUTOMATIC', 'EXECUTION'),
            (['units', 0, 'stages', 5, 'execution'], 'MANUAL_AUTHORIZATION_REQUIRED', 'EXECUTION'),
            (stage + ['dispatch_group'], 'build_scan_publish', 'WAY_OF_RUNNING'),
            (['units', 0, 'stages', 1, 'starts_dispatch'], True, 'WAY_OF_RUNNING'),
            (stage + ['starts_dispatch'], False, 'WAY_OF_RUNNING'),
            (stage + ['depends_on'], ['build'], 'WAY_OF_RUNNING'), (stage + ['depends_on'], [], 'WAY_OF_RUNNING'),
            (stage + ['stage'], 'register', 'STAGE_ORDER'),
            (stage + ['bindings', 'digests', 'members'], ['alpha'], 'BINDING_MEMBERS'),
            (stage + ['bindings', 'digests', 'member'], 'alpha', 'BINDING_SELECTS_ONE_MEMBER'),
            (stage + ['stop_on'], ['FIRST_FAILURE_STOP_UNIT'], 'STOP_CONDITION_OF_THE_CORE_MISSING'),
            (stage + ['stop_on'], list(ep.STOPS) + ['CONTINUE'], 'STOP_CONDITION_NOT_DECIDED'),
            (['units', 0, 'stop_on'], 'FIRST_FAILURE_STOP_UNIT', 'STOP_ON'),
            (['units', 0, 'origin'], {'facts': {}}, 'ORIGIN_OF_A_SELECTED_UNIT_MISSING'),
            (['units', 0, 'stages'], READY['units'][0]['stages'][:7], 'STAGE_ORDER'),
            (['environment'], 'HOM', 'CORE_REFUSES_ENVIRONMENT'), (['source_sha'], 'develop', 'CORE_REFUSES_SOURCE_SHA'),
            (['correlation_key'], None, 'CORE_REFUSES_CYCLE'), (['units', 0, 'reason'], 'BLOCKED',
                                                                 'CORE_REFUSES_REASON_CONTRADICTS_SELECTION'),
            (stage + ['bindings', 'digests', 'from_step'], 'register', 'CORE_REFUSES_BINDING_NOT_FROM_AN_EARLIER_STAGE'),
            (stage + ['bindings', 'digests', 'output'], 'built_digests', 'CORE_REFUSES_BINDING_OUTPUT_UNKNOWN'),
            (stage + ['inputs', 'unit'], ['alpha'], 'CORE_REFUSES_INPUTS'), (stage + ['inputs'], [], 'INPUTS'),
        ]
        for path, value, code in cases:
            with self.subTest(path=path, code=code):
                self.refused(lambda: cc.to_core_plan(put(READY, path, value), IF_DECIDED), 'plan', code)
        for keys, path in ((cc.PLAN_KEYS, []), (cc.UNIT_KEYS, ['units', 0]), (cc.STAGE_KEYS, ['units', 0, 'stages', 3]),
                           (cc.BINDING_KEYS, ['units', 0, 'stages', 3, 'bindings', 'digests'])):
            for key in keys:
                with self.subTest(missing=key, at=path):
                    without = copy.deepcopy(READY)
                    place = without
                    for step in path:
                        place = place[step]
                    del place[key]
                    self.refused(lambda: cc.to_core_plan(without, IF_DECIDED), 'plan', 'FIELD_MISSING')

    def test_a_plan_of_another_version_is_refused_before_anything_is_translated_or_prepared(self):
        """The translation writes the version of the core, so the version it is given cannot be taken for granted."""
        results = results_of(CORE_PLAN, [])
        control = cc.compose(DECLARED, READY, results, IF_DECIDED)
        self.assertEqual((control['accepted'], control['core_plan']['schema_version'], len(control['prepared'])), (True, 1, 2))
        for version in (2, True, '1', 1.0, None, 0, [1]):
            with self.subTest(version=version):
                found = cc.compose(DECLARED, put(READY, ['schema_version'], version), results, IF_DECIDED)
                self.assertEqual((found['accepted'], found['refusal'], found['core_plan'], found['adapter_document'],
                                  found['prepared']),
                                 (False, {'link': 'plan', 'code': 'SCHEMA_VERSION', 'where': 'plan.schema_version'},
                                  None, None, []))
        # The plan the resolver writes today is refused for its version before its stop conditions are read.
        self.refused(lambda: cc.to_core_plan(put(PLAN, ['schema_version'], 2)), 'plan', 'SCHEMA_VERSION')
        self.assertEqual((PLAN['schema_version'], cc.PLAN_SCHEMA_VERSION, core.SCHEMA_VERSION), (1, 1, 1))

    def test_the_plan_given_is_not_changed(self):
        before = copy.deepcopy(READY)
        cc.compose(DECLARED, READY, results_of(CORE_PLAN, proven(CORE_PLAN, 'alpha', 'sign')), IF_DECIDED)
        self.assertEqual(READY, before)


class StepsOfTheAdapterTests(Case):
    def prepared(self, found):
        """What the adapter itself says of the document, in dry-run, against the workflow files of this tree."""
        return adapter.prepare_document(found['adapter_document'], ROOT / adapter.WORKFLOWS_DIRECTORY)

    def walk(self, upto):
        results = proven(CORE_PLAN, 'alpha', upto) if upto else []
        return cc.next_steps(CORE_PLAN, results_of(CORE_PLAN, results + proven(CORE_PLAN, 'beta', number=2)))

    def test_each_action_of_the_core_is_a_step_a_pending_action_or_a_result_to_observe(self):
        expected = [(None, 'build', 'step'), ('build', 'scan', 'observe'), ('scan', 'publish', 'observe'),
                    ('publish', 'sign', 'step'), ('sign', 'register', 'step'), ('register', 'approve', 'pending'),
                    ('approve', 'promote', 'pending'), ('promote', 'independent_read', 'step')]
        for upto, stage, kind in expected:
            with self.subTest(next=stage):
                found = self.walk(upto)
                self.assertEqual(([item['stage'] for item in found['prepared']],
                                  [item['stage'] for item in found['pending_for_the_operator']],
                                  [item['stage'] for item in found['to_observe']]),
                                 ([stage] * (kind == 'step'), [stage] * (kind == 'pending'), [stage] * (kind == 'observe')))
                self.assertEqual(len(found['adapter_document']['steps']), int(kind == 'step'))
                report = self.prepared(found)
                self.assertEqual((report['accepted'], [step['outcome'] for step in report['steps']]),
                                 (True, ['PREPARED'] * (kind == 'step')), report)
        done = self.walk(STAGES[-1])
        self.assertEqual((done['prepared'], done['pending_for_the_operator'], done['to_observe']), ([], [], []))

    def test_the_inputs_of_a_step_are_the_literals_of_the_plan_and_the_values_of_proven_results(self):
        sign = self.walk('publish')['adapter_document']
        self.assertEqual(sign, {'schema': 1, 'repository': adapter.REPOSITORY, 'source_sha': SOURCE, 'steps': [{
            'units': ['alpha'], 'workflow': 'sign-dev.yml', 'ref': 'develop', 'source_sha': SOURCE, 'destination': 'DEV',
            'inputs': {'sha': SOURCE, 'unit': 'alpha', 'build_run': '1001',
                       'digests': f"alpha=sha256:{sha256('alpha')} alpha-dev=sha256:{sha256('alpha-dev')}"}}]})
        register = self.walk('sign')['adapter_document']['steps'][0]['inputs']
        self.assertEqual({name: register[name] for name in ('release', 'source_run', 'source_attempt', 'build_evidence',
                                                            'scan_evidence', 'signature')},
                         {'release': 'r1001-a1', 'source_run': '1001', 'source_attempt': '1',
                          'build_evidence': 'run-1001#artifact:build-alpha', 'scan_evidence': 'run-1001#artifact:scan-alpha',
                          'signature': 'run-3001#artifact:signing-alpha'})
        later = dict.fromkeys(STAGES[3:], LATER)
        read = cc.next_steps(CORE_PLAN, results_of(CORE_PLAN, proven(CORE_PLAN, 'alpha', 'promote', at=later)))
        inputs = read['adapter_document']['steps'][-1]['inputs']
        self.assertEqual((inputs['operation'], inputs['operation_sha'], inputs['source_sha'], inputs['release']),
                         ('op-promote-r6001-a1', LATER, SOURCE, 'r1001-a1'))

    def test_the_approval_and_the_promotion_are_never_prepared_as_if_they_were_authorized(self):
        for upto, stage, requires in (('register', 'approve', 'OWNER_APPROVAL'),
                                      ('approve', 'promote', 'OPERATOR_AUTHORIZATION')):
            with self.subTest(stage=stage):
                found = self.walk(upto)
                self.assertEqual(found['pending_for_the_operator'], [{
                    'operation_key': found['pending_for_the_operator'][0]['operation_key'], 'stage': stage,
                    'workflow': f'{stage}-dev.yml', 'units': ['alpha'], 'requires': requires}])
                self.assertEqual((found['adapter_document']['steps'], found['prepared']), ([], []))
        for found in (self.walk(upto) for upto in (None,) + STAGES):
            self.assertFalse({step['workflow'] for step in found['adapter_document']['steps']}
                             & {'approve-dev.yml', 'promote-dev.yml'})
        # Control: the adapter refuses the approval by itself when a document brings it.
        forced = self.walk('publish')['adapter_document']
        forced['steps'][0]['workflow'] = 'approve-dev.yml'
        self.assertFalse(adapter.prepare_document(forced, ROOT / adapter.WORKFLOWS_DIRECTORY)['accepted'])

    def test_a_result_to_observe_names_the_run_of_the_build_and_is_not_a_dispatch(self):
        found = self.walk('build')
        self.assertEqual(found['to_observe'], [{'operation_key': found['to_observe'][0]['operation_key'], 'stage': 'scan',
                                                'workflow': 'build-scan-publish-dev.yml', 'units': ['alpha'],
                                                'run_id': '1001', 'attempt': '1'}])
        self.assertEqual(found['adapter_document']['steps'], [])

    def test_a_result_that_is_unknown_failed_or_refused_prepares_nothing_for_its_unit(self):
        results = proven(CORE_PLAN, 'alpha', 'sign')
        for change in (dict(status='UNKNOWN', evidence=None, outputs={}), dict(status='FAILED', failure='ERROR'),
                       dict(evidence=None), dict(digests=None)):
            with self.subTest(change=sorted(change)):
                given = results[:3] + [dict(results[3], **change)]
                found = cc.next_steps(CORE_PLAN, results_of(CORE_PLAN, given))
                self.assertEqual(([item['units'] for item in found['prepared']], found['pending_for_the_operator'],
                                  found['to_observe']), ([['beta']], [], []))
                self.assertEqual(found['report']['units'][0]['state'], 'STOPPED')

    def test_the_two_units_are_prepared_apart_and_one_stopped_does_not_hold_the_other(self):
        found = cc.next_steps(CORE_PLAN, results_of(CORE_PLAN, proven(CORE_PLAN, 'alpha', 'publish')
                                                       + proven(CORE_PLAN, 'beta', 'sign', number=2)))
        self.assertEqual([(item['stage'], item['units']) for item in found['prepared']],
                         [('sign', ['alpha']), ('register', ['beta'])])
        self.assertEqual([step['outcome'] for step in self.prepared(found)['steps']], ['PREPARED', 'PREPARED'])

    def test_a_batch_is_one_step_with_the_digests_of_all_its_units_and_a_value_that_differs_is_refused(self):
        lote = copy.deepcopy(CORE_PLAN)
        for unit in lote['units']:
            unit['batch'] = 'lote'
            for index in (0, 4, 5, 6, 7):
                unit['chain'][index] = copy.deepcopy(lote['units'][0]['chain'][index])
        both = lambda upto: proven(lote, 'alpha', upto, number=7, own=1) + proven(lote, 'beta', upto, number=7, own=2)
        build = cc.next_steps(lote, results_of(lote, []))
        self.assertEqual([step['units'] for step in build['adapter_document']['steps']], [['alpha', 'beta']])
        signatures = cc.next_steps(lote, results_of(lote, both('publish')))
        self.assertEqual([(item['stage'], item['units']) for item in signatures['prepared']],
                         [('sign', ['alpha']), ('sign', ['beta'])])
        # One text per input for the whole operation: what the two units bring apart has no form here.
        self.refused(lambda: cc.next_steps(lote, results_of(lote, both('sign'))), 'steps', 'BINDING_DIFFERS_ACROSS_UNITS',
                     'input build_evidence')
        approval = cc.next_steps(lote, results_of(lote, both('register')))
        self.assertEqual([(item['stage'], item['units']) for item in approval['pending_for_the_operator']],
                         [('approve', ['alpha', 'beta'])])


class CompositionTests(Case):
    def setUp(self):
        self.results = results_of(CORE_PLAN, proven(CORE_PLAN, 'alpha', 'publish') + proven(CORE_PLAN, 'beta', 'sign', number=2))

    def test_the_report_says_what_was_translated_from_what_and_with_which_components(self):
        found = cc.compose(DECLARED, READY, self.results, IF_DECIDED)
        self.assertEqual((found['record'], found['schema_version'], found['accepted'], found['refusal']),
                         ('cycle-composition', 1, True, None))
        self.assertEqual((found['candidates'], sorted(found['not_composed'])), (cc.CANDIDATES, ['observer']))
        self.assertEqual(found['inputs'], {'plan_sha256': cc._digest(READY), 'results_sha256': cc._digest_of_results(self.results),
                                           'core_plan_sha256': cc._digest(CORE_PLAN)})
        self.assertEqual(found['core_report']['plan']['cycle'], PLAN['correlation_key'])
        self.assertEqual(len(found['differences']), len(cc.DIFFERENCES))
        self.assertEqual(found['stop_conditions'], dict.fromkeys(sorted(core.STOPS), 'ORCHESTRATOR'))

    def test_the_same_inputs_give_the_same_bytes_in_any_order(self):
        first = core.canonical(cc.compose(DECLARED, READY, self.results, IF_DECIDED))
        chance = random.Random(179)

        def shuffled(value):
            if isinstance(value, dict):
                keys = list(value)
                chance.shuffle(keys)
                return {key: shuffled(value[key]) for key in keys}
            return [shuffled(item) for item in value] if isinstance(value, list) else value
        for _ in range(20):
            results = shuffled(self.results)
            chance.shuffle(results['results'])
            self.assertEqual(core.canonical(cc.compose(shuffled(DECLARED), shuffled(READY), results, IF_DECIDED)), first)
        refusal = core.canonical(cc.compose(DECLARED, PLAN, self.results))
        self.assertEqual(core.canonical(cc.compose(shuffled(DECLARED), shuffled(PLAN), shuffled(self.results))), refusal)

    def test_results_the_core_refuses_are_a_refusal_of_the_composition(self):
        other = dict(self.results, cycle='f' * 64)
        found = cc.compose(DECLARED, READY, other, IF_DECIDED)
        self.assertEqual((found['accepted'], found['refusal']),
                         (False, {'link': 'core', 'code': 'CORE_REFUSES_RESULTS_OF_ANOTHER_CYCLE', 'where': 'results.cycle'}))

    def run_cli(self, plan, *more, candidates=DECLARED):
        with tempfile.TemporaryDirectory() as folder:
            folder = Path(folder)
            for name, value in (('candidates', candidates), ('plan', plan), ('results', self.results)):
                if value is not None:
                    (folder / f'{name}.json').write_text(json.dumps(value))
            out, err = io.StringIO(), io.StringIO()
            code = cc.main(['--candidates', str(folder / 'candidates.json'), '--plan', str(folder / 'plan.json'),
                            '--results', str(folder / 'results.json'), *more], stdout=out, stderr=err)
            return code, out.getvalue(), sorted(path.name for path in folder.iterdir())

    def test_the_command_line_writes_the_report_of_the_module_and_runs_nothing(self):
        code, text, files = self.run_cli(PLAN)
        self.assertEqual((code, text, files), (3, core.canonical(cc.compose(DECLARED, PLAN, self.results)),
                                               ['candidates.json', 'plan.json', 'results.json']))
        self.assertEqual(json.loads(text)['refusal']['code'], 'STOP_CONDITION_NOT_DECIDED')
        code, text, _ = self.run_cli(PLAN, candidates={**DECLARED, 'orchestrator': LATER})
        self.assertEqual((code, json.loads(text)['refusal']['code']), (3, 'CANDIDATE_SHA_DIVERGES'))
        code, text, _ = self.run_cli(None)
        self.assertEqual((code, json.loads(text)['refusal']), (3, {'link': 'plan', 'code': 'UNREADABLE', 'where': 'plan'}))
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(cc.main(['--plan', 'x']), 2)
        with mock.patch.object(cc, 'STOP_DECISIONS', IF_DECIDED):      # what the command line gives once it is decided
            code, text, _ = self.run_cli(READY)
        self.assertEqual((code, json.loads(text)['accepted'], [item['stage'] for item in json.loads(text)['prepared']]),
                         (0, True, ['sign', 'register']))

    def test_the_module_imports_nothing_that_reaches_outside_and_opens_only_the_report(self):
        tree = ast.parse((SCRIPTS / 'cycle_composition.py').read_text(encoding='utf-8'))
        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(alias.name.split('.')[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom):
                imported.add(node.module.split('.')[0])
        self.assertEqual(imported, {'argparse', 'hashlib', 'importlib', 'json', 'pathlib', 'sys'})
        opened = [[ast.literal_eval(argument) for argument in node.args[1:]] for node in ast.walk(tree)
                  if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == 'open']
        self.assertEqual(opened, [['x']])
        attributes = {node.attr for node in ast.walk(tree) if isinstance(node, ast.Attribute)}
        self.assertFalse(attributes & {'system', 'Popen', 'run', 'urlopen', 'connect', 'environ', 'unlink', 'execute',
                                       'dispatch', 'follow', 'observe_run'})

    def test_running_it_starts_no_process_opens_no_socket_and_writes_only_the_report(self):
        child = (
            'import json, os, runpy, sys\n'
            'seen = {"forbidden": [], "written": []}\n'
            'def hook(event, args):\n'
            '    if event.startswith(("socket.", "subprocess.", "os.system", "os.exec", "os.spawn", "os.posix_spawn",\n'
            '                         "os.fork", "urllib.", "http.", "os.remove", "os.rename", "shutil.")):\n'
            '        seen["forbidden"].append(event)\n'
            '        raise RuntimeError("effect: " + event)\n'
            '    if event == "open" and isinstance(args[1], str) and set(args[1]) & set("wax+"):\n'
            '        seen["written"].append(os.path.basename(str(args[0])))\n'
            'sys.addaudithook(hook)\n'
            'script, log = sys.argv[1], sys.argv[2]\n'
            'sys.argv = [script] + sys.argv[3:]\n'
            'try:\n'
            '    runpy.run_path(script, run_name="__main__")\n'
            'except SystemExit as stop:\n'
            '    seen["code"] = stop.code\n'
            'open(log, "w").write(json.dumps(seen))\n')
        with tempfile.TemporaryDirectory() as folder:
            folder = Path(folder)
            for name, value in (('candidates', DECLARED), ('plan', PLAN), ('results', self.results)):
                (folder / f'{name}.json').write_text(json.dumps(value))
            done = subprocess.run([sys.executable, '-I', '-B', '-c', child, str(SCRIPTS / 'cycle_composition.py'),
                                   str(folder / 'seen.json'), '--candidates', str(folder / 'candidates.json'), '--plan',
                                   str(folder / 'plan.json'), '--results', str(folder / 'results.json'), '--out',
                                   str(folder / 'report.json')], capture_output=True, text=True, timeout=120,
                                  env={'PATH': ''})
            seen = json.loads((folder / 'seen.json').read_text())
            self.assertEqual((seen['code'], seen['forbidden'], seen['written'], done.stdout),
                             (3, [], ['report.json', 'seen.json'], ''), done.stderr)
            self.assertEqual(json.loads((folder / 'report.json').read_text())['refusal']['link'], 'plan')


if __name__ == '__main__':
    unittest.main()
