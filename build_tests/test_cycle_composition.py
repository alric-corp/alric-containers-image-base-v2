"""The composition of the cycle (#179): the real plan resolver, the real core and the real adapter, linked.

The plans are written by the plan resolver itself, run here over a synthetic catalog of two
units, with the commit of the reader workflow given apart from the source; the results are
synthetic, in the interface of the core; the adapter prepares, in dry-run, the documents this
module writes, against the workflow files of this tree. Nothing is dispatched and no service
is read. The observer is not part of this composition yet. Every commit, run and hash here is
a fixture: none of them is a fact of a run.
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
SIGN, REGISTER, SMOKE, APPROVE, PROMOTE, READ = (STAGES.index(name) for name in (
    'sign', 'register', 'consumer_smoke', 'approve', 'promote', 'independent_read'))
# Three commits with three roles: what is built, what the reader workflow is dispatched at, and a later one.
SOURCE, READER, LATER = 'a1' * 20, 'c3' * 20, 'b2' * 20
CONFIG, WINDOW = 'd4' * 32, 'synthetic-window'
CATALOG = (('alpha', ('alpha', 'alpha-dev')), ('beta', ('beta', 'beta-dev')))
DECLARED = dict(cc.CANDIDATES)
DRIFT, EVIDENCE = 'SOURCE_OR_POLICY_DRIFT_REPLAN', 'CURRENT_TRUST_AND_SCAN_EVIDENCE_REQUIRED'
VALUES = dict(zip(ep.FACTS, ('4' * 64, '5' * 64, '6' * 64, 'ABSENT', 'ABSENT', 'CLEAR')))


def sha256(text):
    return hashlib.sha256(text.encode()).hexdigest()


def asker(catalog):
    def ask(arguments):
        """The answers of the installed CLI for a small catalog, as catalog_unit reads them."""
        version = ep.catalog_unit.SCHEMA_VERSION
        units = [{'unit_id': unit, 'members': list(members)} for unit, members in catalog]
        if arguments[0] == 'list':
            return 0, {'schema_version': version, 'units': units}
        found = [unit for unit in units if unit['members'] == list(arguments[1:])]
        return 0, {'schema_version': version, 'valid': True, 'units': found, 'artifacts': list(arguments[1:])}
    return ask


def origin(sha=SOURCE, run='77'):
    return {'sha': sha, 'run': run, 'attempt': '1', 'evidence_sha256': 'e5' * 32}


def resolver_plan(facts_of=('alpha', 'beta'), *, source=SOURCE, reader=READER, catalog=CATALOG, soak=0, change=None,
                  read_at=None, run='77'):
    """What execution_plan.plan writes for the catalog, each named unit with every fact and a first cycle.

    change gives another value to the fact (unit, name); read_at is the commit the facts say they were read at
    (the source, when not given); reader is the commit of the reader workflow, a role apart from the source.
    """
    change = change or {}
    observations = {'schema_version': 1, 'units': [
        {'unit': unit, 'facts': {name: {'value': change.get((unit, name), value), 'origin': origin(read_at or source, run)}
                                 for name, value in VALUES.items()}}
        for unit in facts_of]}
    previous = {'schema_version': 1, 'units': [{'unit': unit, 'last_successful': None, 'cycles': []}
                                               for unit, _ in catalog]}
    policy = {'policy': 'promotion', 'schema_version': 1, 'environment': 'DEV', 'enabled': True, 'soak_hours': soak,
              'units': [{'unit': unit, 'members': list(members)} for unit, members in catalog]}
    return ep.plan(source_sha=source, window=WINDOW, config_sha256=CONFIG, policy=policy, observations=observations,
                   previous=previous, ask=asker(catalog), reader_workflow_sha=reader)


def put(document, path, value):
    document = copy.deepcopy(document)
    place = document
    for key in path[:-1]:
        place = place[key]
    place[path[-1]] = value
    return document


def proven(core_plan, name, upto=STAGES[-1], number=1, at=None, own=None):
    """The results of a healthy chain of one unit of a core plan, up to a stage and including it.

    number names the runs; own, when given, names the runs of the signature and of the consumer smoke, the stages a
    batch runs unit by unit.
    """
    entry = next(unit for unit in core_plan['units'] if unit['unit'] == name)
    results, before, release = [], None, None
    for index, stage in enumerate(STAGES[:STAGES.index(upto) + 1]):
        run = str((1 if index < 3 else index) * 1000 + (own if own and stage in core.PER_UNIT_IN_A_BATCH else number))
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
READY = PLAN          # the plan the resolver writes is carried as it is: no edit of the test stands between them
CORE_PLAN, _ = cc.to_core_plan(PLAN)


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
        # The commit this composition was written against: the one that gave the resolver, the core and the adapter
        # the consumer smoke stage and the approval by policy (#219, slice 1b-1), the three in one commit.
        # Another commit of a component is another composition.
        self.assertEqual(cc.CANDIDATES, dict.fromkeys(('plan_resolver', 'orchestrator', 'actions_adapter'),
                                                      '08cf7e6b2dc35a2ff107d945595627f27f638e48'))
        # The commits it was written against before are not the ones of now: declared, they refuse the report.
        before = {'plan_resolver': '189f6572ea626dbb6b7a1252ade0d265fe5d9a2c',
                  'orchestrator': '45573a4b1aa6d4fec320345422bec4f82fbc5361',
                  'actions_adapter': 'c1466a831fbe300a304a3ea6802b451640281110'}
        self.refused(lambda: cc.check_candidates(before), 'candidates', 'CANDIDATE_SHA_DIVERGES')
        for name in before:
            self.refused(lambda: cc.check_candidates({**DECLARED, name: before[name]}), 'candidates',
                         'CANDIDATE_SHA_DIVERGES', name)

    def test_a_commit_of_a_component_that_is_not_the_declared_one_refuses_the_report(self):
        for name in cc.CANDIDATES:
            for other in (LATER, cc.CANDIDATES[name][:39], cc.CANDIDATES[name].upper(), None, 1):
                with self.subTest(component=name, other=other):
                    self.refused(lambda: cc.check_candidates({**DECLARED, name: other}), 'candidates',
                                 'CANDIDATE_SHA_DIVERGES', name)
                    found = cc.compose({**DECLARED, name: other}, READY, READY, results_of(CORE_PLAN, []))
                    self.assertEqual((found['accepted'], found['refusal'], found['adapter_document'], found['prepared']),
                                     (False, {'link': 'candidates', 'code': 'CANDIDATE_SHA_DIVERGES', 'where': name},
                                      None, []))
        self.refused(lambda: cc.check_candidates({**DECLARED, 'observer': LATER}), 'candidates', 'FIELD_UNKNOWN')
        self.refused(lambda: cc.check_candidates({'orchestrator': DECLARED['orchestrator']}), 'candidates', 'FIELD_MISSING')
        self.refused(lambda: cc.check_candidates(list(DECLARED)), 'candidates', 'NOT_AN_OBJECT')


class PlanOfTheResolverTests(Case):
    def test_the_fixture_is_a_plan_the_resolver_writes_with_two_eligible_units(self):
        self.assertEqual([(unit['unit'], unit['reason'], len(unit['stages']), unit['changes']) for unit in PLAN['units']],
                         [('alpha', 'ELIGIBLE', 9, ['FIRST_EXPLICIT_CYCLE']), ('beta', 'ELIGIBLE', 9, ['FIRST_EXPLICIT_CYCLE'])])
        self.assertEqual((tuple(PLAN), tuple(PLAN['units'][0]), tuple(PLAN['units'][0]['stages'][0])),
                         (cc.PLAN_KEYS, cc.UNIT_KEYS, cc.STAGE_KEYS))
        self.assertEqual((ep.STAGES, set(ep.STOPS) >= set(core.STOPS), len(ep.STOPS)), (STAGES, True, 7))
        self.assertEqual((ep.BASIS, sorted(PLAN['units'][0]['basis'])), (cc.BASIS, sorted(cc.BASIS)))

    def test_the_seven_stop_conditions_are_decided_and_one_with_no_decision_refuses_the_plan(self):
        self.assertEqual(sorted(cc.STOP_DECISIONS), sorted(ep.STOPS))
        self.assertEqual(cc.STOP_DECISIONS, {**dict.fromkeys(core.STOPS, 'ORCHESTRATOR'), DRIFT: 'COMPOSITION',
                                             EVIDENCE: 'WORKFLOW_GATES'})
        translated, _ = cc.to_core_plan(PLAN)
        self.assertEqual(translated['stop_on'], list(core.STOPS))       # the core is handed its five, and only them
        for name in ep.STOPS:
            for decision in ('SOMEONE', None, ''):
                with self.subTest(undecided=name, decision=decision):
                    self.refused(lambda: cc.to_core_plan(PLAN, {**cc.STOP_DECISIONS, name: decision}), 'plan',
                                 'STOP_CONDITION_NOT_DECIDED', f'unit alpha {name}')
            with self.subTest(no_decision_at_all=name):
                fewer = {key: value for key, value in cc.STOP_DECISIONS.items() if key != name}
                self.refused(lambda: cc.to_core_plan(PLAN, fewer), 'plan', 'STOP_CONDITION_NOT_DECIDED')
        with mock.patch.object(cc, 'STOP_DECISIONS', {**cc.STOP_DECISIONS, DRIFT: 'SOMEONE'}):
            found = cc.compose(DECLARED, PLAN, PLAN, results_of(CORE_PLAN, []))
        self.assertEqual((found['accepted'], found['refusal']['code'], found['core_plan'], found['adapter_document']),
                         (False, 'STOP_CONDITION_NOT_DECIDED', None, None))
        # A decision cannot take from the core a condition it enforces, nor hand it one it does not know.
        self.refused(lambda: cc.to_core_plan(PLAN, {**cc.STOP_DECISIONS, core.STOPS[0]: 'COMPOSITION'}), 'plan',
                     'STOP_CONDITION_OF_THE_CORE_MISSING')
        self.refused(lambda: cc.to_core_plan(PLAN, {**cc.STOP_DECISIONS, DRIFT: 'ORCHESTRATOR'}),
                     'plan', 'STOP_CONDITION_OF_THE_CORE_MISSING')
        self.assertEqual(core.STOPS, ('FIRST_FAILURE_STOP_UNIT', 'UNKNOWN_RESULT_RECONCILE_BEFORE_RETRY',
                                      'BLOCKED_UNIT_NO_CHAIN', 'UNRESOLVED_INPUT_NO_DISPATCH',
                                      'MANUAL_AUTHORIZATION_REQUIRED'))

    def test_a_plan_that_does_not_name_one_of_the_seven_stop_conditions_is_refused(self):
        for name in (DRIFT, EVIDENCE):
            fewer = [stop for stop in ep.STOPS if stop != name]
            for path in (['units', 0, 'stop_on'], ['units', 0, 'stages', 0, 'stop_on'], ['units', 1, 'stages', READ, 'stop_on'],
                         ['units', 1, 'stages', SMOKE, 'stop_on'], ['units', 0, 'stages', APPROVE, 'stop_on']):
                with self.subTest(missing=name, at=path):
                    self.refused(lambda: cc.to_core_plan(put(PLAN, path, fewer)), 'plan',
                                 'STOP_CONDITION_OF_THE_PLAN_MISSING')

    def test_the_commit_of_the_reader_workflow_is_a_role_of_its_own_and_is_never_taken_from_the_source(self):
        read = PLAN['units'][0]['stages'][READ]
        self.assertEqual((read['stage'], read['workflow'], read['workflow_sha'], read['inputs']['sha'],
                          read['inputs']['source_sha'], read['interface_gap']),
                         ('independent_read', 'independent-read-dev.yml', READER, READER, SOURCE, None))
        self.assertEqual({stage['workflow_sha'] for stage in PLAN['units'][0]['stages'][:READ]}, {SOURCE})
        self.assertNotEqual(READER, SOURCE)
        carried = cc.to_core_plan(PLAN)[0]['units'][0]['chain'][READ]
        self.assertEqual((carried['inputs']['sha'], carried['inputs']['source_sha']), (READER, SOURCE))
        # The resolver that was not given the commit of the reader leaves a gap: nothing fills it with the source.
        without = resolver_plan(reader=None)
        self.assertEqual((without['units'][0]['stages'][READ]['workflow_sha'],
                          'sha' in without['units'][0]['stages'][READ]['inputs']), (None, False))
        self.refused(lambda: cc.to_core_plan(without), 'plan', 'INTERFACE_GAP', 'unit alpha stage independent_read')
        found = cc.compose(DECLARED, without, without, {'schema_version': 1, 'cycle': without['correlation_key'], 'results': []})
        self.assertEqual((found['accepted'], found['refusal']['code'], found['adapter_document'], found['prepared']),
                         (False, 'INTERFACE_GAP', None, []))
        stage = ['units', 0, 'stages', READ]
        closed = put(without, stage + ['interface_gap'], None)          # a gap that was only erased is still refused
        self.refused(lambda: cc.to_core_plan(closed), 'plan', 'READER_WORKFLOW_SHA', 'unit alpha stage independent_read')
        for path, value in ((stage + ['workflow_sha'], SOURCE), (stage + ['workflow_sha'], None),
                            (stage + ['workflow_sha'], READER[:39]), (stage + ['workflow_sha'], READER.upper()),
                            (stage + ['inputs', 'sha'], SOURCE), (stage + ['inputs', 'sha'], LATER)):
            with self.subTest(path=path[-1], value=value):
                self.refused(lambda: cc.to_core_plan(put(PLAN, path, value)), 'plan', 'READER_WORKFLOW_SHA')
        gone = copy.deepcopy(PLAN)
        del gone['units'][0]['stages'][READ]['inputs']['sha']
        self.refused(lambda: cc.to_core_plan(gone), 'plan', 'READER_WORKFLOW_SHA')
        # The two commits may be the same one when the caller says so: the roles stay two, with one value.
        same = resolver_plan(reader=SOURCE)
        self.assertEqual(cc.to_core_plan(same)[0]['units'][0]['chain'][READ]['inputs']['sha'], SOURCE)
        # Only the reader has this rule: the commit of another stage is not carried and is not compared here.
        self.assertEqual(cc.to_core_plan(put(PLAN, ['units', 0, 'stages', 3, 'workflow_sha'], LATER))[0],
                         cc.to_core_plan(PLAN)[0])

    def test_each_difference_is_translated_as_the_table_says(self):
        translated, left = cc.to_core_plan(READY)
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
            'commit of a stage', 'interface gap', 'empty input', 'not consumed', 'batch', 'unit runs'])
        self.assertIn('never taken from the source', dict(cc.DIFFERENCES)['commit of a stage'])
        self.assertIn('no label of its own', dict(cc.DIFFERENCES)['way of running'])
        self.assertNotIn('Owner', cc.core.canonical([list(item) for item in cc.DIFFERENCES]))
        # The consumer smoke and the approval by policy are carried as the resolver writes them, and nothing more.
        smoke, approve = (translated['units'][0]['chain'][index] for index in (SMOKE, APPROVE))
        self.assertEqual(smoke, {'stage': 'consumer_smoke', 'workflow': 'consumer-smoke-dev.yml',
                                 'inputs': {'sha': SOURCE, 'window': WINDOW, 'config_sha256': CONFIG, 'unit': 'alpha'},
                                 'bindings': {'release': {'from_stage': 'register', 'output': 'release_id'}}})
        self.assertEqual(approve, {'stage': 'approve', 'workflow': 'approve-policy-dev.yml',
                                   'inputs': {'sha': SOURCE, 'units': 'alpha', 'window': WINDOW, 'config_sha256': CONFIG},
                                   'bindings': {'release': {'from_stage': 'register', 'output': 'release_id'},
                                                'smoke_runs': {'from_stage': 'consumer_smoke', 'output': 'unit_run'}}})
        register, planned = translated['units'][0]['chain'][4], READY['units'][0]['stages'][4]
        self.assertEqual((planned['inputs']['units'], planned['inputs']['signatures']), ('', ''))
        self.assertEqual(register['inputs'], {'sha': SOURCE, 'unit': 'alpha'})

    def test_a_unit_the_resolver_left_out_with_no_source_fact_is_listed_and_not_carried(self):
        partial = resolver_plan(facts_of=('alpha',))
        self.assertEqual([(unit['unit'], unit['reason']) for unit in partial['units']],
                         [('alpha', 'ELIGIBLE'), ('beta', 'INSUFFICIENT_INFORMATION')])
        translated, left = cc.to_core_plan(partial)
        self.assertEqual(([unit['unit'] for unit in translated['units']], left),
                         (['alpha'], [{'unit': 'beta', 'reason': 'INSUFFICIENT_INFORMATION',
                                       'why': 'NO_SOURCE_FACT_TO_NAME_ITS_ORIGIN'}]))
        # Insufficient information is never nothing to do, and never a chain.
        found = cc.compose(DECLARED, partial, partial, results_of(translated, []))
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
            (['units', 0, 'stages', APPROVE, 'execution'], 'MANUAL_OWNER_ONLY', 'EXECUTION'),
            (['units', 0, 'stages', SMOKE, 'execution'], 'MANUAL_OWNER_ONLY', 'EXECUTION'),
            (['units', 0, 'stages', APPROVE, 'execution'], None, 'EXECUTION'),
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
            (['units', 0, 'stages'], READY['units'][0]['stages'][:-1], 'STAGE_ORDER'),
            (['units', 0, 'stages'], READY['units'][0]['stages'][:SMOKE] + READY['units'][0]['stages'][APPROVE:], 'STAGE_ORDER'),
            (['units', 0, 'stages'], [stage for stage in READY['units'][0]['stages'] if stage['stage'] != 'consumer_smoke']
             + READY['units'][0]['stages'][SMOKE:APPROVE], 'STAGE_ORDER'),
            # The consumer smoke run of the approval is a binding to the consumer smoke of the unit, and only that.
            (['units', 0, 'stages', APPROVE, 'inputs', 'smoke_runs'], 'alpha=r5001-a1', 'RUN_WRITTEN_AS_A_LITERAL'),
            (['units', 0, 'stages', APPROVE, 'inputs', 'smoke_runs'], '', 'RUN_WRITTEN_AS_A_LITERAL'),
            (['units', 0, 'stages', APPROVE, 'bindings', 'smoke_runs', 'from_step'], 'register', 'RUN_NOT_BOUND_TO_ITS_STAGE'),
            (['units', 0, 'stages', APPROVE, 'bindings', 'smoke_runs', 'from_step'], 'sign', 'RUN_NOT_BOUND_TO_ITS_STAGE'),
            (['units', 0, 'stages', APPROVE, 'bindings', 'smoke_runs', 'output'], 'run_id', 'RUN_NOT_BOUND_TO_ITS_STAGE'),
            (['units', 0, 'stages', APPROVE, 'bindings', 'smoke_runs', 'output'], 'release_id', 'RUN_NOT_BOUND_TO_ITS_STAGE'),
            (['units', 0, 'stages', APPROVE, 'bindings'], {'release': READY['units'][0]['stages'][APPROVE]['bindings']['release']},
             'RUN_NOT_BOUND_TO_ITS_STAGE'),
            (['environment'], 'HOM', 'CORE_REFUSES_ENVIRONMENT'), (['source_sha'], 'develop', 'CORE_REFUSES_SOURCE_SHA'),
            (['correlation_key'], None, 'CORE_REFUSES_CYCLE'), (['units', 0, 'reason'], 'BLOCKED',
                                                                 'CORE_REFUSES_REASON_CONTRADICTS_SELECTION'),
            (stage + ['bindings', 'digests', 'from_step'], 'register', 'CORE_REFUSES_BINDING_NOT_FROM_AN_EARLIER_STAGE'),
            (stage + ['bindings', 'digests', 'output'], 'built_digests', 'CORE_REFUSES_BINDING_OUTPUT_UNKNOWN'),
            (stage + ['inputs', 'unit'], ['alpha'], 'CORE_REFUSES_INPUTS'), (stage + ['inputs'], [], 'INPUTS'),
        ]
        for path, value, code in cases:
            with self.subTest(path=path, code=code):
                self.refused(lambda: cc.to_core_plan(put(READY, path, value)), 'plan', code)
        for keys, path in ((cc.PLAN_KEYS, []), (cc.UNIT_KEYS, ['units', 0]), (cc.STAGE_KEYS, ['units', 0, 'stages', 3]),
                           (cc.BINDING_KEYS, ['units', 0, 'stages', 3, 'bindings', 'digests'])):
            for key in keys:
                with self.subTest(missing=key, at=path):
                    without = copy.deepcopy(READY)
                    place = without
                    for step in path:
                        place = place[step]
                    del place[key]
                    self.refused(lambda: cc.to_core_plan(without), 'plan', 'FIELD_MISSING')

    def test_a_plan_of_another_version_is_refused_before_anything_is_translated_or_prepared(self):
        """The translation writes the version of the core, so the version it is given cannot be taken for granted."""
        results = results_of(CORE_PLAN, [])
        control = cc.compose(DECLARED, READY, READY, results)
        self.assertEqual((control['accepted'], control['core_plan']['schema_version'], len(control['prepared'])), (True, 1, 2))
        for version in (2, True, '1', 1.0, None, 0, [1]):
            with self.subTest(version=version):
                found = cc.compose(DECLARED, put(READY, ['schema_version'], version), READY, results)
                self.assertEqual((found['accepted'], found['refusal'], found['core_plan'], found['adapter_document'],
                                  found['prepared']),
                                 (False, {'link': 'plan', 'code': 'SCHEMA_VERSION', 'where': 'plan.schema_version'},
                                  None, None, []))
        # The version is read before the stop conditions: a plan of another version with one undecided says the version.
        other = put(put(PLAN, ['schema_version'], 2), ['units', 0, 'stop_on'], list(ep.STOPS) + ['CONTINUE'])
        self.refused(lambda: cc.to_core_plan(other), 'plan', 'SCHEMA_VERSION')
        self.assertEqual((PLAN['schema_version'], cc.PLAN_SCHEMA_VERSION, core.SCHEMA_VERSION), (1, 1, 1))

    def test_the_plan_given_is_not_changed(self):
        before = copy.deepcopy(READY)
        cc.compose(DECLARED, READY, READY, results_of(CORE_PLAN, proven(CORE_PLAN, 'alpha', 'sign')))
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
                    ('publish', 'sign', 'step'), ('sign', 'register', 'step'), ('register', 'consumer_smoke', 'step'),
                    ('consumer_smoke', 'approve', 'step'), ('approve', 'promote', 'pending'),
                    ('promote', 'independent_read', 'step')]
        self.assertEqual([stage for _, stage, _ in expected], list(STAGES))
        self.assertEqual(cc.PENDING_FOR_THE_OPERATOR, ('promote',))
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
        self.assertEqual((inputs['operation'], inputs['operation_sha'], inputs['source_sha'], inputs['release'],
                          inputs['sha']), ('op-promote-r7001-a1', LATER, SOURCE, 'r1001-a1', READER))

    def test_the_consumer_smoke_and_the_approval_are_steps_with_every_input_their_workflows_require(self):
        smoke = self.walk('register')
        self.assertEqual(smoke['adapter_document']['steps'], [{
            'units': ['alpha'], 'workflow': 'consumer-smoke-dev.yml', 'ref': 'develop', 'source_sha': SOURCE,
            'destination': 'DEV', 'inputs': {'sha': SOURCE, 'window': WINDOW, 'config_sha256': CONFIG, 'unit': 'alpha',
                                             'release': 'r1001-a1'}}])
        approve = self.walk('consumer_smoke')
        self.assertEqual(approve['adapter_document']['steps'], [{
            'units': ['alpha'], 'workflow': 'approve-policy-dev.yml', 'ref': 'develop', 'source_sha': SOURCE,
            'destination': 'DEV', 'inputs': {'sha': SOURCE, 'units': 'alpha', 'window': WINDOW, 'config_sha256': CONFIG,
                                             'release': 'r1001-a1', 'smoke_runs': 'alpha=r5001-a1'}}])
        # The adapter prepares both against the workflow files of this tree: every required input is there, in its form.
        workflows = adapter.Workflows(ROOT / adapter.WORKFLOWS_DIRECTORY)
        for found, title in ((smoke, 'consumer smoke DEV alpha r1001-a1'), (approve, 'approve DEV Release r1001-a1 by policy')):
            report = self.prepared(found)
            self.assertEqual((report['accepted'], [step['outcome'] for step in report['steps']]), (True, ['PREPARED']), report)
            dispatch = report['steps'][0]['dispatch']
            declared = workflows.facts(dispatch['workflow'])['inputs']
            required = {key for key, item in declared.items() if item['required']}
            self.assertEqual(sorted(dispatch['request']['body']['inputs']), sorted(required))
            # the optional mode of the smoke (#55) is never sent by the chain; any other optional input fails here
            self.assertEqual(set(declared) - required,
                             {'mode'} if dispatch['workflow'] == 'consumer-smoke-dev.yml' else set())
            self.assertEqual((dispatch['correlation']['expected_display_title'], dispatch['origin_run']),
                             (title, {'run_id': 1001, 'attempt': 1}))
        # The run of the pair is the one of the proven consumer smoke result, with its attempt.
        again = cc.next_steps(CORE_PLAN, results_of(CORE_PLAN, [
            dict(result, identity=dict(result['identity'], run_id='5077', attempt='3')) if result['stage'] == 'consumer_smoke'
            else result for result in proven(CORE_PLAN, 'alpha', 'consumer_smoke')] + proven(CORE_PLAN, 'beta', number=2)))
        self.assertEqual([step['inputs']['smoke_runs'] for step in again['adapter_document']['steps']], ['alpha=r5077-a3'])

    def test_the_approval_is_never_prepared_without_a_proven_consumer_smoke(self):
        smoked = proven(CORE_PLAN, 'alpha', 'consumer_smoke')
        changes = [dict(status='FAILED', failure='ERROR'), dict(status='FAILED', failure='GATE_REFUSED'),
                   dict(status='UNKNOWN', evidence=None, outputs={}), dict(evidence=None), dict(digests=None),
                   dict(outputs={}), dict(outputs={'release_id': 'r1002-a1'}),
                   dict(digests={'alpha': 'sha256:' + sha256('alpha'), 'alpha-dev': 'sha256:' + sha256('another image')}),
                   dict(digests={'beta': 'sha256:' + sha256('beta'), 'beta-dev': 'sha256:' + sha256('beta-dev')})]
        for change in changes:
            with self.subTest(change=sorted(change)):
                found = cc.next_steps(CORE_PLAN, results_of(CORE_PLAN, smoked[:SMOKE] + [dict(smoked[SMOKE], **change)]))
                self.assertEqual(([(item['stage'], item['units']) for item in found['prepared']],
                                  found['pending_for_the_operator'], found['to_observe']), ([('build', ['beta'])], [], []))
                self.assertNotIn('approve-policy-dev.yml', [step['workflow'] for step in found['adapter_document']['steps']])
                self.assertEqual(found['report']['units'][0]['state'], 'STOPPED')
        # With no consumer smoke at all the next step is the consumer smoke, and with two of them there is none.
        self.assertEqual([item['stage'] for item in self.walk('register')['prepared']], ['consumer_smoke'])
        second = dict(smoked[SMOKE], identity=dict(smoked[SMOKE]['identity'], run_id='5009'))
        two = cc.next_steps(CORE_PLAN, results_of(CORE_PLAN, smoked + [second]))
        self.assertEqual(([item for item in two['prepared'] if 'alpha' in item['units']],
                          [step for step in two['adapter_document']['steps'] if 'alpha' in step['units']],
                          two['report']['units'][0]['state']), ([], [], 'STOPPED'))
        # Control: the proven consumer smoke prepares the approval, and only it.
        self.assertEqual([(item['stage'], item['units']) for item in self.walk('consumer_smoke')['prepared']],
                         [('approve', ['alpha'])])

    def test_the_promotion_is_never_prepared_and_the_approval_is_prepared_only_as_the_policy_workflow(self):
        found = self.walk('approve')
        self.assertEqual(found['pending_for_the_operator'], [{
            'operation_key': found['pending_for_the_operator'][0]['operation_key'], 'stage': 'promote',
            'workflow': 'promote-dev.yml', 'units': ['alpha'], 'requires': 'OPERATOR_AUTHORIZATION'}])
        self.assertEqual((found['adapter_document']['steps'], found['prepared']), ([], []))
        approvals = []
        for upto in (None,) + STAGES:
            found = self.walk(upto)
            workflows = [step['workflow'] for step in found['adapter_document']['steps']]
            self.assertFalse(set(workflows) & {'approve-dev.yml', 'promote-dev.yml'})
            self.assertFalse([item for item in found['pending_for_the_operator'] if item['stage'] != 'promote'])
            self.assertNotIn('OWNER', core.canonical(found))
            approvals += [upto for name in workflows if name == 'approve-policy-dev.yml']
        # The approval is prepared at one point of the chain only: on the proven consumer smoke.
        self.assertEqual(approvals, ['consumer_smoke'])
        # Control: the adapter refuses the workflow of the human approver by itself when a document brings it.
        forced = self.walk('publish')['adapter_document']
        forced['steps'][0]['workflow'] = 'approve-dev.yml'
        refused = adapter.prepare_document(forced, ROOT / adapter.WORKFLOWS_DIRECTORY)
        self.assertEqual((refused['accepted'], 'workflow_not_in_chain' in {
            item['code'] for step in refused['steps'] for item in step['refusals']}), (False, True))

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

    def batch(self, units='alpha beta'):
        """The core plan as a batch of its two units: every stage but the per-unit ones is the one of the first unit."""
        lote = copy.deepcopy(CORE_PLAN)
        for unit in lote['units']:
            unit['batch'] = 'lote'
            for index, stage in enumerate(STAGES):
                if stage not in core.BUILD_GROUP[1:] + core.PER_UNIT_IN_A_BATCH:
                    unit['chain'][index] = copy.deepcopy(lote['units'][0]['chain'][index])
            if units is None:
                unit['chain'][APPROVE]['inputs'].pop('units', None)
            else:
                unit['chain'][APPROVE]['inputs']['units'] = units
        both = lambda upto: proven(lote, 'alpha', upto, number=7, own=1) + proven(lote, 'beta', upto, number=7, own=2)
        return lote, both

    def test_a_batch_is_one_step_with_the_digests_of_all_its_units_and_a_value_that_differs_is_refused(self):
        lote, both = self.batch()
        build = cc.next_steps(lote, results_of(lote, []))
        self.assertEqual([step['units'] for step in build['adapter_document']['steps']], [['alpha', 'beta']])
        signatures = cc.next_steps(lote, results_of(lote, both('publish')))
        self.assertEqual([(item['stage'], item['units']) for item in signatures['prepared']],
                         [('sign', ['alpha']), ('sign', ['beta'])])
        # One text per input for the whole operation: what the two units bring apart has no form here.
        self.refused(lambda: cc.next_steps(lote, results_of(lote, both('sign'))), 'steps', 'BINDING_DIFFERS_ACROSS_UNITS',
                     'input build_evidence')
        # The consumer smoke is one step for each unit, each with its own unit and the release of the batch.
        smokes = cc.next_steps(lote, results_of(lote, both('register')))
        self.assertEqual([(item['stage'], item['units']) for item in smokes['prepared']],
                         [('consumer_smoke', ['alpha']), ('consumer_smoke', ['beta'])])
        self.assertEqual([(step['units'], step['inputs']['unit'], step['inputs']['release'])
                          for step in smokes['adapter_document']['steps']],
                         [(['alpha'], 'alpha', 'r1007-a1'), (['beta'], 'beta', 'r1007-a1')])
        self.assertEqual(smokes['pending_for_the_operator'], [])

    def test_the_smoke_runs_of_a_batch_are_one_pair_for_each_unit_in_the_order_of_the_units_input(self):
        lote, both = self.batch()
        approval = cc.next_steps(lote, results_of(lote, both('consumer_smoke')))
        self.assertEqual([(item['stage'], item['units']) for item in approval['prepared']], [('approve', ['alpha', 'beta'])])
        self.assertEqual(approval['adapter_document']['steps'], [{
            'units': ['alpha', 'beta'], 'workflow': 'approve-policy-dev.yml', 'ref': 'develop', 'source_sha': SOURCE,
            'destination': 'DEV', 'inputs': {'sha': SOURCE, 'units': 'alpha beta', 'window': WINDOW, 'config_sha256': CONFIG,
                                             'release': 'r1007-a1', 'smoke_runs': 'alpha=r5001-a1 beta=r5002-a1'}}])
        report = adapter.prepare_document(approval['adapter_document'], ROOT / adapter.WORKFLOWS_DIRECTORY)
        self.assertEqual((report['accepted'], [step['outcome'] for step in report['steps']]), (True, ['PREPARED']), report)
        # The order is the one of the units input, whatever order the units and their results come in.
        turned, turned_both = self.batch('beta alpha')
        for results in (turned_both('consumer_smoke'), list(reversed(turned_both('consumer_smoke')))):
            inputs = cc.next_steps(turned, results_of(turned, results))['adapter_document']['steps'][0]['inputs']
            self.assertEqual((inputs['units'], inputs['smoke_runs']), ('beta alpha', 'beta=r5002-a1 alpha=r5001-a1'))
        # Each pair is the unit and the run of one result: with the two runs exchanged, each unit keeps the run it has.
        exchanged = [dict(result, identity=dict(result['identity'], run_id={'5001': '5002', '5002': '5001'}[
            result['identity']['run_id']])) if result['stage'] == 'consumer_smoke' else result
            for result in both('consumer_smoke')]
        inputs = cc.next_steps(lote, results_of(lote, exchanged))['adapter_document']['steps'][0]['inputs']
        self.assertEqual(inputs['smoke_runs'], 'alpha=r5002-a1 beta=r5001-a1')
        # A units input that is not exactly the units the operation covers has no form here.
        for units in ('alpha', 'alpha beta gamma', 'alpha alpha', 'alpha  beta', 'alpha gamma', 'beta', ' ', None):
            with self.subTest(units=units):
                other, other_both = self.batch(units)
                self.refused(lambda: cc.next_steps(other, results_of(other, other_both('consumer_smoke'))), 'steps',
                             'UNITS_INPUT_IS_NOT_THE_UNITS_OF_THE_OPERATION', 'input smoke_runs')
        # One unit with its consumer smoke and the other without: the approval of the batch is not prepared.
        half = cc.next_steps(lote, results_of(lote, both('register') + proven(lote, 'alpha', 'consumer_smoke', 7, own=1)[SMOKE:]))
        self.assertEqual(([(item['stage'], item['units']) for item in half['prepared']],
                          [step['workflow'] for step in half['adapter_document']['steps']]),
                         ([('consumer_smoke', ['beta'])], ['consumer-smoke-dev.yml']))
        # Nor with the consumer smoke of one of them failed: the batch stops as one.
        failed = [dict(result, status='FAILED', failure='ERROR') if (result['unit'], result['stage']) == (
            'beta', 'consumer_smoke') else result for result in both('consumer_smoke')]
        stopped = cc.next_steps(lote, results_of(lote, failed))
        self.assertEqual((stopped['prepared'], stopped['adapter_document']['steps'],
                          [unit['state'] for unit in stopped['report']['units']]), ([], [], ['STOPPED', 'STOPPED']))
        # After the approval of the batch the promotion stays pending for the two units together.
        promotion = cc.next_steps(lote, results_of(lote, both('approve')))
        self.assertEqual(([(item['stage'], item['units']) for item in promotion['pending_for_the_operator']],
                          promotion['prepared']), ([('promote', ['alpha', 'beta'])], []))

    def test_a_unit_run_that_is_not_one_for_each_unit_of_the_operation_has_no_form(self):
        bound = lambda unit, run: {'from_stage': 'consumer_smoke', 'output': 'unit_run', 'value': {'unit': unit, 'run': run}}
        self.assertEqual(cc._input('smoke_runs', [bound('alpha', 'r5-a1'), bound('beta', 'r6-a2')], ['alpha', 'beta'],
                                   {'units': 'beta alpha'}), 'beta=r6-a2 alpha=r5-a1')
        self.assertEqual(cc._input('smoke_runs', [bound('alpha', 'r5-a1')], ['alpha'], {'units': 'alpha'}), 'alpha=r5-a1')
        for values, units, code in (
                ([bound('alpha', 'r5-a1'), bound('alpha', 'r6-a1')], ['alpha', 'beta'], 'UNIT_RUNS_NOT_OF_THE_UNITS'),
                ([bound('alpha', 'r5-a1')], ['alpha', 'beta'], 'UNIT_RUNS_NOT_OF_THE_UNITS'),
                ([bound('alpha', 'r5-a1'), bound('gamma', 'r6-a1')], ['alpha', 'beta'], 'UNIT_RUNS_NOT_OF_THE_UNITS'),
                ([bound('alpha', 'r5-a1'), bound('beta', 'r6-a1'), bound('gamma', 'r7-a1')], ['alpha', 'beta'],
                 'UNIT_RUNS_NOT_OF_THE_UNITS'),
                # Two runs for one unit beside the run of the other: neither of the two is written over the other.
                ([bound('alpha', 'r5-a1'), bound('alpha', 'r6-a1'), bound('beta', 'r7-a1')], ['alpha', 'beta'],
                 'UNIT_RUNS_NOT_OF_THE_UNITS')):
            with self.subTest(values=[item['value'] for item in values]):
                self.refused(lambda: cc._input('smoke_runs', values, units, {'units': 'alpha beta'}), 'steps', code,
                             'input smoke_runs')
        for literals in ({'units': 7}, {'units': ['alpha', 'beta']}, {}, {'unit': 'alpha beta'}):
            with self.subTest(literals=literals):
                self.refused(lambda: cc._input('smoke_runs', [bound('alpha', 'r5-a1'), bound('beta', 'r6-a1')],
                                               ['alpha', 'beta'], literals), 'steps',
                             'UNITS_INPUT_IS_NOT_THE_UNITS_OF_THE_OPERATION', 'input smoke_runs')


class CurrentBasisTests(Case):
    """SOURCE_OR_POLICY_DRIFT_REPLAN: the basis of each selected unit against a plan resolved on the reads of now."""

    def setUp(self):
        self.none = results_of(CORE_PLAN, [])

    def verdicts(self, current, plan=PLAN):
        return {item['unit']: item for item in cc.current_basis(plan, current)}

    def test_the_same_basis_lets_the_unit_go_on_and_the_report_says_which_reads_were_compared(self):
        found = cc.compose(DECLARED, PLAN, PLAN, self.none)
        self.assertEqual([(item['unit'], item['verdict'], item['stop'], item['changed'], item['same_read'])
                          for item in found['current_basis']],
                         [('alpha', 'SAME_BASIS', None, [], True), ('beta', 'SAME_BASIS', None, [], True)])
        self.assertEqual((found['stopped_by_the_composition'], found['not_offered'],
                          [item['units'] for item in found['prepared']]), ([], [], [['alpha'], ['beta']]))
        alpha = found['current_basis'][0]
        self.assertEqual((alpha['planned_at'], alpha['current_at'], alpha['planned_reads'], alpha['current_reads']),
                         (SOURCE, SOURCE, dict.fromkeys(cc.BASIS[:3], origin()), dict.fromkeys(cc.BASIS[:3], origin())))
        self.assertEqual(found['inputs']['current_plan_sha256'], found['inputs']['plan_sha256'])

    def test_a_new_commit_that_leaves_the_materials_of_a_unit_as_they_were_is_not_a_drift_of_that_unit(self):
        later = resolver_plan(source=LATER, run='91')
        found = cc.compose(DECLARED, PLAN, later, self.none)
        self.assertEqual([(item['verdict'], item['stop'], item['same_read'], item['planned_at'], item['current_at'])
                          for item in found['current_basis']], [('SAME_BASIS', None, False, SOURCE, LATER)] * 2)
        self.assertEqual(found['current_basis'][0]['current_reads']['source'], origin(LATER, '91'))
        self.assertEqual([item['units'] for item in found['prepared']], [['alpha'], ['beta']])
        self.assertNotEqual(found['inputs']['current_plan_sha256'], found['inputs']['plan_sha256'])
        # What is prepared is still of the plan: the commit of the second plan is compared, never dispatched.
        self.assertEqual({step['source_sha'] for step in found['adapter_document']['steps']}, {SOURCE})

    def test_each_name_of_the_basis_that_differs_stops_its_unit_and_only_it(self):
        for name in cc.BASIS[:3]:
            with self.subTest(changed=name):
                later = resolver_plan(source=LATER, change={('alpha', name): '9' * 64})
                found = cc.compose(DECLARED, PLAN, later, self.none)
                self.assertEqual(found['stopped_by_the_composition'],
                                 [{'unit': 'alpha', 'stop': DRIFT, 'verdict': 'BASIS_CHANGED', 'changed': [name]}])
                self.assertEqual(([item['units'] for item in found['prepared']],
                                  [(item['stage'], item['units']) for item in found['not_offered']],
                                  [step['units'] for step in found['adapter_document']['steps']]),
                                 ([['beta']], [('build', ['alpha'])], [['beta']]))
                self.assertEqual(found['accepted'], True)
        policy = cc.compose(DECLARED, PLAN, resolver_plan(soak=1), self.none)
        self.assertEqual([(item['unit'], item['verdict'], item['changed']) for item in policy['stopped_by_the_composition']],
                         [('alpha', 'BASIS_CHANGED', ['policy']), ('beta', 'BASIS_CHANGED', ['policy'])])
        self.assertEqual((policy['prepared'], policy['adapter_document']['steps'], len(policy['not_offered'])), ([], [], 2))
        both = self.verdicts(resolver_plan(soak=1, change={('beta', 'source'): '9' * 64, ('beta', 'reevaluation'): '8' * 64}))
        self.assertEqual(both['beta']['changed'], ['source', 'reevaluation', 'policy'])
        # monitor and support are names of the basis too: a plan that differs only there is a drift.
        for name in cc.BASIS[4:]:
            with self.subTest(changed=name):
                other = copy.deepcopy(PLAN)
                other['units'][1]['basis'][name] = '7' * 64
                self.assertEqual({unit: (item['verdict'], item['changed']) for unit, item in self.verdicts(other).items()},
                                 {'alpha': ('SAME_BASIS', []), 'beta': ('BASIS_CHANGED', [name])})

    def test_a_current_plan_that_cannot_show_the_basis_stops_the_unit_and_is_never_read_as_no_drift(self):
        absent = self.verdicts(resolver_plan(facts_of=('beta',)))
        self.assertEqual((absent['alpha']['verdict'], absent['alpha']['stop'], absent['alpha']['same_read'],
                          absent['beta']['verdict']), ('CURRENT_BASIS_ABSENT', DRIFT, False, 'SAME_BASIS'))
        self.assertIn('source', absent['alpha']['current_missing'])
        # The current plan says its facts were read at another commit than its own: they are not of now.
        elsewhere = self.verdicts(resolver_plan(source=LATER, read_at=SOURCE))
        self.assertEqual({item['verdict'] for item in elsewhere.values()}, {'CURRENT_FACTS_NOT_OF_THE_CURRENT_COMMIT'})
        self.assertEqual({item['stop'] for item in elsewhere.values()}, {DRIFT})
        one = copy.deepcopy(resolver_plan(source=LATER))
        one['units'][0]['origin']['facts']['reevaluation']['origin']['sha'] = SOURCE
        self.assertEqual(self.verdicts(one)['alpha']['verdict'], 'CURRENT_FACTS_NOT_OF_THE_CURRENT_COMMIT')
        # A catalog that changed: the unit whose members changed says so. The policy of the fixture names the
        # members of every unit, so the other unit shows the policy that changed with it.
        fewer = (('alpha', ('alpha',)), ('beta', ('beta', 'beta-dev')))
        members = self.verdicts(resolver_plan(catalog=fewer))
        self.assertEqual((members['alpha']['verdict'], members['alpha']['changed'], members['alpha']['stop']),
                         ('MEMBERS_CHANGED', ['members'], DRIFT))
        self.assertEqual((members['beta']['verdict'], members['beta']['changed']), ('BASIS_CHANGED', ['policy']))
        gone = self.verdicts(resolver_plan(facts_of=('beta',), catalog=CATALOG[1:]))
        self.assertEqual((gone['alpha']['verdict'], gone['alpha']['stop'], gone['alpha']['current_reads'],
                          gone['alpha']['same_read']), ('UNIT_NOT_IN_THE_CURRENT_PLAN', DRIFT, None, False))
        # The same members in another order are other members: the order is the one of the catalog.
        turned = copy.deepcopy(PLAN)
        turned['units'][0]['members'].reverse()
        self.assertEqual(self.verdicts(turned)['alpha']['verdict'], 'MEMBERS_CHANGED')

    def test_a_unit_the_current_plan_blocks_is_stopped_with_the_stop_of_a_block(self):
        blocked = cc.compose(DECLARED, PLAN, resolver_plan(change={('beta', 'block'): 'BLOCKED'}), self.none)
        self.assertEqual(blocked['stopped_by_the_composition'], [
            {'unit': 'beta', 'stop': 'BLOCKED_UNIT_NO_CHAIN', 'verdict': 'BLOCKED_IN_THE_CURRENT_PLAN',
             'changed': ['RECORDED_BLOCK']}])
        self.assertEqual([item['units'] for item in blocked['prepared']], [['alpha']])
        # A basis that changed is said first: the block of now does not hide the drift.
        both = self.verdicts(resolver_plan(change={('beta', 'block'): 'BLOCKED', ('beta', 'components'): '9' * 64}))
        self.assertEqual((both['beta']['verdict'], both['beta']['changed']), ('BASIS_CHANGED', ['components']))

    def test_current_block_unknown_holds_only_its_unit_at_every_stage(self):
        current = resolver_plan(change={('alpha', 'block'): 'UNKNOWN'}, run='78')
        alpha, beta = current['units']
        self.assertEqual((alpha['unit'], alpha['reason'], alpha['selected'], alpha['missing']),
                         ('alpha', 'INSUFFICIENT_INFORMATION', False, ['block']))
        self.assertEqual(alpha['basis'], PLAN['units'][0]['basis'])
        self.assertEqual((beta['unit'], beta['reason'], beta['selected'], beta['missing']),
                         ('beta', 'ELIGIBLE', True, []))
        complete = resolver_plan(run='78')
        for upto, kind in ((None, 'prepared'), ('build', 'to_observe'), ('publish', 'prepared'),
                           ('register', 'prepared'), ('consumer_smoke', 'prepared'),
                           ('approve', 'pending_for_the_operator'), ('promote', 'prepared')):
            with self.subTest(after=upto):
                results = results_of(CORE_PLAN, proven(CORE_PLAN, 'alpha', upto) if upto else [])
                control = cc.compose(DECLARED, PLAN, complete, results)
                self.assertTrue(control['accepted'], control['refusal'])
                self.assertIn(['alpha'], [item['units'] for item in control[kind]])
                found = cc.compose(DECLARED, PLAN, current, results)
                self.assertTrue(found['accepted'], found['refusal'])
                for place in ('prepared', 'pending_for_the_operator', 'to_observe'):
                    self.assertEqual([item for item in found[place] if 'beta' in item['units']],
                                     [item for item in control[place] if 'beta' in item['units']], place)
                self.assertEqual([step for step in found['adapter_document']['steps'] if 'beta' in step['units']],
                                 [step for step in control['adapter_document']['steps'] if 'beta' in step['units']])
                offers = {place: [item for item in found[place] if 'alpha' in item['units']]
                          for place in ('prepared', 'pending_for_the_operator', 'to_observe')}
                offers['adapter_steps'] = [step for step in found['adapter_document']['steps']
                                          if 'alpha' in step['units']]
                self.assertEqual(offers, dict.fromkeys(offers, []),
                                 'an unknown current block must retain every offer for alpha')
                verdict = next(item for item in found['current_basis'] if item['unit'] == 'alpha')
                self.assertEqual((verdict['verdict'], verdict['stop'], verdict['changed'],
                                  verdict['current_missing'], verdict['same_read']),
                                 ('CURRENT_BLOCK_NOT_KNOWN', 'UNKNOWN_RESULT_RECONCILE_BEFORE_RETRY',
                                  ['block'], ['block'], False))
                self.assertEqual(found['stopped_by_the_composition'], [{
                    'unit': 'alpha', 'stop': 'UNKNOWN_RESULT_RECONCILE_BEFORE_RETRY',
                    'verdict': 'CURRENT_BLOCK_NOT_KNOWN', 'changed': ['block']}])
                self.assertEqual([item['units'] for item in found['not_offered']], [['alpha']])
                self.assertEqual([item['units'] for item in found['prepared']], [['beta']])
                prepared = adapter.prepare_document(found['adapter_document'], ROOT / adapter.WORKFLOWS_DIRECTORY)
                self.assertEqual((prepared['accepted'], [step['outcome'] for step in prepared['steps']]),
                                 (True, ['PREPARED']))

    def test_current_scan_unknown_does_not_gate_a_new_build(self):
        current = resolver_plan(change={('alpha', 'scan'): 'UNKNOWN'}, run='78')
        alpha = current['units'][0]
        self.assertEqual((alpha['reason'], alpha['selected'], alpha['missing'],
                          alpha['origin']['facts']['block']['value']),
                         ('INSUFFICIENT_INFORMATION', False, ['scan'], 'CLEAR'))
        self.assertEqual(alpha['basis'], PLAN['units'][0]['basis'])
        found = cc.compose(DECLARED, PLAN, current, self.none)
        self.assertTrue(found['accepted'], found['refusal'])
        self.assertEqual(found['stopped_by_the_composition'], [])
        verdict = next(item for item in found['current_basis'] if item['unit'] == 'alpha')
        self.assertEqual((verdict['verdict'], verdict['stop'], verdict['current_missing']),
                         ('SAME_BASIS', None, ['scan']))
        self.assertEqual([(item['stage'], item['units']) for item in found['prepared']],
                         [('build', ['alpha']), ('build', ['beta'])])
        self.assertEqual((found['pending_for_the_operator'], found['to_observe']), ([], []))
        self.assertEqual([step['units'] for step in found['adapter_document']['steps']], [['alpha'], ['beta']])
        self.assertEqual(found['requirements'], [
            {'unit': unit, 'requirement': EVIDENCE, 'enforced_by': 'WORKFLOW_GATES',
             'state': 'REQUIRED', 'verified_here': False} for unit in ('alpha', 'beta')])
        prepared = adapter.prepare_document(found['adapter_document'], ROOT / adapter.WORKFLOWS_DIRECTORY)
        self.assertEqual((prepared['accepted'], [step['outcome'] for step in prepared['steps']]),
                         (True, ['PREPARED', 'PREPARED']))

    def test_a_stopped_unit_has_nothing_prepared_pending_or_to_observe_wherever_its_chain_is(self):
        drifted = resolver_plan(source=LATER, change={('alpha', 'source'): '9' * 64})
        for upto, kind in ((None, 'prepared'), ('build', 'to_observe'), ('publish', 'prepared'),
                           ('register', 'prepared'), ('consumer_smoke', 'prepared'),
                           ('approve', 'pending_for_the_operator'), ('promote', 'prepared')):
            with self.subTest(after=upto):
                results = results_of(CORE_PLAN, proven(CORE_PLAN, 'alpha', upto) if upto else [])
                control = cc.compose(DECLARED, PLAN, PLAN, results)
                self.assertIn(['alpha'], [item['units'] for item in control[kind]])
                found = cc.compose(DECLARED, PLAN, drifted, results)
                for place in ('prepared', 'pending_for_the_operator', 'to_observe'):
                    self.assertNotIn(['alpha'], [item['units'] for item in found[place]], place)
                self.assertNotIn(['alpha'], [step['units'] for step in found['adapter_document']['steps']])
                self.assertEqual([item['units'] for item in found['not_offered']], [['alpha']])
                self.assertEqual([item['units'] for item in found['prepared']], [['beta']])

    def test_a_batch_stops_as_one_when_one_of_its_units_is_held(self):
        lote = copy.deepcopy(CORE_PLAN)
        for unit in lote['units']:
            unit['batch'] = 'lote'
            for index, stage in enumerate(STAGES):
                if stage not in core.BUILD_GROUP[1:] + core.PER_UNIT_IN_A_BATCH:
                    unit['chain'][index] = copy.deepcopy(lote['units'][0]['chain'][index])
        free = cc.next_steps(lote, results_of(lote, []))
        self.assertEqual(([step['units'] for step in free['adapter_document']['steps']], free['not_offered']),
                         ([['alpha', 'beta']], []))
        for stopped in (['alpha'], ['beta'], ['alpha', 'beta']):
            with self.subTest(stopped=stopped):
                held = cc.next_steps(lote, results_of(lote, []), stopped)
                self.assertEqual((held['adapter_document']['steps'], held['prepared'],
                                  [item['units'] for item in held['not_offered']]), ([], [], [['alpha', 'beta']]))

    def test_the_comparison_is_repeated_with_a_newer_plan_and_gives_what_that_plan_shows(self):
        first = cc.compose(DECLARED, PLAN, PLAN, self.none)
        second = cc.compose(DECLARED, PLAN, resolver_plan(source=LATER, change={('alpha', 'components'): '9' * 64}), self.none)
        third = cc.compose(DECLARED, PLAN, resolver_plan(source=LATER, run='92'), self.none)
        self.assertEqual([len(found['stopped_by_the_composition']) for found in (first, second, third)], [0, 1, 0])
        self.assertEqual(len({found['inputs']['current_plan_sha256'] for found in (first, second, third)}), 3)
        self.assertEqual({found['inputs']['plan_sha256'] for found in (first, second, third)}, {cc._digest(PLAN)})

    def test_a_second_plan_that_is_not_a_plan_of_the_resolver_refuses_the_composition(self):
        cases = [(['priority'], 1, 'FIELD_UNKNOWN'), (['units', 0, 'retry'], True, 'FIELD_UNKNOWN'),
                 (['schema_version'], 2, 'SCHEMA_VERSION'), (['schema_version'], True, 'SCHEMA_VERSION'),
                 (['schema_version'], '1', 'SCHEMA_VERSION'), (['mode'], 'execute', 'MODE'),
                 (['environment'], 'HOM', 'ENVIRONMENT'), (['source_sha'], 'develop', 'SOURCE_SHA'),
                 (['source_sha'], None, 'SOURCE_SHA'), (['units'], {}, 'UNITS'), (['units', 0, 'unit'], 5, 'UNIT'),
                 (['units', 1, 'unit'], 'alpha', 'UNIT'), (['units', 0, 'blockers'], 'RECORDED_BLOCK', 'UNIT'),
                 (['units', 0, 'blockers'], [1], 'UNIT'), (['units', 0, 'missing'], None, 'UNIT'),
                 (['units', 0, 'basis'], {'source': '4' * 64}, 'FIELD_MISSING'),
                 (['units', 0, 'basis', 'policy'], 'changed', 'BASIS'), (['units', 0, 'basis', 'source'], None, 'BASIS'),
                 (['units', 0, 'basis'], [], 'NOT_AN_OBJECT')]
        for path, value, code in cases:
            with self.subTest(path=path, code=code):
                self.refused(lambda: cc.current_basis(PLAN, put(PLAN, path, value)), 'current', code)
                found = cc.compose(DECLARED, PLAN, put(PLAN, path, value), self.none)
                self.assertEqual((found['accepted'], found['refusal']['link'], found['refusal']['code'],
                                  found['adapter_document'], found['prepared'], found['current_basis']),
                                 (False, 'current', code, None, [], []))
        for key in cc.PLAN_KEYS:
            with self.subTest(missing=key):
                without = {name: value for name, value in PLAN.items() if name != key}
                self.refused(lambda: cc.current_basis(PLAN, without), 'current', 'FIELD_MISSING')
        for nothing in (None, [], 'plan', {}):
            self.assertEqual(cc.compose(DECLARED, PLAN, nothing, self.none)['refusal']['link'], 'current')
        # The plan itself: a selected unit with no basis has nothing to be compared, and is refused as a plan.
        self.refused(lambda: cc.current_basis(put(PLAN, ['units', 0, 'basis'], None), PLAN), 'plan', 'BASIS', 'unit alpha')
        self.refused(lambda: cc.current_basis(put(PLAN, ['units', 0, 'basis', 'monitor'], 'x'), PLAN), 'plan', 'BASIS')

    def test_a_unit_the_plan_did_not_select_has_no_verdict_and_no_requirement(self):
        partial = resolver_plan(facts_of=('alpha',))
        found = cc.compose(DECLARED, partial, partial, results_of(cc.to_core_plan(partial)[0], []))
        self.assertEqual(([item['unit'] for item in found['current_basis']], [item['unit'] for item in found['requirements']]),
                         (['alpha'], ['alpha']))


class RequirementTests(Case):
    """CURRENT_TRUST_AND_SCAN_EVIDENCE_REQUIRED: written as a requirement of the gates; required is never passed."""

    def test_every_unit_carried_has_the_requirement_and_nothing_here_verifies_it(self):
        found = cc.compose(DECLARED, PLAN, PLAN, results_of(CORE_PLAN, []))
        self.assertEqual(found['requirements'], [
            {'unit': unit, 'requirement': EVIDENCE, 'enforced_by': 'WORKFLOW_GATES', 'state': 'REQUIRED',
             'verified_here': False} for unit in ('alpha', 'beta')])
        self.assertEqual(found['stop_conditions'][EVIDENCE], 'WORKFLOW_GATES')

    def test_a_scan_the_resolver_read_as_passed_and_a_finished_chain_do_not_change_the_requirement(self):
        seen = resolver_plan(change={(unit, name): value for unit in ('alpha', 'beta')
                                     for name, value in (('release', 'CURRENT'), ('scan', 'PASSED'))})
        self.assertEqual({unit['origin']['facts']['scan']['value'] for unit in seen['units']}, {'PASSED'})
        translated, _ = cc.to_core_plan(seen)
        for upto in (None, 'scan', 'sign', 'register', 'consumer_smoke', 'approve', 'promote', STAGES[-1]):
            with self.subTest(after=upto):
                results = results_of(translated, proven(translated, 'alpha', upto) if upto else [])
                found = cc.compose(DECLARED, seen, seen, results)
                self.assertEqual((found['accepted'], {item['state'] for item in found['requirements']},
                                  {item['verified_here'] for item in found['requirements']}), (True, {'REQUIRED'}, {False}))
                text = core.canonical({key: value for key, value in found.items() if key != 'core_report'})
                self.assertNotIn('PASSED', text)
                self.assertNotIn('VERIFIED', text.replace('verified_here', ''))
        # A unit the composition holds keeps the requirement: a stop does not answer for the gates.
        held = cc.compose(DECLARED, seen, resolver_plan(soak=1), results_of(translated, []))
        self.assertEqual(([item['state'] for item in held['requirements']], len(held['stopped_by_the_composition'])),
                         (['REQUIRED', 'REQUIRED'], 2))


class CompositionTests(Case):
    def setUp(self):
        self.results = results_of(CORE_PLAN, proven(CORE_PLAN, 'alpha', 'publish') + proven(CORE_PLAN, 'beta', 'sign', number=2))

    def test_the_report_says_what_was_translated_from_what_and_with_which_components(self):
        found = cc.compose(DECLARED, READY, READY, self.results)
        self.assertEqual((found['record'], found['schema_version'], found['accepted'], found['refusal']),
                         ('cycle-composition', 1, True, None))
        self.assertEqual((found['candidates'], sorted(found['not_composed'])), (cc.CANDIDATES, ['observer']))
        self.assertEqual(found['inputs'], {'plan_sha256': cc._digest(READY), 'current_plan_sha256': cc._digest(READY),
                                           'results_sha256': cc._digest_of_results(self.results),
                                           'core_plan_sha256': cc._digest(CORE_PLAN)})
        self.assertEqual(found['core_report']['plan']['cycle'], PLAN['correlation_key'])
        self.assertEqual(len(found['differences']), len(cc.DIFFERENCES))
        self.assertEqual(found['stop_conditions'], cc.STOP_DECISIONS)
        self.assertEqual(sorted(found), sorted([
            'record', 'schema_version', 'accepted', 'refusal', 'candidates', 'not_composed', 'differences',
            'stop_conditions', 'inputs', 'units_not_carried', 'current_basis', 'stopped_by_the_composition',
            'requirements', 'core_plan', 'core_report', 'adapter_document', 'prepared', 'pending_for_the_operator',
            'to_observe', 'not_offered']))

    def test_the_same_inputs_give_the_same_bytes_in_any_order(self):
        first = core.canonical(cc.compose(DECLARED, READY, READY, self.results))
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
            self.assertEqual(core.canonical(cc.compose(shuffled(DECLARED), shuffled(READY), shuffled(READY), results)), first)
        gap = resolver_plan(reader=None)
        refusal = core.canonical(cc.compose(DECLARED, gap, gap, self.results))
        self.assertEqual(core.canonical(cc.compose(shuffled(DECLARED), shuffled(gap), shuffled(gap), shuffled(self.results))),
                         refusal)

    def test_results_the_core_refuses_are_a_refusal_of_the_composition(self):
        other = dict(self.results, cycle='f' * 64)
        found = cc.compose(DECLARED, READY, READY, other)
        self.assertEqual((found['accepted'], found['refusal']),
                         (False, {'link': 'core', 'code': 'CORE_REFUSES_RESULTS_OF_ANOTHER_CYCLE', 'where': 'results.cycle'}))

    def run_cli(self, plan, *more, candidates=DECLARED, current=PLAN):
        with tempfile.TemporaryDirectory() as folder:
            folder = Path(folder)
            for name, value in (('candidates', candidates), ('plan', plan), ('current', current), ('results', self.results)):
                if value is not None:
                    (folder / f'{name}.json').write_text(json.dumps(value))
            out, err = io.StringIO(), io.StringIO()
            code = cc.main(['--candidates', str(folder / 'candidates.json'), '--plan', str(folder / 'plan.json'),
                            '--current-plan', str(folder / 'current.json'), '--results', str(folder / 'results.json'),
                            *more], stdout=out, stderr=err)
            return code, out.getvalue(), sorted(path.name for path in folder.iterdir())

    def test_the_command_line_writes_the_report_of_the_module_and_runs_nothing(self):
        code, text, files = self.run_cli(PLAN)
        self.assertEqual((code, text, files), (0, core.canonical(cc.compose(DECLARED, PLAN, PLAN, self.results)),
                                               ['candidates.json', 'current.json', 'plan.json', 'results.json']))
        self.assertEqual((json.loads(text)['accepted'], [item['stage'] for item in json.loads(text)['prepared']]),
                         (True, ['sign', 'register']))
        gap = resolver_plan(reader=None)
        code, text, _ = self.run_cli(gap, current=gap)
        self.assertEqual((code, json.loads(text)['refusal']['code']), (3, 'INTERFACE_GAP'))
        code, text, _ = self.run_cli(PLAN, candidates={**DECLARED, 'orchestrator': LATER})
        self.assertEqual((code, json.loads(text)['refusal']['code']), (3, 'CANDIDATE_SHA_DIVERGES'))
        code, text, _ = self.run_cli(None)
        self.assertEqual((code, json.loads(text)['refusal']), (3, {'link': 'plan', 'code': 'UNREADABLE', 'where': 'plan'}))
        code, text, _ = self.run_cli(PLAN, current=None)
        self.assertEqual((code, json.loads(text)['refusal']), (3, {'link': 'current', 'code': 'UNREADABLE', 'where': 'current'}))
        # The second plan is what the command line was given, and it holds the unit it shows changed.
        code, text, _ = self.run_cli(PLAN, current=resolver_plan(source=LATER, change={('alpha', 'source'): '9' * 64}))
        self.assertEqual((code, [item['units'] for item in json.loads(text)['prepared']],
                          [item['unit'] for item in json.loads(text)['stopped_by_the_composition']]),
                         (0, [['beta']], ['alpha']))
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(cc.main(['--plan', 'x']), 2)
            # No comparison with a plan of now is not a default: the option has to be given, whole.
            self.assertEqual(cc.main(['--candidates', 'c', '--plan', 'p', '--results', 'r']), 2)
            self.assertEqual(cc.main(['--candidates', 'c', '--plan', 'p', '--current', 'p', '--results', 'r']), 2)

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
                                   str(folder / 'plan.json'), '--current-plan', str(folder / 'plan.json'), '--results',
                                   str(folder / 'results.json'), '--out', str(folder / 'report.json')],
                                  capture_output=True, text=True, timeout=120, env={'PATH': ''})
            seen = json.loads((folder / 'seen.json').read_text())
            self.assertEqual((seen['code'], seen['forbidden'], seen['written'], done.stdout),
                             (0, [], ['report.json', 'seen.json'], ''), done.stderr)
            report = json.loads((folder / 'report.json').read_text())
            self.assertEqual((report['accepted'], [item['stage'] for item in report['prepared']]), (True, ['sign', 'register']))


if __name__ == '__main__':
    unittest.main()
