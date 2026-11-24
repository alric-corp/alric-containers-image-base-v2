"""The dry-run core of the cycle orchestrator (#179, slice 1), with synthetic plans and results.

Every fixture is written here. Nothing in this file dispatches, signs, approves, promotes or
reads a service: the core is given data and the report it writes is compared.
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

_SCRIPT = Path(__file__).resolve().parents[1] / 'pipeline/scripts/cycle_orchestrator.py'
spec = importlib.util.spec_from_file_location('cycle_orchestrator', _SCRIPT)
core = importlib.util.module_from_spec(spec)
spec.loader.exec_module(core)

STAGES = core.STAGES
SOURCE = 'a1' * 20          # the commit the images are built from
LATER = 'b2' * 20           # a later commit of the branch, where a consuming workflow may run
CYCLE = 'c3' * 32
CONFIG = 'd4' * 32
WINDOW = 'synthetic-window'
ORIGIN = {'sha': SOURCE, 'run': '77', 'attempt': '1', 'evidence_sha256': 'e5' * 32}
BUILD = 'build-scan-publish-dev.yml'
WORKFLOWS = dict(zip(STAGES, (BUILD, BUILD, BUILD, 'sign-dev.yml', 'release-register-dev.yml',
                              'consumer-smoke-dev.yml', 'approve-policy-dev.yml', 'promote-dev.yml',
                              'independent-read-dev.yml'), strict=True))
SIGN, REGISTER, SMOKE, APPROVE, PROMOTE, READ = (STAGES.index(name) for name in (
    'sign', 'register', 'consumer_smoke', 'approve', 'promote', 'independent_read'))
NUMBERS = {'alpha': 1, 'beta': 2, 'gamma': 3, 'delta': 4, 'lote': 7}
REMOVED = object()


def sha256(text):
    return hashlib.sha256(text.encode()).hexdigest()


def digest(member):
    return 'sha256:' + sha256('image of ' + member)


def stage(name, inputs=None, **bindings):
    return {'stage': name, 'workflow': WORKFLOWS[name], 'inputs': inputs or {},
            'bindings': {key: {'from_stage': source, 'output': output} for key, (source, output) in bindings.items()}}


def chain(name, together=()):
    """The dispatch inputs of the seven workflows of the chain, literal or bound to an earlier result."""
    which = {'units': ' '.join(together)} if together else {'unit': name}
    return [
        stage('build', {'sha': SOURCE, 'window': WINDOW, 'publish': True, **which}),
        stage('scan'),
        stage('publish'),
        stage('sign', {'sha': SOURCE, 'unit': name},
              digests=('publish', 'member_digests'), build_run=('build', 'run_id')),
        stage('register', {'sha': SOURCE, **which},
              release=('build', 'release_id'), source_run=('build', 'run_id'), source_attempt=('build', 'attempt'),
              build_evidence=('build', 'evidence_reference'), scan_evidence=('scan', 'evidence_reference'),
              signature=('sign', 'evidence_reference')),
        stage('consumer_smoke', {'sha': SOURCE, 'window': WINDOW, 'config_sha256': CONFIG, 'unit': name},
              release=('register', 'release_id')),
        stage('approve', {'sha': SOURCE, 'units': ' '.join(together) or name, 'window': WINDOW, 'config_sha256': CONFIG},
              release=('register', 'release_id'), smoke_runs=('consumer_smoke', 'unit_run')),
        stage('promote', {'sha': SOURCE, 'window': WINDOW, 'config_sha256': CONFIG, 'resume': False},
              release=('register', 'release_id')),
        stage('independent_read', {'sha': SOURCE, 'window': WINDOW, 'config_sha256': CONFIG, 'source_sha': SOURCE,
                                   'units': ' '.join(together) or name},
              release=('build', 'release_id'), operation=('promote', 'op_id'),
              operation_sha=('promote', 'workflow_sha'))]


def unit(name, *, selected=True, reason='ELIGIBLE', batch=None, together=()):
    return {'unit': name, 'members': [name, name + '-dev'], 'selected': selected, 'reason': reason,
            'origin': dict(ORIGIN), 'batch': batch, 'chain': chain(name, together) if selected else []}


def batch(name, *names):
    return [unit(each, batch=name, together=names) for each in names]


def plan(*units, **over):
    return {'schema_version': 1, 'environment': 'DEV', 'source_sha': SOURCE, 'cycle': CYCLE,
            'stages': list(STAGES), 'stop_on': list(core.STOPS), 'units': list(units), **over}


def proven(entry, upto=STAGES[-1], *, attempt='1', at=None):
    """The results of a healthy chain of one unit of a plan, up to a stage and including it."""
    name, results, before, release = entry['unit'], [], None, None
    for index, each in enumerate(STAGES[:STAGES.index(upto) + 1]):
        owner = name if entry['batch'] is None or each in core.PER_UNIT_IN_A_BATCH else entry['batch']
        run = str((1 if index < 3 else index) * 1000 + NUMBERS[owner])
        release = release or f'r{run}-a{attempt}'
        outputs = {'build': {'release_id': release, 'evidence_reference': f'build-evidence-{name}'},
                   'scan': {'evidence_reference': f'scan-evidence-{name}'}, 'publish': {},
                   'sign': {'evidence_reference': f'sign-evidence-{name}'},
                   'promote': {'release_id': release, 'op_id': f'op-promote-r{run}-a{attempt}',
                               'attestation': 'PROMOTED', 'unit_outcome': 'PROMOTED'}}.get(each, {'release_id': release})
        proof = {'sha256': sha256(f'{name} {each} {run} {attempt}'), 'origin': f'artifact of run {run}, attempt {attempt}'}
        results.append({
            'unit': name, 'stage': each, 'status': 'SUCCEEDED', 'failure': None,
            'identity': {'workflow': WORKFLOWS[each], 'run_id': run, 'attempt': attempt,
                         'workflow_sha': (at or {}).get(each, SOURCE), 'source_sha': SOURCE},
            'previous': before, 'digests': {member: digest(member) for member in entry['members']},
            'evidence': proof, 'outputs': outputs})
        before = {'stage': each, 'run_id': run, 'attempt': attempt, 'evidence_sha256': proof['sha256']}
    return results


def put(document, path, value):
    """A copy of a document with one place replaced, or removed with REMOVED."""
    document = copy.deepcopy(document)
    place = document
    for key in path[:-1]:
        place = place[key]
    if value is REMOVED:
        del place[path[-1]]
    else:
        place[path[-1]] = value
    return document


def but(results, name, at, **changes):
    """A copy of the results with one result changed; a key may be a dotted path into it."""
    results = copy.deepcopy(results)
    target = next(result for result in results if (result['unit'], result['stage']) == (name, at))
    for key, value in changes.items():
        place, *rest = key.split('__')
        if rest:
            target[place][rest[0]] = value
        else:
            target[place] = value
    return results


def failed(results, name, at, failure='ERROR'):
    """The same results with one of them read back as a failure; a promotion says what it did not do."""
    results = but(results, name, at, status='FAILED', failure=failure)
    if at == 'promote':
        outcome = 'REFUSED' if failure == 'GATE_REFUSED' else 'FAILED'
        results = but(results, name, at, outputs__attestation='BLOCKED', outputs__unit_outcome=outcome)
    return results


def unknown(results, name, at):
    """The same results with one of them not read back: the run was interrupted and brought nothing."""
    return but(results, name, at, status='UNKNOWN', evidence=None, outputs={})


def document(results):
    return {'schema_version': 1, 'cycle': CYCLE, 'results': list(results)}


def report(a_plan, results=()):
    return core.orchestrate(a_plan, document(results))


def of(a_report, name):
    return next(entry for entry in a_report['units'] if entry['unit'] == name)


def at(a_report, name, a_stage):
    return of(a_report, name)['stages'][STAGES.index(a_stage)]


def states(a_report, name):
    return [record['state'] for record in of(a_report, name)['stages']]


def counted(a_report):
    """How the results given were counted: (given, accepted, repeated, refused, not expected)."""
    found = a_report['summary']['execution']['results']
    return tuple(found[key] for key in ('given', 'accepted', 'repeated', 'refused', 'not_expected'))


def acting(a_report):
    """Every stage any unit is offered, and the kinds of what it would need."""
    return sorted((entry['unit'], entry['next_action']['stage'], entry['next_action']['requires'])
                  for entry in a_report['units'] if entry['next_action'] is not None)


ALPHA = unit('alpha')
ONE = plan(ALPHA)


class Case(unittest.TestCase):
    maxDiff = None

    def refused(self, a_report, code, where_document):
        self.assertFalse(a_report['accepted'], f'accepted, where {code} was expected')
        self.assertEqual((a_report['accepted'], a_report['refusal']['document'], a_report['refusal']['code']),
                         (False, where_document, code), a_report['refusal'])
        self.assertEqual((a_report['units'], a_report['summary']['execution']['actions']), ([], []))

    def stopped(self, a_report, name, reason, a_stage):
        entry = of(a_report, name)
        self.assertEqual((entry['state'], entry['stop'] and entry['stop']['reason'], entry['stop'] and entry['stop']['stage'],
                          entry['next_action']), ('STOPPED', reason, a_stage, None))
        self.assertIn({'unit': name, 'stage': a_stage, 'reason': reason}, a_report['summary']['stops'])

    def not_taken(self, a_report, name, a_stage, *reasons):
        record = at(a_report, name, a_stage)
        self.assertEqual((record['state'], record['reasons']), ('UNKNOWN', sorted(reasons)))


class PlanInterfaceTests(Case):
    def test_a_plan_inside_the_interface_is_accepted_and_nothing_is_selected_here(self):
        result = report(plan(ALPHA, unit('beta', selected=False, reason='NOTHING_TO_DO')))
        self.assertEqual((result['accepted'], result['refusal'], result['mode']), (True, None, 'dry-run'))
        self.assertEqual([(entry['unit'], entry['selected'], entry['state']) for entry in result['units']],
                         [('alpha', True, 'ACTION_PENDING'), ('beta', False, 'NOT_SELECTED')])
        self.assertEqual(result['plan'], {'environment': 'DEV', 'source_sha': SOURCE, 'cycle': CYCLE,
                                          'sha256': result['plan']['sha256'], 'stop_on': sorted(core.STOPS)})

    def test_what_the_interface_does_not_declare_is_refused_not_guessed(self):
        lote = plan(*batch('lote', 'alpha', 'beta'))
        sign, read = ['units', 0, 'chain', SIGN], ['units', 0, 'chain', READ]
        smoke, approve = ['units', 0, 'chain', SMOKE], ['units', 0, 'chain', APPROVE]
        cases = [
            (ONE, ['mode'], 'plan-only', 'FIELD_UNKNOWN'),
            (ONE, ['units', 0, 'members_digest'], 'x', 'FIELD_UNKNOWN'),
            (ONE, sign + ['starts_dispatch'], True, 'FIELD_UNKNOWN'),
            (ONE, sign + ['bindings', 'digests', 'format'], 'NAME=sha256', 'FIELD_UNKNOWN'),
            (ONE, ['schema_version'], 2, 'SCHEMA_VERSION'),
            (ONE, ['schema_version'], True, 'SCHEMA_VERSION'),
            (ONE, ['schema_version'], '1', 'SCHEMA_VERSION'),
            (ONE, ['schema_version'], 1.0, 'SCHEMA_VERSION'),
            (ONE, ['environment'], 'HOM', 'ENVIRONMENT'),
            (ONE, ['environment'], ['DEV'], 'ENVIRONMENT'),
            (ONE, ['source_sha'], SOURCE[:39], 'SOURCE_SHA'),
            (ONE, ['source_sha'], SOURCE.upper(), 'SOURCE_SHA'),
            (ONE, ['cycle'], CYCLE + '0', 'CYCLE'),
            (ONE, ['stages'], list(reversed(STAGES)), 'STAGE_ORDER'),
            (ONE, ['stages'], list(STAGES[:-1]), 'STAGE_ORDER'),
            (ONE, ['stages'], list(STAGES) + ['stable'], 'STAGE_ORDER'),
            (ONE, ['stop_on'], list(core.STOPS[1:]), 'STOP_MISSING'),
            (ONE, ['stop_on'], list(core.STOPS) + ['CONTINUE_AFTER_FAILURE'], 'STOP_UNKNOWN'),
            (ONE, ['stop_on'], list(core.STOPS) + [core.STOPS[0]], 'STOP_REPEATED'),
            (ONE, ['stop_on'], 'FIRST_FAILURE_STOP_UNIT', 'STOP_ON'),
            (ONE, ['units'], {'alpha': {}}, 'NOT_A_LIST'),
            (ONE, ['units', 0], 'alpha', 'NOT_AN_OBJECT'),
            (ONE, ['units', 0, 'unit'], 'Alpha', 'UNIT_NAME'),
            (ONE, ['units', 0, 'unit'], ['alpha'], 'UNIT_NAME'),
            (ONE, ['units', 0, 'members'], [], 'MEMBERS'),
            (ONE, ['units', 0, 'members'], ['alpha', 'alpha'], 'MEMBERS'),
            (ONE, ['units', 0, 'members'], 'alpha', 'MEMBERS'),
            (ONE, ['units', 0, 'selected'], 1, 'SELECTED'),
            (ONE, ['units', 0, 'reason'], 'PROBABLY_FINE', 'REASON_UNKNOWN'),
            (ONE, ['units', 0, 'reason'], 'NOTHING_TO_DO', 'REASON_CONTRADICTS_SELECTION'),
            (ONE, ['units', 0, 'selected'], False, 'REASON_CONTRADICTS_SELECTION'),
            (ONE, ['units', 0, 'origin', 'sha'], 'develop', 'ORIGIN'),
            (ONE, ['units', 0, 'origin', 'run'], 77, 'ORIGIN'),
            (ONE, ['units', 0, 'origin', 'attempt'], '0', 'ORIGIN'),
            (ONE, ['units', 0, 'batch'], 'lote', 'BATCH_OF_ONE'),
            (ONE, ['units', 0, 'batch'], 7, 'BATCH'),
            (ONE, ['units', 0, 'chain'], chain('alpha')[:-1], 'CHAIN_STAGES'),
            (ONE, ['units', 0, 'chain'], chain('alpha')[1:] + chain('alpha')[:1], 'CHAIN_STAGES'),
            (ONE, ['units', 0, 'chain'], chain('alpha') + chain('alpha')[-1:], 'CHAIN_STAGES'),
            (ONE, ['units', 0, 'chain'], [], 'CHAIN_STAGES'),
            (ONE, sign + ['stage'], 'stable', 'CHAIN_STAGES'),
            (ONE, sign + ['workflow'], '../sign-dev.yml', 'WORKFLOW'),
            (ONE, ['units', 0, 'chain', 1, 'workflow'], 'scan-dev.yml', 'BUILD_GROUP_WORKFLOW'),
            (ONE, sign + ['workflow'], 'approve-policy-dev.yml', 'WORKFLOW_REPEATED'),
            (ONE, sign + ['workflow'], BUILD, 'WORKFLOW_REPEATED'),
            (ONE, smoke + ['workflow'], 'approve-policy-dev.yml', 'WORKFLOW_REPEATED'),
            (ONE, approve + ['workflow'], 'consumer-smoke-dev.yml', 'WORKFLOW_REPEATED'),
            (ONE, ['units', 0, 'chain', 1, 'inputs'], {'sha': SOURCE}, 'INPUTS_ON_A_STAGE_WITHOUT_DISPATCH'),
            (ONE, ['units', 0, 'chain', 2, 'bindings'], {'run': {'from_stage': 'build', 'output': 'run_id'}},
             'INPUTS_ON_A_STAGE_WITHOUT_DISPATCH'),
            (ONE, sign + ['inputs', 'unit'], 7, 'INPUTS'),
            (ONE, sign + ['inputs', 'unit'], 'alpha\nstable', 'INPUTS'),
            (ONE, sign + ['inputs', 'Unit'], 'alpha', 'INPUTS'),
            (ONE, sign + ['inputs'], [], 'INPUTS'),
            (ONE, sign + ['bindings', 'unit'], {'from_stage': 'build', 'output': 'run_id'}, 'INPUT_DEFINED_TWICE'),
            (ONE, sign + ['bindings', 'digests', 'from_stage'], 'register', 'BINDING_NOT_FROM_AN_EARLIER_STAGE'),
            (ONE, sign + ['bindings', 'digests', 'from_stage'], 'sign', 'BINDING_NOT_FROM_AN_EARLIER_STAGE'),
            (ONE, sign + ['bindings', 'digests', 'from_stage'], ['publish'], 'BINDING_NOT_FROM_AN_EARLIER_STAGE'),
            (ONE, sign + ['bindings', 'digests', 'output'], 'built_digests', 'BINDING_OUTPUT_UNKNOWN'),
            (ONE, read + ['bindings', 'operation', 'output'], 'approval', 'BINDING_OUTPUT_UNKNOWN'),
            (ONE, sign + ['bindings', 'digests', 'output'], {}, 'BINDING_OUTPUT_UNKNOWN'),
            # The consumer smoke run of the approval comes from the consumer smoke, a stage before it, and from
            # what that result is: never from the approval itself, a later stage, or an output no result has.
            (ONE, approve + ['bindings', 'smoke_runs', 'from_stage'], 'approve', 'BINDING_NOT_FROM_AN_EARLIER_STAGE'),
            (ONE, approve + ['bindings', 'smoke_runs', 'from_stage'], 'promote', 'BINDING_NOT_FROM_AN_EARLIER_STAGE'),
            (ONE, approve + ['bindings', 'smoke_runs', 'output'], 'smoke_run', 'BINDING_OUTPUT_UNKNOWN'),
            (ONE, approve + ['bindings', 'smoke_runs', 'output'], 'unit_runs', 'BINDING_OUTPUT_UNKNOWN'),
            (ONE, approve + ['inputs', 'smoke_runs'], 'alpha=r5001-a1', 'INPUT_DEFINED_TWICE'),
            (ONE, smoke + ['bindings', 'release', 'from_stage'], 'consumer_smoke', 'BINDING_NOT_FROM_AN_EARLIER_STAGE'),
            (ONE, ['units', 0, 'chain'], chain('alpha')[:SMOKE] + chain('alpha')[APPROVE:], 'CHAIN_STAGES'),
            (ONE, ['stages'], [name for name in STAGES if name != 'consumer_smoke'], 'STAGE_ORDER'),
            (plan(ALPHA, unit('alpha')), [], None, 'UNIT_REPEATED'),
            (plan(ALPHA, put(unit('beta'), ['members'], ['beta', 'alpha-dev'])), [], None, 'MEMBER_IN_TWO_UNITS'),
            (plan(unit('beta', selected=False, reason='BLOCKED')), ['units', 0, 'chain'], chain('beta'),
             'CHAIN_ON_A_UNIT_NOT_SELECTED'),
            (plan(unit('beta', selected=False, reason='BLOCKED')), ['units', 0, 'batch'], 'lote',
             'BATCH_ON_A_UNIT_NOT_SELECTED'),
            (lote, ['units', 1, 'chain', 0, 'inputs', 'window'], 'another-window', 'BATCH_STAGE_DIFFERS'),
            (lote, ['units', 1, 'chain', 4, 'bindings', 'release', 'output'], 'run_id', 'BATCH_STAGE_DIFFERS'),
            (lote, ['units', 1, 'chain', APPROVE, 'inputs', 'units'], 'beta alpha', 'BATCH_STAGE_DIFFERS'),
            (lote, ['units', 1, 'chain', APPROVE, 'bindings', 'smoke_runs', 'output'], 'run_id', 'BATCH_STAGE_DIFFERS'),
        ]
        for a_plan, path, value, code in cases:
            with self.subTest(path=path, value=value, code=code):
                self.refused(report(put(a_plan, path, value) if path else a_plan), code, 'plan')
        for field in core.PLAN_FIELDS:
            with self.subTest(missing=field):
                self.refused(report(put(ONE, [field], REMOVED)), 'FIELD_MISSING', 'plan')
        for path in (['units', 0], ['units', 0, 'origin'], ['units', 0, 'chain', 3],
                     ['units', 0, 'chain', 3, 'bindings', 'digests']):
            for field in sorted(self.place(ONE, path)):
                with self.subTest(path=path, missing=field):
                    self.refused(report(put(ONE, path + [field], REMOVED)), 'FIELD_MISSING', 'plan')

    @staticmethod
    def place(a_document, path):
        for key in path:
            a_document = a_document[key]
        return a_document

    def test_the_per_unit_stages_of_a_batch_may_differ_and_only_they(self):
        lote = plan(*batch('lote', 'alpha', 'beta'))
        self.assertTrue(report(lote)['accepted'])
        self.assertEqual(core.PER_UNIT_IN_A_BATCH, ('sign', 'consumer_smoke'))
        # The signature and the consumer smoke name their unit; every other stage is the same for the batch.
        for index, name in enumerate(STAGES):
            alpha, beta = (entry['chain'][index] for entry in lote['units'])
            self.assertEqual(alpha != beta, name in core.PER_UNIT_IN_A_BATCH, name)
            if name in core.BUILD_GROUP:
                continue
            other = report(put(lote, ['units', 1, 'chain', index, 'inputs', 'sha'], LATER))
            if name in core.PER_UNIT_IN_A_BATCH:
                self.assertTrue(other['accepted'], name)
            else:
                self.refused(other, 'BATCH_STAGE_DIFFERS', 'plan')

    def test_a_binding_to_what_a_result_is_may_come_from_any_earlier_stage(self):
        self.assertEqual(core.FROM_THE_RESULT, ('run_id', 'attempt', 'workflow_sha', 'evidence_sha256', 'member_digests',
                                                'unit_run'))
        for source in STAGES[:APPROVE]:
            for output in core.FROM_THE_RESULT:
                with self.subTest(source=source, output=output):
                    bound = put(ONE, ['units', 0, 'chain', APPROVE, 'bindings', 'smoke_runs'],
                                {'from_stage': source, 'output': output})
                    self.assertTrue(report(bound)['accepted'])

    def test_the_shape_the_unstable_resolver_writes_today_is_not_taken_as_it_is(self):
        # Field names as read in the candidate under review; it is not imported and may still change.
        theirs = {'schema_version': 1, 'mode': 'plan-only', 'environment': 'DEV', 'source_sha': SOURCE,
                  'window': WINDOW, 'config_sha256': CONFIG, 'correlation_key': CYCLE,
                  'execution_model': 'one chain per release unit; build members share one run',
                  'units': [{'unit': 'alpha', 'members': ['alpha', 'alpha-dev'], 'selected': True,
                             'reason': 'ELIGIBLE', 'blockers': [], 'changes': [], 'missing': [], 'cycle_key': CYCLE,
                             'stages': [{'stage': each, 'workflow': WORKFLOWS[each], 'workflow_sha': SOURCE,
                                         'inputs': {}, 'bindings': {}} for each in STAGES],
                             'stop_on': list(core.STOPS)}]}
        self.refused(report(theirs), 'FIELD_MISSING', 'plan')
        self.refused(report({**theirs, 'cycle': CYCLE, 'stages': list(STAGES), 'stop_on': list(core.STOPS)}),
                     'FIELD_UNKNOWN', 'plan')

    def test_the_refusal_is_the_same_whatever_the_order_of_what_is_wrong(self):
        wrong = [put(unit('beta'), ['reason'], 'MAYBE'), put(unit('alpha'), ['members'], []), unit('gamma')]
        texts = {core.canonical(report(plan(*order))) for order in itertools.permutations(wrong)}
        self.assertEqual(len(texts), 1)
        self.assertEqual(json.loads(texts.pop())['refusal'],
                         {'document': 'plan', 'code': 'MEMBERS', 'where': 'unit alpha'})

    def test_a_key_that_is_not_text_is_refused_whatever_it_is(self):
        """For a caller that hands the core its own objects: no JSON text gives such a key."""
        class Loud:
            def __str__(self):
                raise RuntimeError('a key that cannot be shown')
            __repr__ = __str__
        for key in (1, None, ('a',), Loud()):
            for a_plan in ({key: 'x', **ONE}, {**ONE, key: 'x'}):
                with self.subTest(key=type(key).__name__):
                    self.assertEqual(report(a_plan)['refusal'], {'document': 'plan', 'code': 'NOT_AN_OBJECT', 'where': 'plan'})
            inputs = put(ONE, ['units', 0, 'chain', 3, 'inputs', key], 'x')
            self.assertEqual(report(inputs)['refusal']['code'], 'INPUTS')
            outputs = put(document(proven(ALPHA, 'build')), ['results', 0, 'outputs', key], 'x')
            self.assertEqual(core.orchestrate(ONE, outputs)['refusal']['code'], 'OUTPUTS')
            digests = put(document(proven(ALPHA, 'build')), ['results', 0, 'digests', key], digest('alpha'))
            self.assertEqual(core.orchestrate(ONE, digests)['refusal']['code'], 'DIGESTS')

    def test_no_text_of_the_input_reaches_the_refusal_unless_it_is_a_plain_name(self):
        where = report(put(ONE, ['<script>\n' * 40], 1))['refusal']['where']
        self.assertEqual(where, 'plan.?')


class ResultsInterfaceTests(Case):
    def test_what_a_result_may_not_say_is_refused(self):
        results = proven(ALPHA)
        cases = [
            (['results', 3, 'conclusion'], 'success', 'FIELD_UNKNOWN'),
            (['results', 3, 'identity', 'head_branch'], 'develop', 'FIELD_UNKNOWN'),
            (['results', 3, 'previous', 'status'], 'SUCCEEDED', 'FIELD_UNKNOWN'),
            (['results', 3, 'evidence', 'verified'], True, 'FIELD_UNKNOWN'),
            (['results', 3, 'unit'], 'omega', 'UNIT_NOT_IN_THE_PLAN'),
            (['results', 3, 'unit'], ['alpha'], 'RESULT_NAME'),
            (['results', 3, 'stage'], 'stable', 'RESULT_NAME'),
            (['results', 3, 'stage'], 3, 'RESULT_NAME'),
            (['results', 3, 'status'], 'SUCCESS', 'STATUS'),
            (['results', 3, 'status'], True, 'STATUS'),
            (['results', 3, 'status'], 'FAILED', 'FAILURE'),
            (['results', 3, 'failure'], 'ERROR', 'FAILURE'),
            (['results', 3, 'identity', 'run_id'], 3001, 'IDENTITY'),
            (['results', 3, 'identity', 'run_id'], '0', 'IDENTITY'),
            (['results', 3, 'identity', 'run_id'], '03001', 'IDENTITY'),
            (['results', 3, 'identity', 'attempt'], '', 'IDENTITY'),
            (['results', 3, 'identity', 'attempt'], '1' * 20, 'IDENTITY'),
            (['results', 3, 'identity', 'workflow_sha'], 'develop', 'IDENTITY'),
            (['results', 3, 'identity', 'source_sha'], SOURCE[:7], 'IDENTITY'),
            (['results', 3, 'identity', 'workflow'], 'sign-dev.yaml', 'IDENTITY'),
            (['results', 3, 'identity'], None, 'NOT_AN_OBJECT'),
            (['results', 3, 'previous', 'stage'], 'published', 'PREVIOUS'),
            (['results', 3, 'previous', 'attempt'], 1, 'PREVIOUS'),
            (['results', 3, 'previous', 'evidence_sha256'], 'sha256:' + 'a' * 64, 'PREVIOUS'),
            (['results', 3, 'previous'], 'publish', 'NOT_AN_OBJECT'),
            (['results', 3, 'digests', 'alpha'], 'a' * 64, 'DIGESTS'),
            (['results', 3, 'digests', 'Alpha'], digest('alpha'), 'DIGESTS'),
            (['results', 3, 'digests'], [digest('alpha')], 'DIGESTS'),
            (['results', 3, 'evidence', 'sha256'], 'unknown', 'EVIDENCE'),
            (['results', 3, 'evidence', 'origin'], 'line one\nline two', 'EVIDENCE'),
            (['results', 3, 'evidence', 'origin'], '', 'EVIDENCE'),
            (['results', 3, 'outputs'], None, 'OUTPUTS'),
            (['results', 3, 'outputs', 'release_id'], 'r1001-a1', 'OUTPUT_UNKNOWN'),
            (['results', PROMOTE, 'outputs', 'stable'], 'true', 'OUTPUT_UNKNOWN'),
            (['results', SMOKE, 'outputs', 'smoke_runs'], 'alpha=r5001-a1', 'OUTPUT_UNKNOWN'),
            (['results', SMOKE, 'outputs', 'unit_run'], 'r5001-a1', 'OUTPUT_UNKNOWN'),
            (['results', SMOKE, 'outputs', 'release_id'], 'r1001', 'OUTPUT_FORM'),
            (['results', APPROVE, 'outputs', 'smoke_runs'], 'alpha=r5001-a1', 'OUTPUT_UNKNOWN'),
            (['results', 0, 'outputs', 'release_id'], 'r1001', 'OUTPUT_FORM'),
            (['results', 0, 'outputs', 'release_id'], 1001, 'OUTPUT_FORM'),
            (['results', PROMOTE, 'outputs', 'op_id'], 'op-repair-r6001-a1', 'OUTPUT_FORM'),
            (['results', PROMOTE, 'outputs', 'attestation'], 'promoted', 'OUTPUT_FORM'),
            (['results', PROMOTE, 'outputs', 'unit_outcome'], 'CURRENT', 'OUTPUT_FORM'),
            (['results', PROMOTE, 'outputs', 'receipt_sha256'], 'none', 'OUTPUT_FORM'),
            (['results', 3], ['alpha', 'sign'], 'NOT_AN_OBJECT'),
            (['results'], {'alpha': []}, 'NOT_A_LIST'),
            (['schema_version'], 2, 'SCHEMA_VERSION'),
            (['schema_version'], False, 'SCHEMA_VERSION'),
            (['cycle'], 'f' * 64, 'RESULTS_OF_ANOTHER_CYCLE'),
            (['cycle'], None, 'CYCLE'),
            (['window'], WINDOW, 'FIELD_UNKNOWN'),
        ]
        for path, value, code in cases:
            with self.subTest(path=path, value=value):
                self.refused(core.orchestrate(ONE, put(document(results), path, value)), code, 'results')
        for field in core.RESULT_FIELDS:
            with self.subTest(missing=field):
                self.refused(core.orchestrate(ONE, put(document(results), ['results', 3, field], REMOVED)),
                             'FIELD_MISSING', 'results')
        for field in core.RESULTS_FIELDS:
            with self.subTest(missing=field):
                self.refused(core.orchestrate(ONE, put(document(results), [field], REMOVED)), 'FIELD_MISSING', 'results')

    def test_the_plan_is_read_before_the_results(self):
        self.refused(core.orchestrate(put(ONE, ['environment'], 'HOM'), {'results': 'x'}), 'ENVIRONMENT', 'plan')

    def test_the_inputs_are_not_changed(self):
        a_plan, results = plan(*batch('lote', 'alpha', 'beta'), unit('gamma')), document(proven(unit('gamma')))
        before = copy.deepcopy((a_plan, results))
        core.orchestrate(a_plan, results)
        self.assertEqual((a_plan, results), before)


class ProgressionTests(Case):
    def test_each_stage_is_offered_only_after_the_one_before_is_proven(self):
        results = proven(ALPHA)
        expected = [('build', 'RUN_STAGE', 'OPERATOR_AUTHORIZATION'), ('scan', 'COLLECT_RESULT', 'OPERATOR_READ'),
                    ('publish', 'COLLECT_RESULT', 'OPERATOR_READ'), ('sign', 'RUN_STAGE', 'OPERATOR_AUTHORIZATION'),
                    ('register', 'RUN_STAGE', 'OPERATOR_AUTHORIZATION'),
                    ('consumer_smoke', 'RUN_STAGE', 'OPERATOR_AUTHORIZATION'),
                    ('approve', 'RUN_STAGE', 'OPERATOR_AUTHORIZATION'), ('promote', 'RUN_STAGE', 'OPERATOR_AUTHORIZATION'),
                    ('independent_read', 'RUN_STAGE', 'OPERATOR_AUTHORIZATION')]
        self.assertEqual([name for name, _, _ in expected], list(STAGES))
        for index, (name, action, requires) in enumerate(expected):
            with self.subTest(stage=name):
                result = report(ONE, results[:index])
                entry = of(result, 'alpha')
                self.assertEqual(states(result, 'alpha'), ['PROVEN'] * index + ['NOT_STARTED'] * (len(STAGES) - index))
                self.assertEqual((entry['state'], entry['stop'], entry['waiting_for']), ('ACTION_PENDING', None, []))
                found = entry['next_action']
                self.assertEqual((found['stage'], found['action'], found['requires'], found['units'], found['workflow']),
                                 (name, action, requires, ['alpha'], WORKFLOWS[name]))
                self.assertEqual(found['previous'], results[index]['previous'])
                self.assertEqual(found['inputs'], chain('alpha')[index]['inputs'])
                self.assertEqual(entry['pending'], [{'code': requires, 'stage': name}])
                self.assertEqual(result['summary']['execution']['actions'],
                                 [{key: found[key] for key in ('operation_key', 'action', 'stage', 'workflow',
                                                               'units', 'requires')}])
        done = report(ONE, results)
        self.assertEqual((of(done, 'alpha')['state'], of(done, 'alpha')['next_action'], of(done, 'alpha')['pending'],
                          of(done, 'alpha')['promotion']), ('COMPLETE', None, [], 'PROMOTED'))
        self.assertEqual(done['summary']['execution']['states'],
                         {'ACTION_PENDING': 0, 'COMPLETE': 1, 'NOT_SELECTED': 0, 'STOPPED': 0, 'WAITING_FOR_SET': 0})
        self.assertEqual(done['summary']['promotion'], {'PROMOTED': ['alpha'], 'PARTIAL': []})

    def test_the_inputs_of_a_stage_come_from_the_proven_results_they_are_bound_to(self):
        results = proven(ALPHA)
        sign = of(report(ONE, results[:3]), 'alpha')['next_action']
        published = results[2]
        self.assertEqual(sign['bindings']['digests'], {
            'from_stage': 'publish', 'output': 'member_digests',
            'value': [{'member': 'alpha', 'digest': digest('alpha')}, {'member': 'alpha-dev', 'digest': digest('alpha-dev')}],
            'run_id': published['identity']['run_id'], 'attempt': '1',
            'evidence_sha256': published['evidence']['sha256']})
        self.assertEqual(sign['bindings']['build_run']['value'], results[0]['identity']['run_id'])
        register = of(report(ONE, results[:4]), 'alpha')['next_action']
        self.assertEqual({name: binding['value'] for name, binding in register['bindings'].items()}, {
            'release': 'r1001-a1', 'source_run': '1001', 'source_attempt': '1', 'build_evidence': 'build-evidence-alpha',
            'scan_evidence': 'scan-evidence-alpha', 'signature': 'sign-evidence-alpha'})
        self.assertEqual(register['evidence_required'],
                         ['identity', 'previous', 'digests', 'evidence', 'outputs.release_id'])

    def test_the_consumer_smoke_is_bound_to_the_record_and_the_approval_to_the_consumer_smoke_run_of_the_unit(self):
        results = proven(ALPHA)
        smoke = of(report(ONE, results[:SMOKE]), 'alpha')['next_action']
        self.assertEqual((smoke['stage'], smoke['workflow'], smoke['units'], smoke['inputs']),
                         ('consumer_smoke', 'consumer-smoke-dev.yml', ['alpha'],
                          {'sha': SOURCE, 'window': WINDOW, 'config_sha256': CONFIG, 'unit': 'alpha'}))
        recorded = results[REGISTER]
        self.assertEqual(smoke['bindings'], {'release': {
            'from_stage': 'register', 'output': 'release_id', 'value': 'r1001-a1',
            'run_id': recorded['identity']['run_id'], 'attempt': '1', 'evidence_sha256': recorded['evidence']['sha256']}})
        self.assertEqual(smoke['previous'], {'stage': 'register', 'run_id': '4001', 'attempt': '1',
                                             'evidence_sha256': recorded['evidence']['sha256']})
        self.assertEqual(smoke['evidence_required'], ['identity', 'previous', 'digests', 'evidence', 'outputs.release_id'])
        approve = of(report(ONE, results[:APPROVE]), 'alpha')['next_action']
        smoked = results[SMOKE]
        self.assertEqual((approve['stage'], approve['workflow'], approve['units'], approve['inputs']),
                         ('approve', 'approve-policy-dev.yml', ['alpha'],
                          {'sha': SOURCE, 'units': 'alpha', 'window': WINDOW, 'config_sha256': CONFIG}))
        self.assertEqual(approve['bindings'], {
            'release': {'from_stage': 'register', 'output': 'release_id', 'value': 'r1001-a1',
                        'run_id': '4001', 'attempt': '1', 'evidence_sha256': recorded['evidence']['sha256']},
            'smoke_runs': {'from_stage': 'consumer_smoke', 'output': 'unit_run',
                           'value': {'unit': 'alpha', 'run': 'r5001-a1'}, 'run_id': '5001', 'attempt': '1',
                           'evidence_sha256': smoked['evidence']['sha256']}})
        self.assertEqual(approve['previous'], {'stage': 'consumer_smoke', 'run_id': '5001', 'attempt': '1',
                                               'evidence_sha256': smoked['evidence']['sha256']})
        # The run of the pair is the run and the attempt of the result itself: a second attempt is named as such.
        again = proven(ALPHA, 'consumer_smoke', attempt='2')
        value = of(report(ONE, again), 'alpha')['next_action']['bindings']['smoke_runs']
        self.assertEqual((value['value'], value['run_id'], value['attempt']),
                         ({'unit': 'alpha', 'run': 'r5001-a2'}, '5001', '2'))
        # The unit of the pair is the unit, not one of its members, whatever the order the members are in.
        swapped = put(ALPHA, ['members'], ['alpha-dev', 'alpha'])
        self.assertEqual(of(report(plan(swapped), proven(swapped, 'consumer_smoke')), 'alpha')['next_action']['bindings'][
            'smoke_runs']['value'], {'unit': 'alpha', 'run': 'r5001-a1'})
        # And the unit of the pair is the unit of that same result, whatever else is in the plan.
        beta = unit('beta')
        both = report(plan(ALPHA, beta), proven(ALPHA, 'consumer_smoke') + proven(beta, 'consumer_smoke'))
        self.assertEqual({name: of(both, name)['next_action']['bindings']['smoke_runs']['value'] for name in ('alpha', 'beta')},
                         {'alpha': {'unit': 'alpha', 'run': 'r5001-a1'}, 'beta': {'unit': 'beta', 'run': 'r5002-a1'}})

    def test_without_a_proven_consumer_smoke_the_approval_is_never_offered(self):
        recorded = proven(ALPHA, 'register')
        smoked = proven(ALPHA, 'consumer_smoke')
        self.assertEqual(acting(report(ONE, recorded)), [('alpha', 'consumer_smoke', 'OPERATOR_AUTHORIZATION')])
        self.assertEqual(acting(report(ONE, smoked)), [('alpha', 'approve', 'OPERATOR_AUTHORIZATION')])
        beta = unit('beta')
        cases = [
            ('failed', dict(status='FAILED', failure='ERROR'), 'FAILED', [], 'STAGE_FAILED'),
            ('refused by a gate', dict(status='FAILED', failure='GATE_REFUSED'), 'FAILED', [], 'GATE_REFUSED'),
            ('not read back', dict(status='UNKNOWN', evidence=None, outputs={}), 'UNKNOWN', ['RESULT_UNKNOWN'], 'STATE_UNKNOWN'),
            ('of another release', dict(outputs__release_id='r1002-a1'), 'UNKNOWN', ['RELEASE_MISMATCH'], 'STATE_UNKNOWN'),
            ('with no release named', dict(outputs={}), 'UNKNOWN', ['OUTPUT_MISSING'], 'STATE_UNKNOWN'),
            ('with no evidence', dict(evidence=None), 'UNKNOWN', ['EVIDENCE_MISSING'], 'STATE_UNKNOWN'),
            ('of the images of another unit', dict(digests={member: digest(member) for member in beta['members']}),
             'UNKNOWN', ['DIGESTS_INCOMPLETE', 'MEMBERS_NOT_OF_THE_UNIT'], 'STATE_UNKNOWN'),
            ('of one image only', dict(digests={'alpha': digest('alpha')}), 'UNKNOWN', ['DIGESTS_INCOMPLETE'],
             'STATE_UNKNOWN'),
            ('of an image that is not the one built', dict(digests={'alpha': digest('alpha'), 'alpha-dev': digest('other')}),
             'UNKNOWN', ['DIGESTS_DIVERGE'], 'STATE_UNKNOWN'),
            ('of another workflow', dict(identity__workflow='approve-policy-dev.yml'), 'UNKNOWN', ['WORKFLOW_MISMATCH'],
             'STATE_UNKNOWN'),
            ('of another source', dict(identity__source_sha=LATER), 'UNKNOWN', ['SOURCE_SHA_MISMATCH'], 'STATE_UNKNOWN'),
            ('that names another record before it', dict(previous__run_id='4002'), 'UNKNOWN', ['PREVIOUS_STATE_MISMATCH'],
             'STATE_UNKNOWN'),
        ]
        for label, change, state, reasons, stop in cases:
            with self.subTest(label):
                result = report(plan(ALPHA, beta), but(smoked, 'alpha', 'consumer_smoke', **change))
                record = at(result, 'alpha', 'consumer_smoke')
                self.assertEqual((record['state'], record['reasons']), (state, reasons))
                self.stopped(result, 'alpha', stop, 'consumer_smoke')
                self.assertEqual((at(result, 'alpha', 'approve')['state'], [item for item in acting(result) if item[0] == 'alpha']),
                                 ('NOT_STARTED', []))
        # An approval handed in over any of them is not taken either, and nothing after it is offered.
        for label, change, _, _, _ in cases:
            with self.subTest(pushed=label):
                pushed = report(ONE, but(proven(ALPHA, 'approve'), 'alpha', 'consumer_smoke', **change))
                self.assertIn('STAGE_OUT_OF_ORDER', at(pushed, 'alpha', 'approve')['reasons'])
                self.assertEqual((acting(pushed), of(pushed, 'alpha')['state']), ([], 'STOPPED'))
        # Two consumer smoke runs of the unit, both green: neither is chosen, and the approval waits for one.
        two = report(ONE, smoked + but(smoked, 'alpha', 'consumer_smoke', identity__run_id='5009')[SMOKE:])
        self.not_taken(two, 'alpha', 'consumer_smoke', 'MULTIPLE_ATTEMPTS')
        self.assertEqual((at(two, 'alpha', 'consumer_smoke')['attempts_seen'], acting(two)), (['5001/1', '5009/1'], []))
        retried = report(ONE, smoked + proven(ALPHA, 'consumer_smoke', attempt='2')[SMOKE:])
        self.not_taken(retried, 'alpha', 'consumer_smoke', 'MULTIPLE_ATTEMPTS')
        self.assertEqual((at(retried, 'alpha', 'consumer_smoke')['attempts_seen'], acting(retried)), (['5001/1', '5001/2'], []))
        # The run of another stage of the same chain handed in as the consumer smoke: one run is one dispatch, and
        # neither stage is taken. The build run of the release is not its consumer smoke.
        for name, run in (('build', '1001'), ('register', '4001')):
            with self.subTest(the_run_of=name):
                borrowed = report(ONE, but(smoked, 'alpha', 'consumer_smoke', identity__run_id=run))
                self.assertIn('RUN_CLAIMED_TWICE', at(borrowed, 'alpha', 'consumer_smoke')['reasons'])
                self.assertIn('RUN_CLAIMED_TWICE', at(borrowed, 'alpha', name)['reasons'])
                self.assertEqual((acting(borrowed), of(borrowed, 'alpha')['state']), ([], 'STOPPED'))
        # A consumer smoke with no record before it is ahead of its chain.
        early = report(ONE, proven(ALPHA, 'sign') + smoked[SMOKE:])
        self.not_taken(early, 'alpha', 'consumer_smoke', 'STAGE_OUT_OF_ORDER')
        self.assertEqual((at(early, 'alpha', 'register')['state'], acting(early)), ('NOT_STARTED', []))

    def test_the_member_order_of_the_plan_is_kept_in_the_digests_of_an_action(self):
        swapped = put(ALPHA, ['members'], ['alpha-dev', 'alpha'])
        value = of(report(plan(swapped), proven(swapped, 'publish')), 'alpha')['next_action']['bindings']['digests']['value']
        self.assertEqual([pair['member'] for pair in value], ['alpha-dev', 'alpha'])

    def test_an_input_bound_to_an_output_the_proven_result_did_not_bring_is_not_released(self):
        with_receipt = put(ONE, ['units', 0, 'chain', READ, 'bindings', 'receipt'],
                           {'from_stage': 'promote', 'output': 'receipt_sha256'})
        results = proven(ALPHA, 'promote')
        result = report(with_receipt, results)
        self.stopped(result, 'alpha', 'INPUT_UNRESOLVED', 'independent_read')
        self.assertEqual(of(result, 'alpha')['stop']['inputs'], ['receipt'])
        self.assertIn({'code': 'SUPPLY_MISSING_EVIDENCE', 'stage': 'independent_read'}, of(result, 'alpha')['pending'])
        given = report(with_receipt, but(results, 'alpha', 'promote', outputs__receipt_sha256='f' * 64))
        self.assertEqual(of(given, 'alpha')['next_action']['bindings']['receipt']['value'], 'f' * 64)

    def test_the_key_of_an_operation_is_of_the_cycle_the_stage_and_its_units(self):
        first = of(report(ONE), 'alpha')['next_action']['operation_key']
        self.assertEqual(first, core.fingerprint({'cycle': CYCLE, 'stage': 'build', 'units': ['alpha']}))
        self.assertEqual(first, of(report(plan(ALPHA, unit('beta'))), 'alpha')['next_action']['operation_key'])
        other_cycle = core.orchestrate(put(ONE, ['cycle'], 'f' * 64), {'schema_version': 1, 'cycle': 'f' * 64, 'results': []})
        others = {of(other_cycle, 'alpha')['next_action']['operation_key']}
        others.add(of(report(ONE, proven(ALPHA, 'publish')), 'alpha')['next_action']['operation_key'])
        others.add(of(report(plan(ALPHA, unit('beta'))), 'beta')['next_action']['operation_key'])
        self.assertEqual(len(others | {first}), 4)

    def test_the_core_never_approves_and_never_promotes(self):
        results = proven(ALPHA, 'consumer_smoke')
        result = report(ONE, results)
        self.assertEqual(states(result, 'alpha')[APPROVE:], ['NOT_STARTED'] * 3)
        # The approval is offered as every dispatched stage is: an action of someone else, with no label of its own.
        self.assertEqual(acting(result), [('alpha', 'approve', 'OPERATOR_AUTHORIZATION')])
        # Asking again changes nothing: only a result that comes from outside moves the approval.
        self.assertEqual(core.canonical(result), core.canonical(report(ONE, results)))
        self.assertNotIn('promote', [action['stage'] for action in result['summary']['execution']['actions']])
        # The promotion is offered only on the result of an approval that came from outside, and is never done here:
        # with every result but the promotion, the unit is still to be promoted, and nothing says it was.
        approved = report(ONE, proven(ALPHA, 'approve'))
        self.assertEqual((acting(approved), of(approved, 'alpha')['promotion'], approved['summary']['promotion']),
                         ([('alpha', 'promote', 'OPERATOR_AUTHORIZATION')], None, {'PROMOTED': [], 'PARTIAL': []}))
        self.assertEqual(at(approved, 'alpha', 'promote')['state'], 'NOT_STARTED')
        # No stage is of a person: whatever the chain is at, the only two things an action needs are these.
        needed = {entry['next_action']['requires'] for index in range(len(STAGES))
                  for entry in report(ONE, proven(ALPHA)[:index])['units']}
        self.assertEqual(needed, {'OPERATOR_AUTHORIZATION', 'OPERATOR_READ'})
        for index in range(len(STAGES) + 1):
            self.assertNotIn('OWNER', core.canonical(report(ONE, proven(ALPHA)[:index])))
        self.assertFalse(hasattr(core, 'REQUIRES'))

    def test_the_report_says_what_it_does_not_guarantee(self):
        self.assertEqual(report(ONE)['limits'], sorted(core.LIMITS))
        self.assertIn('NO_AUTHORIZATION_GRANTED', core.LIMITS)
        self.assertEqual(of(report(ONE), 'alpha')['build_isolation'], 'OWN_RUN')


class TenCounterproofsTests(Case):
    def test_01_no_eligible_change_gives_a_report_with_no_action_and_no_error(self):
        idle = plan(unit('alpha', selected=False, reason='NOTHING_TO_DO'),
                    unit('beta', selected=False, reason='NOTHING_TO_DO'))
        for a_plan in (idle, plan()):
            with self.subTest(units=len(a_plan['units'])):
                result = report(a_plan)
                self.assertEqual((result['accepted'], result['refusal']), (True, None))
                self.assertEqual((result['summary']['execution']['actions'], result['summary']['stops'],
                                  result['summary']['pending']), ([], [], []))
                self.assertEqual([entry['next_action'] for entry in result['units']], [None] * len(a_plan['units']))
        self.assertEqual(report(idle)['summary']['execution']['states']['NOT_SELECTED'], 2)

    def test_02_a_unit_blocked_by_policy_reaches_neither_approval_nor_promotion(self):
        blocked = plan(unit('alpha', selected=False, reason='BLOCKED'))
        result = report(blocked)
        self.assertEqual((of(result, 'alpha')['state'], of(result, 'alpha')['next_action'], of(result, 'alpha')['pending']),
                         ('NOT_SELECTED', None, [{'code': 'PLAN_BLOCKED', 'stage': None}]))
        # Results handed in for it do not open a chain the plan refused.
        forced = report(blocked, proven(ALPHA, 'register'))
        self.assertEqual((of(forced, 'alpha')['next_action'], of(forced, 'alpha')['stages'],
                          forced['summary']['execution']['actions']), (None, [], []))
        self.assertEqual(of(forced, 'alpha')['results_not_expected'], 5)
        self.assertIn({'code': 'RESULTS_FOR_A_UNIT_NOT_SELECTED', 'stage': None}, of(forced, 'alpha')['pending'])
        # A gate that refuses in the middle of a chain: the same, even if later results are pushed in.
        for upto in ('scan', 'promote'):
            with self.subTest(results_until=upto):
                gate = report(ONE, failed(proven(ALPHA, upto), 'alpha', 'scan', 'GATE_REFUSED'))
                self.stopped(gate, 'alpha', 'GATE_REFUSED', 'scan')
                self.assertEqual((at(gate, 'alpha', 'scan')['state'], at(gate, 'alpha', 'scan')['failure']),
                                 ('FAILED', 'GATE_REFUSED'))
                self.assertIn({'code': 'REVIEW_GATE_REFUSAL', 'stage': 'scan'}, of(gate, 'alpha')['pending'])
                self.assertNotIn('PROVEN', states(gate, 'alpha')[1:])
                self.assertEqual((acting(gate), of(gate, 'alpha')['promotion']), ([], None))

    def test_03_a_failed_scan_stops_the_chain_of_the_unit(self):
        result = report(ONE, failed(proven(ALPHA, 'scan'), 'alpha', 'scan'))
        self.stopped(result, 'alpha', 'STAGE_FAILED', 'scan')
        self.assertEqual(states(result, 'alpha'), ['PROVEN', 'FAILED'] + ['NOT_STARTED'] * (len(STAGES) - 2))
        self.assertIn({'code': 'INSPECT_FAILURE', 'stage': 'scan'}, of(result, 'alpha')['pending'])
        self.assertEqual(result['summary']['execution']['actions'], [])
        pushed = report(ONE, failed(proven(ALPHA, 'publish'), 'alpha', 'scan'))
        self.not_taken(pushed, 'alpha', 'publish', 'STAGE_OUT_OF_ORDER')
        self.stopped(pushed, 'alpha', 'STAGE_FAILED', 'scan')

    def test_04_a_publication_without_enough_evidence_does_not_release_the_signature(self):
        results = proven(ALPHA, 'publish')
        cases = [(dict(evidence=None), 'EVIDENCE_MISSING'),
                 (dict(digests=None), 'DIGESTS_INCOMPLETE'),
                 (dict(digests={'alpha': digest('alpha')}), 'DIGESTS_INCOMPLETE'),
                 (dict(digests={}), 'DIGESTS_INCOMPLETE'),
                 (dict(digests={'alpha': digest('alpha'), 'alpha-dev': digest('another image')}), 'DIGESTS_DIVERGE')]
        for change, reason in cases:
            with self.subTest(reason=reason, change=sorted(change)):
                result = report(ONE, but(results, 'alpha', 'publish', **change))
                self.not_taken(result, 'alpha', 'publish', reason)
                self.stopped(result, 'alpha', 'STATE_UNKNOWN', 'publish')
                self.assertEqual((at(result, 'alpha', 'sign')['state'], acting(result)), ('NOT_STARTED', []))
        control = report(ONE, results)
        self.assertEqual(acting(control), [('alpha', 'sign', 'OPERATOR_AUTHORIZATION')])

    def test_05_a_signature_that_is_absent_or_not_valid_releases_neither_record_nor_approval(self):
        published, signed = proven(ALPHA, 'publish'), proven(ALPHA, 'sign')
        absent = report(ONE, published)
        self.assertEqual(acting(absent), [('alpha', 'sign', 'OPERATOR_AUTHORIZATION')])
        skipped = report(ONE, published + proven(ALPHA, 'approve')[4:])
        self.not_taken(skipped, 'alpha', 'register', 'STAGE_OUT_OF_ORDER')
        self.not_taken(skipped, 'alpha', 'consumer_smoke', 'STAGE_OUT_OF_ORDER')
        self.not_taken(skipped, 'alpha', 'approve', 'STAGE_OUT_OF_ORDER')
        self.stopped(skipped, 'alpha', 'STATE_UNKNOWN', 'register')
        cases = [(dict(evidence=None), 'UNKNOWN', ['EVIDENCE_MISSING']),
                 (dict(outputs={}), 'UNKNOWN', ['OUTPUT_MISSING']),
                 (dict(digests={'alpha': digest('alpha'), 'alpha-dev': digest('built, not published')}), 'UNKNOWN',
                  ['DIGESTS_DIVERGE']),
                 (dict(digests={'alpha': digest('alpha')}), 'UNKNOWN', ['DIGESTS_INCOMPLETE']),
                 (dict(status='FAILED', failure='ERROR'), 'FAILED', []),
                 (dict(status='FAILED', failure='GATE_REFUSED', evidence=None), 'FAILED', []),
                 (dict(status='UNKNOWN'), 'UNKNOWN', ['RESULT_UNKNOWN'])]
        for change, state, reasons in cases:
            with self.subTest(change=change):
                result = report(ONE, but(signed, 'alpha', 'sign', **change))
                self.assertEqual((at(result, 'alpha', 'sign')['state'], at(result, 'alpha', 'sign')['reasons']),
                                 (state, reasons))
                self.assertEqual((states(result, 'alpha')[4:], acting(result), of(result, 'alpha')['state']),
                                 (['NOT_STARTED'] * (len(STAGES) - 4), [], 'STOPPED'))
        self.assertEqual(acting(report(ONE, signed)), [('alpha', 'register', 'OPERATOR_AUTHORIZATION')])

    def test_06_the_same_operation_again_is_not_a_second_one(self):
        results = proven(ALPHA, 'sign')
        once, twice = report(ONE, results), report(ONE, results + results[3:] + results[:1])
        self.assertEqual((at(twice, 'alpha', 'sign')['repeats'], at(twice, 'alpha', 'build')['repeats'], counted(twice)),
                         (1, 1, (6, 4, 2, 0, 0)))
        strip = lambda value: [dict(record, repeats=0) for record in value['units'][0]['stages']]
        self.assertEqual((strip(twice), twice['units'][0]['next_action']), (strip(once), once['units'][0]['next_action']))
        # The same run and attempt saying two things is a contradiction, not a newer result.
        conflict = report(ONE, results + but(results, 'alpha', 'sign', status='FAILED', failure='ERROR')[3:])
        self.not_taken(conflict, 'alpha', 'sign', 'CONFLICTING_REPEAT')
        self.assertEqual((at(conflict, 'alpha', 'sign')['attempts_seen'], acting(conflict)), (['3001/1'], []))
        # A stage that has a result, whatever it says, is never offered again.
        for index, name in enumerate(STAGES):
            for change in (dict(status='FAILED', failure='ERROR'), dict(status='UNKNOWN'), {}):
                with self.subTest(stage=name, change=change):
                    result = report(ONE, but(proven(ALPHA, name), 'alpha', name, **change))
                    self.assertNotIn(name, [stage for _, stage, _ in acting(result)])
                    self.assertEqual([record['repeats'] for record in of(result, 'alpha')['stages']], [0] * len(STAGES))

    def test_07_an_interrupted_run_leaves_the_unit_blocked_neither_failed_nor_succeeded(self):
        for name in STAGES:
            with self.subTest(stage=name):
                result = report(ONE, unknown(proven(ALPHA, name), 'alpha', name))
                record = at(result, 'alpha', name)
                self.assertEqual((record['state'], record['reasons'], record['status']),
                                 ('UNKNOWN', ['RESULT_UNKNOWN'], 'UNKNOWN'))
                self.stopped(result, 'alpha', 'STATE_UNKNOWN', name)
                self.assertEqual(of(result, 'alpha')['pending'], [
                    {'code': 'RECONCILE_UNKNOWN_STATE', 'stage': name}] + (
                    [{'code': 'PROMOTION_STANDS_WITHOUT_INDEPENDENT_READ', 'stage': name}] if name == STAGES[-1] else []))
                self.assertEqual(counted(result), (STAGES.index(name) + 1, STAGES.index(name) + 1, 0, 0, 0))
        # With every proof a success would bring, an unknown result is still unknown.
        full = report(ONE, but(proven(ALPHA, 'sign'), 'alpha', 'sign', status='UNKNOWN'))
        self.assertEqual((at(full, 'alpha', 'sign')['state'], acting(full)), ('UNKNOWN', []))

    def test_08_one_unit_fails_and_another_goes_on(self):
        beta, gamma = unit('beta'), unit('gamma')
        both = plan(ALPHA, beta, gamma)
        for change in (lambda r: failed(r, 'alpha', 'scan'), lambda r: unknown(r, 'alpha', 'scan'),
                       lambda r: failed(r, 'alpha', 'scan', 'GATE_REFUSED'),
                       lambda r: but(r, 'alpha', 'scan', identity__attempt='2')):
            result = report(both, change(proven(ALPHA, 'scan')) + proven(beta, 'consumer_smoke') + proven(gamma))
            self.assertEqual(of(result, 'alpha')['state'], 'STOPPED')
            self.assertEqual(acting(result), [('beta', 'approve', 'OPERATOR_AUTHORIZATION')])
            self.assertEqual((of(result, 'gamma')['state'], states(result, 'beta')[:APPROVE]),
                             ('COMPLETE', ['PROVEN'] * APPROVE))
        alone = report(plan(beta, gamma), proven(beta, 'consumer_smoke') + proven(gamma))
        self.assertEqual((of(result, 'beta'), of(result, 'gamma')), (of(alone, 'beta'), of(alone, 'gamma')))

    def test_09_results_of_different_attempts_are_not_mixed(self):
        scanned, signed = proven(ALPHA, 'scan'), proven(ALPHA, 'sign')
        rerun = proven(ALPHA, 'sign', attempt='2')
        cases = [
            ('build and scan of two attempts of one run', but(scanned, 'alpha', 'scan', identity__attempt='2'),
             'scan', ['BUILD_GROUP_SPLIT'], ['1001/2']),
            ('the signature names another attempt of the publication',
             but(signed, 'alpha', 'sign', previous__attempt='2'), 'sign', ['PREVIOUS_STATE_MISMATCH'], ['3001/1']),
            ('the signature consumed the publication of attempt 2, the chain has attempt 1',
             signed[:3] + rerun[3:], 'sign', ['PREVIOUS_STATE_MISMATCH'], ['3001/2']),
            ('two attempts of the signature', signed + rerun[3:], 'sign', ['MULTIPLE_ATTEMPTS'], ['3001/1', '3001/2']),
            ('two attempts of the build', signed + rerun[:1], 'build', ['MULTIPLE_ATTEMPTS'], ['1001/1', '1001/2'])]
        for label, results, name, reasons, seen in cases:
            with self.subTest(label):
                result = report(ONE, results)
                self.not_taken(result, 'alpha', name, *reasons)
                self.assertEqual((at(result, 'alpha', name)['attempts_seen'], acting(result)), (seen, []))
                self.stopped(result, 'alpha', 'STATE_UNKNOWN', name)
        self.assertEqual(of(report(ONE, rerun), 'alpha')['next_action']['stage'], 'register')

    def test_10_a_failed_independent_read_neither_undoes_nor_repeats_the_promotion(self):
        for change, reason, code in ((failed, 'STAGE_FAILED', 'INSPECT_FAILURE'),
                                     (unknown, 'STATE_UNKNOWN', 'RECONCILE_UNKNOWN_STATE')):
            with self.subTest(reason=reason):
                result = report(ONE, change(proven(ALPHA), 'alpha', 'independent_read'))
                self.stopped(result, 'alpha', reason, 'independent_read')
                self.assertEqual((at(result, 'alpha', 'promote')['state'], of(result, 'alpha')['promotion']),
                                 ('PROVEN', 'PROMOTED'))
                self.assertEqual(of(result, 'alpha')['pending'], [
                    {'code': code, 'stage': 'independent_read'},
                    {'code': 'PROMOTION_STANDS_WITHOUT_INDEPENDENT_READ', 'stage': 'independent_read'}])
                self.assertEqual((acting(result), result['summary']['execution']['actions']), ([], []))
        # The only two things the core ever offers are to run the next stage and to collect a result.
        offered = {entry['next_action']['action'] for index in range(len(STAGES))
                   for entry in report(ONE, proven(ALPHA)[:index])['units']}
        self.assertEqual(offered, {'RUN_STAGE', 'COLLECT_RESULT'})


class ChainEdgeTests(Case):
    def test_a_result_ahead_of_its_chain_is_not_trusted_and_nothing_is_offered(self):
        results = proven(ALPHA)
        for index in range(1, len(STAGES)):
            with self.subTest(alone=STAGES[index]):
                result = report(ONE, results[:index - 1] + results[index:index + 1]) if index > 1 else report(ONE, results[1:2])
                self.not_taken(result, 'alpha', STAGES[index], 'STAGE_OUT_OF_ORDER')
                self.assertEqual((at(result, 'alpha', STAGES[index - 1])['state'], acting(result)), ('NOT_STARTED', []))
                self.stopped(result, 'alpha', 'STATE_UNKNOWN', STAGES[index])

    def test_a_result_of_another_unit_is_not_taken(self):
        beta = unit('beta')
        both = plan(ALPHA, beta)
        with self.subTest('the images of another unit'):
            result = report(both, but(proven(ALPHA, 'publish'), 'alpha', 'publish',
                                      digests={member: digest(member) for member in beta['members']}))
            self.not_taken(result, 'alpha', 'publish', 'DIGESTS_INCOMPLETE', 'MEMBERS_NOT_OF_THE_UNIT')
        with self.subTest('one image more than the unit has'):
            more = dict({member: digest(member) for member in ALPHA['members']}, beta=digest('beta'))
            self.not_taken(report(both, but(proven(ALPHA, 'build'), 'alpha', 'build', digests=more)),
                           'alpha', 'build', 'MEMBERS_NOT_OF_THE_UNIT')
        with self.subTest('the run of another unit'):
            theirs = proven(beta, 'sign')[3]['identity']['run_id']
            result = report(both, but(proven(ALPHA, 'sign'), 'alpha', 'sign', identity__run_id=theirs) + proven(beta, 'sign'))
            self.not_taken(result, 'alpha', 'sign', 'RUN_CLAIMED_TWICE')
            self.not_taken(result, 'beta', 'sign', 'RUN_CLAIMED_TWICE')
            self.assertEqual(acting(result), [])
        with self.subTest('the release of another build'):
            result = report(both, but(proven(ALPHA, 'register'), 'alpha', 'register', outputs__release_id='r1002-a1'))
            self.not_taken(result, 'alpha', 'register', 'RELEASE_MISMATCH')
        with self.subTest('the workflow of another stage'):
            result = report(both, but(proven(ALPHA, 'sign'), 'alpha', 'sign', identity__workflow='approve-policy-dev.yml'))
            self.not_taken(result, 'alpha', 'sign', 'WORKFLOW_MISMATCH')
        with self.subTest('the consumer smoke run of another unit'):
            theirs = proven(beta, 'consumer_smoke')[SMOKE]['identity']['run_id']
            result = report(both, but(proven(ALPHA, 'consumer_smoke'), 'alpha', 'consumer_smoke', identity__run_id=theirs)
                            + proven(beta, 'consumer_smoke'))
            self.not_taken(result, 'alpha', 'consumer_smoke', 'RUN_CLAIMED_TWICE')
            self.not_taken(result, 'beta', 'consumer_smoke', 'RUN_CLAIMED_TWICE')
            self.assertEqual(acting(result), [])
        with self.subTest('the consumer smoke of another release'):
            result = report(both, but(proven(ALPHA, 'consumer_smoke'), 'alpha', 'consumer_smoke',
                                      outputs__release_id='r1002-a1'))
            self.not_taken(result, 'alpha', 'consumer_smoke', 'RELEASE_MISMATCH')
        with self.subTest('the approval of the workflow of the human approver'):
            result = report(both, but(proven(ALPHA, 'approve'), 'alpha', 'approve', identity__workflow='approve-dev.yml'))
            self.not_taken(result, 'alpha', 'approve', 'WORKFLOW_MISMATCH')
            self.assertEqual(acting(result), [('beta', 'build', 'OPERATOR_AUTHORIZATION')])
        with self.subTest('a unit the plan does not have'):
            self.refused(report(ONE, proven(beta, 'build')), 'UNIT_NOT_IN_THE_PLAN', 'results')

    def test_a_run_is_claimed_by_every_result_that_names_it_taken_or_not(self):
        beta = unit('beta')
        both = plan(ALPHA, beta)
        stray = but(proven(beta, 'build'), 'beta', 'build', identity__run_id='1001', outputs__release_id='r1001-a1')
        with self.subTest('a second attempt of another unit, itself not taken'):
            found = report(both, proven(ALPHA, 'build') + proven(beta, 'build') + stray)
            self.not_taken(found, 'beta', 'build', 'MULTIPLE_ATTEMPTS', 'RUN_CLAIMED_TWICE')
            self.not_taken(found, 'alpha', 'build', 'RUN_CLAIMED_TWICE')
            self.assertEqual(acting(found), [])
        with self.subTest('a unit the plan did not select'):
            blocked = plan(ALPHA, unit('delta', selected=False, reason='BLOCKED'))
            found = report(blocked, proven(ALPHA, 'build') + [dict(proven(ALPHA, 'build')[0], unit='delta')])
            self.not_taken(found, 'alpha', 'build', 'RUN_CLAIMED_TWICE')
            self.assertEqual((acting(found), of(found, 'delta')['results_not_expected'], counted(found)),
                             ([], 1, (2, 0, 0, 1, 1)))
        with self.subTest('control: two units, two runs'):
            self.assertEqual(len(acting(report(both, proven(ALPHA, 'build') + proven(beta, 'build')))), 2)

    def test_every_result_given_is_counted_once(self):
        results = proven(ALPHA, 'sign')
        three = results[:1] + [proven(ALPHA, 'build', attempt=number)[0] for number in ('2', '3')]
        self.assertEqual(counted(report(ONE, three)), (3, 0, 0, 3, 0))
        conflict = results + failed(results, 'alpha', 'sign')[3:] + results[3:] + results[:1]
        self.assertEqual(counted(report(ONE, conflict)), (7, 3, 2, 2, 0))
        mixed = plan(ALPHA, unit('delta', selected=False, reason='NOTHING_TO_DO'))
        found = report(mixed, unknown(results, 'alpha', 'sign') + proven(unit('delta'), 'scan'))
        self.assertEqual(counted(found), (6, 4, 0, 0, 2))
        for found in (report(ONE, three), report(ONE, conflict), found):
            given, *parts = counted(found)
            self.assertEqual(given, sum(parts))

    def test_one_run_is_one_dispatch(self):
        results = proven(ALPHA, 'register')
        same = report(ONE, but(results, 'alpha', 'register', identity__run_id='3001'))
        self.not_taken(same, 'alpha', 'sign', 'RUN_CLAIMED_TWICE')
        self.not_taken(same, 'alpha', 'register', 'RUN_CLAIMED_TWICE', 'STAGE_OUT_OF_ORDER')
        build = report(ONE, but(results, 'alpha', 'sign', identity__run_id='1001'))
        self.assertEqual([record['reasons'] for record in of(build, 'alpha')['stages'][:4]],
                         [['RUN_CLAIMED_TWICE']] + [['RUN_CLAIMED_TWICE', 'STAGE_OUT_OF_ORDER']] * 3)
        self.assertEqual(acting(build), [])

    def test_a_source_commit_that_is_not_the_one_of_the_plan_is_refused_in_any_stage(self):
        for index, name in enumerate(STAGES):
            with self.subTest(stage=name):
                result = report(ONE, but(proven(ALPHA, name), 'alpha', name, identity__source_sha=LATER))
                self.assertIn('SOURCE_SHA_MISMATCH', at(result, 'alpha', name)['reasons'])
                self.stopped(result, 'alpha', 'STATE_UNKNOWN', name)
        whole = report(ONE, [dict(result, identity=dict(result['identity'], source_sha=LATER, workflow_sha=LATER))
                             for result in proven(ALPHA)])
        self.not_taken(whole, 'alpha', 'build', 'SOURCE_SHA_MISMATCH')

    def test_the_run_of_the_build_is_at_the_source_commit(self):
        for name in core.BUILD_GROUP:
            with self.subTest(stage=name):
                result = report(ONE, but(proven(ALPHA, name), 'alpha', name, identity__workflow_sha=LATER))
                self.assertIn('BUILD_RUN_IS_NOT_AT_THE_SOURCE', at(result, 'alpha', name)['reasons'])
        moved = report(ONE, proven(ALPHA, 'publish', at=dict.fromkeys(core.BUILD_GROUP, LATER)))
        self.not_taken(moved, 'alpha', 'build', 'BUILD_RUN_IS_NOT_AT_THE_SOURCE')

    def test_a_consuming_workflow_may_run_at_another_commit_than_the_build(self):
        later = dict.fromkeys(STAGES[3:], LATER)
        result = report(ONE, proven(ALPHA, at=later))
        self.assertEqual((of(result, 'alpha')['state'], states(result, 'alpha')), ('COMPLETE', ['PROVEN'] * len(STAGES)))
        self.assertEqual([record['workflow_sha_is_the_source'] for record in of(result, 'alpha')['stages']],
                         [True] * 3 + [False] * (len(STAGES) - 3))
        self.assertEqual({record['identity']['source_sha'] for record in of(result, 'alpha')['stages']}, {SOURCE})
        # The commit of the promotion run is what the independent read is given as the operation commit.
        read = of(report(ONE, proven(ALPHA, 'promote', at=later)), 'alpha')['next_action']
        self.assertEqual((read['bindings']['operation_sha']['value'], read['inputs']['source_sha']), (LATER, SOURCE))
        each = report(ONE, proven(ALPHA, at={'sign': LATER, 'promote': 'c' * 40}))
        self.assertEqual(of(each, 'alpha')['state'], 'COMPLETE')

    def test_the_release_and_the_operation_are_the_ones_of_their_runs(self):
        result = report(ONE, but(proven(ALPHA, 'build'), 'alpha', 'build', outputs__release_id='r1001-a2'))
        self.not_taken(result, 'alpha', 'build', 'RELEASE_IS_NOT_THE_BUILD_RUN')
        result = report(ONE, but(proven(ALPHA, 'promote'), 'alpha', 'promote', outputs__op_id='op-promote-r6002-a1'))
        self.not_taken(result, 'alpha', 'promote', 'OPERATION_IS_NOT_THE_PROMOTE_RUN')
        for name in ('register', 'consumer_smoke', 'approve', 'promote', 'independent_read'):
            with self.subTest(stage=name):
                other = report(ONE, but(proven(ALPHA, name), 'alpha', name, outputs__release_id='r1001-a2'))
                self.not_taken(other, 'alpha', name, 'RELEASE_MISMATCH')

    def test_the_first_result_of_a_chain_has_no_state_before_it(self):
        ghost = {'stage': 'build', 'run_id': '1001', 'attempt': '1', 'evidence_sha256': 'f' * 64}
        self.not_taken(report(ONE, but(proven(ALPHA, 'build'), 'alpha', 'build', previous=ghost)),
                       'alpha', 'build', 'PREVIOUS_STATE_MISMATCH')
        results = proven(ALPHA, 'sign')
        for change in (dict(previous=None), dict(previous__stage='scan'), dict(previous__run_id='1002'),
                       dict(previous__evidence_sha256='f' * 64), dict(previous=results[1]['previous'])):
            with self.subTest(change=change):
                self.not_taken(report(ONE, but(results, 'alpha', 'sign', **change)), 'alpha', 'sign',
                               'PREVIOUS_STATE_MISMATCH')

    def test_every_reason_a_result_is_not_taken_is_kept_in_the_report(self):
        result = report(ONE, but(proven(ALPHA, 'sign'), 'alpha', 'sign', evidence=None, digests=None, outputs={},
                                 previous=None, identity__source_sha=LATER, identity__workflow='approve-policy-dev.yml'))
        self.not_taken(result, 'alpha', 'sign', 'DIGESTS_INCOMPLETE', 'EVIDENCE_MISSING', 'OUTPUT_MISSING',
                       'PREVIOUS_STATE_MISMATCH', 'SOURCE_SHA_MISMATCH', 'WORKFLOW_MISMATCH')
        self.assertEqual(counted(result), (4, 3, 0, 1, 0))

    def combinations(self):
        """Each stage in its three kinds, and the report of the core for the results one combination gives.

        A combination is one letter for each stage: - no result, S a success, F a failure, U a result that was
        not read back. The plan is the same in every combination, so it is read once, as orchestrate reads it;
        the tests that use this compare the two on what they enumerate.
        """
        results = proven(ALPHA)
        kinds = {'S': lambda found, name, at: found, 'F': failed, 'U': unknown}
        variants = {(index, kind): change(results, 'alpha', STAGES[index])[index]
                    for index in range(len(STAGES)) for kind, change in kinds.items()}
        read = core.read_plan(ONE)
        given = lambda combination: [variants[index, kind] for index, kind in enumerate(combination) if kind != '-']
        return given, lambda combination: core._report(read, core.read_results(document(given(combination)), read))

    def as_the_oracle_says(self, combination, found):
        """The oracle is written apart from the core: the chain is proven up to the first result that is not a success."""
        count = len(STAGES)
        first = next((index for index, kind in enumerate(combination) if kind != 'S'), count)
        expected = ['PROVEN'] * first + [
            {'-': 'NOT_STARTED', 'F': 'FAILED', 'U': 'UNKNOWN'}[kind] if index == first
            else ('NOT_STARTED' if kind == '-' else 'UNKNOWN')
            for index, kind in enumerate(combination) if index >= first]
        entry = found['units'][0]
        stopped = next((index for index, state in enumerate(expected) if state in ('FAILED', 'UNKNOWN')), None)
        if first == count:
            outcome = ('COMPLETE', None, None)
        elif stopped is None:
            outcome = ('ACTION_PENDING', None, STAGES[first])
        else:
            outcome = ('STOPPED', STAGES[stopped], None)
        self.assertEqual(([record['state'] for record in entry['stages']], entry['state'],
                          entry['stop'] and entry['stop']['stage'], entry['next_action'] and entry['next_action']['stage']),
                         (expected, *outcome), combination)
        return expected

    def test_every_combination_of_what_the_eight_stages_after_a_proven_build_may_say(self):
        """With the build proven, the eight stages after it in every combination: 4^8, none left out."""
        self.assertEqual((len(STAGES), STAGES[0]), (9, 'build'))
        given, answer = self.combinations()
        checked = 0
        for tail in itertools.product('-SFU', repeat=8):
            combination = ('S',) + tail
            found = answer(combination)
            self.as_the_oracle_says(combination, found)
            if checked % 4099 == 0:     # the plan read once gives the report the public entry gives
                self.assertEqual(found, core.orchestrate(ONE, document(given(combination))), combination)
            checked += 1
        self.assertEqual(checked, 4 ** 8)

    def test_after_a_build_that_is_not_proven_no_later_stage_is_proven_whatever_it_says(self):
        """The build absent, failed or not read back, and the eight stages after it.

        Not every combination: that is 3 * 4^8 chains that all say the same thing, and it is what took the
        enumeration of the nine stages beyond the time the hosted run has. Here: every pattern of which later
        stages have a result (2^8), each with its results all successes, all failures and all not read back;
        and 4000 seeded combinations of mixed kinds. With the test above, every combination of a proven build.
        """
        given, answer = self.combinations()
        seen = set()
        for build in '-FU':
            for present in itertools.product((False, True), repeat=8):
                for kind in 'SFU':
                    seen.add((build,) + tuple(kind if there else '-' for there in present))
        self.assertEqual(len(seen), 3 * (1 + 3 * (2 ** 8 - 1)))
        chance = random.Random(219)
        mixed = {(chance.choice('-FU'),) + tuple(chance.choice('-SFU') for _ in range(8)) for _ in range(4000)}
        self.assertGreater(len(mixed - seen), 3500)
        for number, combination in enumerate(sorted(seen | mixed)):
            found = answer(combination)
            expected = self.as_the_oracle_says(combination, found)
            self.assertNotIn('PROVEN', expected)
            entry = found['units'][0]
            # Nothing is offered but the build itself, and only when it has no result at all and nothing came after it.
            offered = entry['next_action'] and entry['next_action']['stage']
            self.assertEqual(offered, 'build' if set(combination) == {'-'} else None, combination)
            self.assertIsNone(entry['promotion'])
            if number % 499 == 0:
                self.assertEqual(found, core.orchestrate(ONE, document(given(combination))), combination)


class BatchTests(Case):
    def setUp(self):
        self.alpha, self.beta = batch('lote', 'alpha', 'beta')
        self.gamma = unit('gamma')
        self.plan = plan(self.alpha, self.beta, self.gamma)

    def both(self, upto=STAGES[-1], **keywords):
        return proven(self.alpha, upto, **keywords) + proven(self.beta, upto, **keywords)

    def test_a_batch_is_one_operation_in_every_stage_but_the_signature_and_the_consumer_smoke(self):
        start = report(self.plan)
        self.assertEqual([(action['stage'], action['units']) for action in start['summary']['execution']['actions']],
                         [('build', ['alpha', 'beta']), ('build', ['gamma'])])
        self.assertEqual(of(start, 'alpha')['next_action']['operation_key'], of(start, 'beta')['next_action']['operation_key'])
        self.assertEqual((of(start, 'alpha')['build_isolation'], of(start, 'gamma')['build_isolation']),
                         ('NOT_GUARANTEED_IN_A_BATCH', 'OWN_RUN'))
        self.assertIn('BATCH_BUILD_ISOLATION_NOT_GUARANTEED', start['limits'])
        published = report(self.plan, self.both('publish'))
        self.assertEqual([(action['stage'], action['units']) for action in published['summary']['execution']['actions']],
                         [('build', ['gamma']), ('sign', ['alpha']), ('sign', ['beta'])])
        one_signed = report(self.plan, self.both('publish') + proven(self.alpha, 'sign')[3:])
        self.assertEqual((of(one_signed, 'alpha')['state'], of(one_signed, 'alpha')['waiting_for'],
                          of(one_signed, 'alpha')['next_action']), ('WAITING_FOR_SET', ['beta'], None))
        self.assertEqual(acting(one_signed), [('beta', 'sign', 'OPERATOR_AUTHORIZATION'),
                                              ('gamma', 'build', 'OPERATOR_AUTHORIZATION')])
        for index, name in enumerate(STAGES[4:], 4):
            with self.subTest(stage=name):
                result = report(self.plan, self.both(STAGES[index - 1]))
                offered = [(name, ['alpha']), (name, ['beta'])] if name in core.PER_UNIT_IN_A_BATCH else [
                    (name, ['alpha', 'beta'])]
                self.assertEqual([(action['stage'], action['units']) for action in result['summary']['execution']['actions']],
                                 [('build', ['gamma'])] + offered)
        # The consumer smoke is one run for one unit: the unit that has it waits for the one that has not, and the
        # approval of the batch is offered only when the two have it, with the run of each.
        one_smoked = report(self.plan, self.both('register') + proven(self.alpha, 'consumer_smoke')[SMOKE:])
        self.assertEqual((of(one_smoked, 'alpha')['state'], of(one_smoked, 'alpha')['waiting_for'],
                          of(one_smoked, 'alpha')['next_action']), ('WAITING_FOR_SET', ['beta'], None))
        self.assertEqual(acting(one_smoked), [('beta', 'consumer_smoke', 'OPERATOR_AUTHORIZATION'),
                                              ('gamma', 'build', 'OPERATOR_AUTHORIZATION')])
        self.assertNotIn('approve', [action['stage'] for action in one_smoked['summary']['execution']['actions']])
        smoked = report(self.plan, self.both('consumer_smoke'))
        self.assertEqual(of(smoked, 'alpha')['next_action']['operation_key'], of(smoked, 'beta')['next_action']['operation_key'])
        self.assertEqual({name: (of(smoked, name)['next_action']['stage'], of(smoked, name)['next_action']['units'],
                                 of(smoked, name)['next_action']['inputs']['units'],
                                 of(smoked, name)['next_action']['bindings']['smoke_runs']['value'])
                          for name in ('alpha', 'beta')},
                         {'alpha': ('approve', ['alpha', 'beta'], 'alpha beta', {'unit': 'alpha', 'run': 'r5001-a1'}),
                          'beta': ('approve', ['alpha', 'beta'], 'alpha beta', {'unit': 'beta', 'run': 'r5002-a1'})})
        done = report(self.plan, self.both())
        self.assertEqual((of(done, 'alpha')['state'], of(done, 'beta')['state']), ('COMPLETE', 'COMPLETE'))

    def test_a_batch_that_fails_is_not_split_into_units_that_built(self):
        for change, reason, own in ((failed, 'SET_FAILED', 'STAGE_FAILED'), (unknown, 'SET_STATE_UNKNOWN', 'STATE_UNKNOWN')):
            for name in core.BUILD_GROUP:
                with self.subTest(stage=name, reason=reason):
                    result = report(self.plan, change(self.both(name), 'alpha', name))
                    self.stopped(result, 'alpha', own, name)
                    self.stopped(result, 'beta', reason, name)
                    self.assertEqual(of(result, 'beta')['stop']['units'], ['alpha'])
                    self.assertIn({'code': 'RECONCILE_THE_SET', 'stage': name}, of(result, 'beta')['pending'])
                    self.assertEqual(acting(result), [('gamma', 'build', 'OPERATOR_AUTHORIZATION')])
        # Even when the other unit hands in a publication, nothing of it is signed.
        result = report(self.plan, failed(proven(self.alpha, 'build'), 'alpha', 'build') + proven(self.beta, 'publish'))
        self.stopped(result, 'beta', 'SET_FAILED', 'build')
        self.assertEqual(states(result, 'beta')[:4], ['PROVEN'] * 3 + ['NOT_STARTED'])
        self.assertEqual(acting(result), [('gamma', 'build', 'OPERATOR_AUTHORIZATION')])

    def test_a_unit_of_a_batch_stopped_anywhere_in_its_chain_holds_the_whole_batch(self):
        """A result ahead of its chain leaves a stage unknown beyond where the other unit is; the batch still stops."""
        cases = [
            ('promotion with a read of beta ahead', self.both('approve') + proven(self.beta)[READ:], 'independent_read'),
            ('approval with a promotion of beta ahead', self.both('consumer_smoke') + proven(self.beta, 'promote')[PROMOTE:],
             'promote'),
            ('consumer smoke with an approval of beta ahead', self.both('register') + proven(self.beta)[APPROVE:APPROVE + 1],
             'approve'),
            ('record with an approval of beta ahead', self.both('sign') + proven(self.beta)[APPROVE:APPROVE + 1], 'approve'),
            ('record with a consumer smoke of beta ahead', self.both('sign') + proven(self.beta)[SMOKE:SMOKE + 1],
             'consumer_smoke'),
            ('build with a scan of beta and no build', proven(self.beta, 'scan')[1:], 'scan'),
            ('beta behind alpha, with a record and an approval ahead',
             proven(self.alpha, 'approve') + proven(self.beta, 'publish') + proven(self.beta, 'approve')[4:], 'register'),
        ]
        for label, results, where in cases:
            with self.subTest(label):
                found = report(self.plan, results)
                self.stopped(found, 'beta', 'STATE_UNKNOWN', where)
                self.stopped(found, 'alpha', 'SET_STATE_UNKNOWN', where)
                self.assertEqual(of(found, 'alpha')['stop']['units'], ['beta'])
                self.assertIn({'code': 'RECONCILE_THE_SET', 'stage': where}, of(found, 'alpha')['pending'])
                self.assertEqual(acting(found), [('gamma', 'build', 'OPERATOR_AUTHORIZATION')])
        # A record of the batch that failed for beta stops the signature of alpha too.
        found = report(self.plan, proven(self.alpha, 'publish') + failed(proven(self.beta, 'register'), 'beta', 'register'))
        self.stopped(found, 'alpha', 'SET_FAILED', 'register')
        self.assertEqual(acting(found), [('gamma', 'build', 'OPERATOR_AUTHORIZATION')])

    def test_the_stop_of_a_batch_names_every_unit_that_holds_it(self):
        three = batch('lote', 'alpha', 'beta', 'delta')
        results = proven(three[0], 'build') + failed(proven(three[1], 'build'), 'beta', 'build') \
            + unknown(proven(three[2], 'build'), 'delta', 'build')
        found = report(plan(*three), results)
        self.stopped(found, 'alpha', 'SET_STATE_UNKNOWN', 'build')
        self.assertEqual(of(found, 'alpha')['stop']['units'], ['beta', 'delta'])
        only_failed = report(plan(*three), results[:2] + proven(three[2], 'build'))
        self.stopped(only_failed, 'alpha', 'SET_FAILED', 'build')
        self.assertEqual((of(only_failed, 'alpha')['stop']['units'], of(only_failed, 'delta')['stop']['units']),
                         (['beta'], ['beta']))
        # The reason is the one of the stage it names: the build that failed, not the promotion not known later.
        apart = report(plan(*three), results[:2] + unknown(proven(three[2], 'promote'), 'delta', 'promote'))
        self.stopped(apart, 'alpha', 'SET_FAILED', 'build')
        self.assertEqual(of(apart, 'alpha')['stop']['units'], ['beta', 'delta'])
        self.stopped(apart, 'beta', 'STAGE_FAILED', 'build')

    def test_an_operation_that_ran_without_a_unit_of_its_batch_stops_them_all(self):
        """A unit still to be signed while the record, the approval or the promotion of its batch already ran."""
        with self.subTest('beta went to the end without alpha'):
            found = report(self.plan, proven(self.beta) + proven(self.alpha, 'publish'))
            for name in ('alpha', 'beta'):
                self.stopped(found, name, 'SET_RESULT_INCOMPLETE', 'register')
                self.assertEqual(of(found, name)['stop']['units'], ['alpha'])
            self.assertEqual((acting(found), found['summary']['execution']['states']['COMPLETE']),
                             ([('gamma', 'build', 'OPERATOR_AUTHORIZATION')], 0))
        with self.subTest('and its promotion was partial'):
            results = but(proven(self.beta, 'promote'), 'beta', 'promote', outputs__attestation='PARTIAL')
            found = report(self.plan, results + proven(self.alpha, 'publish'))
            self.stopped(found, 'beta', 'PARTIAL_PROMOTION', 'promote')
            self.stopped(found, 'alpha', 'SET_RESULT_INCOMPLETE', 'register')
            self.assertEqual(acting(found), [('gamma', 'build', 'OPERATOR_AUTHORIZATION')])
        with self.subTest('two of three recorded, the third not signed'):
            three = batch('lote', 'alpha', 'beta', 'delta')
            results = proven(three[0], 'register') + proven(three[1], 'register') + proven(three[2], 'publish')
            for given in (results, results + proven(three[2], 'sign')[3:]):
                found = report(plan(*three), given)
                self.assertEqual([(entry['state'], entry['stop']['reason'], entry['stop']['stage'], entry['stop']['units'])
                                  for entry in found['units']], [('STOPPED', 'SET_RESULT_INCOMPLETE', 'register', ['delta'])] * 3)
                self.assertEqual(acting(found), [])

    def test_a_unit_of_a_batch_is_complete_only_when_nothing_holds_the_batch(self):
        cases = [
            ('two attempts of the promotion of beta',
             proven(self.beta, 'promote') + proven(self.beta, 'promote', attempt='2')[PROMOTE:], 'SET_STATE_UNKNOWN', 'promote'),
            ('the consumer smoke of beta failed', failed(proven(self.beta, 'consumer_smoke'), 'beta', 'consumer_smoke'),
             'SET_FAILED', 'consumer_smoke'),
            ('two consumer smoke runs of beta', proven(self.beta, 'consumer_smoke')
             + but(proven(self.beta, 'consumer_smoke'), 'beta', 'consumer_smoke', identity__run_id='5009')[SMOKE:],
             'SET_STATE_UNKNOWN', 'consumer_smoke'),
            ('the build of the batch failed for beta', failed(proven(self.beta, 'build'), 'beta', 'build'), 'SET_FAILED', 'build'),
            ('a gate refused the approval for beta', failed(proven(self.beta, 'approve'), 'beta', 'approve', 'GATE_REFUSED'),
             'SET_FAILED', 'approve'),
        ]
        for label, of_beta, reason, where in cases:
            with self.subTest(label):
                found = report(self.plan, proven(self.alpha) + of_beta)
                self.stopped(found, 'alpha', reason, where)
                self.assertEqual((states(found, 'alpha'), found['summary']['execution']['states']['COMPLETE']),
                                 (['PROVEN'] * len(STAGES), 0))
                self.assertIn({'code': 'RECONCILE_THE_SET', 'stage': where}, of(found, 'alpha')['pending'])
        both = report(self.plan, self.both())
        self.assertEqual(both['summary']['execution']['states']['COMPLETE'], 2)

    def test_a_unit_never_waits_for_one_that_is_stopped(self):
        """Every way three units of one batch can each be at a stage of a healthy chain: 1000 histories."""
        three = batch('lote', 'alpha', 'beta', 'delta')
        a_plan, chains = plan(*three), [proven(entry) for entry in three]
        kinds, waited = {'ACTION_PENDING': 0, 'WAITING_FOR_SET': 0, 'STOPPED': 0, 'COMPLETE': 0}, set()
        histories = 0
        for lengths in itertools.product(range(len(STAGES) + 1), repeat=3):
            histories += 1
            found = report(a_plan, [result for chain_, length in zip(chains, lengths) for result in chain_[:length]])
            entries = {entry['unit']: entry for entry in found['units']}
            seen = {entry['state'] for entry in entries.values()}
            for entry in entries.values():
                kinds[entry['state']] += 1
                for name in entry['waiting_for']:
                    # A unit only ever waits for one that is offered a stage the batch runs unit by unit.
                    self.assertEqual(entries[name]['state'], 'ACTION_PENDING', lengths)
                    self.assertIn(entries[name]['next_action']['stage'], core.PER_UNIT_IN_A_BATCH, lengths)
                    waited.add(entries[name]['next_action']['stage'])
            # Either the whole batch is stopped, or it is complete, or something is offered.
            self.assertTrue(seen == {'STOPPED'} or seen == {'COMPLETE'} or 'ACTION_PENDING' in seen, lengths)
            self.assertFalse('STOPPED' in seen and len(seen) > 1, lengths)
            if len(set(lengths)) == 1:
                self.assertNotIn('STOPPED', seen, lengths)
        self.assertTrue(all(kinds.values()), kinds)
        self.assertEqual((histories, waited), (1000, set(core.PER_UNIT_IN_A_BATCH)))
        # The outputs a result may leave out are all of the promotion, after which every stage is of the whole batch:
        # no unit can be stopped for an input of its own while another waits for it.
        self.assertEqual({name for name, (_, optional) in core.OUTPUTS.items() if optional}, {'promote'})
        self.assertEqual(core.PER_UNIT_IN_A_BATCH, ('sign', 'consumer_smoke'))
        self.assertLess(max(STAGES.index(name) for name in core.PER_UNIT_IN_A_BATCH), PROMOTE)

    def test_one_operation_of_a_batch_is_released_for_all_its_units_or_for_none(self):
        """An input one unit cannot resolve holds the operation the batch shares, not only that unit."""
        receipt = {'from_stage': 'promote', 'output': 'receipt_sha256'}
        a_plan = put(put(self.plan, ['units', 0, 'chain', READ, 'bindings', 'receipt'], receipt),
                     ['units', 1, 'chain', READ, 'bindings', 'receipt'], receipt)
        only_alpha = report(a_plan, but(self.both('promote'), 'alpha', 'promote', outputs__receipt_sha256='ab' * 32))
        for name in ('alpha', 'beta'):
            self.stopped(only_alpha, name, 'INPUT_UNRESOLVED', 'independent_read')
            self.assertEqual((of(only_alpha, name)['stop']['units'], of(only_alpha, name)['stop']['inputs']),
                             (['beta'], ['receipt']))
        self.assertEqual(acting(only_alpha), [('gamma', 'build', 'OPERATOR_AUTHORIZATION')])
        both = self.both('promote')
        for name in ('alpha', 'beta'):
            both = but(both, name, 'promote', outputs__receipt_sha256='ab' * 32)
        self.assertEqual([action['units'] for action in report(a_plan, both)['summary']['execution']['actions']],
                         [['gamma'], ['alpha', 'beta']])

    def test_the_failure_of_a_batch_does_not_reach_a_unit_outside_it(self):
        alone = report(plan(self.gamma), proven(self.gamma, 'sign'))
        for change in (failed, unknown):
            result = report(self.plan, change(self.both('scan'), 'beta', 'scan') + proven(self.gamma, 'sign'))
            self.assertEqual(of(result, 'gamma'), of(alone, 'gamma'))
            self.assertEqual(acting(result), [('gamma', 'register', 'OPERATOR_AUTHORIZATION')])

    def test_an_operation_of_the_batch_reported_for_one_unit_only_is_not_run_again(self):
        for index, name in enumerate(STAGES):
            if name in core.PER_UNIT_IN_A_BATCH:
                continue
            with self.subTest(stage=name):
                before = self.both(STAGES[index - 1]) if index else []
                result = report(self.plan, before + proven(self.alpha, name)[index:])
                for each in ('alpha', 'beta'):      # the unit it has a result for is held too, never complete
                    self.stopped(result, each, 'SET_RESULT_INCOMPLETE', name)
                    self.assertEqual(of(result, each)['stop']['units'], ['beta'])
                    self.assertIn({'code': 'RECONCILE_THE_SET', 'stage': name}, of(result, each)['pending'])
                self.assertEqual(acting(result), [('gamma', 'build', 'OPERATOR_AUTHORIZATION')])

    def test_the_units_of_a_batch_share_the_run_of_each_common_operation(self):
        split = report(self.plan, proven(self.alpha, 'build') + but(proven(self.beta, 'build'), 'beta', 'build',
                                                                    identity__run_id='1009', outputs__release_id='r1009-a1'))
        self.not_taken(split, 'alpha', 'build', 'SET_IDENTITY_SPLIT')
        self.not_taken(split, 'beta', 'build', 'SET_IDENTITY_SPLIT')
        attempts = report(self.plan, proven(self.alpha, 'build') + proven(self.beta, 'build', attempt='2'))
        self.not_taken(attempts, 'alpha', 'build', 'SET_IDENTITY_SPLIT')
        # The signature is one run per unit: the same run for the two is a run claimed twice.
        signed = self.both('sign')
        shared = report(self.plan, but(signed, 'beta', 'sign', identity__run_id='3001'))
        self.not_taken(shared, 'alpha', 'sign', 'RUN_CLAIMED_TWICE')
        self.not_taken(shared, 'beta', 'sign', 'RUN_CLAIMED_TWICE')
        # So is the consumer smoke: one run is of one unit, and the approval of the batch is not offered on it.
        smoked = report(self.plan, but(self.both('consumer_smoke'), 'beta', 'consumer_smoke', identity__run_id='5001'))
        self.not_taken(smoked, 'alpha', 'consumer_smoke', 'RUN_CLAIMED_TWICE')
        self.not_taken(smoked, 'beta', 'consumer_smoke', 'RUN_CLAIMED_TWICE')
        self.assertEqual(acting(smoked), [('gamma', 'build', 'OPERATOR_AUTHORIZATION')])
        # A unit outside the batch cannot be in its run.
        outside = report(self.plan, self.both('build') + but(proven(self.gamma, 'build'), 'gamma', 'build',
                                                             identity__run_id='1007', outputs__release_id='r1007-a1'))
        self.assertEqual({name: at(outside, name, 'build')['reasons'] for name in ('alpha', 'beta', 'gamma')},
                         dict.fromkeys(('alpha', 'beta', 'gamma'), ['RUN_CLAIMED_TWICE']))

    def partial(self, outcome='REFUSED', failure='GATE_REFUSED'):
        results = self.both('promote')
        results = but(results, 'alpha', 'promote', outputs__attestation='PARTIAL')
        return but(results, 'beta', 'promote', status='FAILED', failure=failure, outputs__attestation='PARTIAL',
                   outputs__unit_outcome=outcome)

    def test_a_partial_promotion_is_never_reported_as_promoted(self):
        for outcome, failure, reason in (('REFUSED', 'GATE_REFUSED', 'GATE_REFUSED'), ('FAILED', 'ERROR', 'STAGE_FAILED')):
            with self.subTest(outcome=outcome):
                result = report(self.plan, self.partial(outcome, failure))
                self.stopped(result, 'alpha', 'PARTIAL_PROMOTION', 'promote')
                self.stopped(result, 'beta', reason, 'promote')
                self.assertEqual((at(result, 'alpha', 'promote')['state'], of(result, 'alpha')['promotion'],
                                  of(result, 'beta')['promotion']), ('PROVEN', 'PARTIAL', None))
                self.assertEqual(result['summary']['promotion'], {'PROMOTED': [], 'PARTIAL': ['alpha']})
                self.assertIn({'code': 'DECIDE_PARTIAL_PROMOTION', 'stage': 'promote'}, of(result, 'alpha')['pending'])
                self.assertEqual(acting(result), [('gamma', 'build', 'OPERATOR_AUTHORIZATION')])
        # The operator may read the release afterwards. The read is kept; the unit is never complete.
        read = report(self.plan, self.partial() + proven(self.alpha)[READ:])
        self.stopped(read, 'alpha', 'PARTIAL_PROMOTION', 'promote')
        self.assertEqual((at(read, 'alpha', 'independent_read')['state'], of(read, 'alpha')['promotion'],
                          read['summary']['promotion'], read['summary']['execution']['states']['COMPLETE']),
                         ('PROVEN', 'PARTIAL', {'PROMOTED': [], 'PARTIAL': ['alpha']}, 0))
        self.assertIn({'code': 'DECIDE_PARTIAL_PROMOTION', 'stage': 'promote'}, of(read, 'alpha')['pending'])

    def test_a_red_job_with_a_partial_attestation_never_offers_the_promotion_again(self):
        """However the two units of a partial promotion are handed in, the promotion is not offered a second time."""
        ways = [dict(status='SUCCEEDED', failure=None), dict(status='FAILED', failure='ERROR'),
                dict(status='FAILED', failure='GATE_REFUSED'), dict(status='UNKNOWN', failure=None)]
        checked = 0
        for one, other in itertools.product(itertools.product(ways, core.OUTCOMES), repeat=2):
            results = self.both('promote')
            for name, (way, outcome) in (('alpha', one), ('beta', other)):
                results = but(results, name, 'promote', outputs__attestation='PARTIAL', outputs__unit_outcome=outcome, **way)
            found = report(self.plan, results)
            self.assertEqual(acting(found), [('gamma', 'build', 'OPERATOR_AUTHORIZATION')])
            self.assertEqual((found['summary']['promotion']['PROMOTED'], found['summary']['execution']['states']['COMPLETE']),
                             ([], 0))
            self.assertEqual([of(found, name)['state'] for name in ('alpha', 'beta')], ['STOPPED'] * 2)
            checked += 1
        self.assertEqual(checked, 400)
        # Nor when only one of the two units of the red job is handed in.
        half = report(self.plan, self.both('approve') + self.partial()[PROMOTE:PROMOTE + 1])
        self.assertEqual(acting(half), [('gamma', 'build', 'OPERATOR_AUTHORIZATION')])
        self.stopped(half, 'beta', 'SET_RESULT_INCOMPLETE', 'promote')

    def test_partial_stops_a_unit_that_is_alone_too(self):
        result = report(ONE, but(proven(ALPHA, 'promote'), 'alpha', 'promote', outputs__attestation='PARTIAL'))
        self.stopped(result, 'alpha', 'PARTIAL_PROMOTION', 'promote')
        self.assertEqual(result['summary']['promotion'], {'PROMOTED': [], 'PARTIAL': ['alpha']})

    def test_what_the_promotion_says_must_agree_with_itself(self):
        promoted = proven(ALPHA, 'promote')
        cases = [dict(outputs__attestation='BLOCKED'), dict(outputs__unit_outcome='REFUSED'),
                 dict(outputs__unit_outcome='UNRESOLVED'), dict(status='FAILED', failure='ERROR'),
                 dict(status='UNKNOWN'), dict(status='FAILED', failure='GATE_REFUSED', outputs__attestation='PARTIAL'),
                 dict(status='FAILED', failure='ERROR', outputs__attestation='PROMOTED', outputs__unit_outcome='FAILED')]
        for change in cases:
            with self.subTest(change=change):
                result = report(ONE, but(promoted, 'alpha', 'promote', **change))
                self.not_taken(result, 'alpha', 'promote', 'OUTCOME_CONTRADICTS_STATUS')
                self.assertEqual((of(result, 'alpha')['promotion'], result['summary']['promotion'], acting(result)),
                                 (None, {'PROMOTED': [], 'PARTIAL': []}, []))
        split = report(self.plan, but(self.both('promote'), 'alpha', 'promote', outputs__attestation='PARTIAL'))
        self.not_taken(split, 'alpha', 'promote', 'ATTESTATION_SPLIT')
        self.not_taken(split, 'beta', 'promote', 'ATTESTATION_SPLIT')
        self.assertEqual(split['summary']['promotion'], {'PROMOTED': [], 'PARTIAL': []})


# ---- facts of real runs, for the replay ------------------------------------------------------
# Read from the run metadata and the artifacts GitHub keeps for three real DEV executions of this
# repository, and written here sanitized: run ids, attempts, commits, artifact names and digests,
# release and operation ids and image digests. No account, role, bucket or address. The script
# that reads the saved files and the trace of what it read are in the evidence package.
#   - release r43631324998-a1 (2026-11-14): one unit, the eight stages the chain had then, every
#     run on develop. It had no consumer smoke, and its approval ran in the workflow of the human
#     approver: both are kept here as they were, and the chain of now does not read it as complete;
#   - build 43737597701 (2026-11-15): a batch of two units, built and published, nothing after;
#   - release r44981190456-a1 (2026-11-22): one unit, the nine stages, with the consumer smoke and
#     the approval by policy. Two consumer smoke runs of that unit and release exist, and one of
#     the same unit for another release: the approval was given the later of the two.
# A replay is not a run of the chain: the core is given what those runs left, after the fact.
REAL_SOURCE = '6d2be1e26c32cbff0017134e082bc6c0b8e5c350'   # the commit of the build run, and of the signing run
REAL_LATER = '2a8772ba8a46df69776d736a76fd2fb820240a14'    # develop when register, approve and promote ran
REAL_READ = '6b9b4dfcb0c0704990eb5e061accd08a020c17e1'     # develop when the independent read ran
REAL_WINDOW = 'dev-v2-mvp-python3-13-20261114'
REAL_CONFIG = '9a4900e22810a2ffd62b298f6624985c72ef7698f1db629c4904c40a79e8b85b'
REAL_DIGESTS = {
    'python3-13': 'sha256:8292de850e0a6d6286909e320a09cd44c46350581ffa82a831c012b60716eff2',
    'python3-13-dev': 'sha256:0a9bc1f63854b8c5de388ca61dd8ff56d7c94e9ce61a556cb92dc8b7cd824c4e',
}
REAL_RUNS = (   # stage, run, commit the workflow ran at, artifact, SHA-256 of the artifact, outputs
    ('build', '43631324998', REAL_SOURCE, 'sbom-and-build-inputs-1',
     '8d394f2f56be294aa18ca0eb92c17596d48ccb9f6f79c85c9f78dc731fd5525a',
     {'evidence_reference': 'run 43631324998#artifact:publish-evidence-1,sbom-and-build-inputs-1',
      'release_id': 'r43631324998-a1'}),
    ('scan', '43631324998', REAL_SOURCE, 'scan-evidence-1',
     '19e206f642cbbd836409dad94b2ce7b4a5919801b0818f63bb5db9cabac9e886',
     {'evidence_reference': 'run 43631324998#artifact:scan-evidence-1'}),
    ('publish', '43631324998', REAL_SOURCE, 'publish-evidence-1',
     '5e305d6284d009a2904a33229d0aba2d08323e072142639042a0008ae9a5a989', {}),
    ('sign', '43631563951', REAL_SOURCE, 'signing-evidence-1',
     'ee290caa2eef6ca266f7c37a10d667ba529057a7c45936348b97995db3315261',
     {'evidence_reference': 'run 43631563951#artifact:signing-evidence-1'}),
    ('register', '43631805320', REAL_LATER, 'factory-v2-dev-register-reports-r43631805320-a1',
     '96e639b02a5de36537aabfeb747ed031cbf43ae01b1c2a1ed44572da3cbf57b2',
     {'release_id': 'r43631324998-a1'}),
    ('approve', '43631901776', REAL_LATER, 'factory-v2-dev-approve-reports-r43631901776-a1',
     '5181f161de9081cba1973835ada5f900159bc4800607151dc8a42acfb91fd87e',
     {'release_id': 'r43631324998-a1'}),
    ('promote', '43632074978', REAL_LATER, 'factory-v2-dev-promote-reports-r43632074978-a1',
     'a2a1620446a5dafaa0acd5724552a9e2ca3bcaa5707a0f2521b118d818f06368',
     {'attestation': 'PROMOTED', 'op_id': 'op-promote-r43632074978-a1', 'release_id': 'r43631324998-a1',
      'receipt_sha256': 'c520e2678bc473f1c04ee824e30f469d6090532591173f5de8b275e191cd4b2f',
      'unit_outcome': 'PROMOTED'}),
    ('independent_read', '43765438436', REAL_READ, 'factory-v2-dev-independent-read-reports-r43765438436-a1',
     'bb4797264349149cfb8669be8da7e637d755fe40342d7fbc46e36bf695b27636',
     {'release_id': 'r43631324998-a1'}),
)
REAL_REGISTER_THAT_FAILED_FIRST = '43631758217'   # same commit, stopped at the check of its inputs
# The workflow each of those eight runs ran in. The approval of that day ran in the workflow of the human approver:
# a literal here, because the chain of the model no longer names it and what a run was does not change.
REAL_WORKFLOWS_THEN = {'build': BUILD, 'scan': BUILD, 'publish': BUILD, 'sign': 'sign-dev.yml',
                       'register': 'release-register-dev.yml', 'approve': 'approve-dev.yml',
                       'promote': 'promote-dev.yml', 'independent_read': 'independent-read-dev.yml'}
# Release r44981190456-a1: the build, the signature and the record ran at the source commit; the consumer smoke
# the approval was given, the approval, the promotion and the independent read ran at a later commit of develop.
NINE_SOURCE = '362ff428d6eaf0e5f9ce226e51bed2e5c523d135'
NINE_LATER = '15539d753b203f154f1813d333348c9b33ff032e'
NINE_WINDOW = 'dev-v2-prova-219-go1-26-20261122'
NINE_CONFIG = '2f68f1cc5a464923406977f3f4728077bf7928eea1f0797cb01e41e448230666'
NINE_DIGESTS = {
    'go1-26': 'sha256:47903382fce8f760b0639f974427a8003c489d6aa39309f49ee19143c37b34c9',
    'go1-26-dev': 'sha256:946a3830aa8d3ed6d0cb0d9065d9255bdc9bacc87ada80d7c846d38e398e56e6',
}
NINE_RUNS = (   # stage, run, commit the workflow ran at, artifact, SHA-256 of the artifact, outputs
    ('build', '44981190456', NINE_SOURCE, 'sbom-and-build-inputs-1',
     '1541cd8933ba4520719ed73842726fa1d93447bccbb4e89f53fd658c7f87a198',
     {'evidence_reference': 'run 44981190456', 'release_id': 'r44981190456-a1'}),
    ('scan', '44981190456', NINE_SOURCE, 'scan-evidence-1',
     '98f2ef7c52242ccaf6a60669cb2f1563a74dd8d0f16d94edf9b6550ef824f1c4', {'evidence_reference': 'run 44981190456'}),
    ('publish', '44981190456', NINE_SOURCE, 'publish-evidence-1',
     '55e7742619427d2a84ea371e5e8c9b32cad3daf20c4e66e77f5bef8536355a0b', {}),
    ('sign', '44981392281', NINE_SOURCE, 'signing-evidence-1',
     '6dff305ac8938b0da228e007ccf26794c42ea3859f73315c61a0c975155e8f6d', {'evidence_reference': 'run 44981392281'}),
    ('register', '44981501414', NINE_SOURCE, 'factory-v2-dev-register-reports-r44981501414-a1',
     '051619ff72f5d24d2b80a339318bbd3ff258a704da8f15485e487f6a12c6cb94', {'release_id': 'r44981190456-a1'}),
    ('consumer_smoke', '45034790464', NINE_LATER, 'factory-v2-dev-consumer-smoke-summary-r45034790464-a1',
     '765ac1f2315594b5258c035912114dfb66667a70b5190135cd3ec129cf726651', {'release_id': 'r44981190456-a1'}),
    ('approve', '45035441254', NINE_LATER, 'factory-v2-dev-approve-policy-reports-r45035441254-a1',
     'df5c149be54eede175eeb28f9586610aee44858d1e2de7bdf8d6de1dd9222a80', {'release_id': 'r44981190456-a1'}),
    ('promote', '45035821387', NINE_LATER, 'factory-v2-dev-promote-reports-r45035821387-a1',
     '1a29d033e28b42ea55fcc93ce28de6f8166161d0c729ed098fab68a1a1fac6cb',
     {'attestation': 'PROMOTED', 'op_id': 'op-promote-r45035821387-a1', 'release_id': 'r44981190456-a1',
      'unit_outcome': 'PROMOTED'}),
    ('independent_read', '45036145750', NINE_LATER, 'factory-v2-dev-independent-read-reports-r45036145750-a1',
     '5d7d41decace46755dc8d64ba016ee39e46513a202d9d5f7b5c9128bffba18a7', {'release_id': 'r44981190456-a1'}),
)
# The other consumer smoke runs of that unit, both green on the two platforms.
#   - the earlier one of the same release, at the source commit: the approval was not given it;
#   - one of another release of the unit, with the digests that run consumed. The real approval that was given it
#     (run 45035263881) refused: the summary is of another release, and the digests are not the ones of the record.
NINE_SMOKE_EARLIER = ('44981585784', NINE_SOURCE, 'factory-v2-dev-consumer-smoke-summary-r44981585784-a1',
                      '228ee5017dc98a04fcb74aed64b8a193141d61619e392b9219eaeb2dfb58c2f1')
NINE_SMOKE_OF_ANOTHER_RELEASE = (
    '45032116502', 'ea46741c201693ae46ca000359629a1a016a6513', 'factory-v2-dev-consumer-smoke-summary-r45032116502-a1',
    'b35a793b02efa9e63c67b1e91945435f86fd4154f97ef323cd5b232e90355901', 'r43020204883-a1',
    {'go1-26': 'sha256:8e51d983aa438e64edcdc5d8bfc330de5ed2274d4d057c4371cfc602351a873d',
     'go1-26-dev': 'sha256:4178d91a036883339918268923642c2f8e61152b580f7d43ac53610f42d5e77f'})
REAL_BATCH_SOURCE = '7a62a8446549dd7358c136e12f452ab2341a49fa'   # head of a branch that is not develop
REAL_BATCH = {   # unit: the digests the one run published, read back
    'go1-26': {
        'go1-26': 'sha256:5902f7f0d95acdfee1db869b443c8dd9ce50737c138791f096e9d248ed7ec21a',
        'go1-26-dev': 'sha256:4b52f5e2fa2de35c7300c13c9f857609d57910b8b7786b0dc68714fbf21fbd45',
    },
    'python3-14': {
        'python3-14': 'sha256:4828e01da2d33d4af557bad67684c38db969ba85a425b7bc9166d638cb478854',
        'python3-14-dev': 'sha256:9493a3ea2c3a77f9cf29c7d29c996c1162fad24582cacd1a66cad10222c260e8',
    },
}
REAL_BATCH_RUN = '43737597701'
REAL_BATCH_ARTIFACTS = {
    'build': ('sbom-and-build-inputs-1', 'cd3de200a7ec2ea4ddb9337ed5bc015f4e8a1d1b6ac5b43098f8ce6f32a54c8f'),
    'scan': ('scan-evidence-1', '45ab964406fa2277d31e91b8a17808aef6633597b41bc4942a22017840e09348'),
    'publish': ('publish-evidence-1', '60475fc4e14aa0891955f92b6711020d120ffa4aef9e4cd9b6b7c6dfb5d362d2'),
}


def real(value, source=REAL_SOURCE):
    """A plan of the tests with the commit, the window and the configuration of the real runs."""
    if isinstance(value, dict):
        return {key: real(item, source) for key, item in value.items()}
    if isinstance(value, list):
        return [real(item, source) for item in value]
    return {SOURCE: source, WINDOW: REAL_WINDOW, CONFIG: REAL_CONFIG}.get(value, value) if isinstance(value, str) else value


def real_result(name, each, run, commit, source, digests, artifact, sha, outputs, before, workflows=WORKFLOWS, **status):
    return {'unit': name, 'stage': each, 'status': 'SUCCEEDED', 'failure': None,
            'identity': {'workflow': workflows[each], 'run_id': run, 'attempt': '1', 'workflow_sha': commit,
                         'source_sha': source},
            'previous': before and {'stage': before['stage'], 'run_id': before['identity']['run_id'], 'attempt': '1',
                                    'evidence_sha256': before['evidence']['sha256']},
            'digests': digests, 'evidence': artifact and {'sha256': sha, 'origin': f'artifact {artifact} of run {run}, attempt 1'},
            'outputs': dict(outputs), **status}


def real_chain():
    """The eight results release r43631324998-a1 left, each naming the one before it, in the workflows of that day."""
    results = []
    for each, run, commit, artifact, sha, outputs in REAL_RUNS:
        results.append(real_result('python3-13', each, run, commit, REAL_SOURCE, dict(REAL_DIGESTS), artifact, sha, outputs,
                                   results[-1] if results else None, REAL_WORKFLOWS_THEN))
    return results


def nine_chain():
    """The nine results release r44981190456-a1 left, each naming the one before it."""
    results = []
    for each, run, commit, artifact, sha, outputs in NINE_RUNS:
        results.append(real_result('go1-26', each, run, commit, NINE_SOURCE, dict(NINE_DIGESTS), artifact, sha, outputs,
                                   results[-1] if results else None))
    return results


def nine(value):
    """A plan of the tests with the commit, the window and the configuration of release r44981190456-a1."""
    if isinstance(value, dict):
        return {key: nine(item) for key, item in value.items()}
    if isinstance(value, list):
        return [nine(item) for item in value]
    return {SOURCE: NINE_SOURCE, WINDOW: NINE_WINDOW, CONFIG: NINE_CONFIG}.get(value, value) if isinstance(value, str) else value


def real_batch():
    """The plan of the batch as a plan would name it, and what its one run left for the two units."""
    units = real(batch('lote', *REAL_BATCH), REAL_BATCH_SOURCE)
    results = []
    for name, digests in REAL_BATCH.items():
        before = None
        for each in core.BUILD_GROUP:
            # No release record was written for this build; the references are composed as a record composes them.
            outputs = {'build': {'release_id': f'r{REAL_BATCH_RUN}-a1', 'evidence_reference':
                                 f'run {REAL_BATCH_RUN}#artifact:publish-evidence-1,sbom-and-build-inputs-1'},
                       'scan': {'evidence_reference': f'run {REAL_BATCH_RUN}#artifact:scan-evidence-1'}, 'publish': {}}[each]
            before = real_result(name, each, REAL_BATCH_RUN, REAL_BATCH_SOURCE, REAL_BATCH_SOURCE, dict(digests),
                                 *REAL_BATCH_ARTIFACTS[each], outputs, before)
            results.append(before)
    return plan(*units, source_sha=REAL_BATCH_SOURCE), results


class ReplayTests(Case):
    """What real runs left, given to the core after the fact. Nothing here is a run of the chain."""

    def setUp(self):
        self.plan = real(plan(put(unit('python3-13'), ['members'], list(REAL_DIGESTS))))
        self.results = real_chain()
        self.nine_plan = nine(plan(put(unit('go1-26'), ['members'], list(NINE_DIGESTS))))
        self.nine = nine_chain()

    def test_a_real_chain_whose_later_stages_ran_at_other_commits_is_followed_to_the_end(self):
        for index, name in enumerate(STAGES):
            with self.subTest(next=name):
                entry = of(report(self.nine_plan, self.nine[:index]), 'go1-26')
                self.assertEqual((entry['state'], entry['stop'], entry['next_action']['stage']), ('ACTION_PENDING', None, name))
        done = report(self.nine_plan, self.nine)
        entry = of(done, 'go1-26')
        self.assertEqual((entry['state'], entry['promotion'], entry['pending'], states(done, 'go1-26')),
                         ('COMPLETE', 'PROMOTED', [], ['PROVEN'] * 9))
        # Two commits ran the workflows of one chain; the commit the images were built from is one. The consumer
        # smoke the approval was given ran at the later one, as the approval, the promotion and the read did.
        self.assertEqual([record['identity']['workflow_sha'] for record in entry['stages']],
                         [NINE_SOURCE] * 5 + [NINE_LATER] * 4)
        self.assertEqual([record['workflow_sha_is_the_source'] for record in entry['stages']], [True] * 5 + [False] * 4)
        self.assertEqual({record['identity']['source_sha'] for record in entry['stages']}, {NINE_SOURCE})
        self.assertEqual([record['identity']['workflow'] for record in entry['stages']][SMOKE:APPROVE + 1],
                         ['consumer-smoke-dev.yml', 'approve-policy-dev.yml'])
        self.assertEqual(counted(done), (9, 9, 0, 0, 0))

    def test_the_inputs_the_core_resolves_are_the_ones_the_real_dispatches_were_given(self):
        value = lambda index: {name: binding['value'] for name, binding in
                               of(report(self.nine_plan, self.nine[:index]), 'go1-26')['next_action']['bindings'].items()}
        self.assertEqual(value(SIGN), {'build_run': '44981190456', 'digests': [
            {'member': member, 'digest': NINE_DIGESTS[member]} for member in ('go1-26', 'go1-26-dev')]})
        # As the release record of the real run names them (its provenance block).
        self.assertEqual({key: value(REGISTER)[key] for key in ('release', 'source_run', 'source_attempt')},
                         {'release': 'r44981190456-a1', 'source_run': '44981190456', 'source_attempt': '1'})
        # As the title of the real consumer smoke run names them: the unit, a literal of the plan, and the release.
        smoke = of(report(self.nine_plan, self.nine[:SMOKE]), 'go1-26')['next_action']
        self.assertEqual((smoke['inputs'], value(SMOKE)),
                         ({'sha': NINE_SOURCE, 'window': NINE_WINDOW, 'config_sha256': NINE_CONFIG, 'unit': 'go1-26'},
                          {'release': 'r44981190456-a1'}))
        # As the evidence document of the real approval names it: the consumer smoke run of the unit, with its attempt.
        approve = of(report(self.nine_plan, self.nine[:APPROVE]), 'go1-26')['next_action']
        self.assertEqual((approve['inputs']['units'], value(APPROVE)),
                         ('go1-26', {'release': 'r44981190456-a1', 'smoke_runs': {'unit': 'go1-26', 'run': 'r45034790464-a1'}}))
        # As the report of the real independent read names them: the operation and the commit of its run.
        self.assertEqual(value(READ), {'release': 'r44981190456-a1', 'operation': 'op-promote-r45035821387-a1',
                                       'operation_sha': NINE_LATER})
        read = of(report(self.nine_plan, self.nine[:READ]), 'go1-26')['next_action']
        self.assertEqual((read['inputs']['source_sha'], read['bindings']['operation_sha']['run_id']),
                         (NINE_SOURCE, '45035821387'))

    def smoke_result(self, run, commit, artifact, sha, release='r44981190456-a1', digests=None):
        return real_result('go1-26', 'consumer_smoke', run, commit, NINE_SOURCE, dict(digests or NINE_DIGESTS), artifact,
                           sha, {'release_id': release}, self.nine[REGISTER])

    def test_two_real_consumer_smoke_runs_of_one_unit_are_not_chosen_between(self):
        earlier = self.smoke_result(*NINE_SMOKE_EARLIER)
        both = report(self.nine_plan, self.nine[:APPROVE] + [earlier])
        self.not_taken(both, 'go1-26', 'consumer_smoke', 'MULTIPLE_ATTEMPTS')
        self.assertEqual(at(both, 'go1-26', 'consumer_smoke')['attempts_seen'], ['44981585784/1', '45034790464/1'])
        self.stopped(both, 'go1-26', 'STATE_UNKNOWN', 'consumer_smoke')
        self.assertEqual((acting(both), both['summary']['execution']['actions']), ([], []))
        # Each of the two, alone, is a proven consumer smoke of the release: which one the approval is given is
        # what whoever hands in the results reconciled, and the run offered is the one of the result handed in.
        for given, run in (([earlier], 'r44981585784-a1'), (self.nine[SMOKE:APPROVE], 'r45034790464-a1')):
            alone = of(report(self.nine_plan, self.nine[:SMOKE] + given), 'go1-26')
            self.assertEqual((alone['next_action']['stage'], alone['next_action']['bindings']['smoke_runs']['value']),
                             ('approve', {'unit': 'go1-26', 'run': run}))
        # The real approval consumed the later run: handed in over the earlier one, it is not the approval of that chain.
        crossed = report(self.nine_plan, self.nine[:SMOKE] + [earlier] + self.nine[APPROVE:])
        self.not_taken(crossed, 'go1-26', 'approve', 'PREVIOUS_STATE_MISMATCH')
        self.stopped(crossed, 'go1-26', 'STATE_UNKNOWN', 'approve')
        self.assertEqual((of(crossed, 'go1-26')['promotion'], acting(crossed)), (None, []))

    def test_a_real_consumer_smoke_of_another_release_of_the_unit_does_not_release_the_approval(self):
        run, commit, artifact, sha, release, digests = NINE_SMOKE_OF_ANOTHER_RELEASE
        other = self.smoke_result(run, commit, artifact, sha, release, digests)
        found = report(self.nine_plan, self.nine[:SMOKE] + [other])
        # The two reasons the real approval gave when it was handed that run: another release, other digests.
        self.not_taken(found, 'go1-26', 'consumer_smoke', 'DIGESTS_DIVERGE', 'RELEASE_MISMATCH')
        self.stopped(found, 'go1-26', 'STATE_UNKNOWN', 'consumer_smoke')
        self.assertEqual((at(found, 'go1-26', 'approve')['state'], acting(found)), ('NOT_STARTED', []))
        # With the digests of the record written in its place, it is still the consumer smoke of another release.
        relabelled = self.smoke_result(run, commit, artifact, sha, release)
        self.not_taken(report(self.nine_plan, self.nine[:SMOKE] + [relabelled]), 'go1-26', 'consumer_smoke', 'RELEASE_MISMATCH')

    def test_the_real_chain_of_the_human_approver_is_followed_to_its_record_and_is_not_complete_in_the_chain_of_now(self):
        """The fixture is what the runs of 2026-11-14 were. What changed is the chain they are read against."""
        approval = self.results[5]
        self.assertEqual((approval['stage'], approval['identity']['workflow'], approval['identity']['run_id']),
                         ('approve', 'approve-dev.yml', '43631901776'))
        self.assertEqual([result['stage'] for result in self.results],
                         [name for name in STAGES if name != 'consumer_smoke'])
        for index, name in enumerate(STAGES[:SMOKE + 1]):
            with self.subTest(next=name):
                entry = of(report(self.plan, self.results[:index]), 'python3-13')
                self.assertEqual((entry['state'], entry['stop'], entry['next_action']['stage']), ('ACTION_PENDING', None, name))
        # With everything those runs left: no consumer smoke, so the approval, the promotion and the read are ahead
        # of the chain; and the approval is of a workflow the plan does not name. No stage is skipped to take them.
        done = report(self.plan, self.results)
        self.assertEqual(states(done, 'python3-13'), ['PROVEN'] * 5 + ['NOT_STARTED'] + ['UNKNOWN'] * 3)
        self.not_taken(done, 'python3-13', 'approve', 'STAGE_OUT_OF_ORDER', 'WORKFLOW_MISMATCH')
        self.not_taken(done, 'python3-13', 'promote', 'STAGE_OUT_OF_ORDER')
        self.not_taken(done, 'python3-13', 'independent_read', 'STAGE_OUT_OF_ORDER')
        self.stopped(done, 'python3-13', 'STATE_UNKNOWN', 'approve')
        entry = of(done, 'python3-13')
        self.assertEqual((entry['promotion'], done['summary']['promotion'], acting(done), counted(done)),
                         (None, {'PROMOTED': [], 'PARTIAL': []}, [], (8, 5, 0, 3, 0)))
        # Three commits ran those workflows, and the commit the images were built from is one.
        self.assertEqual([result['identity']['workflow_sha'] for result in self.results],
                         [REAL_SOURCE] * 4 + [REAL_LATER] * 3 + [REAL_READ])
        self.assertEqual({result['identity']['source_sha'] for result in self.results}, {REAL_SOURCE})
        # The inputs of the stages it is followed through are the ones its real dispatches were given.
        value = lambda index: {name: binding['value'] for name, binding in
                               of(report(self.plan, self.results[:index]), 'python3-13')['next_action']['bindings'].items()}
        self.assertEqual(value(SIGN), {'build_run': '43631324998', 'digests': [
            {'member': member, 'digest': REAL_DIGESTS[member]} for member in ('python3-13', 'python3-13-dev')]})
        self.assertEqual({key: value(REGISTER)[key] for key in ('release', 'source_run', 'source_attempt')},
                         {'release': 'r43631324998-a1', 'source_run': '43631324998', 'source_attempt': '1'})

    def test_the_register_run_that_failed_first_is_not_weighed_against_the_one_that_passed(self):
        first = real_result('python3-13', 'register', REAL_REGISTER_THAT_FAILED_FIRST, REAL_LATER, REAL_SOURCE, None, None,
                            None, {}, self.results[3], status='FAILED', failure='ERROR')
        then = report(self.plan, self.results[:4] + [first])
        self.stopped(then, 'python3-13', 'STAGE_FAILED', 'register')
        self.assertEqual(then['summary']['execution']['actions'], [])
        # The operator dispatched again. With the two runs, the core does not pick: it asks for the reconciled one.
        both = report(self.plan, self.results[:5] + [first])
        self.not_taken(both, 'python3-13', 'register', 'MULTIPLE_ATTEMPTS')
        self.assertEqual(at(both, 'python3-13', 'register')['attempts_seen'], ['43631758217/1', '43631805320/1'])
        self.stopped(both, 'python3-13', 'STATE_UNKNOWN', 'register')
        self.assertEqual(of(report(self.plan, self.results[:5]), 'python3-13')['next_action']['stage'], 'consumer_smoke')

    def test_a_real_batch_build_is_one_run_for_two_units(self):
        a_plan, results = real_batch()
        found = report(a_plan, results)
        self.assertEqual({name: states(found, name)[:4] for name in REAL_BATCH},
                         dict.fromkeys(REAL_BATCH, ['PROVEN'] * 3 + ['NOT_STARTED']))
        self.assertEqual({record['identity']['run_id'] for name in REAL_BATCH for record in of(found, name)['stages'][:3]},
                         {REAL_BATCH_RUN})
        self.assertEqual([of(found, name)['build_isolation'] for name in REAL_BATCH], ['NOT_GUARANTEED_IN_A_BATCH'] * 2)
        self.assertEqual(acting(found), [('go1-26', 'sign', 'OPERATOR_AUTHORIZATION'),
                                         ('python3-14', 'sign', 'OPERATOR_AUTHORIZATION')])
        # What one unit alone hands in is not the result of the batch.
        half = report(a_plan, results[:3])
        for name in REAL_BATCH:
            self.stopped(half, name, 'SET_RESULT_INCOMPLETE', 'build')
            self.assertEqual(of(half, name)['stop']['units'], ['python3-14'])
        self.assertEqual(acting(half), [])

    def test_the_core_is_not_told_the_branch_of_a_run(self):
        """A limit, on real data: that batch ran on a branch that is not develop, and the signature is still offered.

        The signing workflow reads the build run and refuses one that is not of develop; the core
        reads no service, and the identity of a result has no branch. The refusal stays there.
        """
        self.assertEqual(core.IDENTITY_FIELDS, ('workflow', 'run_id', 'attempt', 'workflow_sha', 'source_sha'))
        self.assertIn('NO_REMOTE_READ', report(*real_batch())['limits'])


def shuffled(value, chance):
    """The same JSON value with its objects written in another key order."""
    if isinstance(value, dict):
        keys = list(value)
        chance.shuffle(keys)
        return {key: shuffled(value[key], chance) for key in keys}
    if isinstance(value, list):
        return [shuffled(item, chance) for item in value]
    return value


class DeterminismTests(Case):
    def scenario(self):
        alpha, beta = batch('lote', 'alpha', 'beta')
        gamma, delta = unit('gamma'), unit('delta', selected=False, reason='INSUFFICIENT_INFORMATION')
        results = (proven(alpha, 'sign') + proven(beta, 'publish') + failed(proven(gamma, 'approve'), 'gamma', 'approve')
                   + proven(gamma, 'build'))
        return [alpha, beta, gamma, delta], results

    def test_the_same_input_gives_the_same_bytes_in_any_order(self):
        units, results = self.scenario()
        first = core.canonical(report(plan(*units), results))
        chance = random.Random(179)
        for _ in range(40):
            chance.shuffle(units)
            chance.shuffle(results)
            again = core.orchestrate(shuffled(plan(*units), chance), shuffled(document(results), chance))
            self.assertEqual(core.canonical(again), first)
        self.assertEqual(first, core.canonical(json.loads(first)))
        self.assertTrue(first.endswith('}\n') and first.isascii())

    def test_a_refusal_gives_the_same_bytes_in_any_order(self):
        units, results = self.scenario()
        results = but(results, 'gamma', 'sign', status='DONE') + [dict(results[0], unit='omega')]
        first = core.canonical(report(plan(*units), results))
        chance = random.Random(179)
        for _ in range(20):
            chance.shuffle(results)
            self.assertEqual(core.canonical(core.orchestrate(shuffled(plan(*units), chance), document(results))), first)
        self.assertEqual(json.loads(first)['refusal'], {'document': 'results', 'code': 'STATUS', 'where': 'result gamma sign'})

    def test_the_report_names_the_inputs_it_was_made_from(self):
        units, results = self.scenario()
        one = report(plan(*units), results)
        other = report(plan(*units), results[:-1])
        self.assertEqual(one['plan']['sha256'], other['plan']['sha256'])
        self.assertNotEqual(one['results_sha256'], other['results_sha256'])
        self.assertNotEqual(one['plan']['sha256'], report(plan(*units[:3]), results)['plan']['sha256'])

    def test_no_clock_and_no_chance_are_read(self):
        source = _SCRIPT.read_text(encoding='utf-8')
        for name in ('time', 'datetime', 'random', 'uuid', 'secrets', 'os'):
            self.assertNotIn(name, imports(source))


def imports(source):
    names = set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            names.update(alias.name.split('.')[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            names.add((node.module or '').split('.')[0])
    return names


# What the child process forbids while the core runs: any event of these families is an effect.
_FORBIDDEN = ('socket.', 'subprocess.', 'os.system', 'os.exec', 'os.spawn', 'os.posix_spawn', 'os.fork',
              'os.kill', 'os.remove', 'os.rename', 'os.rmdir', 'os.mkdir', 'os.chmod', 'os.chown', 'os.link',
              'os.symlink', 'os.truncate', 'os.utime', 'shutil.', 'urllib.', 'http.', 'ftplib.', 'smtplib.',
              'ctypes.', 'webbrowser.', 'winreg.', 'pty.', 'signal.')
_CHILD = r'''
import json, os, runpy, sys
script, log = sys.argv[1], sys.argv[2]
seen = {"forbidden": [], "written": []}
def hook(event, args):
    if event.startswith(tuple(json.loads(os.environ["CORE_FORBIDDEN"]))):
        seen["forbidden"].append(event)
        raise RuntimeError("effect: " + event)
    if event == "open" and isinstance(args[1], str) and set(args[1]) & set("wax+"):
        seen["written"].append(str(args[0]))
sys.addaudithook(hook)
sys.argv = [script] + sys.argv[3:]
code = 0
try:
    runpy.run_path(script, run_name="__main__")
except SystemExit as stop:
    code = stop.code
seen["code"] = code
os.write(1, b"")
with open(log, "w") as stream:
    json.dump(seen, stream)
'''


class NoEffectTests(Case):
    def test_the_core_imports_only_what_reads_text_and_hashes(self):
        source = _SCRIPT.read_text(encoding='utf-8')
        self.assertEqual(imports(source), {'argparse', 'hashlib', 'json', 're', 'sys'})
        tree = ast.parse(source)
        called = [node.func.id for node in ast.walk(tree) if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)]
        for name in ('eval', 'exec', 'compile', '__import__', 'input', 'breakpoint'):
            self.assertNotIn(name, called)
        opened = [[ast.literal_eval(argument) for argument in node.args[1:]] for node in ast.walk(tree)
                  if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == 'open']
        self.assertEqual(opened, [['rb'], ['x']])
        attributes = {node.attr for node in ast.walk(tree) if isinstance(node, ast.Attribute)}
        self.assertFalse(attributes & {'system', 'popen', 'Popen', 'run_path', 'connect', 'urlopen', 'environ', 'unlink',
                                       'remove', 'rename', 'mkdir', 'getenv'})

    def test_no_word_of_an_effect_is_in_the_code(self):
        tree = ast.parse(_SCRIPT.read_text(encoding='utf-8'))
        words = {node.value.lower() for node in ast.walk(tree) if isinstance(node, ast.Constant) and isinstance(node.value, str)
                 and node.value != ast.get_docstring(tree, clean=False)}
        words |= {node.id.lower() for node in ast.walk(tree) if isinstance(node, ast.Name)}
        for word in words:
            for effect in ('schedule', 'cron', 'boto', 'dispatches', 'stable', 'gh api', 'workflow_dispatch'):
                self.assertNotIn(effect, word)

    def run_child(self, *arguments):
        with tempfile.TemporaryDirectory() as folder:
            log = Path(folder) / 'seen.json'
            done = subprocess.run([sys.executable, '-I', '-B', '-c', _CHILD, str(_SCRIPT), str(log), *arguments],
                                  capture_output=True, text=True, timeout=120,
                                  env={'CORE_FORBIDDEN': json.dumps(_FORBIDDEN), 'PATH': ''})
            self.assertTrue(log.exists(), done.stderr)
            seen = json.loads(log.read_text())
            # The last file the child opens to write is its own note of what it saw.
            self.assertEqual(seen['written'].pop(), str(log))
            return done, seen

    def test_running_it_opens_no_socket_starts_no_process_and_writes_only_the_report(self):
        alpha, beta = batch('lote', 'alpha', 'beta')
        with tempfile.TemporaryDirectory() as folder:
            folder = Path(folder)
            (folder / 'plan.json').write_text(json.dumps(plan(alpha, beta, unit('gamma'))))
            (folder / 'results.json').write_text(json.dumps(document(proven(alpha, 'sign') + proven(beta, 'publish'))))
            (folder / 'bad.json').write_text('{"schema_version": 1')
            before = sorted(path.name for path in folder.iterdir())
            done, seen = self.run_child('--plan', str(folder / 'plan.json'), '--results', str(folder / 'results.json'))
            self.assertEqual((seen['code'], seen['forbidden'], seen['written']), (0, [], []), done.stderr)
            self.assertTrue(json.loads(done.stdout)['accepted'])
            out = folder / 'report.json'
            done, seen = self.run_child('--plan', str(folder / 'plan.json'), '--results', str(folder / 'results.json'),
                                        '--out', str(out))
            self.assertEqual((seen['code'], seen['forbidden'], done.stdout), (0, [], ''))
            self.assertEqual(seen['written'], [str(out)])
            done, seen = self.run_child('--plan', str(folder / 'bad.json'), '--results', str(folder / 'results.json'))
            self.assertEqual((seen['code'], seen['forbidden'], seen['written']), (3, [], []))
            self.assertEqual(sorted(path.name for path in folder.iterdir()), sorted(before + ['report.json']))

    def test_the_child_would_have_seen_an_effect(self):
        """Control of the test above: the same hook stops a script that opens a socket or a process."""
        for body, event in (('import socket\nsocket.socket()', 'socket.__new__'),
                            ('import subprocess\nsubprocess.run(["true"])', 'subprocess.Popen'),
                            ('import os\nos.system("true")', 'os.system')):
            with self.subTest(event=event), tempfile.TemporaryDirectory() as folder:
                script, log = Path(folder) / 'effect.py', Path(folder) / 'seen.json'
                script.write_text(body + '\n')
                done = subprocess.run([sys.executable, '-I', '-B', '-c', _CHILD, str(script), str(log)],
                                      capture_output=True, text=True, timeout=120,
                                      env={'CORE_FORBIDDEN': json.dumps(_FORBIDDEN), 'PATH': ''})
                self.assertFalse(log.exists())
                self.assertIn('effect: ' + event, done.stderr)

    def test_in_this_process_too_nothing_is_started_and_nothing_is_connected(self):
        boom = mock.Mock(side_effect=AssertionError('effect'))
        with mock.patch('socket.socket', boom), mock.patch('subprocess.Popen', boom), mock.patch('os.system', boom), \
                mock.patch('os.posix_spawn', boom), mock.patch('os.fork', boom), mock.patch('os.execv', boom):
            code, text, _ = run_cli(plan(ALPHA), document(proven(ALPHA, 'sign')))
        self.assertEqual((code, boom.call_count, json.loads(text)['accepted']), (0, 0, True))


def run_cli(a_plan, results, *more, raw=None):
    """main() over two files written for the call; raw replaces the text of a file by name."""
    with tempfile.TemporaryDirectory() as folder:
        folder = Path(folder)
        for name, value in (('plan', a_plan), ('results', results)):
            data = (raw or {}).get(name, json.dumps(value).encode())
            if data is not None:
                (folder / f'{name}.json').write_bytes(data)
        out, err = io.StringIO(), io.StringIO()
        code = core.main(['--plan', str(folder / 'plan.json'), '--results', str(folder / 'results.json'), *more],
                         stdout=out, stderr=err)
        return code, out.getvalue(), err.getvalue()


class CliTests(Case):
    def test_exit_0_is_a_report_and_it_is_the_one_of_the_core(self):
        results = document(failed(proven(ALPHA, 'scan'), 'alpha', 'scan'))
        code, text, error = run_cli(ONE, results)
        self.assertEqual((code, error, text), (0, '', core.canonical(core.orchestrate(ONE, results))))
        self.assertEqual(json.loads(text)['units'][0]['state'], 'STOPPED')

    def test_exit_3_is_a_refused_input_with_the_reason_in_the_report(self):
        deep = b'[' * 200000 + b']' * 200000
        cases = [
            (dict(a_plan=put(ONE, ['environment'], 'HOM')), 'plan', 'ENVIRONMENT'),
            (dict(results=document([dict(proven(ALPHA)[0], unit='omega')])), 'results', 'UNIT_NOT_IN_THE_PLAN'),
            (dict(raw={'plan': None}), 'plan', 'UNREADABLE'),
            (dict(raw={'results': None}), 'results', 'UNREADABLE'),
            (dict(raw={'plan': b'{"schema_version": 1'}), 'plan', 'NOT_THE_JSON_OF_THE_INTERFACE'),
            (dict(raw={'plan': b''}), 'plan', 'NOT_THE_JSON_OF_THE_INTERFACE'),
            (dict(raw={'plan': b'\xff\xfe{}'}), 'plan', 'NOT_THE_JSON_OF_THE_INTERFACE'),
            (dict(raw={'results': b'{"cycle": "a", "cycle": "b"}'}), 'results', 'NOT_THE_JSON_OF_THE_INTERFACE'),
            (dict(raw={'results': b'{"schema_version": NaN}'}), 'results', 'NOT_THE_JSON_OF_THE_INTERFACE'),
            (dict(raw={'results': b'{"schema_version": Infinity}'}), 'results', 'NOT_THE_JSON_OF_THE_INTERFACE'),
            (dict(raw={'plan': deep}), 'plan', 'NOT_THE_JSON_OF_THE_INTERFACE'),
            (dict(raw={'results': deep}), 'results', 'NOT_THE_JSON_OF_THE_INTERFACE'),
            (dict(raw={'plan': b'{"schema_version": ' + b'9' * 5000 + b'}'}), 'plan', 'NOT_THE_JSON_OF_THE_INTERFACE'),
            (dict(raw={'plan': b'null'}), 'plan', 'NOT_AN_OBJECT'),
            (dict(raw={'results': b'[]'}), 'results', 'NOT_AN_OBJECT'),
        ]
        for change, where, code in cases:
            with self.subTest(code=code, where=where):
                arguments = {'a_plan': ONE, 'results': document([]), **change}
                status, text, error = run_cli(arguments['a_plan'], arguments['results'], raw=arguments.get('raw'))
                found = json.loads(text)
                self.assertEqual((status, error, found['accepted'], found['refusal']['document'], found['refusal']['code'],
                                  found['units']), (3, '', False, where, code, []))
                self.assertEqual(text, core.canonical(found))

    def test_exit_2_is_a_wrong_call(self):
        for arguments in ([], ['--plan', 'plan.json'], ['--results', 'results.json'],
                          ['--plan', 'a', '--results', 'b', '--apply'], ['--plan', 'a', '--results', 'b', 'c']):
            with self.subTest(arguments=arguments), contextlib.redirect_stderr(io.StringIO()):
                out = io.StringIO()
                self.assertEqual((core.main(arguments, stdout=out), out.getvalue()), (2, ''))

    def test_the_report_file_is_created_and_never_written_over(self):
        with tempfile.TemporaryDirectory() as folder:
            out = Path(folder) / 'report.json'
            code, text, error = run_cli(ONE, document([]), '--out', str(out))
            self.assertEqual((code, text, error, out.read_text()), (0, '', '', core.canonical(report(ONE))))
            code, text, error = run_cli(put(ONE, ['cycle'], 'f' * 64), document([]), '--out', str(out))
            self.assertEqual((code, text, out.read_text()), (2, '', core.canonical(report(ONE))))
            self.assertIn('FileExistsError', error)
            code, text, error = run_cli(ONE, document([]), '--out', str(Path(folder) / 'missing' / 'report.json'))
            self.assertEqual((code, text), (2, ''))
            refused = Path(folder) / 'refused.json'
            code, _, _ = run_cli(put(ONE, ['environment'], 'HOM'), document([]), '--out', str(refused))
            self.assertEqual((code, json.loads(refused.read_text())['refusal']['code']), (3, 'ENVIRONMENT'))

    def test_a_path_that_is_not_one_is_a_refusal_or_a_wrong_call_never_an_exception(self):
        with tempfile.TemporaryDirectory() as folder:
            good = Path(folder) / 'good.json'
            good.write_text(json.dumps(ONE))
            out, err = io.StringIO(), io.StringIO()
            code = core.main(['--plan', 'a\0b', '--results', str(good)], stdout=out, stderr=err)
            self.assertEqual((code, json.loads(out.getvalue())['refusal']),
                             (3, {'document': 'plan', 'code': 'UNREADABLE', 'where': 'plan'}))
            out = io.StringIO()
            code = core.main(['--plan', str(good), '--results', folder, '--out', 'a\0b'], stdout=out, stderr=err)
            self.assertEqual((code, out.getvalue()), (2, ''))
            self.assertEqual(sorted(path.name for path in Path(folder).iterdir()), ['good.json'])

    def test_the_file_is_the_program_the_request_names(self):
        with tempfile.TemporaryDirectory() as folder:
            folder = Path(folder)
            (folder / 'plan.json').write_text(json.dumps(ONE))
            (folder / 'results.json').write_text(json.dumps(document(proven(ALPHA, 'register'))))
            done = subprocess.run([sys.executable, '-I', '-B', str(_SCRIPT), '--plan', str(folder / 'plan.json'),
                                   '--results', str(folder / 'results.json')], capture_output=True, text=True, timeout=120)
            self.assertEqual((done.returncode, done.stderr), (0, ''))
            self.assertEqual(done.stdout, core.canonical(report(ONE, proven(ALPHA, 'register'))))
            self.assertEqual(sorted(path.name for path in folder.iterdir()), ['plan.json', 'results.json'])


def places(value, path=()):
    """Every place of a JSON value: the path of each key and of each list entry."""
    if isinstance(value, dict):
        for key in value:
            yield path + (key,)
            yield from places(value[key], path + (key,))
    elif isinstance(value, list):
        for index, item in enumerate(value):
            yield path + (index,)
            yield from places(item, path + (index,))


REPLACEMENTS = (None, True, False, 0, 1, -1, 1.5, '', 'x', 'PROMOTED', SOURCE, CYCLE, [], ['x'], {}, {'x': 1},
                [[]], {'unit': {}})
# Values no JSON text gives, for a caller that hands the core its own objects.
NOT_JSON = (('x',), {'x'}, b'x', {1: 'x', 'x': 1}, {None: None}, float('nan'), 10 ** 30, object)


class SweepTests(Case):
    def scenario(self):
        alpha, beta = batch('lote', 'alpha', 'beta')
        gamma, delta = unit('gamma'), unit('delta', selected=False, reason='BLOCKED')
        a_plan = plan(alpha, beta, gamma, delta)
        results = proven(alpha) + proven(beta) + proven(gamma, 'promote')
        return a_plan, document(results)

    def check(self, a_plan, results):
        """What must hold for any input: no exception, and no action that skips a proof."""
        found = core.orchestrate(a_plan, results)
        core.canonical(found)
        if not found['accepted']:
            self.assertEqual((found['units'], found['summary']['execution']['actions']), ([], []))
            return found
        promoted = []
        for entry in found['units']:
            action, records = entry['next_action'], entry['stages']
            if any(record['state'] in ('FAILED', 'UNKNOWN') for record in records) or not entry['selected']:
                self.assertIsNone(action)
            if action is not None:
                index = STAGES.index(action['stage'])
                self.assertEqual([record['state'] for record in records[:index + 1]], ['PROVEN'] * index + ['NOT_STARTED'])
                self.assertIn(action['requires'], ('OPERATOR_AUTHORIZATION', 'OPERATOR_READ'))
                if action['stage'] == 'approve':
                    # The approval is only ever offered on a proven consumer smoke of every unit it covers, and the
                    # run it is given for a unit is the run of the consumer smoke result of that unit.
                    for name in action['units']:
                        other = next(item for item in found['units'] if item['unit'] == name)
                        smoke = other['stages'][SMOKE]
                        self.assertEqual((smoke['state'], smoke['status']), ('PROVEN', 'SUCCEEDED'), name)
                        bound = other['next_action']['bindings'].get('smoke_runs')
                        if bound is not None and (bound['from_stage'], bound['output']) == ('consumer_smoke', 'unit_run'):
                            self.assertEqual(bound['value'], {
                                'unit': name, 'run': 'r{run_id}-a{attempt}'.format(**smoke['identity'])})
            for record in records:
                if record['state'] == 'PROVEN':
                    self.assertEqual((record['status'], record['reasons']), ('SUCCEEDED', []))
                    self.assertTrue(record['evidence'] and record['identity']['source_sha'] == found['plan']['source_sha'])
                    self.assertEqual(sorted(record['digests']), sorted(entry['members']))
            if records and records[PROMOTE]['state'] == 'PROVEN' and records[PROMOTE]['outputs']['attestation'] == 'PROMOTED':
                promoted.append(entry['unit'])
        self.assertEqual(found['summary']['promotion']['PROMOTED'], promoted)
        # One operation is offered to every unit it covers, and none of them has a stage that failed or is not known.
        entries = {entry['unit']: entry for entry in found['units']}
        for entry in found['units']:
            for name in (entry['next_action'] or {}).get('units', []):
                other = entries[name]
                self.assertEqual(other['next_action'] and other['next_action']['operation_key'],
                                 entry['next_action']['operation_key'], (entry['unit'], name))
                self.assertFalse([record['stage'] for record in other['stages'] if record['state'] != 'PROVEN'
                                  and STAGES.index(record['stage']) < STAGES.index(entry['next_action']['stage'])])
            # A batch stops as one: with a stage failed or not known in any of its units, every unit of it is stopped.
            if entry['batch'] is not None:
                held = [other['unit'] for other in found['units'] if other['batch'] == entry['batch']
                        and any(record['state'] in ('FAILED', 'UNKNOWN') for record in other['stages'])]
                if held:
                    self.assertEqual((entry['state'], entry['next_action']), ('STOPPED', None), (entry['unit'], held))
                # And an operation of the batch has a result for all its units or for none, or all are stopped.
                for index, name in enumerate(STAGES):
                    started = {other['unit']: other['stages'][index]['state'] != 'NOT_STARTED'
                               for other in found['units'] if other['batch'] == entry['batch']}
                    if name not in core.PER_UNIT_IN_A_BATCH and len(set(started.values())) > 1:
                        self.assertEqual(entry['state'], 'STOPPED', (entry['unit'], name))
            if entry['state'] == 'COMPLETE':
                self.assertEqual([record['state'] for record in entry['stages']], ['PROVEN'] * len(STAGES))
                self.assertEqual(entry['stages'][PROMOTE]['outputs']['attestation'], 'PROMOTED')
        given, *parts = counted(found)
        self.assertEqual(given, sum(parts))
        return found

    def test_no_single_edit_of_the_plan_or_of_the_results_breaks_the_core_or_skips_a_proof(self):
        a_plan, results = self.scenario()
        self.assertEqual(self.check(a_plan, results)['summary']['execution']['states']['COMPLETE'], 2)
        edits = accepted = 0
        for which, base in (('plan', a_plan), ('results', results)):
            for path in places(base):
                for value in (REMOVED,) + REPLACEMENTS + NOT_JSON:
                    edited = put(base, list(path), value)
                    found = self.check(edited, results) if which == 'plan' else self.check(a_plan, edited)
                    edits += 1
                    accepted += found['accepted']
        self.assertGreater(edits, 12000)
        self.assertGreater(accepted, 100)

    def test_random_histories_of_a_batch_and_two_other_units_never_skip_a_proof(self):
        """Each unit stops at a random stage, then up to three results are dropped, changed or doubled. Seeded."""
        alpha, beta = batch('lote', 'alpha', 'beta')
        gamma, delta = unit('gamma'), unit('delta', selected=False, reason='BLOCKED')
        a_plan, chance, offered = plan(alpha, beta, gamma, delta), random.Random(179), 0
        changes = (lambda r: None, lambda r: dict(r, status='FAILED', failure='ERROR'),
                   lambda r: dict(r, status='FAILED', failure='GATE_REFUSED'),
                   lambda r: dict(r, status='UNKNOWN', evidence=None, outputs={}), lambda r: dict(r, evidence=None),
                   lambda r: dict(r, digests=None), lambda r: dict(r, previous=None), lambda r: dict(r, outputs={}),
                   lambda r: dict(r, identity=dict(r['identity'], attempt='2')),
                   lambda r: dict(r, identity=dict(r['identity'], run_id='1001')),
                   lambda r: dict(r, identity=dict(r['identity'], workflow_sha=LATER)),
                   lambda r: dict(r, identity=dict(r['identity'], source_sha=LATER)))
        for _ in range(6000):
            results = []
            for entry in (alpha, beta, gamma, unit('delta')):
                results += proven(entry)[:chance.randrange(0, len(STAGES) + 1)]
            for _ in range(chance.randrange(0, 4)):
                if results:
                    index = chance.randrange(len(results))
                    changed = chance.choice(changes)(results[index])
                    if changed is None:
                        del results[index]
                    elif chance.random() < 0.2:
                        results.append(changed)
                    else:
                        results[index] = changed
            found = self.check(a_plan, document(results))
            offered += bool(found['summary']['execution']['actions'])
        self.assertGreater(offered, 2000)

    def test_a_value_copied_from_another_place_of_the_same_document_does_not_either(self):
        """Edits that keep every form valid: each value of a result is tried in the same key of every other result."""
        a_plan, results = self.scenario()
        entries = results['results']
        edits = 0
        for target in range(len(entries)):
            for source in range(len(entries)):
                for key in core.RESULT_FIELDS:
                    if source == target or entries[source][key] == entries[target][key]:
                        continue
                    self.check(a_plan, put(results, ['results', target, key], copy.deepcopy(entries[source][key])))
                    edits += 1
        self.assertGreater(edits, 2000)


if __name__ == '__main__':
    unittest.main()
